//! Online advisory updates from OSV.dev for Linux distribution packages.
//!
//! Querying OSV sends installed package names and versions to a third
//! party, so it is off until `osv_online_updates` is explicitly enabled.
//! Only the official HTTPS endpoint is accepted (certificate-verified,
//! no redirects, bounded responses); loopback HTTP is allowed solely so the
//! client can be tested against a local server. Results are cached in
//! `soc_advisories` with the time and a digest of what was fetched, and
//! matching is always re-done locally with the dpkg comparator. When a
//! refresh fails, the cached advisories keep working and the failure and
//! the cache age are reported, never hidden.
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::time::Duration;

use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::schema::Severity;
use crate::store::Soc;
use crate::util::{now_ms, truncate};
use crate::vuln::{self, Advisory, AffectedRange};
use crate::{Result, SocError};

pub const OSV_API: &str = "https://api.osv.dev";
pub const DEFAULT_MAX_AGE_HOURS: i64 = 24;
const BATCH: usize = 500;
const MAX_PAGES: usize = 5;
const MAX_DETAILS: usize = 3000;
const MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;

/// OSV ecosystem for this distribution, from /etc/os-release text.
/// Only Debian and Ubuntu (dpkg) are mapped; anything else stays "not
/// assessed" rather than being queried under a guessed name.
pub fn distro_ecosystem(os_release: &str) -> Option<String> {
    let field = |k: &str| {
        os_release.lines().find_map(|l| {
            l.strip_prefix(&format!("{k}="))
                .map(|v| v.trim().trim_matches('"').to_string())
        })
    };
    let id = field("ID")?.to_lowercase();
    let version = field("VERSION_ID").filter(|v| !v.is_empty())?;
    match id.as_str() {
        "debian" => Some(format!(
            "Debian:{}",
            version.split('.').next().unwrap_or(&version)
        )),
        "ubuntu" => {
            let lts = field("VERSION").unwrap_or_default().contains("LTS");
            Some(if lts {
                format!("Ubuntu:{version}:LTS")
            } else {
                format!("Ubuntu:{version}")
            })
        }
        _ => None,
    }
}

pub struct OsvClient {
    base: reqwest::Url,
    http: reqwest::blocking::Client,
}

impl OsvClient {
    pub fn official() -> Result<Self> {
        Self::with_base(OSV_API)
    }

    /// The official endpoint, or loopback HTTP for tests. Anything else is
    /// refused so a configuration change cannot redirect queries.
    pub fn with_base(base: &str) -> Result<Self> {
        let url = reqwest::Url::parse(base)
            .map_err(|_| SocError::Invalid("advisory feed URL is not valid".into()))?;
        let host = url.host_str().unwrap_or_default();
        let official = url.scheme() == "https" && host == "api.osv.dev";
        let loopback = url.scheme() == "http" && matches!(host, "127.0.0.1" | "localhost");
        if !(official || loopback) {
            return Err(SocError::Refused(
                "only https://api.osv.dev is accepted as the OSV source".into(),
            ));
        }
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("CodeTwin-Endpoint-Security")
            .build()
            .map_err(|e| SocError::Unsupported(format!("HTTP client: {e}")))?;
        Ok(Self { base: url, http })
    }

    pub fn endpoint(&self) -> String {
        self.base.as_str().trim_end_matches('/').to_string()
    }

    fn read(&self, resp: reqwest::blocking::Response, digest: &mut Sha256) -> Result<Value> {
        let status = resp.status();
        if !status.is_success() {
            return Err(SocError::Unsupported(format!(
                "OSV returned HTTP {}",
                status.as_u16()
            )));
        }
        let mut bytes = Vec::new();
        resp.take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| SocError::Unsupported(format!("OSV response: {e}")))?;
        if bytes.len() as u64 > MAX_RESPONSE_BYTES {
            return Err(SocError::Unsupported(
                "OSV response exceeded the size limit".into(),
            ));
        }
        digest.update(&bytes);
        serde_json::from_slice(&bytes)
            .map_err(|_| SocError::Unsupported("OSV returned invalid JSON".into()))
    }

    fn post(&self, path: &str, body: &Value, digest: &mut Sha256) -> Result<Value> {
        let url = self
            .base
            .join(path)
            .map_err(|e| SocError::Invalid(e.to_string()))?;
        let resp = self
            .http
            .post(url)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(body)?)
            .send()
            .map_err(|e| {
                SocError::Unsupported(format!(
                    "could not reach OSV: {}",
                    if e.is_timeout() {
                        "timeout"
                    } else {
                        "connection failed"
                    }
                ))
            })?;
        self.read(resp, digest)
    }

    fn get(&self, path: &str, digest: &mut Sha256) -> Result<Value> {
        let url = self
            .base
            .join(path)
            .map_err(|e| SocError::Invalid(e.to_string()))?;
        let resp = self.http.get(url).send().map_err(|e| {
            SocError::Unsupported(format!(
                "could not reach OSV: {}",
                if e.is_timeout() {
                    "timeout"
                } else {
                    "connection failed"
                }
            ))
        })?;
        self.read(resp, digest)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FeedReport {
    pub source: String,
    pub ecosystem: String,
    pub packages_queried: usize,
    pub vulnerability_ids: usize,
    pub advisories_stored: usize,
    pub details_skipped: usize,
    pub rejected: Vec<String>,
    pub content_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedState {
    pub source: String,
    pub ecosystem: String,
    pub endpoint: String,
    pub last_attempt_ms: Option<i64>,
    pub last_success_ms: Option<i64>,
    pub last_error: Option<String>,
    pub packages_queried: i64,
    pub advisories: i64,
    pub content_sha256: Option<String>,
    pub stale: bool,
}

fn severity_of(record: &Value) -> (Severity, bool) {
    let label = record["database_specific"]["severity"]
        .as_str()
        .or_else(|| record["affected"][0]["ecosystem_specific"]["urgency"].as_str())
        .unwrap_or_default()
        .to_lowercase();
    let from_label = match label.as_str() {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" | "moderate" => Some(Severity::Medium),
        "low" | "negligible" | "unimportant" => Some(Severity::Low),
        _ => None,
    };
    if let Some(s) = from_label {
        return (s, true);
    }
    let cvss = record["severity"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|s| {
            s["score"]
                .as_str()
                .filter(|v| v.starts_with("CVSS:3"))
                .and_then(dependency_audit::osv::cvss3_base_score)
        });
    match cvss {
        Some(score) if score >= 9.0 => (Severity::Critical, true),
        Some(score) if score >= 7.0 => (Severity::High, true),
        Some(score) if score >= 4.0 => (Severity::Medium, true),
        Some(_) => (Severity::Low, true),
        None => (Severity::Medium, false),
    }
}

/// Convert one OSV record into advisories for `package` in `ecosystem`.
pub fn to_advisories(record: &Value, ecosystem: &str, package: &str) -> Vec<Advisory> {
    let id = record["id"].as_str().unwrap_or_default();
    let (severity, rated) = severity_of(record);
    let mut summary = record["summary"]
        .as_str()
        .or_else(|| record["details"].as_str())
        .unwrap_or("No summary provided")
        .to_string();
    if !rated {
        summary.push_str(" (severity not rated by the source)");
    }
    let cve: Vec<String> = record["aliases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| {
            a.as_str()
                .filter(|a| a.starts_with("CVE-"))
                .map(String::from)
        })
        .collect();
    let cwe: Vec<String> = record["database_specific"]["cwe_ids"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| {
            a.as_str()
                .filter(|a| a.starts_with("CWE-"))
                .map(String::from)
        })
        .collect();
    let mut out = Vec::new();
    for affected in record["affected"].as_array().into_iter().flatten() {
        if affected["package"]["ecosystem"].as_str() != Some(ecosystem)
            || affected["package"]["name"].as_str() != Some(package)
        {
            continue;
        }
        let mut ranges = Vec::new();
        for range in affected["ranges"].as_array().into_iter().flatten() {
            if range["type"].as_str() != Some("ECOSYSTEM") {
                continue;
            }
            let mut current: Option<AffectedRange> = None;
            for ev in range["events"].as_array().into_iter().flatten() {
                if let Some(v) = ev["introduced"].as_str() {
                    if let Some(open) = current.take() {
                        ranges.push(open);
                    }
                    current = Some(AffectedRange {
                        introduced: Some(v.into()),
                        fixed: None,
                        last_affected: None,
                    });
                } else if let Some(v) = ev["fixed"].as_str() {
                    let mut r = current.take().unwrap_or(AffectedRange {
                        introduced: Some("0".into()),
                        fixed: None,
                        last_affected: None,
                    });
                    r.fixed = Some(v.into());
                    ranges.push(r);
                } else if let Some(v) = ev["last_affected"].as_str() {
                    let mut r = current.take().unwrap_or(AffectedRange {
                        introduced: Some("0".into()),
                        fixed: None,
                        last_affected: None,
                    });
                    r.last_affected = Some(v.into());
                    ranges.push(r);
                }
            }
            if let Some(open) = current {
                ranges.push(open);
            }
        }
        // Enumerated versions without ranges become exact single-version ranges.
        if ranges.is_empty() {
            for v in affected["versions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                ranges.push(AffectedRange {
                    introduced: Some(v.into()),
                    fixed: None,
                    last_affected: Some(v.into()),
                });
            }
        }
        ranges.truncate(32);
        if ranges.is_empty() {
            continue;
        }
        out.push(Advisory {
            id: truncate(&format!("{id}/{package}"), 120),
            ecosystem: "dpkg".into(),
            package: package.into(),
            package_match: Some("exact".into()),
            affected: ranges,
            cve: cve.clone(),
            cwe: cwe.clone(),
            severity,
            summary: summary.clone(),
            published: record["published"].as_str().map(String::from),
        });
        break;
    }
    out
}

fn source_name(ecosystem: &str) -> String {
    format!("osv:{ecosystem}")
}

fn record_state(
    soc: &Soc,
    source: &str,
    ecosystem: &str,
    endpoint: &str,
    outcome: std::result::Result<&FeedReport, &str>,
) -> Result<()> {
    let now = now_ms();
    soc.conn.execute(
        "INSERT INTO soc_feed_state (source, ecosystem, endpoint, last_attempt_ms) VALUES (?1,?2,?3,?4)
         ON CONFLICT(source) DO UPDATE SET endpoint = excluded.endpoint, last_attempt_ms = excluded.last_attempt_ms",
        params![source, ecosystem, endpoint, now],
    )?;
    match outcome {
        Ok(r) => soc.conn.execute(
            "UPDATE soc_feed_state SET last_success_ms = ?2, last_error = NULL, packages_queried = ?3, advisories = ?4, content_sha256 = ?5 WHERE source = ?1",
            params![source, now, r.packages_queried as i64, r.advisories_stored as i64, r.content_sha256],
        )?,
        Err(e) => soc.conn.execute(
            "UPDATE soc_feed_state SET last_error = ?2 WHERE source = ?1",
            params![source, truncate(e, 500)],
        )?,
    };
    Ok(())
}

/// Query OSV for every dpkg source package in the asset's inventory and
/// cache the resulting advisories. Records success or failure either way.
pub fn refresh_osv(
    soc: &Soc,
    asset_id: &str,
    client: &OsvClient,
    ecosystem: &str,
) -> Result<FeedReport> {
    let source = source_name(ecosystem);
    let result = fetch(soc, asset_id, client, ecosystem, &source);
    match &result {
        Ok(r) => record_state(soc, &source, ecosystem, &client.endpoint(), Ok(r))?,
        Err(e) => record_state(
            soc,
            &source,
            ecosystem,
            &client.endpoint(),
            Err(&e.to_string()),
        )?,
    }
    result
}

fn fetch(
    soc: &Soc,
    asset_id: &str,
    client: &OsvClient,
    ecosystem: &str,
    source: &str,
) -> Result<FeedReport> {
    let mut stmt = soc.conn.prepare(
        "SELECT detail_json FROM soc_inventory WHERE asset_id = ?1 AND kind = 'package'",
    )?;
    let mut packages: BTreeMap<String, String> = BTreeMap::new();
    for detail in stmt.query_map([asset_id], |r| r.get::<_, String>(0))? {
        let d: Value = serde_json::from_str(&detail?).unwrap_or(Value::Null);
        if d["ecosystem"] != "dpkg" {
            continue;
        }
        if let (Some(n), Some(v)) = (d["source"].as_str(), d["source_version"].as_str()) {
            packages.insert(n.to_string(), v.to_string());
        }
    }
    if packages.is_empty() {
        return Err(SocError::Invalid(
            "no dpkg package inventory with source names; run the packages collector first".into(),
        ));
    }
    let mut digest = Sha256::new();
    let mut report = FeedReport {
        source: source.into(),
        ecosystem: ecosystem.into(),
        packages_queried: packages.len(),
        ..Default::default()
    };
    // package -> vulnerability ids
    let mut hits: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let list: Vec<(&String, &String)> = packages.iter().collect();
    for chunk in list.chunks(BATCH) {
        let queries: Vec<Value> = chunk
            .iter()
            .map(|(n, v)| json!({"package": {"name": n, "ecosystem": ecosystem}, "version": v}))
            .collect();
        let resp = client.post("v1/querybatch", &json!({"queries": queries}), &mut digest)?;
        let results = resp["results"]
            .as_array()
            .ok_or_else(|| SocError::Unsupported("OSV response has no results".into()))?;
        if results.len() != chunk.len() {
            return Err(SocError::Unsupported(
                "OSV returned a different number of results than queries".into(),
            ));
        }
        for ((name, version), result) in chunk.iter().zip(results) {
            let mut result = result.clone();
            let mut pages = 0;
            loop {
                for v in result["vulns"].as_array().into_iter().flatten() {
                    if let Some(id) = v["id"].as_str() {
                        hits.entry((*name).clone())
                            .or_default()
                            .insert(id.to_string());
                    }
                }
                let Some(token) = result["next_page_token"]
                    .as_str()
                    .filter(|t| !t.is_empty())
                    .map(String::from)
                else {
                    break;
                };
                pages += 1;
                if pages >= MAX_PAGES {
                    report.rejected.push(format!(
                        "{name}: more than {MAX_PAGES} result pages; remainder not fetched"
                    ));
                    break;
                }
                let q = json!({"package": {"name": name, "ecosystem": ecosystem}, "version": version, "page_token": token});
                let page = client.post("v1/querybatch", &json!({"queries": [q]}), &mut digest)?;
                result = page["results"][0].clone();
            }
        }
    }
    report.vulnerability_ids = hits.values().map(BTreeSet::len).sum();
    let mut advisories = Vec::new();
    let mut fetched = 0;
    'outer: for (package, ids) in &hits {
        for id in ids {
            if fetched >= MAX_DETAILS {
                report.details_skipped = report.vulnerability_ids - fetched;
                break 'outer;
            }
            if id.is_empty()
                || id.len() > 100
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
            {
                report
                    .rejected
                    .push(format!("unexpected id {}", truncate(id, 40)));
                continue;
            }
            fetched += 1;
            let record = client.get(&format!("v1/vulns/{id}"), &mut digest)?;
            if record["id"].as_str() != Some(id.as_str()) {
                report.rejected.push(format!("{id}: record id mismatch"));
                continue;
            }
            let converted = to_advisories(&record, ecosystem, package);
            if converted.is_empty() {
                report
                    .rejected
                    .push(format!("{id}: no {ecosystem} range for {package}"));
            }
            advisories.extend(converted);
        }
    }
    let stored = vuln::store_advisories(soc, source, advisories)?;
    report.advisories_stored = stored.imported;
    report.rejected.extend(stored.rejected);
    report.rejected.truncate(50);
    report.content_sha256 = digest
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(report)
}

pub fn states(soc: &Soc) -> Result<Vec<FeedState>> {
    let max_age_ms = max_age_hours(soc)? * 3_600_000;
    let now = now_ms();
    let mut stmt = soc.conn.prepare(
        "SELECT source, ecosystem, endpoint, last_attempt_ms, last_success_ms, last_error, packages_queried, advisories, content_sha256
         FROM soc_feed_state ORDER BY source",
    )?;
    let rows = stmt.query_map([], |r| {
        let last_success: Option<i64> = r.get(4)?;
        Ok(FeedState {
            source: r.get(0)?,
            ecosystem: r.get(1)?,
            endpoint: r.get(2)?,
            last_attempt_ms: r.get(3)?,
            last_success_ms: last_success,
            last_error: r.get(5)?,
            packages_queried: r.get(6)?,
            advisories: r.get(7)?,
            content_sha256: r.get(8)?,
            stale: last_success.is_none_or(|t| now - t > max_age_ms),
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn setting(soc: &Soc, key: &str) -> Result<Option<String>> {
    Ok(soc
        .conn
        .query_row(
            "SELECT value FROM soc_settings WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?)
}

pub fn online_enabled(soc: &Soc) -> Result<bool> {
    Ok(setting(soc, "osv_online_updates")?.as_deref() == Some("true"))
}

fn max_age_hours(soc: &Soc) -> Result<i64> {
    Ok(setting(soc, "osv_max_age_hours")?
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MAX_AGE_HOURS))
}

/// Used by the `vulnerabilities` task: refresh only when the operator
/// enabled online updates, this is a supported distribution and the cache
/// is older than `osv_max_age_hours`. Returns a status either way.
pub fn refresh_if_due(soc: &Soc, asset_id: &str, os_release: Option<&str>) -> Result<Value> {
    if !online_enabled(soc)? {
        return Ok(
            json!({"online_updates": false, "note": "online advisory updates are disabled (osv_online_updates)"}),
        );
    }
    let Some(ecosystem) = os_release.and_then(distro_ecosystem) else {
        return Ok(
            json!({"online_updates": true, "note": "no OSV ecosystem for this operating system; packages remain not assessed"}),
        );
    };
    let source = source_name(&ecosystem);
    let fresh = states(soc)?
        .into_iter()
        .any(|s| s.source == source && !s.stale);
    if fresh {
        return Ok(
            json!({"online_updates": true, "ecosystem": ecosystem, "refreshed": false, "note": "cache is fresh"}),
        );
    }
    let client = OsvClient::official()?;
    match refresh_osv(soc, asset_id, &client, &ecosystem) {
        Ok(r) => Ok(
            json!({"online_updates": true, "ecosystem": ecosystem, "refreshed": true, "report": r}),
        ),
        // Offline fallback: keep using the cache and say so.
        Err(e) => Ok(
            json!({"online_updates": true, "ecosystem": ecosystem, "refreshed": false,
            "error": e.to_string(), "note": "refresh failed; correlation used cached advisories"}),
        ),
    }
}
