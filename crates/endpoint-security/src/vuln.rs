//! Offline vulnerability correlation of endpoint software inventory.
//!
//! Advisories are imported explicitly from a local JSON file (no network
//! access here). Matching is version-aware with a dpkg-style comparator.
//! Coverage is reported honestly: with no advisories for an ecosystem, its
//! packages are "not assessed", never "not vulnerable".
use std::cmp::Ordering;

use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::schema::Severity;
use crate::store::Soc;
use crate::util::{now_ms, stable_id, truncate};
use crate::{Result, SocError};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AffectedRange {
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub last_affected: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    pub id: String,
    pub ecosystem: String,
    pub package: String,
    #[serde(default)]
    pub package_match: Option<String>,
    pub affected: Vec<AffectedRange>,
    #[serde(default)]
    pub cve: Vec<String>,
    #[serde(default)]
    pub cwe: Vec<String>,
    pub severity: Severity,
    pub summary: String,
    #[serde(default)]
    pub published: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryFeed {
    pub source: String,
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportReport {
    pub source: String,
    pub imported: usize,
    pub rejected: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorrelationReport {
    pub asset_id: String,
    pub packages: usize,
    pub advisories: usize,
    pub assessed_ecosystems: Vec<String>,
    pub unassessed_packages: usize,
    pub open_findings: usize,
    pub new_findings: usize,
    pub fixed_findings: usize,
    pub coverage_note: String,
}

fn order(c: Option<char>) -> i32 {
    match c {
        None => 0,
        Some('~') => -1,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(c) => c as i32 + 256,
    }
}

fn verrevcmp(a: &str, b: &str) -> Ordering {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        // Non-digit prefix.
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = order(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
            let bc = order(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                i += 1;
            }
            if j < b.len() && !b[j].is_ascii_digit() {
                j += 1;
            }
        }
        while i < a.len() && a[i] == '0' {
            i += 1;
        }
        while j < b.len() && b[j] == '0' {
            j += 1;
        }
        let mut first_diff = Ordering::Equal;
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == Ordering::Equal {
                first_diff = a[i].cmp(&b[j]);
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}

/// Compare versions: optional `epoch:` then dpkg ordering (`~` sorts first,
/// numbers numerically). Works for semver and most Windows version strings.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let split = |v: &str| -> (u64, String) {
        match v.split_once(':') {
            Some((e, rest)) if e.chars().all(|c| c.is_ascii_digit()) && !e.is_empty() => {
                (e.parse().unwrap_or(0), rest.to_string())
            }
            _ => (0, v.to_string()),
        }
    };
    let (ea, ra) = split(a.trim());
    let (eb, rb) = split(b.trim());
    ea.cmp(&eb).then_with(|| verrevcmp(&ra, &rb))
}

pub fn in_range(version: &str, range: &AffectedRange) -> bool {
    if version.trim().is_empty() {
        return false;
    }
    let after_intro = range
        .introduced
        .as_deref()
        .is_none_or(|i| i == "0" || compare_versions(version, i) != Ordering::Less);
    let before_fix = match (&range.fixed, &range.last_affected) {
        (Some(f), _) => compare_versions(version, f) == Ordering::Less,
        (None, Some(l)) => compare_versions(version, l) != Ordering::Greater,
        (None, None) => true,
    };
    after_intro && before_fix
}

fn package_matches(advisory: &Advisory, name: &str) -> bool {
    let a = advisory.package.trim().to_lowercase();
    let n = name.trim().to_lowercase();
    match advisory.package_match.as_deref() {
        Some("prefix") => n.starts_with(&a),
        _ => n == a,
    }
}

pub fn import_advisories(soc: &Soc, json_text: &str) -> Result<ImportReport> {
    if json_text.len() > 64 * 1024 * 1024 {
        return Err(SocError::Invalid("advisory feed exceeds 64 MiB".into()));
    }
    let feed: AdvisoryFeed = serde_json::from_str(json_text)
        .map_err(|e| SocError::Invalid(format!("advisory feed: {e}")))?;
    store_advisories(soc, &feed.source, feed.advisories)
}

/// Validate and upsert advisories from one source (local file or feed).
pub fn store_advisories(
    soc: &Soc,
    source: &str,
    advisories: Vec<Advisory>,
) -> Result<ImportReport> {
    if source.trim().is_empty() || source.len() > 120 {
        return Err(SocError::Invalid(
            "feed source must be 1-120 characters".into(),
        ));
    }
    let now = now_ms();
    let mut report = ImportReport {
        source: source.to_string(),
        imported: 0,
        rejected: Vec::new(),
    };
    let tx = soc.conn.unchecked_transaction()?;
    for adv in advisories {
        let problem = if adv.id.is_empty() || adv.id.len() > 120 {
            Some("id must be 1-120 characters")
        } else if adv.package.trim().is_empty() || adv.package.len() > 256 {
            Some("package must be 1-256 characters")
        } else if adv.affected.is_empty() || adv.affected.len() > 32 {
            Some("1-32 affected ranges required")
        } else if !["any", "windows", "dpkg", "rpm"].contains(&adv.ecosystem.as_str()) {
            Some("ecosystem must be any, windows, dpkg or rpm")
        } else if adv
            .package_match
            .as_deref()
            .is_some_and(|m| m != "exact" && m != "prefix")
        {
            Some("package_match must be exact or prefix")
        } else if adv.cve.iter().any(|c| !c.starts_with("CVE-"))
            || adv.cwe.iter().any(|c| !c.starts_with("CWE-"))
        {
            Some("cve/cwe identifiers must start with CVE-/CWE-")
        } else {
            None
        };
        if let Some(p) = problem {
            report
                .rejected
                .push(format!("{}: {p}", truncate(&adv.id, 60)));
            continue;
        }
        let published = adv
            .published
            .as_deref()
            .and_then(|p| chrono::DateTime::parse_from_rfc3339(p).ok())
            .map(|d| d.timestamp_millis());
        tx.execute(
            "INSERT INTO soc_advisories (id, ecosystem, package, affected_json, cve_json, cwe_json, severity, summary, source, published_ms, imported_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(id) DO UPDATE SET ecosystem = excluded.ecosystem, package = excluded.package, affected_json = excluded.affected_json,
               cve_json = excluded.cve_json, cwe_json = excluded.cwe_json, severity = excluded.severity, summary = excluded.summary,
               source = excluded.source, published_ms = excluded.published_ms, imported_ms = excluded.imported_ms",
            params![
                adv.id,
                adv.ecosystem,
                adv.package,
                json!({"ranges": adv.affected, "package_match": adv.package_match}).to_string(),
                serde_json::to_string(&adv.cve)?,
                serde_json::to_string(&adv.cwe)?,
                adv.severity.as_str(),
                truncate(&adv.summary, 2000),
                source,
                published,
                now
            ],
        )?;
        report.imported += 1;
    }
    tx.commit()?;
    Ok(report)
}

fn load_advisories(soc: &Soc) -> Result<Vec<(Advisory, String, i64)>> {
    let mut stmt = soc.conn.prepare(
        "SELECT id, ecosystem, package, affected_json, cve_json, cwe_json, severity, summary, source, imported_ms FROM soc_advisories",
    )?;
    let rows = stmt.query_map([], |r| {
        let affected: String = r.get(3)?;
        let cve: String = r.get(4)?;
        let cwe: String = r.get(5)?;
        let sev: String = r.get(6)?;
        let affected: Value = serde_json::from_str(&affected).unwrap_or(Value::Null);
        Ok((
            Advisory {
                id: r.get(0)?,
                ecosystem: r.get(1)?,
                package: r.get(2)?,
                package_match: affected["package_match"].as_str().map(String::from),
                affected: serde_json::from_value(affected["ranges"].clone()).unwrap_or_default(),
                cve: serde_json::from_str(&cve).unwrap_or_default(),
                cwe: serde_json::from_str(&cwe).unwrap_or_default(),
                severity: Severity::parse(&sev).unwrap_or(Severity::Medium),
                summary: r.get(7)?,
                published: None,
            },
            r.get::<_, String>(8)?,
            r.get::<_, i64>(9)?,
        ))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn severity_weight(s: Severity) -> f64 {
    match s {
        Severity::Critical => 10.0,
        Severity::High => 7.5,
        Severity::Medium => 5.0,
        Severity::Low => 2.5,
        Severity::Info => 0.5,
    }
}

/// Correlate the stored package inventory of an asset with imported
/// advisories and persist observations with an asset-aware risk score.
pub fn correlate(soc: &Soc, asset_id: &str) -> Result<CorrelationReport> {
    let now = now_ms();
    let advisories = load_advisories(soc)?;
    let (criticality,): (String,) = soc
        .conn
        .query_row(
            "SELECT criticality FROM soc_assets WHERE id = ?1",
            [asset_id],
            |r| Ok((r.get(0)?,)),
        )
        .map_err(|_| SocError::NotFound(format!("asset {asset_id}")))?;
    let factor = match criticality.as_str() {
        "low" => 0.7,
        "high" => 1.3,
        "critical" => 1.6,
        _ => 1.0,
    };
    let failing_posture: i64 = soc.conn.query_row(
        "SELECT COUNT(*) FROM soc_posture_findings WHERE asset_id = ?1 AND status = 'fail'",
        [asset_id],
        |r| r.get(0),
    )?;
    let mut stmt = soc.conn.prepare(
        "SELECT name, version, detail_json, observed_ms FROM soc_inventory WHERE asset_id = ?1 AND kind = 'package'",
    )?;
    let packages = stmt
        .query_map([asset_id], |r| {
            let detail: String = r.get(2)?;
            let detail = serde_json::from_str::<Value>(&detail).unwrap_or(Value::Null);
            let text = |k: &str| detail[k].as_str().map(String::from);
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                text("ecosystem").unwrap_or_default(),
                r.get::<_, i64>(3)?,
                // Distribution advisories name the source package.
                text("source").zip(text("source_version")),
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut eco_covered: Vec<String> = advisories
        .iter()
        .map(|(a, _, _)| a.ecosystem.clone())
        .collect();
    eco_covered.sort();
    eco_covered.dedup();
    let covers = |eco: &str| eco_covered.iter().any(|e| e == "any" || e == eco);
    let unassessed = packages
        .iter()
        .filter(|(_, _, eco, _, _)| !covers(eco))
        .count();
    let tx = soc.conn.unchecked_transaction()?;
    let mut matched_ids = Vec::new();
    let mut new_findings = 0;
    for (name, version, eco, observed, src) in &packages {
        for (adv, source, imported) in &advisories {
            if !(adv.ecosystem == "any" || adv.ecosystem == *eco) {
                continue;
            }
            // Match the binary package, or its source package compared at
            // the source version.
            let mut candidates = vec![(name.as_str(), version.as_str(), "package")];
            if let Some((sname, sver)) = src {
                if sname != name {
                    candidates.push((sname.as_str(), sver.as_str(), "source_package"));
                }
            }
            let Some((range, matched_name, matched_version, basis)) =
                candidates.iter().find_map(|(n, v, basis)| {
                    if !package_matches(adv, n) {
                        return None;
                    }
                    adv.affected
                        .iter()
                        .find(|r| in_range(v, r))
                        .map(|r| (r, *n, *v, *basis))
                })
            else {
                continue;
            };
            let id = stable_id("vul", &format!("{asset_id}|{name}|{version}|{}", adv.id));
            let risk = (severity_weight(adv.severity) * factor
                + (failing_posture as f64 * 0.2).min(1.0))
            .min(10.0);
            let evidence = json!({
                "package": name, "installed_version": version, "ecosystem": eco, "inventory_observed_ms": observed,
                "matched_on": basis, "matched_name": matched_name, "matched_version": matched_version,
                "advisory_id": adv.id, "advisory_source": source, "advisory_imported_ms": imported,
                "matched_range": range, "cve": adv.cve, "cwe": adv.cwe, "summary": adv.summary,
                "risk_basis": format!("severity {} x asset criticality {criticality} ({factor}) + {failing_posture} failing posture checks", adv.severity.as_str()),
            });
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO soc_vuln_observations (id, asset_id, package, installed_version, advisory_id, severity, risk_score, status, evidence_json, first_ms, last_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,'open',?8,?9,?9)",
                params![id, asset_id, name, version, adv.id, adv.severity.as_str(), risk, evidence.to_string(), now],
            )?;
            if inserted > 0 {
                new_findings += 1;
            } else {
                tx.execute(
                    "UPDATE soc_vuln_observations SET last_ms = ?2, risk_score = ?3, evidence_json = ?4,
                       status = CASE status WHEN 'fixed' THEN 'open' ELSE status END WHERE id = ?1",
                    params![id, now, risk, evidence.to_string()],
                )?;
            }
            matched_ids.push(id);
        }
    }
    // Findings whose package/version is no longer installed are fixed.
    let mut fixed_findings = 0;
    {
        let mut stmt = tx.prepare(
            "SELECT id FROM soc_vuln_observations WHERE asset_id = ?1 AND status = 'open'",
        )?;
        let open: Vec<String> = stmt
            .query_map([asset_id], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        for id in open.into_iter().filter(|id| !matched_ids.contains(id)) {
            tx.execute(
                "UPDATE soc_vuln_observations SET status = 'fixed', last_ms = ?2 WHERE id = ?1",
                params![id, now],
            )?;
            fixed_findings += 1;
        }
    }
    tx.commit()?;
    let open_findings: i64 = soc.conn.query_row(
        "SELECT COUNT(*) FROM soc_vuln_observations WHERE asset_id = ?1 AND status = 'open'",
        [asset_id],
        |r| r.get(0),
    )?;
    let coverage_note = if advisories.is_empty() {
        "No advisory data imported: vulnerability status of installed software is unknown."
            .to_string()
    } else if packages.is_empty() {
        "No software inventory collected for this asset yet.".to_string()
    } else {
        format!("{} of {} packages belong to ecosystems with imported advisories; only packages named in an advisory are assessed.",
            packages.len() - unassessed, packages.len())
    };
    Ok(CorrelationReport {
        asset_id: asset_id.into(),
        packages: packages.len(),
        advisories: advisories.len(),
        assessed_ecosystems: eco_covered,
        unassessed_packages: unassessed,
        open_findings: open_findings as usize,
        new_findings,
        fixed_findings,
        coverage_note,
    })
}

pub fn observations(soc: &Soc, asset_id: Option<&str>, include_fixed: bool) -> Result<Vec<Value>> {
    let mut stmt = soc.conn.prepare(
        "SELECT v.id, v.asset_id, v.package, v.installed_version, v.advisory_id, v.severity, v.risk_score, v.status,
           v.evidence_json, v.first_ms, v.last_ms, a.cve_json, a.cwe_json, a.summary, a.source, a.imported_ms
         FROM soc_vuln_observations v JOIN soc_advisories a ON a.id = v.advisory_id
         WHERE (?1 IS NULL OR v.asset_id = ?1) AND (?2 OR v.status = 'open')
         ORDER BY v.status = 'open' DESC, v.risk_score DESC, v.last_ms DESC LIMIT 1000",
    )?;
    let rows = stmt.query_map(params![asset_id, include_fixed], |r| {
        let ev: String = r.get(8)?;
        let cve: String = r.get(11)?;
        let cwe: String = r.get(12)?;
        Ok(json!({
            "id": r.get::<_, String>(0)?, "asset_id": r.get::<_, String>(1)?, "package": r.get::<_, String>(2)?,
            "installed_version": r.get::<_, String>(3)?, "advisory_id": r.get::<_, String>(4)?,
            "severity": r.get::<_, String>(5)?, "risk_score": r.get::<_, f64>(6)?, "status": r.get::<_, String>(7)?,
            "evidence": serde_json::from_str::<Value>(&ev).unwrap_or(Value::Null),
            "first_ms": r.get::<_, i64>(9)?, "last_ms": r.get::<_, i64>(10)?,
            "cve": serde_json::from_str::<Value>(&cve).unwrap_or(Value::Null),
            "cwe": serde_json::from_str::<Value>(&cwe).unwrap_or(Value::Null),
            "summary": r.get::<_, String>(13)?, "advisory_source": r.get::<_, String>(14)?,
            "advisory_imported_ms": r.get::<_, i64>(15)?,
        }))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

pub fn set_observation_status(soc: &Soc, id: &str, status: &str) -> Result<()> {
    if !["open", "accepted"].contains(&status) {
        return Err(SocError::Invalid(
            "status must be open or accepted (fixed is set by re-assessment)".into(),
        ));
    }
    if soc.conn.execute(
        "UPDATE soc_vuln_observations SET status = ?2 WHERE id = ?1",
        params![id, status],
    )? == 0
    {
        return Err(SocError::NotFound(format!(
            "vulnerability observation {id}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        assert_eq!(compare_versions("1.2.10", "1.2.9"), Ordering::Greater);
        assert_eq!(
            compare_versions("3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.9"),
            Ordering::Greater
        );
        assert_eq!(compare_versions("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(compare_versions("1:1.0", "2.0"), Ordering::Greater);
        assert_eq!(
            compare_versions("10.0.19045", "10.0.19045"),
            Ordering::Equal
        );
        assert_eq!(compare_versions("1.0a", "1.0"), Ordering::Greater);
    }

    #[test]
    fn range_matching() {
        let r = AffectedRange {
            introduced: Some("3.0.0".into()),
            fixed: Some("3.0.7".into()),
            last_affected: None,
        };
        assert!(in_range("3.0.2", &r));
        assert!(!in_range("3.0.7", &r));
        assert!(!in_range("1.1.1", &r));
        assert!(!in_range("", &r));
        let open = AffectedRange {
            introduced: None,
            fixed: None,
            last_affected: Some("2.4".into()),
        };
        assert!(in_range("2.4", &open));
        assert!(!in_range("2.5", &open));
    }
}
