//! OSV advisory feed client against a local OSV-compatible server, with
//! local version-aware matching and offline fallback.
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use codetwin_core::Database;
use endpoint_security::collectors::{parse_dpkg_status, sync_inventory};
use endpoint_security::feeds::{self, OsvClient};
use endpoint_security::{vuln, Soc};
use serde_json::{json, Value};

const ASSET: &str = "asset-feed-host";
const ECO: &str = "Ubuntu:24.04:LTS";

fn setup<'a>(db: &'a Database, dpkg_status: &str) -> Soc<'a> {
    let soc = Soc::new(db.connection());
    soc.bootstrap().unwrap();
    soc.enroll_local_asset("feed-host", "linux", "Ubuntu 24.04", "tester")
        .unwrap();
    let (_, events) =
        sync_inventory(&soc, ASSET, "package", parse_dpkg_status(dpkg_status)).unwrap();
    soc.ingest(events).unwrap();
    soc
}

fn osv_record() -> Value {
    json!({
        "id": "USN-0000-1",
        "summary": "OpenSSL vulnerability (test fixture)",
        "aliases": ["CVE-2099-0001"],
        "database_specific": {"severity": "high"},
        "affected": [{
            "package": {"ecosystem": ECO, "name": "openssl"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.2"}]}]
        }]
    })
}

/// OSV-compatible server: querybatch reports USN-0000-1 for `openssl`
/// only; /v1/vulns/USN-0000-1 returns the record. Records request bodies.
fn osv_server(online: Arc<AtomicBool>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!(
        "http://127.0.0.1:{}/",
        listener.local_addr().unwrap().port()
    );
    let queries = Arc::new(Mutex::new(Vec::new()));
    let log = queries.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut headers = HashMap::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    headers.insert(k.trim().to_lowercase(), v.trim().to_string());
                }
            }
            let len: usize = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            if !online.load(Ordering::SeqCst) {
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            }
            let path = line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_string();
            let reply = if path == "/v1/querybatch" {
                let q: Value = serde_json::from_slice(&body).unwrap();
                log.lock().unwrap().push(q.clone());
                let results: Vec<Value> = q["queries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|q| {
                        if q["package"]["name"] == "openssl" {
                            json!({"vulns": [{"id": "USN-0000-1"}]})
                        } else {
                            json!({})
                        }
                    })
                    .collect();
                json!({"results": results})
            } else if path == "/v1/vulns/USN-0000-1" {
                osv_record()
            } else {
                json!({"error": "not found"})
            };
            let text = reply.to_string();
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
        }
    });
    (base, queries)
}

const VULNERABLE: &str = "Package: libssl3t64\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.13-0ubuntu3.1\n\n\
Package: libc6\nStatus: install ok installed\nSource: glibc\nVersion: 2.39-0ubuntu8.4\n";

#[test]
fn osv_feed_matches_source_packages_locally_and_records_state() {
    let db = Database::open_in_memory().unwrap();
    let soc = setup(&db, VULNERABLE);
    let online = Arc::new(AtomicBool::new(true));
    let (base, queries) = osv_server(online.clone());
    let client = OsvClient::with_base(&base).unwrap();

    let report = feeds::refresh_osv(&soc, ASSET, &client, ECO).unwrap();
    assert_eq!(
        report.packages_queried, 2,
        "queried by source package: {report:?}"
    );
    assert_eq!(report.advisories_stored, 1);
    assert_eq!(report.content_sha256.len(), 64);
    let sent = &queries.lock().unwrap()[0]["queries"];
    assert!(sent
        .as_array()
        .unwrap()
        .iter()
        .any(|q| q["package"]["name"] == "openssl" && q["version"] == "3.0.13-0ubuntu3.1"));
    assert!(sent
        .as_array()
        .unwrap()
        .iter()
        .all(|q| q["package"]["ecosystem"] == ECO));

    let corr = vuln::correlate(&soc, ASSET).unwrap();
    assert_eq!(corr.open_findings, 1, "{corr:?}");
    let obs = vuln::observations(&soc, Some(ASSET), false).unwrap();
    assert_eq!(obs[0]["package"], "libssl3t64");
    let evidence = &obs[0]["evidence"];
    assert_eq!(evidence["matched_on"], "source_package", "{obs:?}");
    assert_eq!(evidence["advisory_source"], format!("osv:{ECO}"));

    let state = &feeds::states(&soc).unwrap()[0];
    assert!(state.last_success_ms.is_some() && state.last_error.is_none() && !state.stale);
    assert_eq!(state.endpoint, base.trim_end_matches('/'));

    // Offline: the refresh fails and is recorded; cached advisories still
    // drive correlation.
    online.store(false, Ordering::SeqCst);
    let err = feeds::refresh_osv(&soc, ASSET, &client, ECO)
        .unwrap_err()
        .to_string();
    assert!(err.contains("HTTP 503"), "{err}");
    let state = &feeds::states(&soc).unwrap()[0];
    assert!(state.last_error.as_deref().unwrap().contains("HTTP 503"));
    assert!(state.last_success_ms.is_some(), "previous success is kept");
    assert_eq!(vuln::correlate(&soc, ASSET).unwrap().open_findings, 1);
}

#[test]
fn patched_versions_are_not_flagged_and_unofficial_sources_are_refused() {
    let db = Database::open_in_memory().unwrap();
    let patched = VULNERABLE.replace("3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.2");
    let soc = setup(&db, &patched);
    let (base, _) = osv_server(Arc::new(AtomicBool::new(true)));
    // The fixture server reports the advisory regardless of version; the
    // local comparator must still reject the fixed version.
    feeds::refresh_osv(&soc, ASSET, &OsvClient::with_base(&base).unwrap(), ECO).unwrap();
    assert_eq!(vuln::correlate(&soc, ASSET).unwrap().open_findings, 0);

    assert!(OsvClient::with_base("https://osv.example.com").is_err());
    assert!(
        OsvClient::with_base("http://api.osv.dev").is_err(),
        "plain HTTP to the official host"
    );
    assert!(OsvClient::official().is_ok());
}

#[test]
fn online_updates_are_opt_in_and_distribution_aware() {
    let db = Database::open_in_memory().unwrap();
    let soc = setup(&db, VULNERABLE);
    let out =
        feeds::refresh_if_due(&soc, ASSET, Some("ID=ubuntu\nVERSION_ID=\"24.04\"\n")).unwrap();
    assert_eq!(
        out["online_updates"], false,
        "disabled until the operator opts in"
    );
    soc.set_setting("osv_online_updates", "true").unwrap();
    let out = feeds::refresh_if_due(&soc, ASSET, Some("ID=fedora\nVERSION_ID=40\n")).unwrap();
    assert!(out["note"].as_str().unwrap().contains("not assessed"));
    assert!(soc.set_setting("osv_max_age_hours", "0").is_err());

    assert_eq!(
        feeds::distro_ecosystem(
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\n"
        )
        .as_deref(),
        Some("Ubuntu:24.04:LTS")
    );
    assert_eq!(
        feeds::distro_ecosystem("ID=debian\nVERSION_ID=\"12\"\n").as_deref(),
        Some("Debian:12")
    );
    assert_eq!(feeds::distro_ecosystem("ID=arch\n"), None);
}

/// Live check against the real OSV.dev API with a synthetic inventory (no
/// data from this machine). Network-dependent, so ignored by default:
/// `cargo test -p endpoint-security --test advisory_feed -- --ignored`.
#[test]
#[ignore]
fn live_osv_reports_known_ubuntu_openssl_advisories() {
    let db = Database::open_in_memory().unwrap();
    let synthetic = "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.2-0ubuntu1\n";
    let soc = setup(&db, synthetic);
    let report = feeds::refresh_osv(
        &soc,
        ASSET,
        &OsvClient::official().unwrap(),
        "Ubuntu:22.04:LTS",
    )
    .unwrap();
    assert!(
        report.vulnerability_ids > 0 && report.advisories_stored > 0,
        "{report:?}"
    );
    let corr = vuln::correlate(&soc, ASSET).unwrap();
    assert!(corr.open_findings > 0, "{corr:?}");
    let state = &feeds::states(&soc).unwrap()[0];
    assert_eq!(state.endpoint, "https://api.osv.dev");
    println!(
        "live OSV: {} ids, {} advisories stored, {} open findings, digest {}",
        report.vulnerability_ids,
        report.advisories_stored,
        corr.open_findings,
        report.content_sha256
    );
}
