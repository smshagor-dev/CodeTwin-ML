//! Expiring proof-of-control authorization for active web security scanning.
//!
//! Active scanning (sending attack payloads) is only permitted against hosts
//! the operator controls. This module enforces that with a `.well-known`
//! file-ownership check, an HTTPS proof-of-control challenge:
//!
//! 1. `create_scan_authorization(target)` generates a per-host token and stores
//!    a `pending` record. It returns the exact file name, path and contents the
//!    operator must publish.
//! 2. The operator places that file at
//!    `https://<host>/codetwin-verification.html`.
//! 3. `verify_scan_authorization(id)` fetches that URL and, only if the file
//!    contains the token, marks the host `verified`.
//! 4. `is_host_authorized(host)` is the gate the active scanner consults — a
//!    host with no `verified` record must not be actively scanned.

use crate::data_dir::DataDirExt;
use codetwin_core::Database;
use endpoint_security::util::{new_id, now_ms, sha256_hex};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use std::sync::{atomic::AtomicBool, Arc};
use tauri::Manager;
use web_security_testing::{
    normalize_url, AuthContext, RequestBudget, ScopeConfig, ScopePolicy, ScopedRequester,
};

type Out<T> = Result<T, String>;

const VERIFY_PATH: &str = "/codetwin-verification.html";
const FILE_NAME: &str = "codetwin-verification.html";
const AUTHORIZATION_TTL_MS: i64 = 24 * 60 * 60 * 1_000;
const VERIFY_RESPONSE_LIMIT: usize = 65_536;

fn open_db(app: &tauri::AppHandle) -> Out<Database> {
    let dir = app.path().codetwin_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Database::open(dir.join("codetwin.sqlite3")).map_err(|e| e.to_string())
}

/// Normalize proof records to one HTTPS authority. Public DNS hostnames only:
/// IP literals, local names and credential-bearing URLs are not proof targets.
fn parse_host(input: &str) -> Option<String> {
    let input = input.trim();
    let raw = if input.contains("://") {
        input.to_string()
    } else {
        format!("https://{input}")
    };
    let url = normalize_url(&raw).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    if !host.contains('.')
        || host.ends_with('.')
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.parse::<std::net::IpAddr>().is_ok()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

fn proof_is_fresh(verified_ms: Option<i64>, now: i64) -> bool {
    verified_ms.is_some_and(|verified| {
        verified > 0 && verified <= now && now - verified < AUTHORIZATION_TTL_MS
    })
}

fn host_is_fresh(database: &Database, host: &str, now: i64) -> Out<bool> {
    let verified: Option<Option<i64>> = database
        .connection()
        .query_row(
            "SELECT verified_ms FROM scan_authorizations WHERE host=?1 AND status='verified'",
            params![host],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    Ok(proof_is_fresh(verified.flatten(), now))
}

/// Standalone/guided live checks must not escape a single verified origin.
/// Synthetic mutation tests belong to the separate local/staging contract engine.
pub(crate) fn require_fresh_active_scope(database: &Database, scope: &ScopeConfig) -> Out<()> {
    active_scope_binding(database, scope).map(|_| ())
}

/// Private proof-generation fingerprint. The challenge token never leaves
/// native code through this function; its rotation or renewed verification
/// invalidates existing bindings even if the origin becomes authorized again.
pub(crate) fn active_scope_binding(database: &Database, scope: &ScopeConfig) -> Out<String> {
    let host = parse_host(&scope.target_url)
        .ok_or_else(|| "Active checks require an exact public HTTPS target.".to_string())?;
    let target = normalize_url(&scope.target_url).map_err(|error| error.to_string())?;
    let hostname = target.host_str().ok_or("Target hostname is missing.")?;
    if !scope.authorization_confirmed
        || scope.allow_private_networks
        || scope.allow_non_idempotent_methods
        || scope.enable_timing_probes
        || !scope.allowed_subdomains.is_empty()
        || scope.allowed_hostnames.iter().any(|entry| {
            !entry
                .trim()
                .trim_matches('.')
                .eq_ignore_ascii_case(hostname)
        })
    {
        return Err("Live active checks require confirmed, read-only, exact-origin scope. Use the isolated synthetic lab for state changes.".into());
    }
    let proof: Option<(String, Option<i64>)> = database
        .connection()
        .query_row(
            "SELECT token, verified_ms FROM scan_authorizations WHERE host=?1 AND status='verified'",
            params![host],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| error.to_string())?;
    let fresh = proof.filter(|(token, verified)| {
        !token.is_empty() && proof_is_fresh(*verified, now_ms())
    });
    let Some((token, Some(verified))) = fresh else {
        return Err(format!("Active checks require fresh proof of control for {host}. Re-verify Scan Authorization (valid for 24 hours)."));
    };
    let payload = format!("{host}\0{token}\0{verified}");
    Ok(sha256_hex(payload.as_bytes()))
}

fn verification_scope(target_url: String) -> ScopeConfig {
    ScopeConfig {
        target_url,
        allowed_hostnames: Vec::new(),
        allowed_subdomains: Vec::new(),
        allowed_paths: vec![VERIFY_PATH.into()],
        excluded_paths: Vec::new(),
        max_crawl_depth: 0,
        max_requests: 1,
        concurrency: 1,
        timeout_ms: 20_000,
        response_limit_bytes: VERIFY_RESPONSE_LIMIT,
        redirect_limit: 0,
        retry_limit: 0,
        active_testing: false,
        allow_non_idempotent_methods: false,
        allow_private_networks: false,
        enable_timing_probes: false,
        authorization_confirmed: true,
    }
}

fn verify_challenge(host: &str, token: &str) -> Out<bool> {
    if parse_host(host).as_deref() != Some(host) {
        return Err("Invalid verification authority; create a new challenge.".into());
    }
    let url = format!("https://{host}{VERIFY_PATH}");
    let policy = ScopePolicy::new(verification_scope(url)).map_err(|error| error.to_string())?;
    let target = policy.target().clone();
    let requester = ScopedRequester::new(
        policy,
        AuthContext::default(),
        RequestBudget::new(1),
        Arc::new(AtomicBool::new(false)),
    );
    let response = requester.get(&target).map_err(|error| error.to_string())?;
    Ok(response.status == 200
        && !response.truncated
        && String::from_utf8_lossy(&response.body)
            .contains(&format!("codetwin-site-verification={token}")))
}

/// The designed verification page. A visible, centered "You are verified with
/// CodeTwin" card, plus the token carried as HIDDEN text (a comment and a
/// `display:none` span) that the verifier matches against.
fn token_content(token: &str) -> String {
    format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta name=\"codetwin-site-verification\" content=\"{token}\">\n\
<title>CodeTwin Verification</title>\n\
<style>\n\
  html,body{{height:100%;margin:0}}\n\
  body{{display:flex;align-items:center;justify-content:center;\n\
    font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;\n\
    background:#0b0f17;color:#e6edf3;text-align:center}}\n\
  .card{{padding:40px 48px;border:1px solid #1f2a3a;border-radius:16px;\n\
    background:#111826;box-shadow:0 10px 40px rgba(0,0,0,.4);max-width:420px}}\n\
  .badge{{width:56px;height:56px;border-radius:50%;background:#15b981;\n\
    display:flex;align-items:center;justify-content:center;margin:0 auto 16px;\n\
    font-size:30px;color:#04120b;font-weight:700}}\n\
  h1{{font-size:22px;margin:0 0 8px}}\n\
  p{{margin:0;color:#8b98a9;font-size:13px;line-height:1.5}}\n\
</style>\n\
</head>\n\
<body>\n\
  <main class=\"card\">\n\
    <div class=\"badge\">&#10003;</div>\n\
    <h1>You are verified with CodeTwin</h1>\n\
    <p>This site's ownership has been proven for authorized security testing.</p>\n\
  </main>\n\
  <!-- codetwin-site-verification={token} -->\n\
  <span style=\"display:none\" data-codetwin-verification=\"{token}\">codetwin-site-verification={token}</span>\n\
</body>\n\
</html>\n"
    )
}

/// The challenge the operator must satisfy.
#[derive(Serialize)]
pub struct ScanAuthChallenge {
    pub id: String,
    pub host: String,
    pub token: String,
    pub well_known_url: String,
    pub file_name: String,
    pub file_content: String,
    pub status: String,
    pub instructions: String,
}

/// Create (or refresh) a pending authorization challenge for a target host.
#[tauri::command]
pub async fn create_scan_authorization(
    app: tauri::AppHandle,
    target: String,
) -> Out<ScanAuthChallenge> {
    tauri::async_runtime::spawn_blocking(move || {
        let host = parse_host(&target).ok_or_else(|| "invalid target host".to_string())?;

        let database = open_db(&app)?;
        let conn = database.connection();

        // Reuse a host's token on dialog-open. Explicit revocation rotates it,
        // so published files carrying the old token can no longer renew proof.
        let existing: Option<(String, String, String)> = conn
            .query_row(
                "SELECT id, token, status FROM scan_authorizations WHERE host=?1",
                params![host],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let (id, token, mut status) = match existing {
            Some(row) => row,
            None => {
                let created = now_ms();
                let seed = format!(
                    "{host}|{created}|{}|{}",
                    std::process::id(),
                    new_id("n", &host)
                );
                let token = sha256_hex(seed.as_bytes());
                let id = new_id("auth", &host);
                conn.execute(
                    "INSERT INTO scan_authorizations (id, host, token, method, status, created_ms, verified_ms, detail)
                     VALUES (?1, ?2, ?3, 'well_known_file', 'pending', ?4, NULL, NULL)",
                    params![id, host, token, created],
                )
                .map_err(|e| e.to_string())?;
                (id, token, "pending".to_string())
            }
        };

        if status == "verified" && !host_is_fresh(&database, &host, now_ms())? {
            status = "pending".into();
        }
        let well_known_url = format!("https://{host}{VERIFY_PATH}");
        let file_content = token_content(&token);
        let instructions = format!(
            "Download `{FILE_NAME}` and publish it at your site root so it is reachable at \
             {well_known_url} (HTTP 200). It shows a centered \"You are verified with CodeTwin\" \
             page and carries a hidden token. Verify before scanning; authorization expires after 24 hours. Only do this for a host you control."
        );
        Ok(ScanAuthChallenge {
            id,
            host,
            token,
            well_known_url,
            file_name: FILE_NAME.to_string(),
            file_content,
            status,
            instructions,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Invalidate an existing proof and rotate its challenge without changing the
/// host record. A network verification started before rotation cannot restore it.
fn revoke_authorization(database: &Database, id: &str) -> Out<()> {
    let conn = database.connection();
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT host, token FROM scan_authorizations WHERE id=?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let (host, old_token) = row.ok_or("Authorization not found.")?;
    let seed = format!("{host}|{old_token}|{}|{}", now_ms(), new_id("n", &host));
    let token = sha256_hex(seed.as_bytes());
    let updated = conn
        .execute(
            "UPDATE scan_authorizations SET token=?1, status='pending', verified_ms=NULL,
             detail='Authorization revoked; publish the new challenge before verifying.'
             WHERE id=?2 AND token=?3",
            params![token, id, old_token],
        )
        .map_err(|e| e.to_string())?;
    if updated != 1 {
        return Err("Authorization changed; refresh the list and retry.".into());
    }
    Ok(())
}

#[tauri::command]
pub async fn revoke_scan_authorization(app: tauri::AppHandle, id: String) -> Out<()> {
    tauri::async_runtime::spawn_blocking(move || {
        let database = open_db(&app)?;
        revoke_authorization(&database, &id)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn persist_verification_result(
    database: &Database,
    id: &str,
    token: &str,
    status: &str,
    verified_ms: Option<i64>,
    detail: &str,
) -> Out<()> {
    let updated = database
        .connection()
        .execute(
            "UPDATE scan_authorizations SET status=?1, verified_ms=?2, detail=?3
             WHERE id=?4 AND token=?5",
            params![status, verified_ms, detail, id, token],
        )
        .map_err(|e| e.to_string())?;
    if updated != 1 {
        return Err("Authorization changed during verification; create a fresh challenge.".into());
    }
    Ok(())
}

/// Result of a verification attempt.
#[derive(Serialize)]
pub struct ScanAuthResult {
    pub id: String,
    pub host: String,
    pub status: String,
    pub detail: String,
}

/// Fetch the verification page directly and verify it carries the stored token.
#[tauri::command]
pub async fn verify_scan_authorization(app: tauri::AppHandle, id: String) -> Out<ScanAuthResult> {
    tauri::async_runtime::spawn_blocking(move || {
        let database = open_db(&app)?;
        let conn = database.connection();
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT host, token FROM scan_authorizations WHERE id=?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let (host, token) = row.ok_or_else(|| "authorization not found".to_string())?;

        let (status, detail) = match verify_challenge(&host, &token) {
            Ok(true) => (
                "verified",
                "Proof matched; authorization is valid for 24 hours.".to_string(),
            ),
            Ok(false) => (
                "failed",
                "Expected proof was not found in a complete direct HTTPS response.".to_string(),
            ),
            Err(_) => (
                "failed",
                "Verification transport or scope validation failed.".to_string(),
            ),
        };

        let verified_ms = if status == "verified" {
            Some(now_ms())
        } else {
            None
        };
        persist_verification_result(&database, &id, &token, status, verified_ms, &detail)?;

        Ok(ScanAuthResult {
            id,
            host,
            status: status.to_string(),
            detail,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// A row in the authorization list.
#[derive(Serialize)]
pub struct ScanAuthRow {
    pub id: String,
    pub host: String,
    pub status: String,
    pub created_ms: i64,
    pub verified_ms: Option<i64>,
    pub detail: Option<String>,
}

#[tauri::command]
pub async fn list_scan_authorizations(app: tauri::AppHandle) -> Out<Vec<ScanAuthRow>> {
    tauri::async_runtime::spawn_blocking(move || {
        let database = open_db(&app)?;
        let conn = database.connection();
        let mut stmt = conn
            .prepare(
                "SELECT id, host, status, created_ms, verified_ms, detail
                 FROM scan_authorizations ORDER BY created_ms DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ScanAuthRow {
                    id: r.get(0)?,
                    host: r.get(1)?,
                    status: r.get(2)?,
                    created_ms: r.get(3)?,
                    verified_ms: r.get(4)?,
                    detail: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        let now = now_ms();
        for row in rows {
            let mut row = row.map_err(|e| e.to_string())?;
            if row.status == "verified" && !proof_is_fresh(row.verified_ms, now) {
                row.status = "pending".into();
                row.detail = Some("Proof expired; re-verify before active testing.".into());
            }
            out.push(row);
        }
        Ok(out)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Write the verification file for `id` to `dest_path` on disk, so the operator
/// can upload it to their server. Returns the number of bytes written.
#[tauri::command]
pub async fn save_verification_file(
    app: tauri::AppHandle,
    id: String,
    dest_path: String,
) -> Out<u64> {
    tauri::async_runtime::spawn_blocking(move || {
        let database = open_db(&app)?;
        let token: String = database
            .connection()
            .query_row(
                "SELECT token FROM scan_authorizations WHERE id=?1",
                params![id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let content = token_content(&token);
        std::fs::write(&dest_path, content.as_bytes()).map_err(|e| e.to_string())?;
        Ok(content.len() as u64)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The gate: is `host` currently verified for active scanning?
#[tauri::command]
pub async fn is_host_authorized(app: tauri::AppHandle, host: String) -> Out<bool> {
    tauri::async_runtime::spawn_blocking(move || {
        let host = parse_host(&host).ok_or_else(|| "invalid host".to_string())?;
        let database = open_db(&app)?;
        host_is_fresh(&database, &host, now_ms())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_authority_is_canonical_https_dns() {
        assert_eq!(parse_host("example.com"), Some("example.com".into()));
        assert_eq!(
            parse_host("https://EXAMPLE.com:443/path"),
            Some("example.com".into())
        );
        assert_eq!(
            parse_host("https://example.com:8443/path"),
            Some("example.com:8443".into())
        );
        for blocked in [
            "http://example.com",
            "https://user@example.com",
            "https://127.0.0.1",
            "https://[::1]",
            "https://localhost",
            "https://site.localhost",
            "https://example.com.",
        ] {
            assert!(parse_host(blocked).is_none());
        }
    }

    #[test]
    fn proof_expiry_rejects_missing_stale_and_future_times() {
        let now = AUTHORIZATION_TTL_MS * 2;
        assert!(proof_is_fresh(Some(now), now));
        assert!(proof_is_fresh(Some(now - AUTHORIZATION_TTL_MS + 1), now));
        assert!(!proof_is_fresh(Some(now - AUTHORIZATION_TTL_MS), now));
        assert!(!proof_is_fresh(Some(now + 1), now));
        assert!(!proof_is_fresh(None, now));
        assert!(!proof_is_fresh(Some(0), now));
    }

    #[test]
    fn revocation_rotates_token_and_rejects_stale_verification_completion() {
        let database = Database::open_in_memory().expect("database");
        let now = now_ms();
        database
            .connection()
            .execute(
                "INSERT INTO scan_authorizations(id,host,token,status,created_ms,verified_ms)
             VALUES('test','example.com','old-token','verified',?1,?1)",
                params![now],
            )
            .expect("fixture proof");
        assert!(host_is_fresh(&database, "example.com", now).unwrap());
        revoke_authorization(&database, "test").unwrap();
        assert!(!host_is_fresh(&database, "example.com", now).unwrap());
        let token: String = database
            .connection()
            .query_row(
                "SELECT token FROM scan_authorizations WHERE id='test'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_ne!(token, "old-token");
        assert!(persist_verification_result(
            &database,
            "test",
            "old-token",
            "verified",
            Some(now),
            "stale proof",
        )
        .is_err());
        assert!(!host_is_fresh(&database, "example.com", now).unwrap());
        assert!(revoke_authorization(&database, "missing").is_err());
    }

    #[test]
    fn exact_origin_gate_rejects_wildcards_mutation_and_stale_proof() {
        let database = Database::open_in_memory().expect("database");
        let now = now_ms();
        database.connection().execute(
            "INSERT INTO scan_authorizations(id,host,token,status,created_ms,verified_ms) VALUES('test','example.com','fixture','verified',?1,?1)",
            params![now],
        ).expect("fixture proof");
        let mut scope = verification_scope("https://example.com/path".into());
        assert!(require_fresh_active_scope(&database, &scope).is_ok());
        scope.allowed_hostnames.push("other.example.com".into());
        assert!(require_fresh_active_scope(&database, &scope).is_err());
        scope.allowed_hostnames.clear();
        scope.allowed_subdomains.push("example.com".into());
        assert!(require_fresh_active_scope(&database, &scope).is_err());
        scope.allowed_subdomains.clear();
        scope.allow_non_idempotent_methods = true;
        assert!(require_fresh_active_scope(&database, &scope).is_err());
        scope.allow_non_idempotent_methods = false;
        database
            .connection()
            .execute(
                "UPDATE scan_authorizations SET verified_ms=0 WHERE id='test'",
                [],
            )
            .expect("expire fixture");
        assert!(require_fresh_active_scope(&database, &scope).is_err());
    }
}
