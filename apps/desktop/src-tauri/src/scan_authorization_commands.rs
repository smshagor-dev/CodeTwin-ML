//! Proof-of-control authorization for active web security scanning.
//!
//! Active scanning (sending attack payloads) is only permitted against hosts
//! the operator controls. This module enforces that with a `.well-known`
//! file-ownership check, the same mechanism Let's Encrypt / Google use for
//! domain verification:
//!
//! 1. `create_scan_authorization(target)` generates a per-host token and stores
//!    a `pending` record. It returns the exact file name, path and contents the
//!    operator must publish.
//! 2. The operator places that file at
//!    `https://<host>/.well-known/codetwin-site-verification.txt`.
//! 3. `verify_scan_authorization(id)` fetches that URL and, only if the file
//!    contains the token, marks the host `verified`.
//! 4. `is_host_authorized(host)` is the gate the active scanner consults — a
//!    host with no `verified` record must not be actively scanned.

use crate::data_dir::DataDirExt;
use codetwin_core::Database;
use endpoint_security::util::{new_id, now_ms, sha256_hex};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use std::time::Duration;
use tauri::Manager;

type Out<T> = Result<T, String>;

const VERIFY_PATH: &str = "/codetwin-verification.html";
const FILE_NAME: &str = "codetwin-verification.html";

fn open_db(app: &tauri::AppHandle) -> Out<Database> {
    let dir = app.path().codetwin_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Database::open(dir.join("codetwin.sqlite3")).map_err(|e| e.to_string())
}

/// Extract a bare `host[:port]` authority from a URL or bare host, lowercased.
fn parse_host(input: &str) -> Option<String> {
    let s = input.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let authority = s.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return None;
    }
    if !authority
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
    {
        return None;
    }
    Some(authority.to_lowercase())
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

        // A host's verification token is STABLE: once minted it never changes,
        // so a verification file the operator already published stays valid
        // forever (and each host keeps its own distinct token). Reuse the
        // existing id/token/status if this host was seen before; only mint a new
        // token the first time. Regenerating per dialog-open was the bug that
        // invalidated already-published files.
        let existing: Option<(String, String, String)> = conn
            .query_row(
                "SELECT id, token, status FROM scan_authorizations WHERE host=?1",
                params![host],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let (id, token, status) = match existing {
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

        let well_known_url = format!("https://{host}{VERIFY_PATH}");
        let file_content = token_content(&token);
        let instructions = format!(
            "Download `{FILE_NAME}` and publish it at your site root so it is reachable at \
             {well_known_url} (HTTP 200). It shows a centered \"You are verified with CodeTwin\" \
             page and carries a hidden token. Then verify. Only do this for a host you control."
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

/// Result of a verification attempt.
#[derive(Serialize)]
pub struct ScanAuthResult {
    pub id: String,
    pub host: String,
    pub status: String,
    pub detail: String,
}

/// Fetch the `.well-known` file and verify it carries the stored token.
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

        let url = format!("https://{host}{VERIFY_PATH}");
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(20))
            .user_agent("CodeTwin-SiteVerification/1.0")
            .build()
            .map_err(|e| e.to_string())?;

        let (status, detail) = match client.get(&url).send() {
            Ok(resp) => {
                let code = resp.status();
                let body = resp.text().unwrap_or_default();
                if !code.is_success() {
                    ("failed", format!("{url} returned HTTP {}", code.as_u16()))
                } else if body.contains(&token) {
                    ("verified", format!("token matched at {url}"))
                } else {
                    (
                        "failed",
                        format!("{url} did not contain the expected token"),
                    )
                }
            }
            Err(e) => ("failed", format!("fetch failed: {e}")),
        };

        let verified_ms = if status == "verified" {
            Some(now_ms())
        } else {
            None
        };
        conn.execute(
            "UPDATE scan_authorizations SET status=?1, verified_ms=?2, detail=?3 WHERE id=?4",
            params![status, verified_ms, detail, id],
        )
        .map_err(|e| e.to_string())?;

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
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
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
        let conn = database.connection();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM scan_authorizations WHERE host=?1 AND status='verified'",
                params![host],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(found.is_some())
    })
    .await
    .map_err(|e| e.to_string())?
}
