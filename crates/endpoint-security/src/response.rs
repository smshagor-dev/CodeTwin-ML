//! Human-approved, allowlisted response actions.
//!
//! Lifecycle: propose (validates the target and computes a dry-run preview)
//! → approve (bound to the preview hash, re-validated) → execute (re-checks
//! the target still matches the preview, then verifies the outcome) →
//! optional rollback. Every step, including refusals, is audited. There is
//! no action that kills processes, changes accounts, blocks networks or
//! runs commands.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};

use crate::fim;
use crate::schema::Severity;
use crate::store::{record_history, Soc};
use crate::util::{canonical_json, new_id, now_ms, sha256_hex, truncate};
use crate::{Result, SocError};

pub const ALLOWED_ACTIONS: &[&str] = &[
    "quarantine_file",
    "fim_rebaseline",
    "suppress_detection",
    "add_ioc",
];
const MAX_QUARANTINE_BYTES: u64 = 256 * 1024 * 1024;

pub struct ResponseContext {
    /// Directory owned by CodeTwin where quarantined files are kept.
    pub quarantine_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResponseRecord {
    pub id: String,
    pub incident_id: Option<String>,
    pub action: String,
    pub target: Value,
    pub state: String,
    pub preview: Value,
    pub preview_sha256: String,
    pub requested_by: String,
    pub approved_by: Option<String>,
    pub result: Option<Value>,
    pub rollback: Option<Value>,
    pub created_ms: i64,
    pub updated_ms: i64,
    pub audit: Vec<Value>,
}

fn audit(
    conn: &Connection,
    response_id: &str,
    actor: &str,
    event: &str,
    detail: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO soc_response_audit (response_id, at_ms, actor, event, detail) VALUES (?1,?2,?3,?4,?5)",
        params![response_id, now_ms(), actor, event, truncate(detail, 4000)],
    )?;
    Ok(())
}

fn str_field<'v>(target: &'v Value, key: &str) -> Result<&'v str> {
    target
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| SocError::Invalid(format!("target.{key} is required")))
}

/// The canonical path of `file` if it is a regular file under an enabled
/// monitored path; anything else is refused.
fn monitored_regular_file(conn: &Connection, file: &str) -> Result<PathBuf> {
    let raw = Path::new(file);
    if !raw.is_absolute() {
        return Err(SocError::Invalid("file path must be absolute".into()));
    }
    let meta = fs::symlink_metadata(raw)
        .map_err(|e| SocError::Invalid(format!("file is not accessible: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(SocError::Refused(
            "only regular files can be quarantined (not directories or symlinks)".into(),
        ));
    }
    if meta.len() > MAX_QUARANTINE_BYTES {
        return Err(SocError::Refused(
            "file exceeds the 256 MiB quarantine limit".into(),
        ));
    }
    let canonical = fs::canonicalize(raw)?;
    let roots: Vec<PathBuf> = fim::paths(conn)?
        .into_iter()
        .filter(|p| p.enabled)
        .filter_map(|p| fs::canonicalize(&p.path).ok())
        .collect();
    if !roots.iter().any(|r| canonical.starts_with(r)) {
        return Err(SocError::Refused("file is not inside an enabled monitored path; quarantine is limited to monitored locations".into()));
    }
    Ok(canonical)
}

fn display(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
}

fn preview_for(soc: &Soc, action: &str, target: &Value) -> Result<Value> {
    match action {
        "quarantine_file" => {
            let path = monitored_regular_file(soc.conn, str_field(target, "path")?)?;
            let sha = fim::hash_file(&path, MAX_QUARANTINE_BYTES as i64)?
                .ok_or_else(|| SocError::Refused("file too large".into()))?;
            let size = fs::metadata(&path)?.len();
            Ok(json!({
                "path": display(&path), "sha256": sha, "size": size,
                "effect": "Move the file into CodeTwin's quarantine directory and remove it from its original location. Reversible by rollback.",
            }))
        }
        "fim_rebaseline" => {
            let cfg = fim::get_path(soc.conn, str_field(target, "path_id")?)?;
            let changes = rebaseline_changes(soc, &cfg)?;
            Ok(json!({
                "path_id": cfg.id, "path": cfg.path, "changes": changes.len(),
                "changed_files": changes.iter().take(50).collect::<Vec<_>>(),
                "changes_sha256": sha256_hex(serde_json::to_string(&changes)?.as_bytes()),
                "effect": "Accept the current state of these files as the new integrity baseline. Reversible by rollback.",
            }))
        }
        "suppress_detection" => {
            let rule_id = str_field(target, "rule_id")?;
            let group_key = str_field(target, "group_key")?;
            let days = target.get("days").and_then(Value::as_i64).unwrap_or(7);
            if !(1..=90).contains(&days) {
                return Err(SocError::Invalid("days must be 1-90".into()));
            }
            soc.rule(rule_id)?;
            let open: i64 = soc.conn.query_row(
                "SELECT COUNT(*) FROM soc_alerts WHERE rule_id = ?1 AND group_key = ?2 AND status IN ('open','acknowledged')",
                params![rule_id, group_key],
                |r| r.get(0),
            )?;
            let existing: bool = soc.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM soc_suppressions WHERE rule_id = ?1 AND group_key = ?2)",
                params![rule_id, group_key],
                |r| r.get(0),
            )?;
            if existing {
                return Err(SocError::Refused(
                    "a suppression already exists for this rule and group".into(),
                ));
            }
            Ok(json!({
                "rule_id": rule_id, "group_key": group_key, "days": days, "open_alerts_affected": open,
                "effect": format!("New matches of {rule_id} for {group_key} are recorded but raise no alerts for {days} days. Reversible by rollback."),
            }))
        }
        "add_ioc" => {
            let kind = str_field(target, "kind")?;
            let value = str_field(target, "value")?.trim().to_ascii_lowercase();
            if crate::rules::IocKind::parse(kind).is_none() {
                return Err(SocError::Invalid("unknown indicator kind".into()));
            }
            if kind == "sha256"
                && (value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()))
            {
                return Err(SocError::Invalid(
                    "sha256 indicators must be 64 hex characters".into(),
                ));
            }
            let exists: bool = soc.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM soc_iocs WHERE kind = ?1 AND value = ?2)",
                params![kind, value],
                |r| r.get(0),
            )?;
            Ok(json!({
                "kind": kind, "value": value, "already_present": exists,
                "effect": "Add the indicator to the local list; future matching events raise detections. Reversible by rollback.",
            }))
        }
        _ => Err(SocError::Refused(format!(
            "action {action:?} is not allowlisted"
        ))),
    }
}

fn rebaseline_changes(soc: &Soc, cfg: &fim::FimPath) -> Result<Vec<Value>> {
    let (current, _, _) = fim::observe(cfg, &AtomicBool::new(false))?;
    let baseline: std::collections::HashMap<String, fim::FileState> =
        fim::baseline(soc.conn, &cfg.id)?
            .into_iter()
            .filter_map(|v| {
                Some((
                    v["file_path"].as_str()?.to_string(),
                    fim::FileState {
                        kind: if v["kind"] == "symlink" {
                            "symlink"
                        } else {
                            "file"
                        },
                        sha256: v["sha256"].as_str().map(String::from),
                        size: v["size"].as_i64()?,
                        mtime_ms: v["mtime_ms"].as_i64()?,
                        readonly: v["readonly"].as_bool()?,
                        mode: v["mode"].as_i64(),
                        link_target: v["link_target"].as_str().map(String::from),
                    },
                ))
            })
            .collect();
    Ok(fim::diff("preview", &cfg.path, &baseline, &current, 0)
        .into_iter()
        .map(|(action, ev)| json!({"action": action, "path": ev.fields.get("path"), "sha256_after": ev.fields.get("sha256_after")}))
        .collect())
}

pub fn propose(
    soc: &Soc,
    action: &str,
    target: Value,
    incident_id: Option<&str>,
    actor: &str,
) -> Result<ResponseRecord> {
    if actor.trim().is_empty() {
        return Err(SocError::Invalid("actor is required".into()));
    }
    if !ALLOWED_ACTIONS.contains(&action) {
        let refusal = new_id("rsp", action);
        audit(
            soc.conn,
            &refusal,
            actor,
            "refused",
            &format!(
                "action {:?} is not allowlisted; target {}",
                truncate(action, 60),
                truncate(&target.to_string(), 300)
            ),
        )?;
        return Err(SocError::Refused(format!(
            "action {:?} is not allowlisted",
            truncate(action, 60)
        )));
    }
    if let Some(inc) = incident_id {
        soc.incident(inc)?;
    }
    let preview = match preview_for(soc, action, &target) {
        Ok(p) => p,
        Err(e) => {
            let refusal = new_id("rsp", action);
            audit(
                soc.conn,
                &refusal,
                actor,
                "refused",
                &format!("{action}: {e}"),
            )?;
            return Err(e);
        }
    };
    let id = new_id("rsp", action);
    let now = now_ms();
    let preview_sha = sha256_hex(canonical_json(&preview).as_bytes());
    let tx = soc.conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO soc_responses (id, incident_id, action, target_json, state, preview_json, preview_sha256, requested_by, created_ms, updated_ms)
         VALUES (?1,?2,?3,?4,'proposed',?5,?6,?7,?8,?8)",
        params![id, incident_id, action, target.to_string(), preview.to_string(), preview_sha, actor, now],
    )?;
    audit(
        &tx,
        &id,
        actor,
        "proposed",
        &format!("dry-run preview {preview_sha}"),
    )?;
    if let Some(inc) = incident_id {
        record_history(
            &tx,
            inc,
            now,
            actor,
            "response",
            None,
            Some(&id),
            Some(&format!("Proposed {action}")),
        )?;
    }
    tx.commit()?;
    get(soc.conn, &id)
}

fn transition(conn: &Connection, id: &str, from: &[&str], to: &str) -> Result<ResponseRecord> {
    let current = get(conn, id)?;
    if !from.contains(&current.state.as_str()) {
        return Err(SocError::Refused(format!(
            "response is {} (requires {})",
            current.state,
            from.join(" or ")
        )));
    }
    conn.execute(
        "UPDATE soc_responses SET state = ?2, updated_ms = ?3 WHERE id = ?1",
        params![id, to, now_ms()],
    )?;
    Ok(current)
}

/// Approve exactly the previewed effect. If the target changed since the
/// preview, approval is refused and the action must be proposed again.
pub fn approve(soc: &Soc, id: &str, actor: &str, preview_sha256: &str) -> Result<ResponseRecord> {
    let current = get(soc.conn, id)?;
    if current.state != "proposed" {
        audit(
            soc.conn,
            id,
            actor,
            "approve_refused",
            &format!("state is {}", current.state),
        )?;
        return Err(SocError::Refused(format!(
            "only proposed responses can be approved (state is {})",
            current.state
        )));
    }
    if current.preview_sha256 != preview_sha256 {
        audit(
            soc.conn,
            id,
            actor,
            "approve_refused",
            "approval did not reference the current preview",
        )?;
        return Err(SocError::Refused(
            "approval must reference the previewed effect".into(),
        ));
    }
    let fresh = preview_for(soc, &current.action, &current.target)?;
    if sha256_hex(canonical_json(&fresh).as_bytes()) != current.preview_sha256 {
        audit(
            soc.conn,
            id,
            actor,
            "approve_refused",
            "target changed since the preview",
        )?;
        return Err(SocError::Refused(
            "the target changed since the preview; propose the action again".into(),
        ));
    }
    let tx = soc.conn.unchecked_transaction()?;
    transition(&tx, id, &["proposed"], "approved")?;
    tx.execute(
        "UPDATE soc_responses SET approved_by = ?2 WHERE id = ?1",
        params![id, actor],
    )?;
    audit(
        &tx,
        id,
        actor,
        "approved",
        &format!("approved preview {preview_sha256}"),
    )?;
    tx.commit()?;
    get(soc.conn, id)
}

pub fn reject(soc: &Soc, id: &str, actor: &str, reason: &str) -> Result<ResponseRecord> {
    let tx = soc.conn.unchecked_transaction()?;
    transition(&tx, id, &["proposed"], "rejected")?;
    audit(&tx, id, actor, "rejected", reason)?;
    tx.commit()?;
    get(soc.conn, id)
}

pub fn cancel(soc: &Soc, id: &str, actor: &str) -> Result<ResponseRecord> {
    let tx = soc.conn.unchecked_transaction()?;
    transition(&tx, id, &["proposed", "approved"], "cancelled")?;
    audit(&tx, id, actor, "cancelled", "cancelled before execution")?;
    tx.commit()?;
    get(soc.conn, id)
}

fn finish(
    soc: &Soc,
    id: &str,
    actor: &str,
    outcome: Result<(Value, Value)>,
) -> Result<ResponseRecord> {
    let now = now_ms();
    match outcome {
        Ok((result, rollback)) => {
            soc.conn.execute(
                "UPDATE soc_responses SET state = 'succeeded', result_json = ?2, rollback_json = ?3, updated_ms = ?4 WHERE id = ?1",
                params![id, result.to_string(), rollback.to_string(), now],
            )?;
            audit(
                soc.conn,
                id,
                actor,
                "succeeded",
                &format!("verified: {}", truncate(&result.to_string(), 1000)),
            )?;
        }
        Err(e) => {
            soc.conn.execute(
                "UPDATE soc_responses SET state = 'failed', result_json = ?2, updated_ms = ?3 WHERE id = ?1",
                params![id, json!({"error": e.to_string()}).to_string(), now],
            )?;
            audit(soc.conn, id, actor, "failed", &e.to_string())?;
        }
    }
    let record = get(soc.conn, id)?;
    if let Some(inc) = &record.incident_id {
        record_history(
            soc.conn,
            inc,
            now,
            actor,
            "response",
            None,
            Some(&record.state),
            Some(&format!("{} {}", record.action, record.state)),
        )?;
    }
    Ok(record)
}

pub fn execute(soc: &Soc, ctx: &ResponseContext, id: &str, actor: &str) -> Result<ResponseRecord> {
    let current = get(soc.conn, id)?;
    if current.state != "approved" {
        audit(
            soc.conn,
            id,
            actor,
            "execute_refused",
            &format!("state is {}", current.state),
        )?;
        return Err(SocError::Refused(format!(
            "only approved responses can be executed (state is {})",
            current.state
        )));
    }
    transition(soc.conn, id, &["approved"], "executing")?;
    audit(soc.conn, id, actor, "executing", &current.action)?;
    let outcome = match current.action.as_str() {
        "quarantine_file" => quarantine(soc, ctx, &current),
        "fim_rebaseline" => rebaseline(soc, &current),
        "suppress_detection" => suppress(soc, &current, actor),
        "add_ioc" => add_indicator(soc, &current),
        other => Err(SocError::Refused(format!(
            "action {other} is not allowlisted"
        ))),
    };
    finish(soc, id, actor, outcome)
}

fn quarantine(soc: &Soc, ctx: &ResponseContext, rec: &ResponseRecord) -> Result<(Value, Value)> {
    let path = monitored_regular_file(soc.conn, str_field(&rec.target, "path")?)?;
    let expected = rec.preview["sha256"].as_str().unwrap_or_default();
    let actual = fim::hash_file(&path, MAX_QUARANTINE_BYTES as i64)?.unwrap_or_default();
    if actual != expected {
        return Err(SocError::Refused(
            "file content changed since approval; nothing was moved".into(),
        ));
    }
    let dir = ctx.quarantine_dir.join(&rec.id);
    fs::create_dir_all(&dir)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".into());
    let dest = dir.join(format!("{name}.quarantined"));
    fs::copy(&path, &dest)?;
    if fim::hash_file(&dest, MAX_QUARANTINE_BYTES as i64)?.as_deref() != Some(expected) {
        let _ = fs::remove_file(&dest);
        return Err(SocError::Invalid(
            "quarantine copy failed verification; original left in place".into(),
        ));
    }
    let original = display(&path);
    fs::write(
        dir.join("metadata.json"),
        json!({"original_path": original, "sha256": expected, "response_id": rec.id}).to_string(),
    )?;
    // Keep the baseline row so rollback can restore it.
    let baseline_row: Option<Value> = soc
        .conn
        .query_row(
            "SELECT path_id, kind, sha256, size, mtime_ms, readonly, mode, link_target FROM soc_fim_baseline WHERE file_path = ?1",
            [&original],
            |r| {
                Ok(json!({"path_id": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?, "sha256": r.get::<_, Option<String>>(2)?,
                    "size": r.get::<_, i64>(3)?, "mtime_ms": r.get::<_, i64>(4)?, "readonly": r.get::<_, i64>(5)?,
                    "mode": r.get::<_, Option<i64>>(6)?, "link_target": r.get::<_, Option<String>>(7)?}))
            },
        )
        .optional()?;
    if let Err(e) = fs::remove_file(&path) {
        let _ = fs::remove_file(&dest);
        return Err(SocError::Invalid(format!(
            "could not remove original ({e}); quarantine copy discarded"
        )));
    }
    if path.exists() {
        return Err(SocError::Invalid(
            "original still present after removal".into(),
        ));
    }
    // The approved removal is not an integrity violation.
    soc.conn.execute(
        "DELETE FROM soc_fim_baseline WHERE file_path = ?1",
        [&original],
    )?;
    Ok((
        json!({"verified": true, "quarantined_path": display(&dest), "sha256": expected, "original_removed": true}),
        json!({"original_path": original, "quarantined_path": display(&dest), "sha256": expected, "baseline_row": baseline_row}),
    ))
}

fn rebaseline(soc: &Soc, rec: &ResponseRecord) -> Result<(Value, Value)> {
    let cfg = fim::get_path(soc.conn, str_field(&rec.target, "path_id")?)?;
    let changes = rebaseline_changes(soc, &cfg)?;
    if sha256_hex(serde_json::to_string(&changes)?.as_bytes())
        != rec.preview["changes_sha256"].as_str().unwrap_or_default()
    {
        return Err(SocError::Refused(
            "files changed again since approval; baseline not updated".into(),
        ));
    }
    let previous = fim::baseline(soc.conn, &cfg.id)?;
    let (current, _, _) = fim::observe(&cfg, &AtomicBool::new(false))?;
    let tx = soc.conn.unchecked_transaction()?;
    fim::write_baseline(&tx, &cfg.id, &current, now_ms())?;
    tx.commit()?;
    Ok((
        json!({"verified": true, "files_in_baseline": current.len(), "accepted_changes": changes.len()}),
        json!({"path_id": cfg.id, "previous_baseline": previous}),
    ))
}

fn suppress(soc: &Soc, rec: &ResponseRecord, actor: &str) -> Result<(Value, Value)> {
    let rule_id = str_field(&rec.target, "rule_id")?;
    let group_key = str_field(&rec.target, "group_key")?;
    let days = rec.preview["days"].as_i64().unwrap_or(7);
    let id = crate::util::stable_id("sup", &format!("{rule_id}|{group_key}"));
    let now = now_ms();
    soc.conn.execute(
        "INSERT INTO soc_suppressions (id, rule_id, group_key, reason, created_by, created_ms, expires_ms) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![id, rule_id, group_key, format!("approved response {}", rec.id), actor, now, now + days * 86_400_000],
    )?;
    Ok((
        json!({"verified": true, "suppression_id": id, "expires_ms": now + days * 86_400_000}),
        json!({"suppression_id": id}),
    ))
}

fn add_indicator(soc: &Soc, rec: &ResponseRecord) -> Result<(Value, Value)> {
    let kind = str_field(&rec.target, "kind")?;
    let value = str_field(&rec.target, "value")?;
    let existed = rec.preview["already_present"].as_bool().unwrap_or(false);
    let description = rec
        .target
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let id = soc.add_ioc(
        kind,
        value,
        Severity::High,
        &format!("response {}", rec.id),
        description,
    )?;
    Ok((
        json!({"verified": true, "ioc_id": id}),
        json!({"ioc_id": id, "created": !existed}),
    ))
}

pub fn rollback(soc: &Soc, id: &str, actor: &str) -> Result<ResponseRecord> {
    let rec = get(soc.conn, id)?;
    if rec.state != "succeeded" {
        audit(
            soc.conn,
            id,
            actor,
            "rollback_refused",
            &format!("state is {}", rec.state),
        )?;
        return Err(SocError::Refused(format!(
            "only succeeded responses can be rolled back (state is {})",
            rec.state
        )));
    }
    let info = rec.rollback.clone().unwrap_or(Value::Null);
    let outcome: Result<Value> = (|| match rec.action.as_str() {
        "quarantine_file" => {
            let original = PathBuf::from(str_field(&info, "original_path")?);
            let stored = PathBuf::from(str_field(&info, "quarantined_path")?);
            if original.exists() {
                return Err(SocError::Refused(
                    "a file now exists at the original path; it will not be overwritten".into(),
                ));
            }
            fs::copy(&stored, &original)?;
            let sha = fim::hash_file(&original, MAX_QUARANTINE_BYTES as i64)?;
            if sha.as_deref() != info["sha256"].as_str() {
                let _ = fs::remove_file(&original);
                return Err(SocError::Invalid(
                    "restored file failed verification".into(),
                ));
            }
            fs::remove_file(&stored)?;
            if let Some(row) = info.get("baseline_row").filter(|r| !r.is_null()) {
                soc.conn.execute(
                    "INSERT OR REPLACE INTO soc_fim_baseline (path_id, file_path, kind, sha256, size, mtime_ms, readonly, mode, link_target, observed_ms)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![row["path_id"].as_str(), str_field(&info, "original_path")?, row["kind"].as_str(), row["sha256"].as_str(),
                        row["size"].as_i64(), row["mtime_ms"].as_i64(), row["readonly"].as_i64(), row["mode"].as_i64(),
                        row["link_target"].as_str(), now_ms()],
                )?;
            }
            Ok(json!({"restored": true, "path": display(&original)}))
        }
        "fim_rebaseline" => {
            let path_id = str_field(&info, "path_id")?;
            let tx = soc.conn.unchecked_transaction()?;
            tx.execute("DELETE FROM soc_fim_baseline WHERE path_id = ?1", [path_id])?;
            for row in info["previous_baseline"]
                .as_array()
                .cloned()
                .unwrap_or_default()
            {
                tx.execute(
                    "INSERT INTO soc_fim_baseline (path_id, file_path, kind, sha256, size, mtime_ms, readonly, mode, link_target, observed_ms)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![path_id, row["file_path"].as_str(), row["kind"].as_str(), row["sha256"].as_str(), row["size"].as_i64(),
                        row["mtime_ms"].as_i64(), row["readonly"].as_bool().map(i64::from), row["mode"].as_i64(),
                        row["link_target"].as_str(), row["observed_ms"].as_i64()],
                )?;
            }
            tx.commit()?;
            Ok(json!({"restored_baseline": true}))
        }
        "suppress_detection" => {
            soc.conn.execute(
                "DELETE FROM soc_suppressions WHERE id = ?1",
                [str_field(&info, "suppression_id")?],
            )?;
            Ok(json!({"suppression_removed": true}))
        }
        "add_ioc" => {
            if info["created"].as_bool().unwrap_or(false) {
                soc.remove_ioc(str_field(&info, "ioc_id")?)?;
                Ok(json!({"ioc_removed": true}))
            } else {
                Ok(
                    json!({"ioc_removed": false, "reason": "indicator existed before this response"}),
                )
            }
        }
        other => Err(SocError::Refused(format!("{other} has no rollback"))),
    })();
    match outcome {
        Ok(result) => {
            soc.conn.execute(
                "UPDATE soc_responses SET state = 'rolled_back', updated_ms = ?2 WHERE id = ?1",
                params![id, now_ms()],
            )?;
            audit(soc.conn, id, actor, "rolled_back", &result.to_string())?;
            if let Some(inc) = &rec.incident_id {
                record_history(
                    soc.conn,
                    inc,
                    now_ms(),
                    actor,
                    "response",
                    None,
                    Some("rolled_back"),
                    Some(&format!("{} rolled back", rec.action)),
                )?;
            }
            get(soc.conn, id)
        }
        Err(e) => {
            audit(soc.conn, id, actor, "rollback_failed", &e.to_string())?;
            Err(e)
        }
    }
}

/// Responses left `executing` by a crash are marked failed for manual
/// verification; nothing is retried automatically.
pub fn recover_interrupted(conn: &Connection) -> Result<usize> {
    let mut stmt = conn.prepare("SELECT id FROM soc_responses WHERE state = 'executing'")?;
    let ids: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    for id in &ids {
        conn.execute(
            "UPDATE soc_responses SET state = 'failed', result_json = ?2, updated_ms = ?3 WHERE id = ?1",
            params![id, json!({"error": "interrupted during execution; verify the target manually"}).to_string(), now_ms()],
        )?;
        audit(
            conn,
            id,
            "system",
            "failed",
            "interrupted by shutdown during execution",
        )?;
    }
    Ok(ids.len())
}

pub fn get(conn: &Connection, id: &str) -> Result<ResponseRecord> {
    list_where(conn, "r.id = ?1", id)?
        .into_iter()
        .next()
        .ok_or_else(|| SocError::NotFound(format!("response {id}")))
}

pub fn list(conn: &Connection, incident_id: Option<&str>) -> Result<Vec<ResponseRecord>> {
    match incident_id {
        Some(i) => list_where(conn, "r.incident_id = ?1", i),
        None => list_where(conn, "?1 = ?1", ""),
    }
}

fn list_where(conn: &Connection, clause: &str, arg: &str) -> Result<Vec<ResponseRecord>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT r.id, r.incident_id, r.action, r.target_json, r.state, r.preview_json, r.preview_sha256, r.requested_by,
           r.approved_by, r.result_json, r.rollback_json, r.created_ms, r.updated_ms
         FROM soc_responses r WHERE {clause} ORDER BY r.created_ms DESC LIMIT 200"
    ))?;
    let parse = |s: Option<String>| s.and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let mut out = stmt
        .query_map([arg], |r| {
            Ok(ResponseRecord {
                id: r.get(0)?,
                incident_id: r.get(1)?,
                action: r.get(2)?,
                target: parse(r.get(3)?).unwrap_or(Value::Null),
                state: r.get(4)?,
                preview: parse(r.get(5)?).unwrap_or(Value::Null),
                preview_sha256: r.get(6)?,
                requested_by: r.get(7)?,
                approved_by: r.get(8)?,
                result: parse(r.get(9)?),
                rollback: parse(r.get(10)?),
                created_ms: r.get(11)?,
                updated_ms: r.get(12)?,
                audit: Vec::new(),
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut stmt = conn.prepare("SELECT at_ms, actor, event, detail FROM soc_response_audit WHERE response_id = ?1 ORDER BY id")?;
    for rec in &mut out {
        rec.audit = stmt
            .query_map([&rec.id], |r| {
                Ok(json!({"at_ms": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?, "event": r.get::<_, String>(2)?, "detail": r.get::<_, String>(3)?}))
            })?
            .collect::<std::result::Result<_, _>>()?;
    }
    Ok(out)
}

/// Audit rows for refused requests (they have no response record).
pub fn refusals(conn: &Connection, limit: i64) -> Result<Vec<Value>> {
    let mut stmt = conn.prepare(
        "SELECT response_id, at_ms, actor, event, detail FROM soc_response_audit WHERE event LIKE '%refused%' ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit.clamp(1, 500)], |r| {
        Ok(json!({"response_id": r.get::<_, String>(0)?, "at_ms": r.get::<_, i64>(1)?, "actor": r.get::<_, String>(2)?,
                  "event": r.get::<_, String>(3)?, "detail": r.get::<_, String>(4)?}))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}
