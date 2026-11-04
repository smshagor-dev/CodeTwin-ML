//! P2 persistence deliberately accepts sanitized reports, never credentials.
use crate::Database;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdversarialSession {
    pub id: String,
    pub project_id: Option<String>,
    pub target_origin: String,
    pub plan_digest: String,
    pub status: String,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub plan: Value,
    pub report: Option<Value>,
    pub error: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdversarialSessionSummary {
    pub id: String,
    pub target_origin: String,
    pub status: String,
    pub created_ms: u64,
    pub updated_ms: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdversarialEvent {
    pub id: i64,
    pub created_ms: u64,
    pub stage: String,
    pub message: String,
}
pub struct AdversarialStore<'a>(&'a Database);
impl<'a> AdversarialStore<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self(db)
    }
    pub fn create(&self, session: &AdversarialSession) -> Result<(), String> {
        self.0.connection().execute("INSERT INTO adversarial_sessions(id,project_id,target_origin,plan_digest,status,created_ms,updated_ms,plan_json) VALUES (?1,?2,?3,?4,'prepared',?5,?5,?6)",params![session.id,session.project_id,session.target_origin,session.plan_digest,session.created_ms,session.plan.to_string()]).map_err(|e|e.to_string())?;
        Ok(())
    }
    pub fn start(&self, id: &str, digest: &str, now: u64) -> Result<(), String> {
        let changed=self.0.connection().execute("UPDATE adversarial_sessions SET status='running',updated_ms=?3 WHERE id=?1 AND plan_digest=?2 AND status='prepared'",params![id,digest,now]).map_err(|e|e.to_string())?;
        if changed != 1 {
            return Err("session is missing, stale or already executed".into());
        }
        Ok(())
    }
    pub fn finish(
        &self,
        id: &str,
        status: &str,
        report: Option<&Value>,
        error: Option<&str>,
        now: u64,
    ) -> Result<(), String> {
        if !["completed", "partial", "cancelled", "failed", "interrupted"].contains(&status) {
            return Err("invalid terminal status".into());
        }
        let n=self.0.connection().execute("UPDATE adversarial_sessions SET status=?2,report_json=COALESCE(?3,report_json),error=?4,updated_ms=?5 WHERE id=?1 AND status='running'",params![id,status,report.map(Value::to_string),error,now]).map_err(|e|e.to_string())?;
        if n != 1 {
            return Err("session is not running".into());
        }
        Ok(())
    }
    pub fn recover(&self, now: u64) -> Result<(), String> {
        self.0.connection().execute("UPDATE adversarial_sessions SET status='interrupted',updated_ms=?1,error='Desktop stopped during P2 testing; no automatic replay' WHERE status='running'",[now]).map_err(|e|e.to_string())?;
        Ok(())
    }
    pub fn progress(&self, id: &str, report: &Value, now: u64) -> Result<(), String> {
        let n=self.0.connection().execute("UPDATE adversarial_sessions SET report_json=?2,updated_ms=?3 WHERE id=?1 AND status='running'",params![id,report.to_string(),now]).map_err(|e|e.to_string())?;
        if n != 1 {
            return Err("cannot persist evidence to a non-running session".into());
        }
        Ok(())
    }
    pub fn get(&self, id: &str) -> Result<Option<AdversarialSession>, String> {
        self.0.connection().query_row("SELECT id,project_id,target_origin,plan_digest,status,created_ms,updated_ms,plan_json,report_json,error FROM adversarial_sessions WHERE id=?1",[id],read).optional().map_err(|e|e.to_string())
    }
    pub fn summaries(&self) -> Result<Vec<AdversarialSessionSummary>, String> {
        let mut q=self.0.connection().prepare("SELECT id,target_origin,status,created_ms,updated_ms FROM adversarial_sessions ORDER BY created_ms DESC,id DESC LIMIT 100").map_err(|e|e.to_string())?;
        let rows = q
            .query_map([], |r| {
                Ok(AdversarialSessionSummary {
                    id: r.get(0)?,
                    target_origin: r.get(1)?,
                    status: r.get(2)?,
                    created_ms: r.get(3)?,
                    updated_ms: r.get(4)?,
                })
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string());
        rows
    }
    pub fn save_intelligence(
        &self,
        id: &str,
        intelligence: &Value,
        verification: Option<&Value>,
        now: u64,
    ) -> Result<(), String> {
        self.0.connection().execute("INSERT INTO adversarial_intelligence(session_id,updated_ms,intelligence_json,verification_json) VALUES (?1,?2,?3,?4) ON CONFLICT(session_id) DO UPDATE SET updated_ms=excluded.updated_ms,intelligence_json=excluded.intelligence_json,verification_json=excluded.verification_json",params![id,now,intelligence.to_string(),verification.map(Value::to_string)]).map_err(|e|e.to_string())?;
        Ok(())
    }
    pub fn intelligence(&self, id: &str) -> Result<Option<(Value, Option<Value>)>, String> {
        let row: Option<(String, Option<String>)> = self
            .0
            .connection()
            .query_row(
                "SELECT intelligence_json,verification_json FROM adversarial_intelligence WHERE session_id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        row.map(|(i, v)| {
            Ok((
                serde_json::from_str(&i).map_err(|e| e.to_string())?,
                v.map(|v| serde_json::from_str(&v))
                    .transpose()
                    .map_err(|e| e.to_string())?,
            ))
        })
        .transpose()
    }
    pub fn event(&self, id: &str, stage: &str, message: &str, now: u64) -> Result<(), String> {
        let message: String = message.chars().take(2048).collect();
        self.0.connection().execute("INSERT INTO adversarial_events(session_id,created_ms,stage,message) VALUES (?1,?2,?3,?4)",params![id,now,&stage[..stage.len().min(32)],message]).map_err(|e|e.to_string())?;
        Ok(())
    }
    pub fn events(&self, id: &str, after: i64) -> Result<Vec<AdversarialEvent>, String> {
        let mut q=self.0.connection().prepare("SELECT id,created_ms,stage,message FROM adversarial_events WHERE session_id=?1 AND id>?2 ORDER BY id LIMIT 500").map_err(|e|e.to_string())?;
        let rows = q
            .query_map(params![id, after], |r| {
                Ok(AdversarialEvent {
                    id: r.get(0)?,
                    created_ms: r.get(1)?,
                    stage: r.get(2)?,
                    message: r.get(3)?,
                })
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string());
        rows
    }
    pub fn save_concurrency(
        &self,
        run_id: &str,
        session_id: &str,
        verdict: &str,
        result: &Value,
        now: u64,
    ) -> Result<(), String> {
        self.0.connection().execute("INSERT INTO adversarial_concurrency_runs(id,session_id,created_ms,verdict,result_json) VALUES (?1,?2,?3,?4,?5)",params![run_id,session_id,now,verdict,result.to_string()]).map_err(|e|e.to_string())?;
        Ok(())
    }
    pub fn concurrency_runs(&self, session_id: &str) -> Result<Vec<Value>, String> {
        let mut q=self.0.connection().prepare("SELECT result_json FROM adversarial_concurrency_runs WHERE session_id=?1 ORDER BY created_ms DESC,id DESC LIMIT 50").map_err(|e|e.to_string())?;
        let rows = q
            .query_map([session_id], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?
            .map(|s| {
                s.map_err(|e| e.to_string())
                    .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
            })
            .collect();
        rows
    }
    /// Persists one P2.7 relationship-policy run: its plan, and its report or error.
    #[allow(clippy::too_many_arguments)]
    pub fn save_access_run(
        &self,
        run_id: &str,
        session_id: &str,
        status: &str,
        findings: usize,
        plan: &Value,
        report: Option<&Value>,
        error: Option<&str>,
        now: u64,
    ) -> Result<(), String> {
        self.0
            .connection()
            .execute(
                "INSERT INTO adversarial_access_runs(id,session_id,created_ms,status,findings,plan_json,report_json,error) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    run_id,
                    session_id,
                    now,
                    status,
                    findings as i64,
                    plan.to_string(),
                    report.map(Value::to_string),
                    error
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    /// Newest first: `{id, created_ms, status, findings, plan, report, error}`.
    pub fn access_runs(&self, session_id: &str) -> Result<Vec<Value>, String> {
        let mut q = self
            .0
            .connection()
            .prepare("SELECT id,created_ms,status,findings,plan_json,report_json,error FROM adversarial_access_runs WHERE session_id=?1 ORDER BY created_ms DESC,id DESC LIMIT 20")
            .map_err(|e| e.to_string())?;
        let rows = q
            .query_map([session_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(|e| e.to_string())?
            .map(|row| {
                let (id, created_ms, status, findings, plan, report, error) =
                    row.map_err(|e| e.to_string())?;
                let parse = |s: &str| serde_json::from_str::<Value>(s).map_err(|e| e.to_string());
                Ok(serde_json::json!({
                    "id": id,
                    "created_ms": created_ms,
                    "status": status,
                    "findings": findings,
                    "plan": parse(&plan)?,
                    "report": report.as_deref().map(parse).transpose()?,
                    "error": error,
                }))
            })
            .collect();
        rows
    }
    /// Records a previewed patch. Re-previewing the identical patch is a no-op.
    pub fn save_patch_preview(
        &self,
        session_id: &str,
        patch_id: &str,
        preview_sha256: &str,
        proposal: &Value,
        now: u64,
    ) -> Result<(), String> {
        self.0.connection().execute("INSERT INTO adversarial_remediations(session_id,patch_id,created_ms,updated_ms,status,preview_sha256,proposal_json) VALUES (?1,?2,?3,?3,'previewed',?4,?5) ON CONFLICT(session_id,patch_id) DO NOTHING",params![session_id,patch_id,now,preview_sha256,proposal.to_string()]).map_err(|e|e.to_string())?;
        Ok(())
    }
    pub fn patch_proposal(
        &self,
        session_id: &str,
        patch_id: &str,
    ) -> Result<Option<(String, Value)>, String> {
        let row: Option<(String, String)> = self.0.connection().query_row("SELECT status,proposal_json FROM adversarial_remediations WHERE session_id=?1 AND patch_id=?2",params![session_id,patch_id],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|e|e.to_string())?;
        row.map(|(s, p)| Ok((s, serde_json::from_str(&p).map_err(|e| e.to_string())?)))
            .transpose()
    }
    /// Only a previewed patch whose hash the approval quotes can move to applied.
    pub fn mark_patch_applied(
        &self,
        session_id: &str,
        patch_id: &str,
        preview_sha256: &str,
        approval: &Value,
        now: u64,
    ) -> Result<(), String> {
        let n = self.0.connection().execute("UPDATE adversarial_remediations SET status='applied',approval_json=?4,updated_ms=?5 WHERE session_id=?1 AND patch_id=?2 AND preview_sha256=?3 AND status='previewed'",params![session_id,patch_id,preview_sha256,approval.to_string(),now]).map_err(|e|e.to_string())?;
        if n != 1 {
            return Err("patch is not an unapplied preview with this hash".into());
        }
        Ok(())
    }
    pub fn finish_patch(
        &self,
        session_id: &str,
        patch_id: &str,
        verdict: Option<&str>,
        outcome: Option<&Value>,
        error: Option<&str>,
        now: u64,
    ) -> Result<(), String> {
        let status = if verdict.is_some() {
            "verified"
        } else {
            "failed"
        };
        let n = self.0.connection().execute("UPDATE adversarial_remediations SET status=?3,verdict=?4,outcome_json=?5,error=?6,updated_ms=?7 WHERE session_id=?1 AND patch_id=?2 AND status IN ('previewed','applied')",params![session_id,patch_id,status,verdict,outcome.map(Value::to_string),error,now]).map_err(|e|e.to_string())?;
        if n != 1 {
            return Err("patch is not awaiting a result".into());
        }
        Ok(())
    }
    /// Appends one remediation audit event (approval, a written file with its hashes,
    /// rollback, tests, verdict or failure). The trail is append-only.
    #[allow(clippy::too_many_arguments)]
    pub fn audit(
        &self,
        session_id: &str,
        patch_id: &str,
        preview_sha256: &str,
        event: &str,
        actor: Option<&str>,
        file: Option<(&str, &str, &str)>,
        detail: Option<&str>,
        now: u64,
    ) -> Result<(), String> {
        self.0
            .connection()
            .execute(
                "INSERT INTO security_remediation_audit (session_id, patch_id, preview_sha256, event, actor, file_path, before_sha256, after_sha256, detail, created_ms)                  VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    session_id,
                    patch_id,
                    preview_sha256,
                    event,
                    actor,
                    file.map(|f| f.0),
                    file.map(|f| f.1),
                    file.map(|f| f.2),
                    detail.map(|d| d.chars().take(2000).collect::<String>()),
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    pub fn audit_trail(&self, session_id: &str, patch_id: &str) -> Result<Vec<Value>, String> {
        let mut q = self
            .0
            .connection()
            .prepare(
                "SELECT event, actor, file_path, before_sha256, after_sha256, detail, created_ms, preview_sha256                  FROM security_remediation_audit WHERE session_id=?1 AND patch_id=?2 ORDER BY id LIMIT 500",
            )
            .map_err(|e| e.to_string())?;
        let rows = q
            .query_map(params![session_id, patch_id], |r| {
                Ok(serde_json::json!({
                    "event": r.get::<_, String>(0)?,
                    "actor": r.get::<_, Option<String>>(1)?,
                    "file_path": r.get::<_, Option<String>>(2)?,
                    "before_sha256": r.get::<_, Option<String>>(3)?,
                    "after_sha256": r.get::<_, Option<String>>(4)?,
                    "detail": r.get::<_, Option<String>>(5)?,
                    "created_ms": r.get::<_, u64>(6)?,
                    "preview_sha256": r.get::<_, String>(7)?,
                }))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }
    pub fn remediations(&self, session_id: &str) -> Result<Vec<Value>, String> {
        let mut q=self.0.connection().prepare("SELECT patch_id,status,created_ms,updated_ms,preview_sha256,proposal_json,approval_json,outcome_json,verdict,error FROM adversarial_remediations WHERE session_id=?1 ORDER BY updated_ms DESC,patch_id LIMIT 100").map_err(|e|e.to_string())?;
        let rows = q
            .query_map([session_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, u64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let parse = |s: &str| serde_json::from_str::<Value>(s).map_err(|e| e.to_string());
        rows.into_iter()
            .map(|(id, status, created, updated, sha, proposal, approval, outcome, verdict, error)| {
                Ok(serde_json::json!({
                    "patch_id": id, "status": status, "created_ms": created, "updated_ms": updated,
                    "preview_sha256": sha, "proposal": parse(&proposal)?,
                    "approval": approval.as_deref().map(parse).transpose()?,
                    "outcome": outcome.as_deref().map(parse).transpose()?,
                    "verdict": verdict, "error": error,
                }))
            })
            .collect()
    }
    pub fn list(&self) -> Result<Vec<AdversarialSession>, String> {
        let mut s=self.0.connection().prepare("SELECT id,project_id,target_origin,plan_digest,status,created_ms,updated_ms,plan_json,report_json,error FROM adversarial_sessions ORDER BY created_ms DESC,id DESC LIMIT 100").map_err(|e|e.to_string())?;
        let rows = s
            .query_map([], read)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string());
        rows
    }
}
fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<AdversarialSession> {
    let parse = |index| -> rusqlite::Result<Value> {
        let s: String = r.get(index)?;
        serde_json::from_str(&s).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                index,
                rusqlite::types::Type::Text,
                Box::new(e),
            )
        })
    };
    Ok(AdversarialSession {
        id: r.get(0)?,
        project_id: r.get(1)?,
        target_origin: r.get(2)?,
        plan_digest: r.get(3)?,
        status: r.get(4)?,
        created_ms: r.get(5)?,
        updated_ms: r.get(6)?,
        plan: parse(7)?,
        report: if r.get::<_, Option<String>>(8)?.is_some() {
            Some(parse(8)?)
        } else {
            None
        },
        error: r.get(9)?,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sessions_are_single_execution_and_survive_restart() {
        let d = Database::open_in_memory().unwrap();
        let s = AdversarialStore::new(&d);
        let record = AdversarialSession {
            id: "p2-one".into(),
            project_id: None,
            target_origin: "http://127.0.0.1:9999".into(),
            plan_digest: "digest".into(),
            status: "prepared".into(),
            created_ms: 1,
            updated_ms: 1,
            plan: serde_json::json!({"tests":[]}),
            report: None,
            error: None,
        };
        s.create(&record).unwrap();
        assert!(s.start(&record.id, "wrong", 2).is_err());
        s.start(&record.id, "digest", 2).unwrap();
        assert!(s.start(&record.id, "digest", 2).is_err());
        s.recover(3).unwrap();
        assert_eq!(s.get(&record.id).unwrap().unwrap().status, "interrupted");
        assert!(s.start(&record.id, "digest", 4).is_err());
        assert_eq!(s.list().unwrap().len(), 1);
        let second = AdversarialSession {
            id: "p2-two".into(),
            ..record.clone()
        };
        s.create(&second).unwrap();
        s.start(&second.id, "digest", 4).unwrap();
        s.progress(
            &second.id,
            &serde_json::json!({"results":[{"status":"failed"}]}),
            5,
        )
        .unwrap();
        s.finish(&second.id, "failed", None, Some("oracle unavailable"), 6)
            .unwrap();
        assert_eq!(
            s.get(&second.id).unwrap().unwrap().report.unwrap()["results"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(s.summaries().unwrap().len(), 2);
        s.event(&second.id, "verify", "reproducing 1 failed case", 7)
            .unwrap();
        assert_eq!(s.events(&second.id, 0).unwrap()[0].stage, "verify");
        s.save_intelligence(&second.id, &serde_json::json!({"records":[]}), None, 8)
            .unwrap();
        s.save_intelligence(
            &second.id,
            &serde_json::json!({"records":[1]}),
            Some(&serde_json::json!({"results":[]})),
            9,
        )
        .unwrap();
        let (i, v) = s.intelligence(&second.id).unwrap().unwrap();
        assert_eq!(i["records"][0], 1);
        assert!(v.is_some());
        s.save_concurrency(
            "cc-1",
            &second.id,
            "confirmed",
            &serde_json::json!({"verdict":"confirmed"}),
            10,
        )
        .unwrap();
        assert!(s
            .save_concurrency("cc-2", &second.id, "passed?", &serde_json::json!({}), 10)
            .is_err());
        assert_eq!(s.concurrency_runs(&second.id).unwrap().len(), 1);

        // P2.7 access runs keep plan and report (with executed-based coverage); invalid
        // statuses are refused.
        let plan = serde_json::json!({"cases":[{"id":"access-1"}]});
        let report = serde_json::json!({
            "results":[{"case_id":"access-1","status":"passed"}],
            "coverage":{
                "dimensions":{"relation":{"co_owner":{"planned":1,"tested":1,"passed":1,"failed":0,"inconclusive":0,"skipped":0,"unsupported":0}}},
                "reasons":{}
            }
        });
        s.save_access_run(
            "ac-1",
            &second.id,
            "completed",
            0,
            &plan,
            Some(&report),
            None,
            10,
        )
        .unwrap();
        s.save_access_run(
            "ac-2",
            &second.id,
            "failed",
            0,
            &plan,
            None,
            Some("reset failed"),
            11,
        )
        .unwrap();
        assert!(s
            .save_access_run("ac-3", &second.id, "passed", 0, &plan, None, None, 12)
            .is_err());
        let runs = s.access_runs(&second.id).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(
            (runs[0]["id"].as_str(), runs[0]["error"].as_str()),
            (Some("ac-2"), Some("reset failed"))
        );
        assert_eq!(runs[1]["report"]["results"][0]["status"], "passed");
        // Coverage persists verbatim so the desktop shows the executed-based evidence.
        assert_eq!(
            runs[1]["report"]["coverage"]["dimensions"]["relation"]["co_owner"]["tested"],
            1
        );

        // Remediation: previewed -> applied (hash-bound) -> verified, never skipping a step.
        let sha = "a".repeat(64);
        let proposal = serde_json::json!({"id":"patch-1"});
        s.save_patch_preview(&second.id, "patch-1", &sha, &proposal, 11)
            .unwrap();
        s.save_patch_preview(&second.id, "patch-1", &sha, &proposal, 12)
            .unwrap();
        assert!(s
            .finish_patch(&second.id, "patch-x", Some("fixed"), None, None, 13)
            .is_err());
        assert!(s
            .mark_patch_applied(
                &second.id,
                "patch-1",
                &"b".repeat(64),
                &serde_json::json!({}),
                13
            )
            .is_err());
        s.mark_patch_applied(
            &second.id,
            "patch-1",
            &sha,
            &serde_json::json!({"approved_by":"owner"}),
            14,
        )
        .unwrap();
        assert!(s
            .mark_patch_applied(&second.id, "patch-1", &sha, &serde_json::json!({}), 15)
            .is_err());
        assert!(s
            .finish_patch(&second.id, "patch-1", Some("secure"), None, None, 15)
            .is_err());
        s.finish_patch(
            &second.id,
            "patch-1",
            Some("not_fixed"),
            Some(&serde_json::json!({"verdict":"not_fixed"})),
            None,
            16,
        )
        .unwrap();
        let rows = s.remediations(&second.id).unwrap();
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["verdict"], "not_fixed");
        assert_eq!(rows[0]["approval"]["approved_by"], "owner");
        assert_eq!(
            s.patch_proposal(&second.id, "patch-1").unwrap().unwrap().0,
            "verified"
        );
    }
}
