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
    }
}
