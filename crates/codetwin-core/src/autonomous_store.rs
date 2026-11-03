//! Durable, redacted autonomous assessment events; no credential persistence.
use crate::Database;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub target_origin: String,
    pub status: String,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub plan: Option<Value>,
    pub report: Option<Value>,
    pub error: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub seq: i64,
    pub session_id: String,
    pub timestamp_ms: u64,
    pub kind: String,
    pub data: Value,
}
pub struct AutonomousStore<'a>(pub &'a Database);
impl AutonomousStore<'_> {
    pub fn create(&self, id: &str, origin: &str, now: u64) -> Result<(), String> {
        self.0.connection().execute("INSERT INTO autonomous_sessions(id,target_origin,status,created_ms,updated_ms) VALUES(?1,?2,'running',?3,?3)",params![id,origin,now]).map_err(|e|e.to_string())?;
        Ok(())
    }
    #[allow(clippy::too_many_arguments)] // Atomic status/evidence compare-and-set.
    pub fn transition(
        &self,
        id: &str,
        from: &str,
        to: &str,
        plan: Option<&Value>,
        report: Option<&Value>,
        error: Option<&str>,
        now: u64,
    ) -> Result<(), String> {
        if ![
            "running",
            "awaiting_approval",
            "testing",
            "completed",
            "partial",
            "cancelled",
            "failed",
            "interrupted",
        ]
        .contains(&to)
        {
            return Err("invalid autonomous status".into());
        }
        let n=self.0.connection().execute("UPDATE autonomous_sessions SET status=?3,plan_json=COALESCE(?4,plan_json),report_json=COALESCE(?5,report_json),error=?6,updated_ms=?7 WHERE id=?1 AND status=?2",params![id,from,to,plan.map(Value::to_string),report.map(Value::to_string),error,now]).map_err(|e|e.to_string())?;
        if n != 1 {
            return Err("assessment state changed or is terminal".into());
        }
        Ok(())
    }
    pub fn append(&self, id: &str, kind: &str, data: &Value, now: u64) -> Result<Event, String> {
        if kind.len() > 64 || data.to_string().len() > 524_288 {
            return Err("event exceeds bounded protocol".into());
        }
        let n=self.0.connection().execute("INSERT INTO autonomous_events(session_id,timestamp_ms,kind,data_json) SELECT ?1,?2,?3,?4 WHERE EXISTS(SELECT 1 FROM autonomous_sessions WHERE id=?1) AND (SELECT COUNT(*) FROM autonomous_events WHERE session_id=?1)<5000",params![id,now,kind,data.to_string()]).map_err(|e|e.to_string())?;
        if n != 1 {
            return Err("assessment event budget exhausted or session missing".into());
        }
        Ok(Event {
            seq: self.0.connection().last_insert_rowid(),
            session_id: id.into(),
            timestamp_ms: now,
            kind: kind.into(),
            data: data.clone(),
        })
    }
    pub fn events(&self, id: &str, after: i64) -> Result<Vec<Event>, String> {
        let mut q=self.0.connection().prepare("SELECT seq,session_id,timestamp_ms,kind,data_json FROM autonomous_events WHERE session_id=?1 AND seq>?2 ORDER BY seq LIMIT 200").map_err(|e|e.to_string())?;
        let rows = q
            .query_map(params![id, after], |r| {
                let data: String = r.get(4)?;
                Ok(Event {
                    seq: r.get(0)?,
                    session_id: r.get(1)?,
                    timestamp_ms: r.get(2)?,
                    kind: r.get(3)?,
                    data: serde_json::from_str(&data).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            4,
                            rusqlite::types::Type::Text,
                            Box::new(e),
                        )
                    })?,
                })
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string());
        rows
    }
    pub fn get(&self, id: &str) -> Result<Option<Session>, String> {
        self.0.connection().query_row("SELECT id,target_origin,status,created_ms,updated_ms,plan_json,report_json,error FROM autonomous_sessions WHERE id=?1",[id],read).optional().map_err(|e|e.to_string())
    }
    pub fn list(&self) -> Result<Vec<Session>, String> {
        let mut q=self.0.connection().prepare("SELECT id,target_origin,status,created_ms,updated_ms,NULL,NULL,error FROM autonomous_sessions ORDER BY created_ms DESC LIMIT 50").map_err(|e|e.to_string())?;
        let rows = q
            .query_map([], read)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string());
        rows
    }
    pub fn recover(&self, now: u64) -> Result<(), String> {
        self.0.connection().execute("UPDATE autonomous_sessions SET status='interrupted',updated_ms=?1,error='Desktop stopped; browser credentials discarded; no automatic replay' WHERE status IN ('running','testing','awaiting_approval')",[now]).map_err(|e|e.to_string())?;
        Ok(())
    }
}
fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Session> {
    let parse = |i| -> rusqlite::Result<Option<Value>> {
        let v: Option<String> = r.get(i)?;
        v.map(|s| {
            serde_json::from_str(&s).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    i,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })
        })
        .transpose()
    };
    Ok(Session {
        id: r.get(0)?,
        target_origin: r.get(1)?,
        status: r.get(2)?,
        created_ms: r.get(3)?,
        updated_ms: r.get(4)?,
        plan: parse(5)?,
        report: parse(6)?,
        error: r.get(7)?,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn durable_events_recover_without_replaying_or_reopening_terminal_sessions() {
        let db = Database::open_in_memory().unwrap();
        let s = AutonomousStore(&db);
        s.create("p22-test", "http://127.0.0.1", 1).unwrap();
        let e = s
            .append(
                "p22-test",
                "navigation",
                &serde_json::json!({"url":"/shop"}),
                2,
            )
            .unwrap();
        assert_eq!(s.events("p22-test", 0).unwrap().len(), 1);
        assert!(s.events("p22-test", e.seq).unwrap().is_empty());
        s.transition(
            "p22-test",
            "running",
            "awaiting_approval",
            None,
            None,
            None,
            3,
        )
        .unwrap();
        s.recover(4).unwrap();
        assert_eq!(s.get("p22-test").unwrap().unwrap().status, "interrupted");
        assert!(s
            .transition(
                "p22-test",
                "awaiting_approval",
                "testing",
                None,
                None,
                None,
                5
            )
            .is_err());
        assert_eq!(s.events("p22-test", 0).unwrap()[0].kind, "navigation");
    }
}
