//! Durable review and progress evidence for an approval-gated validation
//! sequence. Individual validation receipts remain the execution authority.
use rusqlite::params;
use serde::Serialize;

use crate::Database;

#[derive(Debug, Clone, Serialize)]
pub struct RepairSequenceJournalRecord {
    pub id: i64,
    pub application_id: String,
    pub qa_plan_id: String,
    pub reviewed_digest: String,
    pub preview_json: String,
    pub rollback_authorized: bool,
    pub status: String,
    pub total_steps: usize,
    pub completed_steps: usize,
    pub current_stage: String,
    pub detail: String,
    pub created_at: String,
    pub finished_at: Option<String>,
}

pub struct RepairSequenceJournal<'a>(pub &'a Database);

impl RepairSequenceJournal<'_> {
    pub fn start(
        &self,
        application_id: &str,
        qa_plan_id: &str,
        digest: &str,
        preview: &str,
        rollback: bool,
        total: usize,
    ) -> Result<i64, String> {
        if digest.len() != 64
            || !digest.bytes().all(|b| b.is_ascii_hexdigit())
            || preview.len() > 262_144
            || !(1..=12).contains(&total)
        {
            return Err("Invalid sequence review evidence.".into());
        }
        let conn = self.0.connection();
        conn.execute(
            "INSERT INTO repair_sequence_journal(application_id,qa_plan_id,reviewed_digest,preview_json,rollback_authorized,total_steps)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![application_id, qa_plan_id, digest, preview, rollback, total],
        ).map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn progress(&self, id: i64, completed: usize, stage: &str) -> Result<(), String> {
        let changed = self
            .0
            .connection()
            .execute(
                "UPDATE repair_sequence_journal SET completed_steps=?2,current_stage=?3
             WHERE id=?1 AND status='running'",
                params![id, completed, stage],
            )
            .map_err(|e| e.to_string())?;
        if changed != 1 {
            return Err("Sequence is no longer running.".into());
        }
        Ok(())
    }

    pub fn finish(&self, id: i64, status: &str, stage: &str, detail: &str) -> Result<(), String> {
        if !matches!(
            status,
            "passed" | "failed" | "inconclusive" | "cancelled" | "blocked"
        ) {
            return Err("Invalid sequence verdict.".into());
        }
        let mut end = detail.len().min(4096);
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        let changed = self.0.connection().execute(
            "UPDATE repair_sequence_journal SET status=?2,current_stage=?3,detail=?4,finished_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND status='running'",
            params![id, status, stage, &detail[..end]],
        ).map_err(|e| e.to_string())?;
        if changed != 1 {
            return Err("Sequence terminal receipt could not be written.".into());
        }
        Ok(())
    }

    pub fn list(&self, application_id: &str) -> Result<Vec<RepairSequenceJournalRecord>, String> {
        let mut stmt = self.0.connection().prepare(
            "SELECT id,application_id,qa_plan_id,reviewed_digest,preview_json,rollback_authorized,status,total_steps,
             completed_steps,current_stage,detail,created_at,finished_at FROM repair_sequence_journal
             WHERE application_id=?1 ORDER BY id DESC LIMIT 50",
        ).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([application_id], |r| {
                Ok(RepairSequenceJournalRecord {
                    id: r.get(0)?,
                    application_id: r.get(1)?,
                    qa_plan_id: r.get(2)?,
                    reviewed_digest: r.get(3)?,
                    preview_json: r.get(4)?,
                    rollback_authorized: r.get(5)?,
                    status: r.get(6)?,
                    total_steps: r.get(7)?,
                    completed_steps: r.get(8)?,
                    current_stage: r.get(9)?,
                    detail: r.get(10)?,
                    created_at: r.get(11)?,
                    finished_at: r.get(12)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }
}
