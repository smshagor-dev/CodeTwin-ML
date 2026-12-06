//! Single authority for reconciling durable `&Database`-backed stores after a
//! restart.
//!
//! Each security subsystem persists its own job/run lifecycle and owns a
//! `recover_interrupted*` routine that flips rows left `running` by a previous
//! process into a terminal/`interrupted` state. Historically those routines
//! were invoked one-by-one at desktop startup, which let a newly added store
//! silently miss recovery — exactly how `network_inspection_runs` was left
//! unreconciled (interrupted TCP inspections stayed `running` forever and could
//! be mistaken for live work).
//!
//! `recover_all` is the one place that enumerates the database-backed stores, so
//! the "every durable store is recovered at startup" invariant can be asserted
//! by a test. Recoveries that need non-database inputs (repair backup roots, the
//! orchestrator's own connection by path, the endpoint bootstrap) stay with the
//! caller; this module deliberately only owns the `&Database`-only ones.
use crate::{
    adversarial_store::AdversarialStore, assessment_jobs::AssessmentJobs,
    autonomous_store::AutonomousStore, guided_security::GuidedSecurityStore,
    knowledge_memory::KnowledgeMemory, native_agents::NativeAgents,
    native_flow_queue::NativeFlowQueue, native_worker_audit::WorkerAudit,
    network_assessment::NetworkAssessment, network_inspection_store::NetworkInspectionStore,
    web_security::AuthorizedWebSecurityStore, Database,
};

/// Count of rows reconciled per store that reports one. Stores whose recovery
/// returns no count (native agents, the native flow queue, and the autonomous
/// and adversarial engines) are still reconciled by `recover_all`; they simply
/// do not expose a reconciled-row tally, so they are absent here rather than
/// reported as a possibly-wrong zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartupRecovery {
    pub assessment_jobs: usize,
    pub network_assessments: usize,
    pub worker_audit: usize,
    pub web_security_scans: usize,
    pub guided_sessions: usize,
    pub knowledge_jobs: usize,
    pub network_inspections: usize,
    pub repair_qa_validations: usize,
}

impl StartupRecovery {
    /// Total rows reconciled across the counting stores.
    pub const fn total(&self) -> usize {
        self.assessment_jobs
            + self.network_assessments
            + self.worker_audit
            + self.web_security_scans
            + self.guided_sessions
            + self.knowledge_jobs
            + self.network_inspections
            + self.repair_qa_validations
    }
}

/// Reconcile every durable `&Database`-backed store. `now` is the current epoch
/// time in milliseconds, used by the autonomous and adversarial engines to
/// expire leases; the caller supplies it so this stays independent of the wall
/// clock in tests.
///
/// Stops at the first failing store rather than leaving recovery half-done
/// silently; the caller logs and surfaces the error at startup.
pub fn recover_all(db: &Database, now: u64) -> Result<StartupRecovery, String> {
    // Stores whose recovery returns no reconciled-row count are run first for
    // their side effects; store order is immaterial because each reconciles its
    // own table independently.
    NativeAgents::new(db).recover_interrupted()?;
    NativeFlowQueue::new(db).recover_interrupted()?;
    AutonomousStore(db).recover(now)?;
    AdversarialStore::new(db).recover(now)?;

    Ok(StartupRecovery {
        assessment_jobs: AssessmentJobs::new(db).recover_interrupted()?,
        network_assessments: NetworkAssessment::new(db).recover_interrupted()?,
        worker_audit: WorkerAudit::new(db).recover_interrupted()?,
        web_security_scans: AuthorizedWebSecurityStore::new(db)
            .recover_interrupted_scans()
            .map_err(|error| error.to_string())?,
        guided_sessions: GuidedSecurityStore::new(db)
            .recover_interrupted_sessions()
            .map_err(|error| error.to_string())?,
        knowledge_jobs: KnowledgeMemory::new(db).recover_interrupted_jobs()?,
        // Previously missing from desktop startup: interrupted private-network
        // inspections stayed `running` across restarts until this was wired in.
        network_inspections: NetworkInspectionStore::new(db).recover_interrupted()?,
        repair_qa_validations: recover_repair_qa(db)?,
    })
}

/// A restarted process cannot certify an interrupted sandbox or replay commands.
pub fn reconcile_repair_qa(db: &Database) -> Result<usize, String> {
    recover_repair_qa(db)
}

fn recover_repair_qa(db: &Database) -> Result<usize, String> {
    let tx = db
        .connection()
        .unchecked_transaction()
        .map_err(|e| e.to_string())?;
    // Only reconcile QA runs belonging to the interrupted repair validation.
    // Keep run rows for audit, but never guess which run was its final verdict.
    tx.execute(
        "UPDATE qa_execution_runs
         SET status='infrastructure_error', parser_completed=0, tests_passed=NULL,
             finished_at=CURRENT_TIMESTAMP
         WHERE status IN ('queued','running')
           AND plan_id IN (SELECT qa_plan_id FROM repair_qa_validations WHERE outcome='running')",
        [],
    )
    .map_err(|e| e.to_string())?;
    let interrupted = tx.execute(
        "UPDATE repair_qa_validations
         SET outcome='inconclusive', finished_at=CURRENT_TIMESTAMP,
             detail=detail || ' Application restarted before a durable verdict. No verification claim. Review the repair and explicitly restore backups if required.'
         WHERE outcome='running'",
        [],
    )
    .map_err(|e| e.to_string())?;
    // A crash between completed rollback and receipt persistence is recoverable
    // from the existing application history. Uncertain filesystem states remain
    // pending for operator review; startup does not perform new file writes.
    let restored = tx
        .execute(
            "UPDATE repair_qa_validations
         SET rollback_status='rolled_back',
             detail=detail || ' Existing application history records completed rollback.'
         WHERE rollback_status='pending'
           AND outcome IN ('failed','inconclusive')
           AND EXISTS (
               SELECT 1 FROM repair_application_runs a
               WHERE a.id=application_id AND a.status='rolled_back'
           )",
            [],
        )
        .map_err(|e| e.to_string())?;
    let unsafe_state = tx
        .execute(
            "UPDATE repair_qa_validations
         SET rollback_status='rollback_failed',
             detail=detail || ' Existing application history requires manual recovery.'
         WHERE rollback_status='pending'
           AND outcome IN ('failed','inconclusive')
           AND EXISTS (
               SELECT 1 FROM repair_application_runs a
               WHERE a.id=application_id AND a.status IN ('failed','rollback_failed')
           )",
            [],
        )
        .map_err(|e| e.to_string())?;
    let cargo_interrupted = tx.execute(
        "UPDATE repair_cargo_validations SET status='inconclusive',finished_at=CURRENT_TIMESTAMP,
         detail='Application restarted before a durable Cargo verdict; no command is replayed.'
         WHERE status='running'",
        [],
    ).map_err(|e| e.to_string())?;
    let cargo_restored = tx.execute(
        "UPDATE repair_cargo_rollbacks SET status='rolled_back',detail='Recovered completed rollback receipt.'
         WHERE status='pending' AND EXISTS (
             SELECT 1 FROM repair_application_runs a WHERE a.id=application_id AND a.status='rolled_back'
         )",
        [],
    ).map_err(|e| e.to_string())?;
    let cargo_not_needed = tx.execute(
        "UPDATE repair_cargo_rollbacks SET status='not_needed',detail='Recovered completed passing command.'
         WHERE status='pending' AND EXISTS (
             SELECT 1 FROM repair_cargo_validations c WHERE c.application_id=repair_cargo_rollbacks.application_id
               AND c.action=repair_cargo_rollbacks.action AND c.status='passed'
         )",
        [],
    ).map_err(|e| e.to_string())?;
    let language_interrupted = tx.execute(
        "UPDATE repair_language_validations SET status='inconclusive',finished_at=CURRENT_TIMESTAMP,
         detail='Application restarted before a durable verdict; no command is replayed.' WHERE status='running'",
        [],
    ).map_err(|e| e.to_string())?;
    let language_restored = tx.execute(
        "UPDATE repair_language_rollbacks SET status='rolled_back',detail='Recovered completed rollback receipt.'
         WHERE status='pending' AND EXISTS (SELECT 1 FROM repair_application_runs a WHERE a.id=application_id AND a.status='rolled_back')",
        [],
    ).map_err(|e| e.to_string())?;
    let language_not_needed = tx.execute(
        "UPDATE repair_language_rollbacks SET status='not_needed',detail='Recovered completed passing command.'
         WHERE status='pending' AND EXISTS (SELECT 1 FROM repair_language_validations c
          WHERE c.application_id=repair_language_rollbacks.application_id AND c.action=repair_language_rollbacks.action AND c.status='passed')",
        [],
    ).map_err(|e| e.to_string())?;
    let web_interrupted = tx.execute(
        "UPDATE repair_web_validations SET status='inconclusive',finished_at=CURRENT_TIMESTAMP,
         detail='Application restarted before a durable verdict; no command is replayed.' WHERE status='running'",
        [],
    ).map_err(|e| e.to_string())?;
    let web_restored = tx.execute(
        "UPDATE repair_web_rollbacks SET status='rolled_back',detail='Recovered completed rollback receipt.'
         WHERE status='pending' AND EXISTS (SELECT 1 FROM repair_application_runs a WHERE a.id=application_id AND a.status='rolled_back')",
        [],
    ).map_err(|e| e.to_string())?;
    let web_not_needed = tx.execute(
        "UPDATE repair_web_rollbacks SET status='not_needed',detail='Recovered completed passing command.'
         WHERE status='pending' AND EXISTS (SELECT 1 FROM repair_web_validations c
          WHERE c.application_id=repair_web_rollbacks.application_id AND c.action=repair_web_rollbacks.action AND c.status='passed')",
        [],
    ).map_err(|e| e.to_string())?;
    let sequence_interrupted = tx.execute(
        "UPDATE repair_sequence_journal SET status='interrupted',finished_at=CURRENT_TIMESTAMP,
         detail='Process interrupted; no sequence replay or final verification claim. Review individual receipts.' WHERE status='running'",
        [],
    ).map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(sequence_interrupted
        + interrupted
        + restored
        + unsafe_state
        + cargo_interrupted
        + cargo_restored
        + cargo_not_needed
        + language_interrupted
        + language_restored
        + language_not_needed
        + web_interrupted
        + web_restored
        + web_not_needed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_inspection::NetworkScope;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn recover_all_is_a_noop_on_a_fresh_database() {
        let db = Database::open_in_memory().unwrap();
        let report = recover_all(&db, 1).unwrap();
        assert_eq!(report, StartupRecovery::default());
        assert_eq!(report.total(), 0);
    }

    #[test]
    fn recover_all_reconciles_a_running_network_inspection() {
        // Guards the regression that motivated this module: a `running`
        // network inspection left by a crash must be reconciled at startup.
        let db = Database::open_in_memory().unwrap();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let scope = NetworkScope {
            authorized: true,
            target: ip,
            allowed_addresses: vec![ip],
            ports: vec![8043],
            timeout_ms: 500,
        };
        // `begin` leaves the row `running`; a crash would strand it there.
        NetworkInspectionStore::new(&db).begin(&scope).unwrap();

        let report = recover_all(&db, 1).unwrap();
        assert_eq!(report.network_inspections, 1);

        let rows = NetworkInspectionStore::new(&db).list(10).unwrap();
        assert_eq!(rows[0].status, "interrupted");
        assert_eq!(
            rows[0].failure_code.as_deref(),
            Some("application_restarted")
        );

        // Idempotent: a second pass finds nothing still running.
        assert_eq!(recover_all(&db, 2).unwrap().network_inspections, 0);
    }

    // Insert a session row in an arbitrary lifecycle state, bypassing the store
    // APIs, so recovery of the autonomous/adversarial engines can be exercised
    // directly. These two stores report no reconciled-row count, so the test
    // asserts the persisted status instead of a tally.
    fn seed_autonomous(db: &Database, id: &str, status: &str) {
        db.connection()
            .execute(
                "INSERT INTO autonomous_sessions(id,target_origin,status,created_ms,updated_ms) \
                 VALUES(?1,'http://localhost',?2,1,1)",
                rusqlite::params![id, status],
            )
            .unwrap();
    }
    fn seed_adversarial(db: &Database, id: &str, status: &str) {
        db.connection()
            .execute(
                "INSERT INTO adversarial_sessions\
                 (id,target_origin,plan_digest,status,created_ms,updated_ms,plan_json) \
                 VALUES(?1,'http://localhost','digest',?2,1,1,'{}')",
                rusqlite::params![id, status],
            )
            .unwrap();
    }
    fn status_of(db: &Database, table: &str, id: &str) -> String {
        db.connection()
            .query_row(
                &format!("SELECT status FROM {table} WHERE id=?1"),
                [id],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[test]
    fn recover_all_reconciles_unit_returning_session_stores() {
        // The autonomous and adversarial engines return no count, so their
        // registration in recover_all is proved by the reconciled status.
        let db = Database::open_in_memory().unwrap();
        seed_autonomous(&db, "auto-run", "running");
        seed_adversarial(&db, "adv-run", "running");

        recover_all(&db, 7).unwrap();

        assert_eq!(
            status_of(&db, "autonomous_sessions", "auto-run"),
            "interrupted"
        );
        assert_eq!(
            status_of(&db, "adversarial_sessions", "adv-run"),
            "interrupted"
        );
    }

    #[test]
    fn recover_all_leaves_completed_work_untouched() {
        // A previously completed job must never be reopened or relabelled by
        // startup recovery.
        let db = Database::open_in_memory().unwrap();
        seed_autonomous(&db, "auto-done", "completed");
        seed_adversarial(&db, "adv-done", "completed");

        let report = recover_all(&db, 9).unwrap();
        assert_eq!(report, StartupRecovery::default());

        assert_eq!(
            status_of(&db, "autonomous_sessions", "auto-done"),
            "completed"
        );
        assert_eq!(
            status_of(&db, "adversarial_sessions", "adv-done"),
            "completed"
        );
    }

    #[test]
    fn recover_all_reports_a_subsystem_failure_instead_of_swallowing_it() {
        // If a store's recovery cannot run, recover_all surfaces the error so
        // startup fails loudly rather than booting with unreconciled state.
        let db = Database::open_in_memory().unwrap();
        db.connection()
            .execute("DROP TABLE network_inspection_runs", [])
            .unwrap();
        assert!(recover_all(&db, 1).is_err());
    }
}
