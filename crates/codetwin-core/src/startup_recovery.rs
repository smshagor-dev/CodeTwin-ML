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
    })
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
}
