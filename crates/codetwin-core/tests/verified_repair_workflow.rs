use codetwin_core::{deterministic_id, Database, VerifiedRepairService};
use sha2::{Digest, Sha256};

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn seed_project(db: &Database) -> (String, String) {
    let project_id = "project-repair".to_owned();
    let file_id = deterministic_id("file", &[&project_id, "src/main.rs"]);
    db.connection()
        .execute(
            "INSERT INTO projects(id, root_path, display_name, path_identity) \
             VALUES (?1, '/tmp/codetwin-repair', 'repair', '/tmp/codetwin-repair')",
            [&project_id],
        )
        .expect("project");
    db.connection()
        .execute(
            "INSERT INTO files( \
               id, project_id, relative_path, relative_path_identity, content_hash, byte_size, is_active \
             ) VALUES (?1, ?2, 'src/main.rs', 'src/main.rs', ?3, 3, 1)",
            rusqlite::params![file_id, project_id, hash(b"old")],
        )
        .expect("file");
    (project_id, file_id)
}

fn seed_open_finding(db: &Database, project_id: &str, file_id: &str) -> String {
    let run_id = "repair-finding-run";
    let finding_id = "repair-finding";
    db.connection()
        .execute(
            "INSERT INTO analysis_runs(id, project_id, status, analyzer_version, run_kind) \
             VALUES (?1, ?2, 'completed', 'repair-test', 'code_quality')",
            rusqlite::params![run_id, project_id],
        )
        .expect("run");
    db.connection()
        .execute(
            "INSERT INTO findings( \
               id, project_id, run_id, category, severity, title, description, file_id, status, fingerprint, analyzer_key \
             ) VALUES (?1, ?2, ?3, 'quality', 'medium', 'Finding', 'Finding under repair', ?4, 'open', 'repair-test-fingerprint', 'code_quality')",
            rusqlite::params![finding_id, project_id, run_id, file_id],
        )
        .expect("finding");
    finding_id.to_owned()
}

#[test]
fn approval_rejects_a_stale_indexed_base() {
    let db = Database::open_in_memory().expect("db");
    let (project_id, file_id) = seed_project(&db);
    let service = VerifiedRepairService::new(&db);
    let plan = service
        .create_plan(
            &project_id,
            None,
            "Replace file",
            "Repair proposal uses the current indexed file as its precondition.",
        )
        .expect("plan");
    service
        .add_file_replacement(&plan.id, &file_id, "new")
        .expect("change");

    db.connection()
        .execute(
            "UPDATE files SET content_hash=?2 WHERE id=?1",
            rusqlite::params![file_id, hash(b"drift")],
        )
        .expect("drift");

    let error = service.approve_plan(&plan.id).expect_err("stale base");
    assert!(error.to_string().contains("stale"));
    assert_eq!(
        service
            .get_plan(&plan.id)
            .expect("query")
            .expect("plan")
            .status,
        "draft"
    );
}

#[test]
fn verification_observes_reindexed_hashes_without_applying_files() {
    let db = Database::open_in_memory().expect("db");
    let (project_id, file_id) = seed_project(&db);
    let service = VerifiedRepairService::new(&db);
    let plan = service
        .create_plan(
            &project_id,
            None,
            "Replace file",
            "Application is external; CodeTwin only verifies indexed post-state.",
        )
        .expect("plan");
    let change = service
        .add_file_replacement(&plan.id, &file_id, "new")
        .expect("change");
    service.approve_plan(&plan.id).expect("approve");

    let first = service.verify_plan(&plan.id).expect("mismatch run");
    assert_eq!(first.status, "mismatch");
    assert_eq!(first.mismatched_changes, 1);

    db.connection()
        .execute(
            "UPDATE files SET content_hash=?2, byte_size=3 WHERE id=?1",
            rusqlite::params![file_id, change.proposed_content_hash],
        )
        .expect("simulate external application followed by reindex");

    let second = service.verify_plan(&plan.id).expect("verified run");
    assert_eq!(second.status, "verified");
    assert_eq!(second.matched_changes, 1);
    assert_eq!(
        service
            .get_plan(&plan.id)
            .expect("query")
            .expect("plan")
            .status,
        "verified"
    );
}

#[test]
fn linked_finding_must_be_resolved_before_plan_is_verified() {
    let db = Database::open_in_memory().expect("db");
    let (project_id, file_id) = seed_project(&db);
    let finding_id = seed_open_finding(&db, &project_id, &file_id);
    let service = VerifiedRepairService::new(&db);
    let plan = service
        .create_plan(
            &project_id,
            Some(&finding_id),
            "Repair finding",
            "The target finding must be resolved by a later analyzer refresh.",
        )
        .expect("plan");
    let change = service
        .add_file_replacement(&plan.id, &file_id, "new")
        .expect("change");
    service.approve_plan(&plan.id).expect("approve");
    db.connection()
        .execute(
            "UPDATE files SET content_hash=?2 WHERE id=?1",
            rusqlite::params![file_id, change.proposed_content_hash],
        )
        .expect("simulate reindex");

    let first = service.verify_plan(&plan.id).expect("applied run");
    assert_eq!(first.status, "applied_finding_open");
    assert_eq!(
        service
            .get_plan(&plan.id)
            .expect("query")
            .expect("plan")
            .status,
        "applied"
    );

    db.connection()
        .execute(
            "UPDATE findings SET status='resolved', resolved_at=CURRENT_TIMESTAMP WHERE id=?1",
            [&finding_id],
        )
        .expect("resolve finding");
    let second = service.verify_plan(&plan.id).expect("verified run");
    assert_eq!(second.status, "verified");
}

#[test]
fn ai_attempt_is_sealed_and_cannot_be_reapplied_after_rollback() {
    let db = Database::open_in_memory().expect("db");
    let (project_id, file_id) = seed_project(&db);
    let service = VerifiedRepairService::new(&db);
    let plan = service
        .create_plan(&project_id, None, "AI repair", "Unverified hypothesis")
        .expect("plan");
    service
        .add_file_replacement(&plan.id, &file_id, "new")
        .expect("change");
    db.connection().execute(
        "INSERT INTO ai_repair_lineage(repair_id,root_repair_id,attempt,objective,file_ids_json)
         VALUES(?1,?1,1,'repair','[]')",
        [&plan.id],
    ).unwrap();
    assert!(service
        .add_file_replacement(&plan.id, &file_id, "bad")
        .is_err());
    service.approve_plan(&plan.id).expect("first approval");
    db.connection()
        .execute(
            "INSERT INTO repair_application_runs(id,repair_id,project_id,status,backup_dir_name)
         VALUES('first',?1,?2,'rolled_back','first')",
            rusqlite::params![plan.id, project_id],
        )
        .unwrap();
    db.connection()
        .execute(
            "UPDATE repair_plans SET status='draft' WHERE id=?1",
            [&plan.id],
        )
        .unwrap();
    assert!(service.approve_plan(&plan.id).is_err());
    assert!(db
        .connection()
        .execute(
            "INSERT INTO repair_application_runs(id,repair_id,project_id,status,backup_dir_name)
         VALUES('second',?1,?2,'running','second')",
            rusqlite::params![plan.id, project_id],
        )
        .is_err());
}

#[test]
fn interrupted_ai_validation_is_inconclusive_and_recovery_is_idempotent() {
    let db = Database::open_in_memory().expect("db");
    let (project_id, _) = seed_project(&db);
    let plan = VerifiedRepairService::new(&db)
        .create_plan(&project_id, None, "Repair", "Interrupted QA")
        .expect("plan");
    db.connection()
        .execute(
            "INSERT INTO repair_application_runs(id,repair_id,project_id,status,backup_dir_name)
         VALUES('application',?1,?2,'applied','backup')",
            rusqlite::params![plan.id, project_id],
        )
        .unwrap();
    db.connection().execute(
        "INSERT INTO qa_execution_plans(id,project_id,runner_kind,status,request_json,toolchain_json,
         policy_json,capabilities_json,command_json,provenance_json)
         VALUES('qa',?1,'pytest','planned','{}','{}','{}','{}','{}','{}')",
        [&project_id],
    ).unwrap();
    db.connection().execute(
        "INSERT INTO repair_qa_validations(application_id,qa_plan_id,manifest_sha256,outcome,rollback_authorized,rollback_status)
         VALUES('application','qa',printf('%064d',0),'running',1,'pending')",
        [],
    ).unwrap();
    let report = codetwin_core::startup_recovery::recover_all(&db, 1).unwrap();
    assert_eq!(report.repair_qa_validations, 1);
    let result: (String, String) = db.connection().query_row(
        "SELECT outcome,rollback_status FROM repair_qa_validations WHERE application_id='application'",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).unwrap();
    assert_eq!(result, ("inconclusive".into(), "pending".into()));
    assert_eq!(
        codetwin_core::startup_recovery::recover_all(&db, 2)
            .unwrap()
            .repair_qa_validations,
        0
    );
    db.connection()
        .execute(
            "UPDATE repair_application_runs SET status='rolled_back' WHERE id='application'",
            [],
        )
        .unwrap();
    assert_eq!(
        codetwin_core::startup_recovery::recover_all(&db, 3)
            .unwrap()
            .repair_qa_validations,
        1
    );
    let rollback: String = db
        .connection()
        .query_row(
            "SELECT rollback_status FROM repair_qa_validations WHERE application_id='application'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rollback, "rolled_back");
}

#[test]
fn cargo_validation_receipts_are_single_use_and_manifest_bound() {
    let db = Database::open_in_memory().expect("db");
    let (project_id, _) = seed_project(&db);
    let plan = VerifiedRepairService::new(&db)
        .create_plan(&project_id, None, "Cargo repair", "Validation fixture")
        .expect("plan");
    let conn = db.connection();
    conn.execute(
        "INSERT INTO repair_application_runs(id,repair_id,project_id,status,backup_dir_name)
         VALUES('cargo-app',?1,?2,'applied','backup')",
        rusqlite::params![plan.id, project_id],
    )
    .unwrap();
    let manifest = "a".repeat(64);
    for action in ["build", "lint"] {
        conn.execute(
            "INSERT INTO repair_cargo_validations(application_id,action,plan_json,manifest_sha256,status)
             VALUES('cargo-app',?1,'{}',?2,'planned')",
            rusqlite::params![action, manifest],
        )
        .unwrap();
    }
    assert!(conn
        .execute(
            "UPDATE repair_cargo_validations SET status='passed' WHERE application_id='cargo-app'",
            [],
        )
        .is_err());
    assert!(conn.execute(
        "UPDATE repair_cargo_validations SET plan_json='changed' WHERE application_id='cargo-app'",
        [],
    ).is_err());
    assert!(conn
        .execute(
            "INSERT INTO repair_cargo_rollbacks(application_id,action,authorized,status)
         VALUES('cargo-app','build',0,'pending')",
            [],
        )
        .is_err());
    conn.execute(
        "UPDATE repair_cargo_validations SET status='running' WHERE application_id='cargo-app'",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO repair_cargo_rollbacks(application_id,action,authorized,status)
         VALUES('cargo-app','build',1,'pending')",
        [],
    )
    .unwrap();
    assert!(conn
        .execute(
            "UPDATE repair_cargo_rollbacks SET authorized=0 WHERE application_id='cargo-app'",
            [],
        )
        .is_err());
    conn.execute(
        "UPDATE repair_cargo_validations SET status='passed' WHERE application_id='cargo-app'",
        [],
    )
    .unwrap();
    assert!(conn
        .execute(
            "UPDATE repair_cargo_validations SET status='running' WHERE application_id='cargo-app'",
            [],
        )
        .is_err());
    assert!(conn.execute(
        "UPDATE repair_cargo_validations SET result_json='changed' WHERE application_id='cargo-app'",
        [],
    ).is_err());
    let count = |digest: &str| -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM repair_cargo_validations
             WHERE application_id='cargo-app' AND manifest_sha256=?1 AND status='passed'",
            [digest],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(count(&manifest), 2);
    assert_eq!(count(&"b".repeat(64)), 0);
    conn.execute(
        "UPDATE repair_cargo_rollbacks SET status='not_needed' WHERE application_id='cargo-app'",
        [],
    )
    .unwrap();
    assert!(conn
        .execute(
            "UPDATE repair_cargo_rollbacks SET status='pending' WHERE application_id='cargo-app'",
            [],
        )
        .is_err());
}

#[test]
fn interrupted_cargo_validation_is_never_certified_or_replayed() {
    let db = Database::open_in_memory().expect("db");
    let (project_id, _) = seed_project(&db);
    let plan = VerifiedRepairService::new(&db)
        .create_plan(
            &project_id,
            None,
            "Cargo repair",
            "Interrupted build fixture",
        )
        .expect("plan");
    let conn = db.connection();
    conn.execute(
        "INSERT INTO repair_application_runs(id,repair_id,project_id,status,backup_dir_name)
         VALUES('cargo-crash',?1,?2,'applied','backup')",
        rusqlite::params![plan.id, project_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO repair_cargo_validations(application_id,action,plan_json,manifest_sha256,status)
         VALUES('cargo-crash','build','{}',?1,'running')",
        ["a".repeat(64)],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO repair_cargo_rollbacks(application_id,action,authorized,status)
         VALUES('cargo-crash','build',1,'pending')",
        [],
    )
    .unwrap();
    assert_eq!(
        codetwin_core::startup_recovery::recover_all(&db, 1)
            .unwrap()
            .repair_qa_validations,
        1
    );
    let (stage, rollback): (String, String) = conn
        .query_row(
            "SELECT c.status,r.status FROM repair_cargo_validations c
         JOIN repair_cargo_rollbacks r ON r.application_id=c.application_id AND r.action=c.action
         WHERE c.application_id='cargo-crash'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(stage, "inconclusive");
    assert_eq!(rollback, "pending");
    conn.execute(
        "UPDATE repair_application_runs SET status='rolled_back' WHERE id='cargo-crash'",
        [],
    )
    .unwrap();
    assert_eq!(
        codetwin_core::startup_recovery::recover_all(&db, 2)
            .unwrap()
            .repair_qa_validations,
        1
    );
    assert_eq!(
        codetwin_core::startup_recovery::recover_all(&db, 3)
            .unwrap()
            .repair_qa_validations,
        0
    );
}

#[test]
fn repository_context_ranks_active_project_symbols_and_hash_bound_edges() {
    use codetwin_core::repair_context::discover_repair_context;
    let db = Database::open_in_memory().expect("db");
    let (project_id, file_id) = seed_project(&db);
    let conn = db.connection();
    conn.execute(
        "INSERT INTO projects(id,root_path,display_name,path_identity)
         VALUES('outside','/tmp/outside-context','outside','/tmp/outside-context')",
        [],
    )
    .unwrap();
    for (id, project, path, active) in [
        ("helper", project_id.as_str(), "src/helper.py", 1),
        ("stale", project_id.as_str(), "src/stale.py", 1),
        ("inactive", project_id.as_str(), "src/repair_target.rs", 0),
        ("outside-file", "outside", "src/repair_target.rs", 1),
    ] {
        conn.execute(
            "INSERT INTO files(id,project_id,relative_path,relative_path_identity,content_hash,byte_size,is_active)
             VALUES(?1,?2,?3,?3,?4,3,?5)",
            rusqlite::params![id, project, path, hash(b"old"), active],
        ).unwrap();
    }
    conn.execute(
        "INSERT INTO symbols(id,file_id,project_id,kind,name,start_line,start_column,end_line,end_column,is_active)
         VALUES('symbol',?1,?2,'function','repair_target',1,1,1,4,1)",
        rusqlite::params![file_id, project_id],
    ).unwrap();
    conn.execute(
        "INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind)
         VALUES('context-run',?1,'completed','test','index')",
        [&project_id],
    )
    .unwrap();
    for (id, target, target_hash) in [
        ("fresh-edge", "helper", hash(b"old")),
        ("stale-edge", "stale", hash(b"new")),
    ] {
        conn.execute(
            "INSERT INTO semantic_relations(id,project_id,run_id,subject_symbol_id,occurrence_file_id,target_file_id,
             relationship,occurrence_start_line,occurrence_start_column,occurrence_end_line,occurrence_end_column,
             target_start_line,target_start_column,target_end_line,target_end_column,provider_kind,
             occurrence_content_hash,target_content_hash)
             VALUES(?1,?2,'context-run','symbol',?3,?4,'reference_definition',1,1,1,4,1,1,1,4,'rust_analyzer',?5,?6)",
            rusqlite::params![id, project_id, file_id, target, hash(b"old"), target_hash],
        ).unwrap();
    }
    let candidates = discover_repair_context(
        &db,
        &project_id,
        "repair_target",
        None,
        std::slice::from_ref(&file_id),
    )
    .unwrap();
    assert!(candidates.iter().any(|c| c.file_id == file_id));
    assert!(
        candidates
            .iter()
            .any(|c| c.file_id == "helper"
                && c.reasons.iter().any(|r| r.contains("symbol reference")))
    );
    assert!(!candidates
        .iter()
        .any(|c| ["stale", "inactive", "outside-file"].contains(&c.file_id.as_str())));
    assert!(discover_repair_context(
        &db,
        &project_id,
        "repair_target",
        None,
        &["outside-file".into()]
    )
    .is_err());
}

#[test]
fn sequence_journal_never_certifies_partial_or_interrupted_execution() {
    use codetwin_core::repair_sequence_journal::RepairSequenceJournal;
    let db = Database::open_in_memory().expect("db");
    let (project_id, _) = seed_project(&db);
    let plan = VerifiedRepairService::new(&db)
        .create_plan(&project_id, None, "Repair", "Sequence fixture")
        .unwrap();
    let conn = db.connection();
    conn.execute(
        "INSERT INTO repair_application_runs(id,repair_id,project_id,status,backup_dir_name)
         VALUES('seq-app',?1,?2,'applied','backup')",
        rusqlite::params![plan.id, project_id],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO qa_execution_plans(id,project_id,runner_kind,status,request_json,toolchain_json,
         policy_json,capabilities_json,command_json,provenance_json)
         VALUES('seq-qa',?1,'pytest','planned','{}','{}','{}','{}','{}','{}')", [&project_id],
    ).unwrap();
    let journal = RepairSequenceJournal(&db);
    let digest = "a".repeat(64);
    let id = journal
        .start("seq-app", "seq-qa", &digest, "{}", true, 3)
        .unwrap();
    assert!(journal
        .start("seq-app", "seq-qa", &digest, "{}", false, 1)
        .is_err());
    assert!(journal.finish(id, "passed", "test", "premature").is_err());
    assert!(journal.progress(id, 2, "lint").is_err());
    journal.progress(id, 1, "build").unwrap();
    assert!(conn
        .execute(
            "UPDATE repair_sequence_journal SET rollback_authorized=0 WHERE id=?1",
            [id]
        )
        .is_err());
    codetwin_core::startup_recovery::recover_all(&db, 1).unwrap();
    let rows = journal.list("seq-app").unwrap();
    assert_eq!(rows[0].status, "interrupted");
    assert_eq!(rows[0].completed_steps, 1);
    assert!(journal.progress(id, 2, "lint").is_err());
    assert!(journal.finish(id, "passed", "test", "replay").is_err());
    let next = journal
        .start("seq-app", "seq-qa", &digest, "{}", false, 1)
        .unwrap();
    journal.progress(next, 1, "test").unwrap();
    journal.finish(next, "passed", "test", "fixture").unwrap();
    assert_eq!(journal.list("seq-app").unwrap()[0].status, "passed");
}
