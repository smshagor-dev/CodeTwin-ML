CREATE TABLE repair_sequence_journal (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    application_id TEXT NOT NULL REFERENCES repair_application_runs(id) ON DELETE CASCADE,
    qa_plan_id TEXT NOT NULL REFERENCES qa_execution_plans(id),
    reviewed_digest TEXT NOT NULL CHECK(length(reviewed_digest)=64),
    preview_json TEXT NOT NULL,
    rollback_authorized INTEGER NOT NULL CHECK(rollback_authorized IN (0,1)),
    status TEXT NOT NULL DEFAULT 'running' CHECK(status IN ('running','passed','failed','inconclusive','cancelled','blocked','interrupted')),
    total_steps INTEGER NOT NULL CHECK(total_steps BETWEEN 1 AND 12),
    completed_steps INTEGER NOT NULL DEFAULT 0 CHECK(completed_steps BETWEEN 0 AND total_steps),
    current_stage TEXT NOT NULL DEFAULT 'approved',
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    CHECK(status!='passed' OR completed_steps=total_steps)
);
CREATE UNIQUE INDEX repair_sequence_one_running ON repair_sequence_journal(status) WHERE status='running';
CREATE INDEX repair_sequence_application ON repair_sequence_journal(application_id,id);
CREATE TRIGGER repair_sequence_immutable_scope
BEFORE UPDATE OF application_id,qa_plan_id,reviewed_digest,preview_json,rollback_authorized,total_steps,created_at ON repair_sequence_journal
BEGIN
    SELECT RAISE(ABORT,'Reviewed sequence scope is immutable');
END;
CREATE TRIGGER repair_sequence_no_replay
BEFORE UPDATE ON repair_sequence_journal
WHEN OLD.status!='running' OR NEW.completed_steps<OLD.completed_steps OR NEW.completed_steps>OLD.completed_steps+1
BEGIN
    SELECT RAISE(ABORT,'Terminal sequence or invalid progress');
END;
