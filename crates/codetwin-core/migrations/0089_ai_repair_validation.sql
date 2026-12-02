CREATE TABLE ai_repair_lineage (
  repair_id TEXT PRIMARY KEY REFERENCES repair_plans(id) ON DELETE CASCADE,
  root_repair_id TEXT NOT NULL REFERENCES repair_plans(id) ON DELETE CASCADE,
  parent_application_id TEXT UNIQUE REFERENCES repair_application_runs(id) ON DELETE SET NULL,
  attempt INTEGER NOT NULL CHECK(attempt BETWEEN 1 AND 3),
  objective TEXT NOT NULL,
  file_ids_json TEXT NOT NULL,
  UNIQUE(root_repair_id, attempt)
);

CREATE TABLE repair_qa_validations (
  application_id TEXT PRIMARY KEY REFERENCES repair_application_runs(id) ON DELETE CASCADE,
  qa_plan_id TEXT NOT NULL UNIQUE REFERENCES qa_execution_plans(id) ON DELETE CASCADE,
  qa_run_id TEXT UNIQUE REFERENCES qa_execution_runs(id) ON DELETE SET NULL,
  manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256) = 64),
  outcome TEXT NOT NULL CHECK(outcome IN ('running','passed','failed','inconclusive')),
  rollback_authorized INTEGER NOT NULL CHECK(rollback_authorized IN (0,1)),
  rollback_status TEXT NOT NULL CHECK(rollback_status IN ('not_requested','not_needed','pending','rolled_back','rollback_failed')),
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  finished_at TEXT
);
