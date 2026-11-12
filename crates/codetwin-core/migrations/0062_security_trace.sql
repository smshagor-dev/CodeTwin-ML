-- P2.4: per-file call-site facts cached by content hash, persisted trace-run status and
-- the remediation audit trail (one row per event and per written file).
CREATE TABLE security_source_facts (
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  content_hash TEXT NOT NULL,
  analyzer_version TEXT NOT NULL,
  facts_json TEXT NOT NULL CHECK(json_valid(facts_json)),
  updated_ms INTEGER NOT NULL,
  PRIMARY KEY (project_id, file_id)
);
CREATE TABLE security_trace_runs (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK(status IN ('running','completed','failed','cancelled','interrupted')),
  started_ms INTEGER NOT NULL,
  finished_ms INTEGER,
  stats_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(stats_json)),
  diagnostics_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(diagnostics_json))
);
CREATE INDEX security_trace_runs_recent ON security_trace_runs(project_id, started_ms DESC);
CREATE TABLE security_remediation_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL,
  patch_id TEXT NOT NULL,
  preview_sha256 TEXT NOT NULL,
  event TEXT NOT NULL CHECK(event IN ('approved','file_written','rolled_back','tests','verdict','failed')),
  actor TEXT,
  file_path TEXT,
  before_sha256 TEXT,
  after_sha256 TEXT,
  detail TEXT,
  created_ms INTEGER NOT NULL
);
CREATE INDEX security_remediation_audit_patch ON security_remediation_audit(session_id, patch_id, id);
