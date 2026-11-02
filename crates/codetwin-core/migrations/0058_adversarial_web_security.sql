CREATE TABLE adversarial_sessions (
  id TEXT PRIMARY KEY,
  project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
  target_origin TEXT NOT NULL,
  plan_digest TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('prepared','running','completed','partial','cancelled','failed','interrupted')),
  created_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL,
  plan_json TEXT NOT NULL CHECK(json_valid(plan_json)),
  report_json TEXT CHECK(report_json IS NULL OR json_valid(report_json)),
  error TEXT
);
CREATE INDEX adversarial_sessions_recent ON adversarial_sessions(created_ms DESC, id DESC);
