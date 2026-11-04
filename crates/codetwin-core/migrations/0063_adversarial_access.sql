CREATE TABLE adversarial_access_runs (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES adversarial_sessions(id) ON DELETE CASCADE,
  created_ms INTEGER NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('completed','partial','cancelled','failed')),
  findings INTEGER NOT NULL CHECK(findings >= 0),
  plan_json TEXT NOT NULL CHECK(json_valid(plan_json)),
  report_json TEXT CHECK(report_json IS NULL OR json_valid(report_json)),
  error TEXT CHECK(error IS NULL OR length(error) <= 2048)
);
CREATE INDEX adversarial_access_session ON adversarial_access_runs(session_id, created_ms DESC);
