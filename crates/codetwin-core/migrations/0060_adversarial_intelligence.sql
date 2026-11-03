CREATE TABLE adversarial_intelligence (
  session_id TEXT PRIMARY KEY REFERENCES adversarial_sessions(id) ON DELETE CASCADE,
  updated_ms INTEGER NOT NULL,
  intelligence_json TEXT NOT NULL CHECK(json_valid(intelligence_json)),
  verification_json TEXT CHECK(verification_json IS NULL OR json_valid(verification_json))
);
CREATE TABLE adversarial_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL REFERENCES adversarial_sessions(id) ON DELETE CASCADE,
  created_ms INTEGER NOT NULL,
  stage TEXT NOT NULL CHECK(length(stage) <= 32),
  message TEXT NOT NULL CHECK(length(message) <= 2048)
);
CREATE INDEX adversarial_events_session ON adversarial_events(session_id, id);
CREATE TABLE adversarial_concurrency_runs (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES adversarial_sessions(id) ON DELETE CASCADE,
  created_ms INTEGER NOT NULL,
  verdict TEXT NOT NULL CHECK(verdict IN ('confirmed','potential','passed','skipped','inconclusive')),
  result_json TEXT NOT NULL CHECK(json_valid(result_json))
);
CREATE INDEX adversarial_concurrency_session ON adversarial_concurrency_runs(session_id, created_ms DESC);
