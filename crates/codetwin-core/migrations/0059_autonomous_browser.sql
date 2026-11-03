CREATE TABLE autonomous_sessions (
 id TEXT PRIMARY KEY, target_origin TEXT NOT NULL, status TEXT NOT NULL,
 created_ms INTEGER NOT NULL, updated_ms INTEGER NOT NULL,
 plan_json TEXT, report_json TEXT, error TEXT
);
CREATE TABLE autonomous_events (
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 session_id TEXT NOT NULL REFERENCES autonomous_sessions(id) ON DELETE CASCADE,
 timestamp_ms INTEGER NOT NULL, kind TEXT NOT NULL, data_json TEXT NOT NULL
);
CREATE INDEX autonomous_events_session ON autonomous_events(session_id,seq);
