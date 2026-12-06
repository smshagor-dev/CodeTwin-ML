-- Durable intent records authorization before a rollback changes any bytes.
CREATE TABLE repair_rollback_intents (
    application_id TEXT PRIMARY KEY REFERENCES repair_application_runs(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('pending','completed','cancelled','conflict')),
    authorized_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER repair_rollback_intent_transition
BEFORE UPDATE OF status ON repair_rollback_intents
WHEN NOT (
    (OLD.status='pending' AND NEW.status IN ('completed','cancelled','conflict'))
    OR (OLD.status='cancelled' AND NEW.status='pending')
)
BEGIN
    SELECT RAISE(ABORT,'Invalid rollback intent transition');
END;
CREATE TRIGGER repair_rollback_intent_terminal
BEFORE UPDATE ON repair_rollback_intents
WHEN OLD.status IN ('completed','conflict')
BEGIN
    SELECT RAISE(ABORT,'Terminal rollback intent is immutable');
END;
