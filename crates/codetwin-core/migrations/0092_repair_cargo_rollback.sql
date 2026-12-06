CREATE TABLE repair_cargo_rollbacks (
    application_id TEXT NOT NULL,
    action TEXT NOT NULL,
    authorized INTEGER NOT NULL CHECK(authorized IN (0,1)),
    status TEXT NOT NULL CHECK(status IN ('not_requested','pending','not_needed','rolled_back','rollback_failed')),
    detail TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(application_id,action),
    FOREIGN KEY(application_id,action) REFERENCES repair_cargo_validations(application_id,action) ON DELETE CASCADE
);
CREATE TRIGGER repair_cargo_rollback_authority_immutable
BEFORE UPDATE OF authorized,application_id,action ON repair_cargo_rollbacks
BEGIN
    SELECT RAISE(ABORT,'Cargo rollback authorization is immutable');
END;
CREATE TRIGGER repair_cargo_rollback_no_unauthorized_pending
BEFORE INSERT ON repair_cargo_rollbacks
WHEN NEW.status='pending' AND NEW.authorized!=1
BEGIN
    SELECT RAISE(ABORT,'Cargo rollback requires explicit authorization');
END;
CREATE TRIGGER repair_cargo_rollback_no_replay
BEFORE UPDATE OF status ON repair_cargo_rollbacks
WHEN NOT (
    (OLD.status='pending' AND NEW.status IN ('not_needed','rolled_back','rollback_failed'))
    OR (OLD.status IN ('not_requested','rollback_failed') AND NEW.status='rolled_back')
)
BEGIN
    SELECT RAISE(ABORT,'Cargo rollback cannot be replayed');
END;
