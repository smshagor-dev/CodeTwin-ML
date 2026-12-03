DROP VIEW repair_all_validation_receipts;
CREATE TABLE repair_web_validations (
  application_id TEXT NOT NULL REFERENCES repair_application_runs(id) ON DELETE CASCADE,
  action TEXT NOT NULL CHECK(action IN ('javascript_syntax','javascript_lint','typescript_syntax','typescript_typecheck','php_lint')),
  plan_json TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64),
  status TEXT NOT NULL CHECK(status IN ('planned','running','passed','failed','inconclusive')),
  result_json TEXT,
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  approved_at TEXT,
  finished_at TEXT,
  PRIMARY KEY(application_id,action)
);
CREATE TRIGGER repair_web_plan_immutable
BEFORE UPDATE OF plan_json,manifest_sha256,action,application_id ON repair_web_validations
BEGIN
  SELECT RAISE(ABORT,'Language validation plan is immutable');
END;
CREATE TRIGGER repair_web_status_transition
BEFORE UPDATE OF status ON repair_web_validations
WHEN NOT ((OLD.status='planned' AND NEW.status='running') OR
          (OLD.status='running' AND NEW.status IN ('passed','failed','inconclusive')))
BEGIN
  SELECT RAISE(ABORT,'Language validation cannot be replayed');
END;
CREATE TRIGGER repair_web_terminal_immutable
BEFORE UPDATE ON repair_web_validations
WHEN OLD.status IN ('passed','failed','inconclusive')
BEGIN
  SELECT RAISE(ABORT,'Language validation receipt is immutable');
END;

CREATE TABLE repair_web_rollbacks (
    application_id TEXT NOT NULL,
    action TEXT NOT NULL,
    authorized INTEGER NOT NULL CHECK(authorized IN (0,1)),
    status TEXT NOT NULL CHECK(status IN ('not_requested','pending','not_needed','rolled_back','rollback_failed')),
    detail TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(application_id,action),
    FOREIGN KEY(application_id,action) REFERENCES repair_web_validations(application_id,action) ON DELETE CASCADE
);
CREATE TRIGGER repair_web_rollback_authority_immutable
BEFORE UPDATE OF authorized,application_id,action ON repair_web_rollbacks
BEGIN
    SELECT RAISE(ABORT,'Language rollback authorization is immutable');
END;
CREATE TRIGGER repair_web_rollback_no_unauthorized_pending
BEFORE INSERT ON repair_web_rollbacks
WHEN NEW.status='pending' AND NEW.authorized!=1
BEGIN
    SELECT RAISE(ABORT,'Language rollback requires explicit authorization');
END;
CREATE TRIGGER repair_web_rollback_no_replay
BEFORE UPDATE OF status ON repair_web_rollbacks
WHEN NOT (
    (OLD.status='pending' AND NEW.status IN ('not_needed','rolled_back','rollback_failed'))
    OR (OLD.status IN ('not_requested','rollback_failed') AND NEW.status='rolled_back')
)
BEGIN
    SELECT RAISE(ABORT,'Language rollback cannot be replayed');
END;

CREATE VIEW repair_all_validation_receipts AS
SELECT c.*,r.status AS rollback_status,r.detail AS rollback_detail FROM repair_cargo_validations c LEFT JOIN repair_cargo_rollbacks r ON r.application_id=c.application_id AND r.action=c.action
UNION ALL
SELECT c.*,r.status AS rollback_status,r.detail AS rollback_detail FROM repair_language_validations c LEFT JOIN repair_language_rollbacks r ON r.application_id=c.application_id AND r.action=c.action
UNION ALL
SELECT c.*,r.status AS rollback_status,r.detail AS rollback_detail FROM repair_web_validations c LEFT JOIN repair_web_rollbacks r ON r.application_id=c.application_id AND r.action=c.action;
