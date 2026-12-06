CREATE TABLE repair_cargo_validations (
  application_id TEXT NOT NULL REFERENCES repair_application_runs(id) ON DELETE CASCADE,
  action TEXT NOT NULL CHECK(action IN ('build','lint')),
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
CREATE TRIGGER repair_cargo_plan_immutable
BEFORE UPDATE OF plan_json,manifest_sha256,action,application_id ON repair_cargo_validations
BEGIN
  SELECT RAISE(ABORT,'Cargo validation plan is immutable');
END;
CREATE TRIGGER repair_cargo_status_transition
BEFORE UPDATE OF status ON repair_cargo_validations
WHEN NOT ((OLD.status='planned' AND NEW.status='running') OR
          (OLD.status='running' AND NEW.status IN ('passed','failed','inconclusive')))
BEGIN
  SELECT RAISE(ABORT,'Cargo validation cannot be replayed');
END;
CREATE TRIGGER repair_cargo_terminal_immutable
BEFORE UPDATE ON repair_cargo_validations
WHEN OLD.status IN ('passed','failed','inconclusive')
BEGIN
  SELECT RAISE(ABORT,'Cargo validation receipt is immutable');
END;
