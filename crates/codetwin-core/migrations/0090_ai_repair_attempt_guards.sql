-- An AI attempt is an immutable proposal once it has an application receipt.
-- A correction must use a new lineage row and a new operator approval.
CREATE TRIGGER ai_repair_one_application
BEFORE INSERT ON repair_application_runs
WHEN EXISTS (SELECT 1 FROM ai_repair_lineage WHERE repair_id=NEW.repair_id)
 AND EXISTS (SELECT 1 FROM repair_application_runs WHERE repair_id=NEW.repair_id)
BEGIN
  SELECT RAISE(ABORT, 'AI repair attempt already used; create a separately approved correction');
END;

CREATE TRIGGER ai_repair_no_reapproval
BEFORE UPDATE OF status ON repair_plans
WHEN NEW.status='approved' AND OLD.status!='approved'
 AND EXISTS (SELECT 1 FROM ai_repair_lineage WHERE repair_id=NEW.id)
 AND EXISTS (SELECT 1 FROM repair_application_runs WHERE repair_id=NEW.id)
BEGIN
  SELECT RAISE(ABORT, 'Applied AI repair evidence is immutable; create a new correction draft');
END;

CREATE TRIGGER ai_repair_no_late_change_insert
BEFORE INSERT ON repair_changes
WHEN EXISTS (SELECT 1 FROM ai_repair_lineage WHERE repair_id=NEW.repair_id)
BEGIN
  SELECT RAISE(ABORT, 'AI repair proposal is sealed; generate a new draft');
END;

CREATE TRIGGER ai_repair_no_late_change_update
BEFORE UPDATE ON repair_changes
WHEN EXISTS (SELECT 1 FROM ai_repair_lineage WHERE repair_id=OLD.repair_id)
BEGIN
  SELECT RAISE(ABORT, 'AI repair proposal is sealed; generate a new draft');
END;
