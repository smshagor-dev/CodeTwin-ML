DROP VIEW repair_all_validation_receipts;
DROP TABLE repair_web_rollbacks;
DROP TABLE repair_web_validations;
CREATE VIEW repair_all_validation_receipts AS
SELECT c.*,r.status AS rollback_status,r.detail AS rollback_detail FROM repair_cargo_validations c LEFT JOIN repair_cargo_rollbacks r ON r.application_id=c.application_id AND r.action=c.action
UNION ALL
SELECT c.*,r.status AS rollback_status,r.detail AS rollback_detail FROM repair_language_validations c LEFT JOIN repair_language_rollbacks r ON r.application_id=c.application_id AND r.action=c.action;
