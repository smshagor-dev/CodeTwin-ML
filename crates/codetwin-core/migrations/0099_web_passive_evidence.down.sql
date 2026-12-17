DROP TRIGGER IF EXISTS trg_web_discovery_evidence_insert;
DROP TRIGGER IF EXISTS trg_web_discovery_finding_insert;
ALTER TABLE web_discovery_runs DROP COLUMN evidence_count;
ALTER TABLE web_discovery_runs DROP COLUMN finding_count;
ALTER TABLE web_discovery_runs DROP COLUMN passive_missing_count;
ALTER TABLE web_discovery_runs DROP COLUMN passive_checked_count;
ALTER TABLE web_discovery_runs DROP COLUMN passive_required;
