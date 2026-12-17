-- Verified passive HTTP analysis is separate from active exploit testing.
-- Every accepted page receipt and its findings are committed in one transaction.
ALTER TABLE web_discovery_runs ADD COLUMN passive_required INTEGER NOT NULL DEFAULT 0
  CHECK(passive_required IN (0,1));
ALTER TABLE web_discovery_runs ADD COLUMN passive_checked_count INTEGER NOT NULL DEFAULT 0
  CHECK(passive_checked_count>=0);
ALTER TABLE web_discovery_runs ADD COLUMN passive_missing_count INTEGER NOT NULL DEFAULT 0
  CHECK(passive_missing_count>=0);
ALTER TABLE web_discovery_runs ADD COLUMN finding_count INTEGER NOT NULL DEFAULT 0
  CHECK(finding_count>=0);
ALTER TABLE web_discovery_runs ADD COLUMN evidence_count INTEGER NOT NULL DEFAULT 0
  CHECK(evidence_count>=0);

-- Backfill pre-existing stored rows when upgrading or re-applying after rollback.
UPDATE web_discovery_runs SET
  finding_count=(SELECT COUNT(*) FROM web_security_findings f
                 WHERE f.scan_id=web_discovery_runs.scan_id),
  evidence_count=(SELECT COUNT(*) FROM web_security_evidence e
                  JOIN web_security_findings f ON f.id=e.finding_id
                  WHERE f.scan_id=web_discovery_runs.scan_id);

-- Insert-only counters reflect *unique persisted findings/evidence*, rather
-- than retries, duplicate fingerprints, or the number of in-memory candidates.
CREATE TRIGGER trg_web_discovery_finding_insert
AFTER INSERT ON web_security_findings
WHEN EXISTS(SELECT 1 FROM web_discovery_runs WHERE scan_id=NEW.scan_id)
BEGIN
  UPDATE web_discovery_runs SET finding_count=finding_count+1,
    updated_at=CURRENT_TIMESTAMP WHERE scan_id=NEW.scan_id;
END;
CREATE TRIGGER trg_web_discovery_evidence_insert
AFTER INSERT ON web_security_evidence
WHEN EXISTS(
  SELECT 1 FROM web_security_findings f
  JOIN web_discovery_runs r ON r.scan_id=f.scan_id
  WHERE f.id=NEW.finding_id
)
BEGIN
  UPDATE web_discovery_runs SET evidence_count=evidence_count+1,
    updated_at=CURRENT_TIMESTAMP
  WHERE scan_id=(SELECT scan_id FROM web_security_findings WHERE id=NEW.finding_id);
END;
