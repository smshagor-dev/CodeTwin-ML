-- Quality is an independent analyzer stage; do not infer it from SAST or secret scans.
-- Existing verified rows from earlier schema versions remain historically valid
-- for their original two-stage contract, not automatically re-certified as three-stage.
ALTER TABLE deep_scan_runs ADD COLUMN quality_run_id TEXT REFERENCES analysis_runs(id);
ALTER TABLE deep_scan_runs ADD COLUMN quality_complete INTEGER
  CHECK (quality_complete IN (0,1));
ALTER TABLE deep_scan_runs ADD COLUMN quality_note TEXT;
