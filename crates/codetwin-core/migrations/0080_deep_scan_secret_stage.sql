-- Add a second independent security stage to already deployed deep-scan runs.
-- Previously verified native SAST does not imply that secret scanning ran.
ALTER TABLE deep_scan_runs
  ADD COLUMN secret_run_id TEXT REFERENCES analysis_runs(id);
ALTER TABLE deep_scan_runs
  ADD COLUMN secret_coverage_complete INTEGER
    CHECK (secret_coverage_complete IN (0,1));
