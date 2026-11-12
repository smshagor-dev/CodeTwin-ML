-- SQLite 3.35+: DROP COLUMN is supported (CodeTwin already relies on
-- modern SQLite through rusqlite). Drop the dependent FK reference first.
ALTER TABLE deep_scan_runs DROP COLUMN secret_coverage_complete;
ALTER TABLE deep_scan_runs DROP COLUMN secret_run_id;
