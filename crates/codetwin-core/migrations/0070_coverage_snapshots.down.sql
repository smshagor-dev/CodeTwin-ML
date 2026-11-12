DROP TRIGGER IF EXISTS coverage_snapshot_immutable;
DROP INDEX IF EXISTS idx_coverage_snapshots_run;
DROP INDEX IF EXISTS idx_coverage_snapshots_project;
DROP TABLE IF EXISTS coverage_snapshots;
