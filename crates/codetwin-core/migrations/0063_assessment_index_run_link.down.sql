DROP TRIGGER IF EXISTS assessment_index_run_immutable;
DROP INDEX IF EXISTS idx_assessment_jobs_index_run;
ALTER TABLE assessment_jobs DROP COLUMN source_snapshot_hash;
ALTER TABLE assessment_jobs DROP COLUMN index_run_id;
