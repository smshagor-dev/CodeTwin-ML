-- Explicit, immutable link from an assessment to the specific completed index
-- run (source snapshot) it was executed against.
--
-- Previously the source snapshot was resolved implicitly ("the latest completed
-- source_index run") at query time, so a later rescan could silently move an
-- assessment's coverage/route/finding basis onto a different revision. Pinning
-- a concrete index_run_id (plus a content hash of that snapshot) at the moment
-- the assessment starts makes every downstream metric reconstructable against
-- the exact revision it was run on, with no cross-revision contamination.
--
-- index_run_id is NULL only for legacy jobs that ran before this link existed;
-- their original index run is unknown and is never invented.

ALTER TABLE assessment_jobs
    ADD COLUMN index_run_id TEXT REFERENCES analysis_runs(id) ON DELETE SET NULL;
ALTER TABLE assessment_jobs
    ADD COLUMN source_snapshot_hash TEXT;   -- content hash of the pinned snapshot

-- Once pinned (non-NULL), the index-run binding may never be reassigned, so an
-- in-flight or historical assessment cannot be retargeted onto another revision.
CREATE TRIGGER assessment_index_run_immutable
BEFORE UPDATE OF index_run_id ON assessment_jobs
WHEN OLD.index_run_id IS NOT NULL AND NEW.index_run_id IS NOT OLD.index_run_id
BEGIN
    SELECT RAISE(ABORT, 'assessment index run binding is immutable once pinned');
END;

CREATE INDEX IF NOT EXISTS idx_assessment_jobs_index_run
    ON assessment_jobs(index_run_id);
