-- Persisted, versioned, immutable coverage snapshots.
--
-- The seven coverage metrics are otherwise recomputed on demand from mutable,
-- current-state tables (findings get their run id overwritten on recurrence,
-- routes toggle active). Recomputing a historical assessment from those tables
-- after later scans would silently change its reported numbers. Instead, when an
-- assessment completes, its run-scoped metrics are computed once against the
-- pinned index snapshot and stored here verbatim, so a historical assessment
-- always reports exactly what it found, independent of later project changes.
--
-- A snapshot records the exact identities it was computed from: the pinned index
-- run (source snapshot), the assessment job, the source content hash, and the
-- set of runs whose findings/verdicts were in scope.

CREATE TABLE coverage_snapshots (
    id                   TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    index_run_id         TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    -- NULL for an ad-hoc (non-assessment) snapshot; at most one per assessment.
    assessment_job_id    TEXT REFERENCES assessment_jobs(id) ON DELETE CASCADE,
    source_snapshot_hash TEXT NOT NULL,
    finding_run_ids_json TEXT NOT NULL DEFAULT '[]',
    metrics_json         TEXT NOT NULL,
    created_at           TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (assessment_job_id)
);

CREATE INDEX idx_coverage_snapshots_project
    ON coverage_snapshots (project_id, created_at DESC);
CREATE INDEX idx_coverage_snapshots_run
    ON coverage_snapshots (index_run_id);

-- A stored snapshot is immutable: historical coverage is never rewritten.
CREATE TRIGGER coverage_snapshot_immutable
BEFORE UPDATE ON coverage_snapshots
BEGIN
    SELECT RAISE(ABORT, 'coverage snapshots are immutable');
END;
