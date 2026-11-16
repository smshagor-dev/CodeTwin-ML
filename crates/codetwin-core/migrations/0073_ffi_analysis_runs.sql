-- Explicit execution record for the cross-language / FFI analyzer.
--
-- FFI analysis is an OPTIONAL stage that runs after a scan completes, so an
-- index run can be `completed` even when FFI analysis did not fully succeed.
-- This table records, per index run (snapshot identity), the FFI analyzer's
-- actual outcome so the result is never silently assumed completed: a
-- persistence failure is recorded as `failed` with its reason, a run that
-- excluded changed/unreadable files is `partial`, and a project with no
-- FFI-relevant files is `unavailable`.

CREATE TABLE IF NOT EXISTS ffi_analysis_runs (
    run_id           TEXT PRIMARY KEY REFERENCES analysis_runs(id) ON DELETE CASCADE,
    project_id       TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    state            TEXT NOT NULL
        CHECK (state IN ('pending','running','completed','partial','failed','unavailable')),
    files_analyzed   INTEGER NOT NULL DEFAULT 0,
    files_skipped    INTEGER NOT NULL DEFAULT 0,  -- changed-during-scan / unreadable, excluded
    edges_found      INTEGER NOT NULL DEFAULT 0,
    reason           TEXT,                         -- failure / partial / unavailable explanation
    analyzer_id      TEXT NOT NULL,
    analyzer_version TEXT NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_ffi_analysis_runs_project
    ON ffi_analysis_runs (project_id, created_at DESC);
