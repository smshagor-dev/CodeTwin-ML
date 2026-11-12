-- Live scan progress events for a source-index run.
--
-- The source-indexer emits structured progress from real execution points during
-- the walk/parse; the orchestrator persists them here (and adds a few pipeline
-- phases it owns: inventory, ledger, coverage validation, completion). Rows are
-- written incrementally as the scan runs, so a separate reader (the desktop) can
-- page them live over WAL, and they survive an interrupted scan for recovery.
--
-- This is an INDEX-run stream, keyed by analysis_runs(id). It is deliberately
-- separate from the assessment/agent event stream: source-indexing runs are not
-- conflated with assessment jobs or workflow runs (migrations 0063–0065 own the
-- explicit run relationships).

CREATE TABLE scan_progress_events (
    -- Global autoincrement id: a stable, monotonic insertion order across runs.
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id      TEXT NOT NULL,
    run_id          TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    -- Per-run monotonic sequence, assigned by the orchestrator.
    seq             INTEGER NOT NULL,
    -- Indexer phase (discovery/file_indexed/…/completed) or an orchestrator phase
    -- (inventory_persisted/ledger_persisted/coverage_validated/run_completed/
    -- run_failed). Free text, not constrained, so orchestrator phases are allowed.
    phase           TEXT NOT NULL,
    relative_path   TEXT,
    language        TEXT,
    disposition     TEXT,   -- indexed | unchanged | unparsed | skipped
    detail          TEXT,   -- skip reason / enumeration error / reuse note
    symbols         INTEGER,
    routes          INTEGER,
    files_processed INTEGER NOT NULL DEFAULT 0,
    bytes_processed INTEGER NOT NULL DEFAULT 0,
    -- Real event timestamp (epoch milliseconds), not a fabricated one.
    created_ms      INTEGER NOT NULL,
    UNIQUE (run_id, seq)
);

CREATE INDEX idx_scan_progress_run_seq
    ON scan_progress_events (run_id, seq);
