-- Per-source-line coverage ledger.
--
-- Every in-scope text source file produces line-level analysis records so the
-- coverage manifest can account for every line: which lines were semantically,
-- structurally, or lexically analyzed, which are blank or comment, and which
-- were not applicable or blocked (with a reason). Storage is compact: one row
-- per run of consecutive lines sharing a disposition, not one row per line.

CREATE TABLE IF NOT EXISTS source_line_ledger (
    id               TEXT PRIMARY KEY,
    project_id       TEXT NOT NULL,
    run_id           TEXT NOT NULL,
    file_id          TEXT NOT NULL,
    relative_path    TEXT NOT NULL,
    content_hash     TEXT NOT NULL,
    language         TEXT NOT NULL,
    analysis_tier    TEXT NOT NULL,   -- native | structural | lexical | unresolved
    analyzer_id      TEXT NOT NULL,
    analyzer_version TEXT NOT NULL,
    start_line       INTEGER NOT NULL,  -- 1-based, inclusive
    end_line         INTEGER NOT NULL,  -- inclusive
    line_count       INTEGER NOT NULL,  -- end_line - start_line + 1, denormalized for fast SUM
    disposition      TEXT NOT NULL,     -- blank | comment | lexically_analyzed |
                                        -- structurally_analyzed | semantically_analyzed |
                                        -- partially_analyzed | not_applicable | blocked
    detail           TEXT,              -- reason / limitation when applicable
    created_at       TEXT NOT NULL DEFAULT (datetime('now')),
    CHECK (end_line >= start_line),
    CHECK (line_count = end_line - start_line + 1)
);

CREATE INDEX IF NOT EXISTS idx_source_line_ledger_run_file
    ON source_line_ledger (project_id, run_id, file_id);

CREATE INDEX IF NOT EXISTS idx_source_line_ledger_file
    ON source_line_ledger (project_id, file_id);

CREATE INDEX IF NOT EXISTS idx_source_line_ledger_disposition
    ON source_line_ledger (project_id, run_id, disposition);

-- Per-file roll-up written once per file per run, so coverage metrics and the
-- "is every line accounted for" check are a single cheap read.
CREATE TABLE IF NOT EXISTS source_line_ledger_file (
    id               TEXT PRIMARY KEY,
    project_id       TEXT NOT NULL,
    run_id           TEXT NOT NULL,
    file_id          TEXT NOT NULL,
    relative_path    TEXT NOT NULL,
    content_hash     TEXT NOT NULL,
    language         TEXT NOT NULL,
    analysis_tier    TEXT NOT NULL,
    total_lines      INTEGER NOT NULL,
    accounted_lines  INTEGER NOT NULL,  -- sum of all disposition line_counts
    analyzed_lines   INTEGER NOT NULL,  -- lexically/structurally/semantically analyzed
    blocked_lines    INTEGER NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (project_id, run_id, file_id)
);

CREATE INDEX IF NOT EXISTS idx_source_line_ledger_file_run
    ON source_line_ledger_file (project_id, run_id);
