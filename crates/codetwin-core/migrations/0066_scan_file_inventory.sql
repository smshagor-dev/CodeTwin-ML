-- Independent, run-scoped file inventory.
--
-- This is the authoritative "expected" set of files for a scan run, written by
-- a pass that is independent of the per-line coverage ledger. The coverage
-- metrics validate the ledger against THIS inventory, so a file missing from
-- (or inconsistent with) the ledger is detectable rather than silently making
-- accounting read 100%.

CREATE TABLE IF NOT EXISTS scan_file_inventory (
    id                  TEXT PRIMARY KEY,
    project_id          TEXT NOT NULL,
    run_id              TEXT NOT NULL,
    file_id             TEXT NOT NULL,
    relative_path       TEXT NOT NULL,
    content_hash        TEXT NOT NULL,
    -- NULL = line count is UNKNOWN (unreadable / oversized / binary), which is
    -- distinct from a known-empty file (0). Never treat unknown as zero.
    expected_line_count INTEGER,
    byte_size           INTEGER NOT NULL DEFAULT 0,
    language            TEXT NOT NULL DEFAULT 'Unknown',
    -- how the file was discovered: 'indexed' (native parser) | 'inventoried_unparsed'
    discovery_status    TEXT NOT NULL,
    -- 'read' | 'read_error' | 'changed_during_scan' | 'too_large'
    read_status         TEXT NOT NULL,
    -- native | structural | lexical | unresolved
    analyzer_capability TEXT NOT NULL,
    error               TEXT,
    created_at          TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (project_id, run_id, file_id)
);

CREATE INDEX IF NOT EXISTS idx_scan_file_inventory_run
    ON scan_file_inventory (project_id, run_id);
