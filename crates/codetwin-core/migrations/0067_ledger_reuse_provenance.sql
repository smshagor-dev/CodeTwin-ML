-- Provenance for reused (copied-forward) ledger rows on an incremental rescan.
--
-- When a file is unchanged between scans, its per-line ledger is copied into the
-- new run instead of re-running the analyzer. These columns record that the rows
-- were REUSED (not freshly executed this run) and preserve the originating run
-- and the original analysis timestamp, so coverage never falsely claims a fresh
-- analysis was performed. Default 'analyzed' means the rows were produced by an
-- analyzer that actually ran in their own run.

ALTER TABLE source_line_ledger
    ADD COLUMN provenance TEXT NOT NULL DEFAULT 'analyzed';   -- 'analyzed' | 'reused'
ALTER TABLE source_line_ledger
    ADD COLUMN source_run_id TEXT;                            -- originating run when reused

ALTER TABLE source_line_ledger_file
    ADD COLUMN provenance TEXT NOT NULL DEFAULT 'analyzed';   -- 'analyzed' | 'reused'
ALTER TABLE source_line_ledger_file
    ADD COLUMN source_run_id TEXT;                            -- originating run when reused
ALTER TABLE source_line_ledger_file
    ADD COLUMN analyzed_at TEXT;                              -- original created_at when reused
