-- Snapshot-scoped security source→sink flow evidence (Stage 5).
--
-- A security flow records a tracked path from an untrusted SOURCE (e.g. an HTTP
-- request parameter) to a security-sensitive SINK (e.g. OS command execution),
-- with an explicit EVIDENCE RUNG so structural guesses are never confused with
-- demonstrated data flow or an independently confirmed vulnerability:
--   1 = structural relationship      (an edge exists)
--   2 = resolved symbol relationship (symbol/service resolved)
--   3 = potential security flow      (source + sink in scope, no tracked flow)
--   4 = verified data-flow relationship (the analyzer tracked the value to the sink)
--   5 = independently confirmed vulnerability (NEVER set by static analysis alone)
--
-- A flow whose tainted value passes through a recognized, applicable sanitizer
-- is recorded with sanitized = 1 and the sanitizer evidence, and is NOT a
-- confirmed vulnerability. Rows are keyed to the index run (source snapshot).

CREATE TABLE IF NOT EXISTS security_flows (
    id                    TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    run_id                TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,

    source_relative_path  TEXT NOT NULL,
    source_line           INTEGER,
    source_kind           TEXT NOT NULL,          -- http_request_args | http_request_body | ipc_message | …
    source_symbol         TEXT,                   -- e.g. request.args

    sink_relative_path    TEXT NOT NULL,
    sink_line             INTEGER,
    sink_kind             TEXT NOT NULL,          -- os_command | sql_query | fs_write | dynamic_code | …
    sink_symbol           TEXT,                   -- e.g. os.system

    tainted_symbol        TEXT,                   -- the variable carrying the tainted value
    language              TEXT NOT NULL,
    source_content_hash   TEXT NOT NULL,          -- snapshot provenance of the file

    confidence_rung       INTEGER NOT NULL CHECK (confidence_rung BETWEEN 1 AND 5),
    sanitized             INTEGER NOT NULL DEFAULT 0 CHECK (sanitized IN (0,1)),
    sanitizer_evidence    TEXT,
    cwe                   TEXT,                    -- e.g. CWE-78
    path_json             TEXT,                    -- ordered intermediate nodes / evidence
    evidence              TEXT NOT NULL,
    resolution_detail     TEXT,

    analyzer_id           TEXT NOT NULL,
    analyzer_version      TEXT NOT NULL,
    created_at            TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_security_flows_run ON security_flows (project_id, run_id);
CREATE INDEX IF NOT EXISTS idx_security_flows_rung ON security_flows (project_id, run_id, confidence_rung);

-- Per-run execution record for the security-flow analyzer, so its outcome is
-- never silently assumed completed (mirrors ffi_analysis_runs).
CREATE TABLE IF NOT EXISTS security_flow_runs (
    run_id           TEXT PRIMARY KEY REFERENCES analysis_runs(id) ON DELETE CASCADE,
    project_id       TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    state            TEXT NOT NULL
        CHECK (state IN ('pending','running','completed','partial','failed','unavailable')),
    files_analyzed   INTEGER NOT NULL DEFAULT 0,
    files_skipped    INTEGER NOT NULL DEFAULT 0,
    flows_found      INTEGER NOT NULL DEFAULT 0,
    reason           TEXT,
    analyzer_id      TEXT NOT NULL,
    analyzer_version TEXT NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_security_flow_runs_project ON security_flow_runs (project_id, created_at DESC);
