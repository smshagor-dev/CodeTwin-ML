-- Snapshot-scoped authorization-analysis evidence (Stage 5.7).
--
-- An authz finding records a security-sensitive endpoint/operation (admin access,
-- a privileged API, a payment / refund / cashback / payout, or an account
-- modification) together with the APPLICABLE authorization guard evidence. It
-- preserves the five-rung evidence ladder (see security_flows) and NEVER sets
-- rung 5: static analysis cannot independently confirm an exploitable bypass.
--
-- Guard applicability is structural, never name-based: a guard counts as applied
-- only when it demonstrably wraps THIS handler (a decorator/annotation ON the
-- declaration, or an in-body check that dominates the sensitive operation). A
-- guard present elsewhere, a guard-looking name, or a route annotation alone is
-- recorded as 'ambiguous'/'partial' and is NOT treated as enforcement. Rows are
-- keyed to the index run (source snapshot) and immutable per run.

CREATE TABLE IF NOT EXISTS authz_findings (
    id                    TEXT PRIMARY KEY,
    project_id            TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    run_id                TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,

    relative_path         TEXT NOT NULL,
    language              TEXT NOT NULL,
    function_name         TEXT,
    handler_line          INTEGER,

    route_method          TEXT,
    route_template        TEXT,

    sensitive_operation   TEXT NOT NULL,
    operation_line        INTEGER,
    operation_evidence    TEXT NOT NULL,

    finding_class         TEXT NOT NULL,
    guard_state           TEXT NOT NULL
        CHECK (guard_state IN ('missing','partial','ambiguous','enforced','authenticated')),
    guards_json           TEXT,

    confidence_rung       INTEGER NOT NULL CHECK (confidence_rung BETWEEN 1 AND 5),
    cwe                   TEXT,
    source_content_hash   TEXT NOT NULL,
    evidence              TEXT NOT NULL,
    resolution_detail     TEXT,

    analyzer_id           TEXT NOT NULL,
    analyzer_version      TEXT NOT NULL,
    created_at            TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_authz_findings_run ON authz_findings (project_id, run_id);
CREATE INDEX IF NOT EXISTS idx_authz_findings_class ON authz_findings (project_id, run_id, finding_class);

CREATE TABLE IF NOT EXISTS authz_analysis_runs (
    run_id              TEXT PRIMARY KEY REFERENCES analysis_runs(id) ON DELETE CASCADE,
    project_id          TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    state               TEXT NOT NULL
        CHECK (state IN ('pending','running','completed','partial','failed','unavailable')),
    units_analyzed      INTEGER NOT NULL DEFAULT 0,
    files_skipped       INTEGER NOT NULL DEFAULT 0,
    findings_found      INTEGER NOT NULL DEFAULT 0,
    reason              TEXT,
    analyzer_id         TEXT NOT NULL,
    analyzer_version    TEXT NOT NULL,
    created_at          TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_authz_analysis_runs_project ON authz_analysis_runs (project_id, created_at DESC);
