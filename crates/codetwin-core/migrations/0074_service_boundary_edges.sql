-- Snapshot-scoped service-boundary relationships (REST / gRPC / IPC).
--
-- These are DISTINCT from cross-language / FFI edges: a service boundary crosses
-- a PROCESS / NETWORK boundary (an HTTP or RPC call, or local IPC), not a
-- language/ABI boundary — and both ends can be the same language (e.g. a
-- TypeScript client calling a TypeScript server). They are modelled separately
-- so an HTTP/gRPC/IPC call is never misclassified as a native FFI edge.
--
-- Rows are keyed to the index run (source snapshot), so a historical assessment
-- reconstructs exactly the relationships of its revision. Resolution is explicit
-- and never fabricated: an unresolved call stores its reason and a NULL target
-- rather than an invented one. A matched target is STRUCTURAL evidence only
-- (route/method/path compatibility), never proof that a call reached a server at
-- runtime or that a vulnerability exists.

CREATE TABLE IF NOT EXISTS service_boundary_edges (
    id                   TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    run_id               TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,

    source_file_id       TEXT,                 -- files(id) when known; NULL if not indexed
    source_relative_path TEXT NOT NULL,
    source_language      TEXT NOT NULL,
    source_symbol        TEXT,                 -- caller function/handler, when known
    source_start_line    INTEGER,
    source_content_hash  TEXT NOT NULL,        -- snapshot provenance of the caller file

    target_file_id       TEXT,
    target_relative_path TEXT,
    target_language      TEXT,
    target_symbol        TEXT,                 -- server handler / rpc method; NULL when unresolved

    category             TEXT NOT NULL         -- rest | grpc | ipc
        CHECK (category IN ('rest','grpc','ipc')),
    http_method          TEXT,                 -- REST verb or RPC method name
    route_template       TEXT,                 -- server route template / fully-qualified rpc method
    service_identity     TEXT,                 -- service/package identity when known
    address_evidence     TEXT,                 -- the literal URL / address / channel the client used

    trust_boundary       TEXT NOT NULL,        -- cross_service | external_service | same_host_ipc | …
    resolution_state     TEXT NOT NULL
        CHECK (resolution_state IN ('resolved','candidate','ambiguous','unresolved','unsupported')),
    resolution_detail    TEXT,
    confidence           REAL NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    evidence             TEXT NOT NULL,

    analyzer_id          TEXT NOT NULL,
    analyzer_version     TEXT NOT NULL,
    created_at           TEXT NOT NULL DEFAULT (datetime('now')),

    UNIQUE (project_id, run_id, source_relative_path, source_symbol, category, source_start_line)
);

CREATE INDEX IF NOT EXISTS idx_service_boundary_edges_run
    ON service_boundary_edges (project_id, run_id);
CREATE INDEX IF NOT EXISTS idx_service_boundary_edges_target
    ON service_boundary_edges (project_id, run_id, target_relative_path);

-- Explicit per-category execution record for the service-boundary analyzers, so
-- an outcome is never silently assumed completed. Mirrors ffi_analysis_runs but
-- keyed per (run, category) because REST / gRPC / IPC can each run and fail
-- independently of one another.
CREATE TABLE IF NOT EXISTS service_analysis_runs (
    run_id           TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    project_id       TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    category         TEXT NOT NULL CHECK (category IN ('rest','grpc','ipc')),
    state            TEXT NOT NULL
        CHECK (state IN ('pending','running','completed','partial','failed','unavailable')),
    files_analyzed   INTEGER NOT NULL DEFAULT 0,
    files_skipped    INTEGER NOT NULL DEFAULT 0,
    edges_found      INTEGER NOT NULL DEFAULT 0,
    reason           TEXT,
    analyzer_id      TEXT NOT NULL,
    analyzer_version TEXT NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (run_id, category)
);

CREATE INDEX IF NOT EXISTS idx_service_analysis_runs_project
    ON service_analysis_runs (project_id, created_at DESC);
