-- Stable per-call-site identity for service-boundary edges.
--
-- Migration 0069 made an edge's identity (its deterministic id and UNIQUE key)
-- depend on (…, source_start_line) only, so two HTTP/gRPC/IPC calls of the same
-- category on ONE source line collided — the second overwrote the first. Add a
-- `source_col` discriminator (the call's column within its line) to both the
-- uniqueness and the deterministic id, so distinct call sites on one line are
-- distinct relationships.
--
-- SQLite cannot alter a table-level UNIQUE constraint in place, so the table is
-- recreated. Existing rows (if any) are carried forward with source_col = 0.

CREATE TABLE service_boundary_edges_new (
    id                   TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    run_id               TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,

    source_file_id       TEXT,
    source_relative_path TEXT NOT NULL,
    source_language      TEXT NOT NULL,
    source_symbol        TEXT,
    source_start_line    INTEGER,
    source_col           INTEGER NOT NULL DEFAULT 0,
    source_content_hash  TEXT NOT NULL,

    target_file_id       TEXT,
    target_relative_path TEXT,
    target_language      TEXT,
    target_symbol        TEXT,

    category             TEXT NOT NULL
        CHECK (category IN ('rest','grpc','ipc')),
    http_method          TEXT,
    route_template       TEXT,
    service_identity     TEXT,
    address_evidence     TEXT,

    trust_boundary       TEXT NOT NULL,
    resolution_state     TEXT NOT NULL
        CHECK (resolution_state IN ('resolved','candidate','ambiguous','unresolved','unsupported')),
    resolution_detail    TEXT,
    confidence           REAL NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    evidence             TEXT NOT NULL,

    analyzer_id          TEXT NOT NULL,
    analyzer_version     TEXT NOT NULL,
    created_at           TEXT NOT NULL DEFAULT (datetime('now')),

    UNIQUE (project_id, run_id, source_relative_path, source_symbol, category, source_start_line, source_col)
);

INSERT INTO service_boundary_edges_new (
    id, project_id, run_id, source_file_id, source_relative_path, source_language,
    source_symbol, source_start_line, source_col, source_content_hash, target_file_id,
    target_relative_path, target_language, target_symbol, category, http_method,
    route_template, service_identity, address_evidence, trust_boundary, resolution_state,
    resolution_detail, confidence, evidence, analyzer_id, analyzer_version, created_at
)
SELECT
    id, project_id, run_id, source_file_id, source_relative_path, source_language,
    source_symbol, source_start_line, 0, source_content_hash, target_file_id,
    target_relative_path, target_language, target_symbol, category, http_method,
    route_template, service_identity, address_evidence, trust_boundary, resolution_state,
    resolution_detail, confidence, evidence, analyzer_id, analyzer_version, created_at
FROM service_boundary_edges;

DROP TABLE service_boundary_edges;
ALTER TABLE service_boundary_edges_new RENAME TO service_boundary_edges;

CREATE INDEX idx_service_boundary_edges_run
    ON service_boundary_edges (project_id, run_id);
CREATE INDEX idx_service_boundary_edges_target
    ON service_boundary_edges (project_id, run_id, target_relative_path);
