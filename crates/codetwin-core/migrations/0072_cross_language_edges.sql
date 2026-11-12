-- Snapshot-scoped cross-language / FFI relationships.
--
-- A cross-language edge is a binding where one language's code references a
-- symbol implemented (or consumed) in another language across a foreign-function
-- interface or service boundary — e.g. a Rust `extern "C"` import of a C symbol.
-- These are distinct from same-language import/symbol resolution (import_references,
-- semantic_relations): they cross a language AND an ABI/trust boundary.
--
-- Rows are keyed to the index run (source snapshot), so a historical assessment
-- reconstructs exactly the edges of its revision. Resolution is explicit and
-- never fabricated: an unresolved import stores its reason and a NULL target
-- symbol rather than an invented one.

CREATE TABLE cross_language_edges (
    id                   TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    run_id               TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,

    source_file_id       TEXT,                 -- files(id) when known; NULL if not indexed
    source_relative_path TEXT NOT NULL,
    source_language      TEXT NOT NULL,
    source_symbol        TEXT,                 -- the binding/exported symbol name
    source_start_line    INTEGER,
    source_content_hash  TEXT NOT NULL,        -- snapshot provenance of the source file

    target_file_id       TEXT,
    target_relative_path TEXT,
    target_language      TEXT,
    target_symbol        TEXT,                 -- NULL when unresolved (never invented)

    boundary_type        TEXT NOT NULL,        -- e.g. rust_c_import | rust_c_export | python_native | go_cgo
    trust_boundary       TEXT NOT NULL,        -- classification, e.g. managed_to_native | exposes_native_entrypoint

    resolution_state     TEXT NOT NULL
        CHECK (resolution_state IN ('resolved','candidate','ambiguous','unresolved','unsupported')),
    -- For unresolved/ambiguous/unsupported: the explicit reason.
    resolution_detail    TEXT,
    confidence           REAL NOT NULL DEFAULT 0.0 CHECK (confidence >= 0.0 AND confidence <= 1.0),
    evidence             TEXT NOT NULL,        -- the source snippet / provenance

    analyzer_id          TEXT NOT NULL,
    analyzer_version     TEXT NOT NULL,
    created_at           TEXT NOT NULL DEFAULT (datetime('now')),

    UNIQUE (project_id, run_id, source_relative_path, source_symbol, boundary_type, source_start_line)
);

CREATE INDEX idx_cross_language_edges_run
    ON cross_language_edges (project_id, run_id);
CREATE INDEX idx_cross_language_edges_target
    ON cross_language_edges (project_id, run_id, target_symbol);
