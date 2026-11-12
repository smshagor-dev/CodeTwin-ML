-- Durable bounded source index staging. Rows are hidden from normal code and
-- security queries until the final atomic promotion of a complete snapshot.
CREATE TABLE IF NOT EXISTS source_index_stream_runs (
    project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
    path_identity TEXT NOT NULL,
    analysis_fingerprint TEXT NOT NULL,
    full_rebuild INTEGER NOT NULL CHECK (full_rebuild IN (0, 1)),
    generation INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'staging',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS source_index_stream_files (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    relative_path_identity TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    content_hash TEXT,
    result_kind TEXT NOT NULL CHECK (result_kind IN ('indexed', 'unchanged', 'skipped')),
    payload_json TEXT,
    reason TEXT,
    generation INTEGER NOT NULL,
    PRIMARY KEY(project_id, relative_path_identity)
);
CREATE INDEX IF NOT EXISTS idx_source_stream_seen
    ON source_index_stream_files(project_id, generation, relative_path_identity);
CREATE INDEX IF NOT EXISTS idx_index_files_identity
    ON files(project_id, relative_path_identity) WHERE is_active = 1;
