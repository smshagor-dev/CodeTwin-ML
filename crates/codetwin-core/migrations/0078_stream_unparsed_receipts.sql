-- Rebuild the existing streaming staging constraint without modifying migration 0064.
-- Already-upgraded databases need to accept the 'unparsed' receipt introduced by PR #385.
CREATE TABLE source_index_stream_files_new (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    relative_path_identity TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    content_hash TEXT,
    result_kind TEXT NOT NULL CHECK (result_kind IN ('indexed', 'unchanged', 'skipped', 'unparsed')),
    payload_json TEXT,
    reason TEXT,
    generation INTEGER NOT NULL,
    PRIMARY KEY (project_id, relative_path_identity)
);
INSERT INTO source_index_stream_files_new
    (project_id, relative_path_identity, relative_path, content_hash, result_kind, payload_json, reason, generation)
SELECT project_id, relative_path_identity, relative_path, content_hash, result_kind, payload_json, reason, generation
FROM source_index_stream_files;
DROP TABLE source_index_stream_files;
ALTER TABLE source_index_stream_files_new RENAME TO source_index_stream_files;
CREATE INDEX idx_source_stream_seen ON source_index_stream_files(project_id, generation, relative_path_identity);
