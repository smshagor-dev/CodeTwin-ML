-- Old schema cannot represent 'unparsed'; conservatively downgrade those
-- receipts to 'skipped' so a resumed old importer never reuses them as analyzed.
CREATE TABLE source_index_stream_files_old (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    relative_path_identity TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    content_hash TEXT,
    result_kind TEXT NOT NULL CHECK (result_kind IN ('indexed', 'unchanged', 'skipped')),
    payload_json TEXT,
    reason TEXT,
    generation INTEGER NOT NULL,
    PRIMARY KEY (project_id, relative_path_identity)
);
INSERT INTO source_index_stream_files_old
    (project_id, relative_path_identity, relative_path, content_hash, result_kind, payload_json, reason, generation)
SELECT project_id, relative_path_identity, relative_path, content_hash,
       CASE WHEN result_kind = 'unparsed' THEN 'skipped' ELSE result_kind END,
       payload_json, reason, generation
FROM source_index_stream_files;
DROP TABLE source_index_stream_files;
ALTER TABLE source_index_stream_files_old RENAME TO source_index_stream_files;
CREATE INDEX idx_source_stream_seen ON source_index_stream_files(project_id, generation, relative_path_identity);
