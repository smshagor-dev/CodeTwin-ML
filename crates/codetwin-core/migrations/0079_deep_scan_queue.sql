CREATE INDEX IF NOT EXISTS idx_scan_file_inventory_keyset
    ON scan_file_inventory(project_id, run_id, relative_path, file_id);

-- Durable Workspace scan queue. Every indexed/inventoried file is a receipt,
-- including unsupported/unreadable files. Limits apply to a worker batch only.
CREATE TABLE deep_scan_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    index_run_id TEXT NOT NULL REFERENCES analysis_runs(id),
    root_path TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('planned','running','paused','finalizing','cancelled','partial','verified','failed')),
    total_files INTEGER NOT NULL DEFAULT 0 CHECK(total_files >= 0),
    total_chunks INTEGER NOT NULL DEFAULT 0 CHECK(total_chunks >= 0),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    security_run_id TEXT REFERENCES analysis_runs(id),
    message TEXT
);
CREATE INDEX idx_deep_scan_runs_project ON deep_scan_runs(project_id, created_at DESC);
CREATE UNIQUE INDEX idx_deep_scan_project_active ON deep_scan_runs(project_id)
    WHERE status IN ('planned','running','paused','finalizing');

CREATE TABLE deep_scan_chunks (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES deep_scan_runs(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    assigned_role TEXT NOT NULL DEFAULT 'native_sast',
    status TEXT NOT NULL DEFAULT 'queued'
      CHECK(status IN ('queued','leased','completed','failed')),
    lease_owner TEXT,
    lease_until_ms INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    last_error TEXT,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(run_id, ordinal)
);
CREATE INDEX idx_deep_scan_chunks_queue ON deep_scan_chunks(run_id,status,ordinal);

CREATE TABLE deep_scan_files (
    chunk_id TEXT NOT NULL REFERENCES deep_scan_chunks(id) ON DELETE CASCADE,
    file_id TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    language TEXT NOT NULL,
    parse_state TEXT,
    inventory_status TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
      CHECK(status IN ('pending','analyzed','unsupported','oversized','stale','read_error','parse_error')),
    observations INTEGER NOT NULL DEFAULT 0 CHECK(observations >= 0),
    detail TEXT,
    updated_at TEXT,
    PRIMARY KEY(chunk_id, file_id)
);
CREATE INDEX idx_deep_scan_files_status ON deep_scan_files(chunk_id,status);

CREATE TABLE deep_scan_events (
    run_id TEXT NOT NULL REFERENCES deep_scan_runs(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    message TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(run_id, seq)
);
