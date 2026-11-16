CREATE INDEX IF NOT EXISTS idx_scan_file_inventory_keyset
    ON scan_file_inventory(project_id, run_id, relative_path, file_id);

-- Durable Workspace scan queue. Every indexed/inventoried file is a receipt,
-- including unsupported/unreadable files. Limits apply to a worker batch only.
CREATE TABLE IF NOT EXISTS deep_scan_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    index_run_id TEXT NOT NULL REFERENCES analysis_runs(id),
    root_path TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('planned','running','paused','finalizing','cancelled','partial','verified','failed')),
    total_files INTEGER NOT NULL DEFAULT 0 CHECK(total_files >= 0),
    total_chunks INTEGER NOT NULL DEFAULT 0 CHECK(total_chunks >= 0),
    processed_files INTEGER NOT NULL DEFAULT 0 CHECK(processed_files >= 0),
    analyzed_files INTEGER NOT NULL DEFAULT 0 CHECK(analyzed_files >= 0),
    unsupported_files INTEGER NOT NULL DEFAULT 0 CHECK(unsupported_files >= 0),
    oversized_files INTEGER NOT NULL DEFAULT 0 CHECK(oversized_files >= 0),
    stale_files INTEGER NOT NULL DEFAULT 0 CHECK(stale_files >= 0),
    error_files INTEGER NOT NULL DEFAULT 0 CHECK(error_files >= 0),
    completed_chunks INTEGER NOT NULL DEFAULT 0 CHECK(completed_chunks >= 0),
    leased_chunks INTEGER NOT NULL DEFAULT 0 CHECK(leased_chunks >= 0),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    security_run_id TEXT REFERENCES analysis_runs(id),
    message TEXT
);
CREATE INDEX IF NOT EXISTS idx_deep_scan_runs_project ON deep_scan_runs(project_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_deep_scan_project_active ON deep_scan_runs(project_id)
    WHERE status IN ('planned','running','paused','finalizing');

CREATE TABLE IF NOT EXISTS deep_scan_chunks (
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
CREATE INDEX IF NOT EXISTS idx_deep_scan_chunks_queue ON deep_scan_chunks(run_id,status,ordinal);

CREATE TABLE IF NOT EXISTS deep_scan_files (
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
CREATE INDEX IF NOT EXISTS idx_deep_scan_files_status ON deep_scan_files(chunk_id,status);

CREATE TABLE IF NOT EXISTS deep_scan_events (
    run_id TEXT NOT NULL REFERENCES deep_scan_runs(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    message TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(run_id, seq)
);

-- File receipt + counters update in the same SQLite statement. If the process
-- crashes after a receipt is recorded, live totals remain correct on restart.
-- State replays do not double count and the UI uses O(1) status reads.
CREATE TRIGGER trg_deep_scan_file_counters
AFTER UPDATE OF status ON deep_scan_files
WHEN NEW.status != OLD.status
BEGIN
    UPDATE deep_scan_runs SET
        processed_files = processed_files
            + (NEW.status != 'pending') - (OLD.status != 'pending'),
        analyzed_files = analyzed_files
            + (NEW.status = 'analyzed') - (OLD.status = 'analyzed'),
        unsupported_files = unsupported_files
            + (NEW.status = 'unsupported') - (OLD.status = 'unsupported'),
        oversized_files = oversized_files
            + (NEW.status = 'oversized') - (OLD.status = 'oversized'),
        stale_files = stale_files
            + (NEW.status = 'stale') - (OLD.status = 'stale'),
        error_files = error_files
            + (NEW.status IN ('read_error','parse_error'))
            - (OLD.status IN ('read_error','parse_error')),
        updated_at = CURRENT_TIMESTAMP
    WHERE id = (SELECT run_id FROM deep_scan_chunks WHERE id = NEW.chunk_id);
END;

CREATE TRIGGER trg_deep_scan_chunk_counters
AFTER UPDATE OF status ON deep_scan_chunks
WHEN NEW.status != OLD.status
BEGIN
    UPDATE deep_scan_runs SET
        completed_chunks = completed_chunks
            + (NEW.status = 'completed') - (OLD.status = 'completed'),
        leased_chunks = leased_chunks
            + (NEW.status = 'leased') - (OLD.status = 'leased'),
        updated_at = CURRENT_TIMESTAMP
    WHERE id = NEW.run_id;
END;
