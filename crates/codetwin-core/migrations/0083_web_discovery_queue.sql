-- Distinct read-only, anonymous HTTP discovery workflow; regular security
-- scans retain their existing execution path. No credentials are persisted.
CREATE TABLE IF NOT EXISTS web_discovery_runs (
    scan_id TEXT PRIMARY KEY REFERENCES web_security_scans(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('running','paused','cancelled','completed')),
    queued_count INTEGER NOT NULL DEFAULT 0 CHECK(queued_count >= 0),
    leased_count INTEGER NOT NULL DEFAULT 0 CHECK(leased_count >= 0),
    completed_count INTEGER NOT NULL DEFAULT 0 CHECK(completed_count >= 0),
    failed_count INTEGER NOT NULL DEFAULT 0 CHECK(failed_count >= 0),
    skipped_count INTEGER NOT NULL DEFAULT 0 CHECK(skipped_count >= 0),
    omitted_links INTEGER NOT NULL DEFAULT 0 CHECK(omitted_links >= 0),
    truncated_count INTEGER NOT NULL DEFAULT 0 CHECK(truncated_count >= 0),
    requests_observed INTEGER NOT NULL DEFAULT 0 CHECK(requests_observed >= 0),
    response_bytes INTEGER NOT NULL DEFAULT 0 CHECK(response_bytes >= 0),
    message TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_web_discovery_runs_status ON web_discovery_runs(status,updated_at);

CREATE TABLE IF NOT EXISTS web_discovery_items (
    id INTEGER PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES web_discovery_runs(scan_id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    depth INTEGER NOT NULL CHECK(depth >= 0),
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK(status IN ('queued','leased','completed','failed','skipped')),
    lease_owner TEXT,
    lease_until_ms INTEGER,
    next_attempt_ms INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    response_status INTEGER,
    response_bytes INTEGER NOT NULL DEFAULT 0 CHECK(response_bytes >= 0),
    truncated INTEGER NOT NULL DEFAULT 0 CHECK(truncated IN (0,1)),
    last_error TEXT,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(scan_id,url)
);
CREATE INDEX IF NOT EXISTS idx_web_discovery_claim ON web_discovery_items(scan_id,status,depth,id);
CREATE INDEX IF NOT EXISTS idx_web_discovery_lease ON web_discovery_items(scan_id,status,lease_until_ms);

CREATE TRIGGER trg_web_discovery_new AFTER INSERT ON web_discovery_items
BEGIN
    UPDATE web_discovery_runs SET
        queued_count = queued_count + (NEW.status='queued'),
        leased_count = leased_count + (NEW.status='leased'),
        completed_count = completed_count + (NEW.status='completed'),
        failed_count = failed_count + (NEW.status='failed'),
        skipped_count = skipped_count + (NEW.status='skipped'),
        updated_at=CURRENT_TIMESTAMP
    WHERE scan_id=NEW.scan_id;
END;

CREATE TRIGGER trg_web_discovery_state AFTER UPDATE OF status ON web_discovery_items
WHEN NEW.status <> OLD.status
BEGIN
    UPDATE web_discovery_runs SET
        queued_count = queued_count + (NEW.status='queued') - (OLD.status='queued'),
        leased_count = leased_count + (NEW.status='leased') - (OLD.status='leased'),
        completed_count = completed_count + (NEW.status='completed') - (OLD.status='completed'),
        failed_count = failed_count + (NEW.status='failed') - (OLD.status='failed'),
        skipped_count = skipped_count + (NEW.status='skipped') - (OLD.status='skipped'),
        updated_at=CURRENT_TIMESTAMP
    WHERE scan_id=NEW.scan_id;
END;
