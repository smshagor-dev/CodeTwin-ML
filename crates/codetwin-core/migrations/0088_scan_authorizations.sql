-- Proof-of-control authorization for active web security scanning. Before a
-- target host may be actively scanned, the operator must place a verification
-- token file at https://<host>/.well-known/codetwin-site-verification.txt ; the
-- app fetches it and records the host as verified. Idempotent (self-healing
-- migration convention).

CREATE TABLE IF NOT EXISTS scan_authorizations (
    id           TEXT PRIMARY KEY,
    host         TEXT NOT NULL,
    token        TEXT NOT NULL,
    method       TEXT NOT NULL DEFAULT 'well_known_file',
    status       TEXT NOT NULL DEFAULT 'pending',   -- pending | verified | failed
    created_ms   INTEGER NOT NULL,
    verified_ms  INTEGER,
    detail       TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_auth_host ON scan_authorizations (host);
CREATE INDEX IF NOT EXISTS idx_scan_auth_status ON scan_authorizations (status);
