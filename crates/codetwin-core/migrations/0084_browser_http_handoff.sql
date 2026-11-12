-- Browser-to-HTTP handoff is opt-in and anonymous. Persist safe GET URL
-- provenance only; never persist cookies, bearer tokens or DOM payloads.
ALTER TABLE web_discovery_runs ADD COLUMN browser_session_id TEXT REFERENCES autonomous_sessions(id) ON DELETE SET NULL;
ALTER TABLE web_discovery_runs ADD COLUMN browser_candidates INTEGER NOT NULL DEFAULT 0 CHECK(browser_candidates >= 0);
ALTER TABLE web_discovery_runs ADD COLUMN browser_accepted INTEGER NOT NULL DEFAULT 0 CHECK(browser_accepted >= 0);
ALTER TABLE web_discovery_runs ADD COLUMN browser_rejected INTEGER NOT NULL DEFAULT 0 CHECK(browser_rejected >= 0);
ALTER TABLE web_discovery_runs ADD COLUMN browser_duplicates INTEGER NOT NULL DEFAULT 0 CHECK(browser_duplicates >= 0);
ALTER TABLE web_discovery_runs ADD COLUMN browser_incomplete INTEGER NOT NULL DEFAULT 0 CHECK(browser_incomplete IN (0,1));

CREATE TABLE web_discovery_browser_sources (
    scan_id TEXT NOT NULL,
    url TEXT NOT NULL,
    browser_session_id TEXT NOT NULL REFERENCES autonomous_sessions(id) ON DELETE CASCADE,
    method TEXT NOT NULL DEFAULT 'GET' CHECK(method='GET'),
    identity_kind TEXT NOT NULL DEFAULT 'anonymous' CHECK(identity_kind='anonymous'),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(scan_id,url),
    FOREIGN KEY(scan_id,url) REFERENCES web_discovery_items(scan_id,url) ON DELETE CASCADE
);
CREATE INDEX idx_web_discovery_browser_sources_session
    ON web_discovery_browser_sources(browser_session_id,scan_id);
