-- Observed URL coverage is independent of execution termination. This ledger does
-- not claim undiscoverable routes have been audited, and is not a resume queue.
CREATE TABLE IF NOT EXISTS web_security_scan_coverage (
    scan_id TEXT PRIMARY KEY REFERENCES web_security_scans(id) ON DELETE CASCADE,
    execution_finished INTEGER NOT NULL CHECK(execution_finished IN (0, 1)),
    coverage_complete INTEGER NOT NULL CHECK(coverage_complete IN (0, 1)),
    discovered_urls INTEGER NOT NULL CHECK(discovered_urls >= 0),
    visited_urls INTEGER NOT NULL CHECK(visited_urls >= 0),
    failed_urls INTEGER NOT NULL CHECK(failed_urls >= 0),
    skipped_urls INTEGER NOT NULL CHECK(skipped_urls >= 0),
    pending_urls INTEGER NOT NULL CHECK(pending_urls >= 0),
    truncated_responses INTEGER NOT NULL CHECK(truncated_responses >= 0),
    request_budget_exhausted INTEGER NOT NULL CHECK(request_budget_exhausted IN (0, 1)),
    limitation_reason TEXT,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (coverage_complete = 0 OR (
       execution_finished = 1 AND failed_urls = 0 AND skipped_urls = 0
       AND pending_urls = 0 AND truncated_responses = 0 AND request_budget_exhausted = 0
    ))
);
