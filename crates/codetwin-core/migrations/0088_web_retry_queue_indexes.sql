-- Optimized eligible-work selection for very large, resumable URL queues.
-- Separate ready-first-attempt URLs from delayed retries to avoid scanning
-- many not-yet-eligible rows to find one runnable item.
-- The claim uses two constant-time index seeks within one atomic UPDATE.
CREATE INDEX idx_web_discovery_ready
    ON web_discovery_items(scan_id,depth,id)
    WHERE status='queued' AND next_attempt_ms=0;

CREATE INDEX idx_web_discovery_retry_due
    ON web_discovery_items(scan_id,next_attempt_ms,depth,id)
    WHERE status='queued' AND next_attempt_ms>0;
