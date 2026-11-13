-- Ingestion telemetry, distinct from HTTP requests and total known rows.
-- Every acknowledgement updates these counters in the same transaction as
-- its endpoint/finding evidence and newly queued children.
ALTER TABLE web_discovery_runs ADD COLUMN candidate_links INTEGER NOT NULL DEFAULT 0
    CHECK(candidate_links>=0);
ALTER TABLE web_discovery_runs ADD COLUMN inserted_links INTEGER NOT NULL DEFAULT 0
    CHECK(inserted_links>=0);
ALTER TABLE web_discovery_runs ADD COLUMN duplicate_links INTEGER NOT NULL DEFAULT 0
    CHECK(duplicate_links>=0);
ALTER TABLE web_discovery_runs ADD COLUMN ingestion_batches INTEGER NOT NULL DEFAULT 0
    CHECK(ingestion_batches>=0);
