DROP TABLE IF EXISTS web_discovery_browser_sources;
ALTER TABLE web_discovery_runs DROP COLUMN browser_incomplete;
ALTER TABLE web_discovery_runs DROP COLUMN browser_duplicates;
ALTER TABLE web_discovery_runs DROP COLUMN browser_rejected;
ALTER TABLE web_discovery_runs DROP COLUMN browser_accepted;
ALTER TABLE web_discovery_runs DROP COLUMN browser_candidates;
ALTER TABLE web_discovery_runs DROP COLUMN browser_session_id;
