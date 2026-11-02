-- P1 native endpoint security: enrolled assets, agents, normalized security
-- events, versioned detection rules, alerts, incidents, file integrity
-- baselines, inventory, posture and vulnerability observations, analyst
-- investigations, approved responses, notifications and monitor state.
-- Everything is local; nothing here is sent off the machine.

-- Assets are only monitored after an explicit enrollment.
CREATE TABLE soc_assets (
    id TEXT PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 128),
    hostname TEXT NOT NULL CHECK(length(hostname) BETWEEN 1 AND 255),
    os TEXT NOT NULL,
    os_version TEXT NOT NULL DEFAULT '',
    criticality TEXT NOT NULL DEFAULT 'normal' CHECK(criticality IN ('low','normal','high','critical')),
    enrollment TEXT NOT NULL CHECK(enrollment IN ('local','remote')),
    enrolled_by TEXT NOT NULL,
    enrolled_ms INTEGER NOT NULL,
    last_seen_ms INTEGER,
    revoked_ms INTEGER
);

CREATE TABLE soc_agents (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES soc_assets(id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK(mode IN ('desktop','standalone','service')),
    privileged INTEGER NOT NULL CHECK(privileged IN (0,1)),
    version TEXT NOT NULL,
    pid INTEGER,
    state TEXT NOT NULL CHECK(state IN ('running','stopped','crashed')),
    capabilities_json TEXT NOT NULL,
    started_ms INTEGER NOT NULL,
    heartbeat_ms INTEGER NOT NULL,
    stopped_ms INTEGER,
    last_error TEXT
);
CREATE INDEX soc_agents_asset ON soc_agents(asset_id, heartbeat_ms DESC);

CREATE TABLE soc_events (
    id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL,
    dedup_key TEXT NOT NULL UNIQUE,
    asset_id TEXT NOT NULL,
    source_kind TEXT NOT NULL CHECK(source_kind IN ('file','host','system','application','agent')),
    collector TEXT NOT NULL,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info','low','medium','high','critical')),
    severity_rank INTEGER NOT NULL,
    event_ms INTEGER NOT NULL,
    ingested_ms INTEGER NOT NULL,
    summary TEXT NOT NULL CHECK(length(summary) <= 512),
    fields_json TEXT NOT NULL CHECK(length(fields_json) <= 65536),
    redacted_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX soc_events_time ON soc_events(event_ms DESC);
CREATE INDEX soc_events_asset_time ON soc_events(asset_id, event_ms DESC);
CREATE INDEX soc_events_category ON soc_events(category, action, event_ms DESC);

-- Per-collector ingestion accounting, including dropped and rejected events.
CREATE TABLE soc_ingest_stats (
    collector TEXT PRIMARY KEY,
    accepted INTEGER NOT NULL DEFAULT 0,
    duplicates INTEGER NOT NULL DEFAULT 0,
    rejected INTEGER NOT NULL DEFAULT 0,
    dropped INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    updated_ms INTEGER NOT NULL
);

CREATE TABLE soc_rules (
    id TEXT PRIMARY KEY,
    version INTEGER NOT NULL CHECK(version >= 1),
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    builtin INTEGER NOT NULL CHECK(builtin IN (0,1)),
    severity TEXT NOT NULL,
    definition_json TEXT NOT NULL CHECK(length(definition_json) <= 65536),
    definition_sha256 TEXT NOT NULL CHECK(length(definition_sha256) = 64),
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
-- Every version a rule ever had, so alerts stay traceable after edits.
CREATE TABLE soc_rule_versions (
    rule_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    definition_json TEXT NOT NULL,
    definition_sha256 TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    PRIMARY KEY(rule_id, version)
);

-- Individual rule hits, used for threshold windows and sequences.
CREATE TABLE soc_rule_matches (
    rule_id TEXT NOT NULL,
    rule_version INTEGER NOT NULL,
    step INTEGER NOT NULL DEFAULT 0,
    event_id TEXT NOT NULL REFERENCES soc_events(id) ON DELETE CASCADE,
    group_key TEXT NOT NULL,
    event_ms INTEGER NOT NULL,
    suppressed INTEGER NOT NULL DEFAULT 0 CHECK(suppressed IN (0,1)),
    PRIMARY KEY(rule_id, step, event_id)
);
CREATE INDEX soc_rule_matches_window ON soc_rule_matches(rule_id, group_key, step, event_ms);

CREATE TABLE soc_suppressions (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    group_key TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER,
    UNIQUE(rule_id, group_key)
);

CREATE TABLE soc_iocs (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('sha256','ip','domain','path','process_name')),
    value TEXT NOT NULL CHECK(length(value) BETWEEN 1 AND 512),
    severity TEXT NOT NULL,
    source TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    added_ms INTEGER NOT NULL,
    expires_ms INTEGER,
    UNIQUE(kind, value)
);

CREATE TABLE soc_alerts (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    rule_version INTEGER NOT NULL,
    asset_id TEXT NOT NULL,
    group_key TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    confidence REAL NOT NULL CHECK(confidence BETWEEN 0 AND 1),
    status TEXT NOT NULL CHECK(status IN ('open','acknowledged','false_positive','resolved')),
    event_count INTEGER NOT NULL DEFAULT 1,
    first_ms INTEGER NOT NULL,
    last_ms INTEGER NOT NULL,
    mitre_json TEXT NOT NULL DEFAULT '[]',
    evidence_json TEXT NOT NULL,
    incident_id TEXT,
    acknowledged_by TEXT,
    acknowledged_ms INTEGER,
    review_note TEXT,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX soc_alerts_open ON soc_alerts(rule_id, group_key, status, last_ms);
CREATE INDEX soc_alerts_time ON soc_alerts(last_ms DESC);

CREATE TABLE soc_alert_events (
    alert_id TEXT NOT NULL REFERENCES soc_alerts(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL REFERENCES soc_events(id) ON DELETE CASCADE,
    PRIMARY KEY(alert_id, event_id)
);

CREATE TABLE soc_incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open','investigating','contained','resolved','false_positive')),
    severity TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    confidence REAL NOT NULL CHECK(confidence BETWEEN 0 AND 1),
    assignee TEXT,
    first_ms INTEGER NOT NULL,
    last_ms INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX soc_incidents_asset ON soc_incidents(asset_id, status, last_ms DESC);

CREATE TABLE soc_incident_alerts (
    incident_id TEXT NOT NULL REFERENCES soc_incidents(id) ON DELETE CASCADE,
    alert_id TEXT NOT NULL REFERENCES soc_alerts(id) ON DELETE CASCADE,
    linked_ms INTEGER NOT NULL,
    PRIMARY KEY(incident_id, alert_id)
);

-- Append-only lifecycle history: state changes, notes, assignment, links.
CREATE TABLE soc_incident_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES soc_incidents(id) ON DELETE CASCADE,
    at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('created','state','note','assign','link','escalate','investigation','response')),
    from_value TEXT,
    to_value TEXT,
    note TEXT CHECK(note IS NULL OR length(note) <= 8000)
);
CREATE TRIGGER soc_incident_history_append_only BEFORE UPDATE ON soc_incident_history
BEGIN SELECT RAISE(ABORT, 'incident history is append-only'); END;

CREATE TABLE soc_fim_paths (
    id TEXT PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    recursive INTEGER NOT NULL CHECK(recursive IN (0,1)),
    exclusions_json TEXT NOT NULL DEFAULT '[]',
    max_files INTEGER NOT NULL CHECK(max_files BETWEEN 1 AND 200000),
    max_file_bytes INTEGER NOT NULL CHECK(max_file_bytes BETWEEN 1 AND 1073741824),
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    added_by TEXT NOT NULL,
    added_ms INTEGER NOT NULL,
    last_scan_ms INTEGER,
    last_file_count INTEGER
);

CREATE TABLE soc_fim_baseline (
    path_id TEXT NOT NULL REFERENCES soc_fim_paths(id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('file','symlink')),
    sha256 TEXT,
    size INTEGER NOT NULL,
    mtime_ms INTEGER NOT NULL,
    readonly INTEGER NOT NULL CHECK(readonly IN (0,1)),
    mode INTEGER,
    link_target TEXT,
    observed_ms INTEGER NOT NULL,
    PRIMARY KEY(path_id, file_path)
);

-- Latest inventory snapshot per asset and kind.
CREATE TABLE soc_inventory (
    asset_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('package','process','service','startup')),
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    publisher TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}',
    fingerprint TEXT NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    observed_ms INTEGER NOT NULL,
    PRIMARY KEY(asset_id, kind, name, location)
);

CREATE TABLE soc_advisories (
    id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    affected_json TEXT NOT NULL,
    cve_json TEXT NOT NULL DEFAULT '[]',
    cwe_json TEXT NOT NULL DEFAULT '[]',
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    source TEXT NOT NULL,
    published_ms INTEGER,
    imported_ms INTEGER NOT NULL
);
CREATE INDEX soc_advisories_package ON soc_advisories(package);

CREATE TABLE soc_vuln_observations (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    package TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    advisory_id TEXT NOT NULL REFERENCES soc_advisories(id) ON DELETE CASCADE,
    severity TEXT NOT NULL,
    risk_score REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open','fixed','accepted')),
    evidence_json TEXT NOT NULL,
    first_ms INTEGER NOT NULL,
    last_ms INTEGER NOT NULL,
    UNIQUE(asset_id, package, installed_version, advisory_id)
);

CREATE TABLE soc_posture_findings (
    asset_id TEXT NOT NULL,
    check_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pass','fail','unknown','unsupported')),
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT NOT NULL,
    cwe TEXT,
    observed_ms INTEGER NOT NULL,
    PRIMARY KEY(asset_id, check_id)
);

CREATE TABLE soc_investigations (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES soc_incidents(id) ON DELETE CASCADE,
    generator TEXT NOT NULL,
    report_json TEXT NOT NULL,
    evidence_refs INTEGER NOT NULL,
    rejected_claims INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL
);

CREATE TABLE soc_responses (
    id TEXT PRIMARY KEY,
    incident_id TEXT REFERENCES soc_incidents(id) ON DELETE SET NULL,
    action TEXT NOT NULL CHECK(action IN ('quarantine_file','fim_rebaseline','suppress_detection','add_ioc')),
    target_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('proposed','approved','rejected','executing','succeeded','failed','cancelled','rolled_back')),
    preview_json TEXT NOT NULL,
    preview_sha256 TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    approved_by TEXT,
    result_json TEXT,
    rollback_json TEXT,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);

-- Includes refused requests, so response_id is not a foreign key.
CREATE TABLE soc_response_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    response_id TEXT NOT NULL,
    at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TRIGGER soc_response_audit_append_only BEFORE UPDATE ON soc_response_audit
BEGIN SELECT RAISE(ABORT, 'response audit is append-only'); END;

CREATE TABLE soc_notifications (
    id TEXT PRIMARY KEY,
    dedup_key TEXT NOT NULL UNIQUE,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    incident_id TEXT,
    alert_id TEXT,
    created_ms INTEGER NOT NULL,
    acknowledged_ms INTEGER,
    acknowledged_by TEXT
);

CREATE TABLE soc_notification_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    notification_id TEXT NOT NULL REFERENCES soc_notifications(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('pending','delivered','failed')),
    error TEXT,
    at_ms INTEGER NOT NULL
);

-- Delivery channels. Secrets (webhook URLs, signing keys, SMTP passwords)
-- are never stored here: secret_ref names an OS credential-store entry
-- ("keyring:<id>") or an environment variable ("env:CODETWIN_SOC_...").
CREATE TABLE soc_notification_channels (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('webhook','email','os')),
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    min_severity TEXT NOT NULL CHECK(min_severity IN ('info','low','medium','high','critical')),
    config_json TEXT NOT NULL,
    secret_ref TEXT CHECK(secret_ref IS NULL OR secret_ref LIKE 'keyring:%' OR secret_ref LIKE 'env:CODETWIN!_SOC!_%' ESCAPE '!'),
    created_by TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);

-- Online advisory feed state: freshness, last error and a digest of what
-- was fetched, so stale or failed updates are visible.
CREATE TABLE soc_feed_state (
    source TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    last_attempt_ms INTEGER,
    last_success_ms INTEGER,
    last_error TEXT,
    packages_queried INTEGER NOT NULL DEFAULT 0,
    advisories INTEGER NOT NULL DEFAULT 0,
    content_sha256 TEXT
);

-- Remote endpoints. A device enrolls once with a single-use token (only
-- its SHA-256 is stored), then signs every request with its own Ed25519
-- key; sequence numbers only move forward (replay protection). Revoked
-- devices are refused on every request.
CREATE TABLE soc_fleet_tokens (
    id TEXT PRIMARY KEY,
    secret_sha256 TEXT NOT NULL,
    label TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    used_ms INTEGER,
    device_id TEXT
);

CREATE TABLE soc_fleet_devices (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES soc_assets(id),
    public_key TEXT NOT NULL,
    hostname TEXT NOT NULL,
    os TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active','revoked')),
    enrolled_ms INTEGER NOT NULL,
    last_seen_ms INTEGER,
    last_seq INTEGER NOT NULL DEFAULT 0,
    events_received INTEGER NOT NULL DEFAULT 0,
    key_rotated_ms INTEGER,
    revoked_ms INTEGER,
    revoked_by TEXT
);

CREATE TABLE soc_fleet_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    device_id TEXT,
    detail TEXT NOT NULL
);
CREATE TRIGGER soc_fleet_audit_append_only BEFORE UPDATE ON soc_fleet_audit
BEGIN SELECT RAISE(ABORT, 'soc_fleet_audit is append-only'); END;
CREATE TRIGGER soc_fleet_audit_no_delete BEFORE DELETE ON soc_fleet_audit
BEGIN SELECT RAISE(ABORT, 'soc_fleet_audit is append-only'); END;

CREATE TABLE soc_monitor_state (
    task TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    interval_secs INTEGER NOT NULL CHECK(interval_secs BETWEEN 10 AND 604800),
    running_since_ms INTEGER,
    last_run_ms INTEGER,
    last_success_ms INTEGER,
    last_error TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    next_due_ms INTEGER NOT NULL DEFAULT 0,
    cursor TEXT,
    last_summary TEXT
);

CREATE TABLE soc_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
