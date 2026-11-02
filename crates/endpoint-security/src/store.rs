//! Persistence and query API over the `soc_*` tables.
use std::collections::HashMap;

use rusqlite::{
    params, params_from_iter, types::Value as SqlValue, Connection, OptionalExtension, Row,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::detect::{refresh_incident, simulate, Detector, IngestReport, Rejection, SimulatedHit};
use crate::rules::{builtin_rules, compile, parse_rule_json, IocKind, IocSet, RuleDefinition};
use crate::schema::{normalize, valid_asset_id, RawEvent, SecurityEvent, Severity, SourceKind};
use crate::util::{new_id, now_ms, sha256_hex, stable_id, truncate};
use crate::{Result, SocError};

pub const MAX_BATCH: usize = 1000;
pub const DEFAULT_EVENT_RETENTION_DAYS: i64 = 30;
pub const DEFAULT_MAX_EVENTS: i64 = 500_000;
/// An agent that has not sent a heartbeat for this long is not running.
pub const AGENT_STALE_MS: i64 = 3 * 60 * 1000;

pub struct Soc<'a> {
    pub conn: &'a Connection,
}

pub(crate) fn setting_i64(conn: &Connection, key: &str, default: i64) -> Result<i64> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM soc_settings WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(value.and_then(|v| v.parse().ok()).unwrap_or(default))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_history(
    conn: &Connection,
    incident_id: &str,
    at_ms: i64,
    actor: &str,
    kind: &str,
    from: Option<&str>,
    to: Option<&str>,
    note: Option<&str>,
) -> Result<()> {
    conn.execute(
        "INSERT INTO soc_incident_history (incident_id, at_ms, actor, kind, from_value, to_value, note)
         VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![incident_id, at_ms, actor, kind, from, to, note.map(|n| truncate(n, 8000))],
    )?;
    Ok(())
}

/// Insert a deduplicated in-app notification; returns its id when new.
#[allow(clippy::too_many_arguments)]
pub(crate) fn notify(
    conn: &Connection,
    dedup_key: &str,
    severity: Severity,
    title: &str,
    body: &str,
    incident_id: Option<&str>,
    alert_id: Option<&str>,
    now: i64,
) -> Result<Option<String>> {
    let id = stable_id("ntf", dedup_key);
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO soc_notifications (id, dedup_key, severity, title, body, incident_id, alert_id, created_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![id, dedup_key, severity.as_str(), title, body, incident_id, alert_id, now],
    )?;
    if inserted == 0 {
        return Ok(None);
    }
    conn.execute(
        "INSERT INTO soc_notification_deliveries (notification_id, channel, attempt, state, at_ms)
         VALUES (?1, 'in_app', 1, 'delivered', ?2)",
        params![id, now],
    )?;
    Ok(Some(id))
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct EventFilter {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub min_severity: Option<Severity>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub since_ms: Option<i64>,
    #[serde(default)]
    pub until_ms: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AlertFilter {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub min_severity: Option<Severity>,
    #[serde(default)]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub since_ms: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertRecord {
    pub id: String,
    pub rule_id: String,
    pub rule_version: i64,
    pub asset_id: String,
    pub group_key: String,
    pub title: String,
    pub severity: String,
    pub confidence: f64,
    pub status: String,
    pub event_count: i64,
    pub first_ms: i64,
    pub last_ms: i64,
    pub mitre: Value,
    pub evidence: Value,
    pub incident_id: Option<String>,
    pub acknowledged_by: Option<String>,
    pub acknowledged_ms: Option<i64>,
    pub review_note: Option<String>,
    pub created_ms: i64,
    pub updated_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentRecord {
    pub id: String,
    pub title: String,
    pub asset_id: String,
    pub status: String,
    pub severity: String,
    pub confidence: f64,
    pub assignee: Option<String>,
    pub first_ms: i64,
    pub last_ms: i64,
    pub created_ms: i64,
    pub updated_ms: i64,
    pub alert_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntry {
    pub id: i64,
    pub at_ms: i64,
    pub actor: String,
    pub kind: String,
    pub from_value: Option<String>,
    pub to_value: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimelineEntry {
    pub event: SecurityEvent,
    pub alert_ids: Vec<String>,
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RootCauseCandidate {
    pub kind: String,
    pub value: String,
    pub basis: String,
    pub event_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentDetail {
    pub incident: IncidentRecord,
    pub alerts: Vec<AlertRecord>,
    pub timeline: Vec<TimelineEntry>,
    pub timeline_truncated: bool,
    pub history: Vec<HistoryEntry>,
    pub root_causes: Vec<RootCauseCandidate>,
    pub related_assets: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleRecord {
    pub definition: RuleDefinition,
    pub version: i64,
    pub enabled: bool,
    pub builtin: bool,
    pub sha256: String,
    pub updated_ms: i64,
    pub open_alerts: i64,
    pub compile_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssetRecord {
    pub id: String,
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    pub criticality: String,
    pub enrollment: String,
    pub enrolled_by: String,
    pub enrolled_ms: i64,
    pub last_seen_ms: Option<i64>,
    pub revoked_ms: Option<i64>,
    pub open_alerts: i64,
    pub open_incidents: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentRecord {
    pub id: String,
    pub asset_id: String,
    pub mode: String,
    pub privileged: bool,
    pub version: String,
    pub pid: Option<i64>,
    pub state: String,
    pub capabilities: Value,
    pub started_ms: i64,
    pub heartbeat_ms: i64,
    pub stopped_ms: Option<i64>,
    pub last_error: Option<String>,
    /// Running and heartbeat within [`AGENT_STALE_MS`].
    pub alive: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotificationRecord {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub body: String,
    pub incident_id: Option<String>,
    pub alert_id: Option<String>,
    pub created_ms: i64,
    pub acknowledged_ms: Option<i64>,
    pub acknowledged_by: Option<String>,
    pub deliveries: Vec<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IngestStat {
    pub collector: String,
    pub accepted: i64,
    pub duplicates: i64,
    pub rejected: i64,
    pub dropped: i64,
    pub last_error: Option<String>,
    pub updated_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub generated_ms: i64,
    pub events_24h: i64,
    pub events_by_severity_24h: HashMap<String, i64>,
    pub open_alerts_by_severity: HashMap<String, i64>,
    pub open_incidents_by_severity: HashMap<String, i64>,
    pub assets: i64,
    pub agents: Vec<AgentRecord>,
    pub background_monitoring_active: bool,
    pub unacknowledged_notifications: i64,
    pub ingest: Vec<IngestStat>,
    pub fim_paths: i64,
    pub open_vulnerabilities: i64,
    pub failing_posture_checks: i64,
    pub invalid_rules: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetentionReport {
    pub events_deleted: usize,
    pub matches_deleted: usize,
    pub alerts_deleted: usize,
    pub notifications_deleted: usize,
    pub cutoff_ms: i64,
}

fn event_from_row(r: &Row) -> rusqlite::Result<SecurityEvent> {
    let fields: String = r.get("fields_json")?;
    let redacted: String = r.get("redacted_json")?;
    let kind: String = r.get("source_kind")?;
    let severity: String = r.get("severity")?;
    Ok(SecurityEvent {
        id: r.get("id")?,
        schema_version: r.get("schema_version")?,
        dedup_key: r.get("dedup_key")?,
        asset_id: r.get("asset_id")?,
        source_kind: SourceKind::parse(&kind).unwrap_or(SourceKind::System),
        collector: r.get("collector")?,
        category: r.get("category")?,
        action: r.get("action")?,
        severity: Severity::parse(&severity).unwrap_or(Severity::Info),
        event_ms: r.get("event_ms")?,
        ingested_ms: r.get("ingested_ms")?,
        summary: r.get("summary")?,
        fields: serde_json::from_str::<Map<String, Value>>(&fields).unwrap_or_default(),
        redacted: serde_json::from_str(&redacted).unwrap_or_default(),
    })
}

const EVENT_COLUMNS: &str =
    "id, schema_version, dedup_key, asset_id, source_kind, collector, category, action,
    severity, event_ms, ingested_ms, summary, fields_json, redacted_json";

fn prefixed_event_columns() -> String {
    EVENT_COLUMNS
        .split(',')
        .map(|c| format!("e.{}", c.trim()))
        .collect::<Vec<_>>()
        .join(", ")
}

const ALERT_COLUMNS: &str = "id, rule_id, rule_version, asset_id, group_key, title, severity, confidence, status,
    event_count, first_ms, last_ms, mitre_json, evidence_json, incident_id, acknowledged_by, acknowledged_ms,
    review_note, created_ms, updated_ms";

fn alert_from_row(r: &Row) -> rusqlite::Result<AlertRecord> {
    let mitre: String = r.get(12)?;
    let evidence: String = r.get(13)?;
    Ok(AlertRecord {
        id: r.get(0)?,
        rule_id: r.get(1)?,
        rule_version: r.get(2)?,
        asset_id: r.get(3)?,
        group_key: r.get(4)?,
        title: r.get(5)?,
        severity: r.get(6)?,
        confidence: r.get(7)?,
        status: r.get(8)?,
        event_count: r.get(9)?,
        first_ms: r.get(10)?,
        last_ms: r.get(11)?,
        mitre: serde_json::from_str(&mitre).unwrap_or(Value::Null),
        evidence: serde_json::from_str(&evidence).unwrap_or(Value::Null),
        incident_id: r.get(14)?,
        acknowledged_by: r.get(15)?,
        acknowledged_ms: r.get(16)?,
        review_note: r.get(17)?,
        created_ms: r.get(18)?,
        updated_ms: r.get(19)?,
    })
}

const INCIDENT_COLUMNS: &str =
    "i.id, i.title, i.asset_id, i.status, i.severity, i.confidence, i.assignee,
    i.first_ms, i.last_ms, i.created_ms, i.updated_ms,
    (SELECT COUNT(*) FROM soc_incident_alerts ia WHERE ia.incident_id = i.id)";

fn incident_from_row(r: &Row) -> rusqlite::Result<IncidentRecord> {
    Ok(IncidentRecord {
        id: r.get(0)?,
        title: r.get(1)?,
        asset_id: r.get(2)?,
        status: r.get(3)?,
        severity: r.get(4)?,
        confidence: r.get(5)?,
        assignee: r.get(6)?,
        first_ms: r.get(7)?,
        last_ms: r.get(8)?,
        created_ms: r.get(9)?,
        updated_ms: r.get(10)?,
        alert_count: r.get(11)?,
    })
}

fn check_actor(actor: &str) -> Result<()> {
    if actor.trim().is_empty() || actor.len() > 120 {
        return Err(SocError::Invalid("actor must be 1-120 characters".into()));
    }
    Ok(())
}

const INCIDENT_STATES: &[&str] = &[
    "open",
    "investigating",
    "contained",
    "resolved",
    "false_positive",
];

fn transition_allowed(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        (
            "open",
            "investigating" | "contained" | "resolved" | "false_positive"
        ) | (
            "investigating",
            "open" | "contained" | "resolved" | "false_positive"
        ) | ("contained", "investigating" | "resolved" | "false_positive")
            | ("resolved", "open")
            | ("false_positive", "open")
    )
}

impl<'a> Soc<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    /// Install or upgrade built-in rules and default monitor tasks. Safe to
    /// call on every start; operator choices (enabled flags, intervals) are
    /// preserved.
    pub fn bootstrap(&self) -> Result<()> {
        let now = now_ms();
        let tx = self.conn.unchecked_transaction()?;
        for def in builtin_rules() {
            let compiled = compile(def).map_err(SocError::Invalid)?;
            let def = &compiled.definition;
            let existing: Option<(i64, String)> = tx
                .query_row(
                    "SELECT version, definition_sha256 FROM soc_rules WHERE id = ?1",
                    [&def.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let json = serde_json::to_string(def)?;
            match existing {
                None => {
                    tx.execute(
                        "INSERT INTO soc_rules (id, version, name, enabled, builtin, severity, definition_json,
                           definition_sha256, created_ms, updated_ms) VALUES (?1,?2,?3,?4,1,?5,?6,?7,?8,?8)",
                        params![def.id, def.version, def.name, def.enabled as i64, def.severity.as_str(), json, compiled.sha256, now],
                    )?;
                }
                Some((version, sha))
                    if (version as u32) < def.version
                        || (version as u32 == def.version && sha != compiled.sha256) =>
                {
                    tx.execute(
                        "UPDATE soc_rules SET version = ?2, name = ?3, severity = ?4, definition_json = ?5,
                           definition_sha256 = ?6, updated_ms = ?7 WHERE id = ?1",
                        params![def.id, def.version, def.name, def.severity.as_str(), json, compiled.sha256, now],
                    )?;
                }
                Some(_) => continue,
            }
            tx.execute(
                "INSERT OR REPLACE INTO soc_rule_versions (rule_id, version, definition_json, definition_sha256, created_ms)
                 VALUES (?1,?2,?3,?4,?5)",
                params![def.id, def.version, json, compiled.sha256, now],
            )?;
        }
        crate::monitor::install_default_tasks(&tx)?;
        tx.commit()?;
        Ok(())
    }

    // ---------------------------------------------------------------- assets

    /// Explicitly enroll this machine. Monitoring and event ingestion are
    /// refused for assets that were never enrolled.
    pub fn enroll_local_asset(
        &self,
        hostname: &str,
        os: &str,
        os_version: &str,
        actor: &str,
    ) -> Result<AssetRecord> {
        check_actor(actor)?;
        let hostname = hostname.trim();
        if hostname.is_empty() || hostname.len() > 255 {
            return Err(SocError::Invalid(
                "hostname must be 1-255 characters".into(),
            ));
        }
        let id: String = hostname
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                    c
                } else {
                    '-'
                }
            })
            .take(100)
            .collect();
        let id = format!("asset-{id}");
        let now = now_ms();
        self.conn.execute(
            "INSERT INTO soc_assets (id, hostname, os, os_version, enrollment, enrolled_by, enrolled_ms)
             VALUES (?1,?2,?3,?4,'local',?5,?6)
             ON CONFLICT(id) DO UPDATE SET revoked_ms = NULL, os = excluded.os, os_version = excluded.os_version",
            params![id, hostname, os, os_version, actor, now],
        )?;
        self.asset(&id)
    }

    pub fn revoke_asset(&self, asset_id: &str, actor: &str) -> Result<()> {
        check_actor(actor)?;
        let n = self.conn.execute(
            "UPDATE soc_assets SET revoked_ms = ?2 WHERE id = ?1 AND revoked_ms IS NULL",
            params![asset_id, now_ms()],
        )?;
        if n == 0 {
            return Err(SocError::NotFound(format!("active asset {asset_id}")));
        }
        Ok(())
    }

    pub fn set_asset_criticality(&self, asset_id: &str, criticality: &str) -> Result<()> {
        if !["low", "normal", "high", "critical"].contains(&criticality) {
            return Err(SocError::Invalid(
                "criticality must be low, normal, high or critical".into(),
            ));
        }
        let n = self.conn.execute(
            "UPDATE soc_assets SET criticality = ?2 WHERE id = ?1",
            params![asset_id, criticality],
        )?;
        if n == 0 {
            return Err(SocError::NotFound(format!("asset {asset_id}")));
        }
        Ok(())
    }

    pub fn asset(&self, asset_id: &str) -> Result<AssetRecord> {
        self.assets()?
            .into_iter()
            .find(|a| a.id == asset_id)
            .ok_or_else(|| SocError::NotFound(format!("asset {asset_id}")))
    }

    pub fn assets(&self) -> Result<Vec<AssetRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.hostname, a.os, a.os_version, a.criticality, a.enrollment, a.enrolled_by,
               a.enrolled_ms, a.last_seen_ms, a.revoked_ms,
               (SELECT COUNT(*) FROM soc_alerts x WHERE x.asset_id = a.id AND x.status IN ('open','acknowledged')),
               (SELECT COUNT(*) FROM soc_incidents x WHERE x.asset_id = a.id AND x.status IN ('open','investigating','contained'))
             FROM soc_assets a ORDER BY a.enrolled_ms",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(AssetRecord {
                id: r.get(0)?,
                hostname: r.get(1)?,
                os: r.get(2)?,
                os_version: r.get(3)?,
                criticality: r.get(4)?,
                enrollment: r.get(5)?,
                enrolled_by: r.get(6)?,
                enrolled_ms: r.get(7)?,
                last_seen_ms: r.get(8)?,
                revoked_ms: r.get(9)?,
                open_alerts: r.get(10)?,
                open_incidents: r.get(11)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn is_enrolled(&self, asset_id: &str) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM soc_assets WHERE id = ?1 AND revoked_ms IS NULL)",
            [asset_id],
            |r| r.get(0),
        )?)
    }

    // ---------------------------------------------------------------- agents

    pub fn register_agent(
        &self,
        asset_id: &str,
        mode: &str,
        privileged: bool,
        version: &str,
        capabilities: &Value,
    ) -> Result<String> {
        if !self.is_enrolled(asset_id)? {
            return Err(SocError::Refused(format!(
                "asset {asset_id} is not enrolled"
            )));
        }
        if !["desktop", "standalone", "service"].contains(&mode) {
            return Err(SocError::Invalid(
                "mode must be desktop, standalone or service".into(),
            ));
        }
        let id = new_id("agt", asset_id);
        let now = now_ms();
        self.conn.execute(
            "INSERT INTO soc_agents (id, asset_id, mode, privileged, version, pid, state, capabilities_json, started_ms, heartbeat_ms)
             VALUES (?1,?2,?3,?4,?5,?6,'running',?7,?8,?8)",
            params![id, asset_id, mode, privileged as i64, version, std::process::id() as i64, capabilities.to_string(), now],
        )?;
        Ok(id)
    }

    pub fn heartbeat(&self, agent_id: &str) -> Result<()> {
        let now = now_ms();
        let n = self.conn.execute(
            "UPDATE soc_agents SET heartbeat_ms = ?2, state = 'running' WHERE id = ?1",
            params![agent_id, now],
        )?;
        if n == 0 {
            return Err(SocError::NotFound(format!("agent {agent_id}")));
        }
        self.conn.execute(
            "UPDATE soc_assets SET last_seen_ms = ?2 WHERE id = (SELECT asset_id FROM soc_agents WHERE id = ?1)",
            params![agent_id, now],
        )?;
        Ok(())
    }

    pub fn stop_agent(&self, agent_id: &str, error: Option<&str>) -> Result<()> {
        self.conn.execute(
            "UPDATE soc_agents SET state = ?2, stopped_ms = ?3, last_error = ?4 WHERE id = ?1",
            params![
                agent_id,
                if error.is_some() {
                    "crashed"
                } else {
                    "stopped"
                },
                now_ms(),
                error
            ],
        )?;
        Ok(())
    }

    /// Agents that claim to be running but stopped heartbeating are marked
    /// crashed, so the UI never shows a dead agent as protecting the host.
    pub fn recover_stale_agents(&self) -> Result<usize> {
        Ok(self.conn.execute(
            "UPDATE soc_agents SET state = 'crashed', stopped_ms = heartbeat_ms,
               last_error = COALESCE(last_error, 'heartbeat lost (process exited without shutdown)')
             WHERE state = 'running' AND heartbeat_ms < ?1",
            [now_ms() - AGENT_STALE_MS],
        )?)
    }

    pub fn agents(&self) -> Result<Vec<AgentRecord>> {
        let now = now_ms();
        let mut stmt = self.conn.prepare(
            "SELECT id, asset_id, mode, privileged, version, pid, state, capabilities_json, started_ms,
               heartbeat_ms, stopped_ms, last_error FROM soc_agents ORDER BY heartbeat_ms DESC LIMIT 50",
        )?;
        let rows = stmt.query_map([], |r| {
            let caps: String = r.get(7)?;
            let state: String = r.get(6)?;
            let heartbeat: i64 = r.get(9)?;
            Ok(AgentRecord {
                id: r.get(0)?,
                asset_id: r.get(1)?,
                mode: r.get(2)?,
                privileged: r.get::<_, i64>(3)? == 1,
                version: r.get(4)?,
                pid: r.get(5)?,
                alive: state == "running" && now - heartbeat <= AGENT_STALE_MS,
                state,
                capabilities: serde_json::from_str(&caps).unwrap_or(Value::Null),
                started_ms: r.get(8)?,
                heartbeat_ms: heartbeat,
                stopped_ms: r.get(10)?,
                last_error: r.get(11)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ------------------------------------------------------------- ingestion

    /// Validate, deduplicate, persist and evaluate a batch of events in one
    /// transaction. Batches beyond [`MAX_BATCH`] are dropped and counted.
    pub fn ingest(&self, events: Vec<RawEvent>) -> Result<IngestReport> {
        let now = now_ms();
        let mut report = IngestReport::default();
        let tx = self.conn.unchecked_transaction()?;
        let detector = Detector::load(&tx, now)?;
        let mut stats: HashMap<String, (i64, i64, i64, i64, Option<String>)> = HashMap::new();
        let mut enrolled: HashMap<String, bool> = HashMap::new();
        for (index, raw) in events.into_iter().enumerate() {
            let collector = if raw.source.collector.len() <= 64 && !raw.source.collector.is_empty()
            {
                raw.source.collector.clone()
            } else {
                "invalid".into()
            };
            let stat = stats.entry(collector).or_default();
            if index >= MAX_BATCH {
                report.dropped += 1;
                stat.3 += 1;
                continue;
            }
            let ev = match normalize(raw, now) {
                Ok(ev) => ev,
                Err(reason) => {
                    stat.2 += 1;
                    stat.4 = Some(reason.clone());
                    report.rejected.push(Rejection { index, reason });
                    continue;
                }
            };
            let ok = match enrolled.get(&ev.asset_id) {
                Some(v) => *v,
                None => {
                    let v: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM soc_assets WHERE id = ?1 AND revoked_ms IS NULL)",
                        [&ev.asset_id],
                        |r| r.get(0),
                    )?;
                    enrolled.insert(ev.asset_id.clone(), v);
                    v
                }
            };
            if !ok {
                let reason = format!("asset {} is not enrolled", ev.asset_id);
                stat.2 += 1;
                stat.4 = Some(reason.clone());
                report.rejected.push(Rejection { index, reason });
                continue;
            }
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO soc_events (id, schema_version, dedup_key, asset_id, source_kind, collector,
                   category, action, severity, severity_rank, event_ms, ingested_ms, summary, fields_json, redacted_json)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
                params![
                    ev.id,
                    ev.schema_version,
                    ev.dedup_key,
                    ev.asset_id,
                    ev.source_kind.as_str(),
                    ev.collector,
                    ev.category,
                    ev.action,
                    ev.severity.as_str(),
                    ev.severity.rank(),
                    ev.event_ms,
                    ev.ingested_ms,
                    ev.summary,
                    crate::util::canonical_json(&Value::Object(ev.fields.clone())),
                    serde_json::to_string(&ev.redacted)?
                ],
            )?;
            if inserted == 0 {
                report.duplicates += 1;
                stat.1 += 1;
                continue;
            }
            report.accepted += 1;
            stat.0 += 1;
            report.event_ids.push(ev.id.clone());
            detector.process(&tx, &ev, now, &mut report)?;
        }
        for (collector, (accepted, duplicates, rejected, dropped, error)) in stats {
            tx.execute(
                "INSERT INTO soc_ingest_stats (collector, accepted, duplicates, rejected, dropped, last_error, updated_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(collector) DO UPDATE SET accepted = accepted + excluded.accepted,
                   duplicates = duplicates + excluded.duplicates, rejected = rejected + excluded.rejected,
                   dropped = dropped + excluded.dropped,
                   last_error = COALESCE(excluded.last_error, last_error), updated_ms = excluded.updated_ms",
                params![collector, accepted, duplicates, rejected, dropped, error, now],
            )?;
        }
        tx.commit()?;
        Ok(report)
    }

    /// Parse newline-delimited or array JSON into raw events for ingestion.
    pub fn parse_event_import(text: &str) -> Result<Vec<RawEvent>> {
        if text.len() > 16 * 1024 * 1024 {
            return Err(SocError::Invalid("import exceeds 16 MiB".into()));
        }
        let trimmed = text.trim_start();
        if trimmed.starts_with('[') {
            return serde_json::from_str(trimmed)
                .map_err(|e| SocError::Invalid(format!("event array: {e}")));
        }
        trimmed
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(i, l)| {
                serde_json::from_str(l)
                    .map_err(|e| SocError::Invalid(format!("line {}: {e}", i + 1)))
            })
            .collect()
    }

    pub fn events(&self, filter: &EventFilter) -> Result<Vec<SecurityEvent>> {
        let mut sql = format!("SELECT {EVENT_COLUMNS} FROM soc_events WHERE 1=1");
        let mut args: Vec<SqlValue> = Vec::new();
        if let Some(sev) = filter.min_severity {
            sql.push_str(" AND severity_rank >= ?");
            args.push(SqlValue::Integer(sev.rank()));
        }
        if let Some(c) = filter.category.as_deref().filter(|c| !c.is_empty()) {
            sql.push_str(" AND category = ?");
            args.push(SqlValue::Text(c.into()));
        }
        if let Some(a) = filter.asset_id.as_deref().filter(|a| !a.is_empty()) {
            sql.push_str(" AND asset_id = ?");
            args.push(SqlValue::Text(a.into()));
        }
        if let Some(s) = filter.since_ms {
            sql.push_str(" AND event_ms >= ?");
            args.push(SqlValue::Integer(s));
        }
        if let Some(u) = filter.until_ms {
            sql.push_str(" AND event_ms <= ?");
            args.push(SqlValue::Integer(u));
        }
        if let Some(q) = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
        {
            let escaped = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            sql.push_str(
                " AND (summary LIKE ? ESCAPE '\\' OR fields_json LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR id = ?)",
            );
            let like = format!("%{}%", truncate(&escaped, 200));
            args.push(SqlValue::Text(like.clone()));
            args.push(SqlValue::Text(like.clone()));
            args.push(SqlValue::Text(like));
            args.push(SqlValue::Text(q.into()));
        }
        sql.push_str(" ORDER BY event_ms DESC, id LIMIT ? OFFSET ?");
        args.push(SqlValue::Integer(
            filter.limit.unwrap_or(200).clamp(1, 1000),
        ));
        args.push(SqlValue::Integer(filter.offset.unwrap_or(0).max(0)));
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(args), event_from_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn event(&self, id: &str) -> Result<SecurityEvent> {
        self.conn
            .query_row(
                &format!("SELECT {EVENT_COLUMNS} FROM soc_events WHERE id = ?1"),
                [id],
                event_from_row,
            )
            .optional()?
            .ok_or_else(|| SocError::NotFound(format!("event {id}")))
    }

    pub fn ingest_stats(&self) -> Result<Vec<IngestStat>> {
        let mut stmt = self.conn.prepare(
            "SELECT collector, accepted, duplicates, rejected, dropped, last_error, updated_ms
             FROM soc_ingest_stats ORDER BY collector",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(IngestStat {
                collector: r.get(0)?,
                accepted: r.get(1)?,
                duplicates: r.get(2)?,
                rejected: r.get(3)?,
                dropped: r.get(4)?,
                last_error: r.get(5)?,
                updated_ms: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ----------------------------------------------------------------- rules

    pub fn rules(&self) -> Result<Vec<RuleRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT r.definition_json, r.version, r.enabled, r.builtin, r.definition_sha256, r.updated_ms,
               (SELECT COUNT(*) FROM soc_alerts a WHERE a.rule_id = r.id AND a.status IN ('open','acknowledged'))
             FROM soc_rules r ORDER BY r.builtin DESC, r.id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)? == 1,
                r.get::<_, i64>(3)? == 1,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (json, version, enabled, builtin, sha256, updated_ms, open_alerts) = row?;
            let definition: RuleDefinition = serde_json::from_str(&json)?;
            let compile_error = compile(definition.clone()).err();
            out.push(RuleRecord {
                definition,
                version,
                enabled,
                builtin,
                sha256,
                updated_ms,
                open_alerts,
                compile_error,
            });
        }
        Ok(out)
    }

    /// Create or update a custom rule. Built-in ids (`ct.` prefix) cannot be
    /// overwritten; changed definitions get the next version automatically.
    pub fn save_rule(&self, json: &str, actor: &str) -> Result<RuleRecord> {
        check_actor(actor)?;
        let mut def = parse_rule_json(json).map_err(SocError::Invalid)?;
        if def.id.starts_with("ct.") {
            return Err(SocError::Refused(
                "the ct. prefix is reserved for built-in rules".into(),
            ));
        }
        let existing: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT version, definition_sha256 FROM soc_rules WHERE id = ?1",
                [&def.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((version, _)) = &existing {
            def.version = (*version as u32) + 1;
        }
        let compiled = compile(def).map_err(SocError::Invalid)?;
        if let Some((version, sha)) = &existing {
            let mut same = compiled.definition.clone();
            same.version = *version as u32;
            if &same.sha256() == sha {
                return self.rule(&same.id);
            }
        }
        let def = &compiled.definition;
        let json = serde_json::to_string(def)?;
        let now = now_ms();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO soc_rules (id, version, name, enabled, builtin, severity, definition_json, definition_sha256, created_ms, updated_ms)
             VALUES (?1,?2,?3,?4,0,?5,?6,?7,?8,?8)
             ON CONFLICT(id) DO UPDATE SET version = excluded.version, name = excluded.name, enabled = excluded.enabled,
               severity = excluded.severity, definition_json = excluded.definition_json,
               definition_sha256 = excluded.definition_sha256, updated_ms = excluded.updated_ms",
            params![def.id, def.version, def.name, def.enabled as i64, def.severity.as_str(), json, compiled.sha256, now],
        )?;
        tx.execute(
            "INSERT INTO soc_rule_versions (rule_id, version, definition_json, definition_sha256, created_ms) VALUES (?1,?2,?3,?4,?5)",
            params![def.id, def.version, json, compiled.sha256, now],
        )?;
        tx.commit()?;
        self.rule(&def.id)
    }

    pub fn rule(&self, id: &str) -> Result<RuleRecord> {
        self.rules()?
            .into_iter()
            .find(|r| r.definition.id == id)
            .ok_or_else(|| SocError::NotFound(format!("rule {id}")))
    }

    pub fn set_rule_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE soc_rules SET enabled = ?2, updated_ms = ?3 WHERE id = ?1",
            params![id, enabled as i64, now_ms()],
        )?;
        if n == 0 {
            return Err(SocError::NotFound(format!("rule {id}")));
        }
        Ok(())
    }

    /// Test a rule definition against fixture events without persisting.
    pub fn test_rule(&self, rule_json: &str, events: Vec<RawEvent>) -> Result<Vec<SimulatedHit>> {
        let compiled = compile(parse_rule_json(rule_json).map_err(SocError::Invalid)?)
            .map_err(SocError::Invalid)?;
        if events.len() > MAX_BATCH {
            return Err(SocError::Invalid(format!(
                "at most {MAX_BATCH} fixture events"
            )));
        }
        let now = now_ms();
        let normalized = events
            .into_iter()
            .enumerate()
            .map(|(i, e)| {
                normalize(e, now).map_err(|r| SocError::Invalid(format!("fixture {i}: {r}")))
            })
            .collect::<Result<Vec<_>>>()?;
        let detector = Detector::load(self.conn, now)?;
        Ok(simulate(&compiled, &normalized, &detector.iocs))
    }

    // ------------------------------------------------------------------ iocs

    pub fn add_ioc(
        &self,
        kind: &str,
        value: &str,
        severity: Severity,
        source: &str,
        description: &str,
    ) -> Result<String> {
        let kind = IocKind::parse(kind)
            .ok_or_else(|| SocError::Invalid("unknown indicator kind".into()))?;
        let value = value.trim().to_ascii_lowercase();
        if value.is_empty() || value.len() > 512 {
            return Err(SocError::Invalid(
                "indicator value must be 1-512 characters".into(),
            ));
        }
        if kind == IocKind::Sha256
            && (value.len() != 64 || !value.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(SocError::Invalid(
                "sha256 indicators must be 64 hex characters".into(),
            ));
        }
        let id = stable_id("ioc", &format!("{}|{value}", kind.as_str()));
        self.conn.execute(
            "INSERT INTO soc_iocs (id, kind, value, severity, source, description, added_ms) VALUES (?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(kind, value) DO UPDATE SET severity = excluded.severity, source = excluded.source,
               description = excluded.description",
            params![id, kind.as_str(), value, severity.as_str(), truncate(source, 120), truncate(description, 500), now_ms()],
        )?;
        Ok(id)
    }

    pub fn remove_ioc(&self, id: &str) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM soc_iocs WHERE id = ?1", [id])?
            > 0)
    }

    pub fn iocs(&self) -> Result<Vec<Value>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, value, severity, source, description, added_ms, expires_ms FROM soc_iocs ORDER BY added_ms DESC LIMIT 1000",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?, "value": r.get::<_, String>(2)?,
                "severity": r.get::<_, String>(3)?, "source": r.get::<_, String>(4)?,
                "description": r.get::<_, String>(5)?, "added_ms": r.get::<_, i64>(6)?,
                "expires_ms": r.get::<_, Option<i64>>(7)?,
            }))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn ioc_set(&self) -> Result<IocSet> {
        Ok(Detector::load(self.conn, now_ms())?.iocs)
    }

    // ---------------------------------------------------------------- alerts

    pub fn alerts(&self, filter: &AlertFilter) -> Result<Vec<AlertRecord>> {
        let mut sql = format!("SELECT {ALERT_COLUMNS} FROM soc_alerts WHERE 1=1");
        let mut args: Vec<SqlValue> = Vec::new();
        if let Some(status) = filter.status.as_deref().filter(|s| !s.is_empty()) {
            if status == "active" {
                sql.push_str(" AND status IN ('open','acknowledged')");
            } else {
                sql.push_str(" AND status = ?");
                args.push(SqlValue::Text(status.into()));
            }
        }
        if let Some(sev) = filter.min_severity {
            sql.push_str(" AND severity_rank >= ?");
            args.push(SqlValue::Integer(sev.rank()));
        }
        if let Some(a) = filter.asset_id.as_deref().filter(|a| !a.is_empty()) {
            sql.push_str(" AND asset_id = ?");
            args.push(SqlValue::Text(a.into()));
        }
        if let Some(s) = filter.since_ms {
            sql.push_str(" AND last_ms >= ?");
            args.push(SqlValue::Integer(s));
        }
        sql.push_str(" ORDER BY last_ms DESC LIMIT ?");
        args.push(SqlValue::Integer(
            filter.limit.unwrap_or(200).clamp(1, 1000),
        ));
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(args), alert_from_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn alert(&self, id: &str) -> Result<AlertRecord> {
        self.conn
            .query_row(
                &format!("SELECT {ALERT_COLUMNS} FROM soc_alerts WHERE id = ?1"),
                [id],
                alert_from_row,
            )
            .optional()?
            .ok_or_else(|| SocError::NotFound(format!("alert {id}")))
    }

    /// Events by id, in the order given (missing ids are skipped).
    pub fn events_by_ids(&self, ids: &[String]) -> Result<Vec<SecurityEvent>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {EVENT_COLUMNS} FROM soc_events WHERE id = ?1"
        ))?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(ev) = stmt.query_row([id], event_from_row).optional()? {
                out.push(ev);
            }
        }
        Ok(out)
    }

    pub fn alert_events(&self, alert_id: &str) -> Result<Vec<SecurityEvent>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {} FROM soc_events e JOIN soc_alert_events ae ON ae.event_id = e.id
             WHERE ae.alert_id = ?1 ORDER BY e.event_ms LIMIT 500",
            prefixed_event_columns()
        ))?;
        let rows = stmt.query_map([alert_id], event_from_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn acknowledge_alert(&self, id: &str, actor: &str) -> Result<AlertRecord> {
        check_actor(actor)?;
        let n = self.conn.execute(
            "UPDATE soc_alerts SET status = 'acknowledged', acknowledged_by = ?2, acknowledged_ms = ?3, updated_ms = ?3
             WHERE id = ?1 AND status = 'open'",
            params![id, actor, now_ms()],
        )?;
        if n == 0 {
            let alert = self.alert(id)?;
            return Err(SocError::Refused(format!(
                "alert is {} and cannot be acknowledged",
                alert.status
            )));
        }
        self.alert(id)
    }

    /// Analyst false-positive review. Optionally suppresses the same rule
    /// and group for `suppress_days` so the noise does not return.
    pub fn mark_alert_false_positive(
        &self,
        id: &str,
        actor: &str,
        note: &str,
        suppress_days: Option<i64>,
    ) -> Result<AlertRecord> {
        check_actor(actor)?;
        if note.trim().is_empty() || note.len() > 2000 {
            return Err(SocError::Invalid(
                "a review note of 1-2000 characters is required".into(),
            ));
        }
        let alert = self.alert(id)?;
        if !["open", "acknowledged"].contains(&alert.status.as_str()) {
            return Err(SocError::Refused(format!(
                "alert is already {}",
                alert.status
            )));
        }
        let now = now_ms();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE soc_alerts SET status = 'false_positive', review_note = ?2, acknowledged_by = COALESCE(acknowledged_by, ?3),
               acknowledged_ms = COALESCE(acknowledged_ms, ?4), updated_ms = ?4 WHERE id = ?1",
            params![id, note, actor, now],
        )?;
        if let Some(days) = suppress_days {
            if !(1..=365).contains(&days) {
                return Err(SocError::Invalid("suppression must last 1-365 days".into()));
            }
            tx.execute(
                "INSERT INTO soc_suppressions (id, rule_id, group_key, reason, created_by, created_ms, expires_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(rule_id, group_key) DO UPDATE SET reason = excluded.reason, expires_ms = excluded.expires_ms",
                params![
                    stable_id("sup", &format!("{}|{}", alert.rule_id, alert.group_key)),
                    alert.rule_id,
                    alert.group_key,
                    note,
                    actor,
                    now,
                    now + days * 86_400_000
                ],
            )?;
        }
        if let Some(incident) = &alert.incident_id {
            record_history(
                &tx,
                incident,
                now,
                actor,
                "note",
                None,
                None,
                Some(&format!("Alert {id} reviewed as false positive: {note}")),
            )?;
        }
        tx.commit()?;
        self.alert(id)
    }

    pub fn suppressions(&self) -> Result<Vec<Value>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, rule_id, group_key, reason, created_by, created_ms, expires_ms FROM soc_suppressions ORDER BY created_ms DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?, "rule_id": r.get::<_, String>(1)?, "group_key": r.get::<_, String>(2)?,
                "reason": r.get::<_, String>(3)?, "created_by": r.get::<_, String>(4)?,
                "created_ms": r.get::<_, i64>(5)?, "expires_ms": r.get::<_, Option<i64>>(6)?,
            }))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ------------------------------------------------------------- incidents

    pub fn incidents(
        &self,
        status: Option<&str>,
        min_severity: Option<Severity>,
        limit: i64,
    ) -> Result<Vec<IncidentRecord>> {
        let mut sql = format!("SELECT {INCIDENT_COLUMNS} FROM soc_incidents i WHERE 1=1");
        let mut args: Vec<SqlValue> = Vec::new();
        match status.filter(|s| !s.is_empty()) {
            Some("active") => sql.push_str(" AND i.status IN ('open','investigating','contained')"),
            Some(s) => {
                sql.push_str(" AND i.status = ?");
                args.push(SqlValue::Text(s.into()));
            }
            None => {}
        }
        if let Some(sev) = min_severity {
            sql.push_str(" AND i.severity_rank >= ?");
            args.push(SqlValue::Integer(sev.rank()));
        }
        sql.push_str(" ORDER BY i.severity_rank DESC, i.last_ms DESC LIMIT ?");
        args.push(SqlValue::Integer(limit.clamp(1, 1000)));
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(args), incident_from_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn incident(&self, id: &str) -> Result<IncidentRecord> {
        self.conn
            .query_row(
                &format!("SELECT {INCIDENT_COLUMNS} FROM soc_incidents i WHERE i.id = ?1"),
                [id],
                incident_from_row,
            )
            .optional()?
            .ok_or_else(|| SocError::NotFound(format!("incident {id}")))
    }

    pub fn incident_detail(&self, id: &str) -> Result<IncidentDetail> {
        let incident = self.incident(id)?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {ALERT_COLUMNS} FROM soc_alerts WHERE incident_id = ?1 ORDER BY first_ms"
        ))?;
        let alerts = stmt
            .query_map([id], alert_from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        const LIMIT: usize = 500;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {}, group_concat(DISTINCT ae.alert_id), group_concat(DISTINCT a.rule_id)
             FROM soc_events e
             JOIN soc_alert_events ae ON ae.event_id = e.id
             JOIN soc_alerts a ON a.id = ae.alert_id
             WHERE a.incident_id = ?1
             GROUP BY e.id ORDER BY e.event_ms, e.id LIMIT {}",
            prefixed_event_columns(),
            LIMIT + 1
        ))?;
        let mut timeline = stmt
            .query_map([id], |r| {
                let alert_ids: String = r.get(14)?;
                let rule_ids: String = r.get(15)?;
                Ok(TimelineEntry {
                    event: event_from_row(r)?,
                    alert_ids: alert_ids.split(',').map(String::from).collect(),
                    rule_ids: rule_ids.split(',').map(String::from).collect(),
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let timeline_truncated = timeline.len() > LIMIT;
        timeline.truncate(LIMIT);
        let history = self.incident_history(id)?;
        let root_causes = root_cause_candidates(&timeline);
        let mut related_assets: Vec<String> =
            timeline.iter().map(|t| t.event.asset_id.clone()).collect();
        related_assets.sort();
        related_assets.dedup();
        Ok(IncidentDetail {
            incident,
            alerts,
            timeline,
            timeline_truncated,
            history,
            root_causes,
            related_assets,
        })
    }

    pub fn incident_history(&self, id: &str) -> Result<Vec<HistoryEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, at_ms, actor, kind, from_value, to_value, note FROM soc_incident_history
             WHERE incident_id = ?1 ORDER BY at_ms, id",
        )?;
        let rows = stmt.query_map([id], |r| {
            Ok(HistoryEntry {
                id: r.get(0)?,
                at_ms: r.get(1)?,
                actor: r.get(2)?,
                kind: r.get(3)?,
                from_value: r.get(4)?,
                to_value: r.get(5)?,
                note: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn set_incident_status(
        &self,
        id: &str,
        status: &str,
        actor: &str,
        note: Option<&str>,
    ) -> Result<IncidentRecord> {
        check_actor(actor)?;
        if !INCIDENT_STATES.contains(&status) {
            return Err(SocError::Invalid(format!(
                "unknown incident status {status:?}"
            )));
        }
        let current = self.incident(id)?;
        if !transition_allowed(&current.status, status) {
            return Err(SocError::Refused(format!(
                "cannot move an incident from {} to {status}",
                current.status
            )));
        }
        if matches!(status, "resolved" | "false_positive")
            && note.is_none_or(|n| n.trim().is_empty())
        {
            return Err(SocError::Invalid(
                "closing an incident requires a note".into(),
            ));
        }
        let now = now_ms();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE soc_incidents SET status = ?2, updated_ms = ?3 WHERE id = ?1",
            params![id, status, now],
        )?;
        let alert_status = match status {
            "resolved" => Some("resolved"),
            "false_positive" => Some("false_positive"),
            _ => None,
        };
        if let Some(s) = alert_status {
            tx.execute(
                "UPDATE soc_alerts SET status = ?2, updated_ms = ?3 WHERE incident_id = ?1 AND status IN ('open','acknowledged')",
                params![id, s, now],
            )?;
        }
        record_history(
            &tx,
            id,
            now,
            actor,
            "state",
            Some(&current.status),
            Some(status),
            note,
        )?;
        tx.commit()?;
        self.incident(id)
    }

    pub fn add_incident_note(&self, id: &str, actor: &str, note: &str) -> Result<()> {
        check_actor(actor)?;
        if note.trim().is_empty() || note.len() > 8000 {
            return Err(SocError::Invalid("note must be 1-8000 characters".into()));
        }
        self.incident(id)?;
        let now = now_ms();
        record_history(self.conn, id, now, actor, "note", None, None, Some(note))?;
        self.conn.execute(
            "UPDATE soc_incidents SET updated_ms = ?2 WHERE id = ?1",
            params![id, now],
        )?;
        Ok(())
    }

    pub fn assign_incident(
        &self,
        id: &str,
        assignee: Option<&str>,
        actor: &str,
    ) -> Result<IncidentRecord> {
        check_actor(actor)?;
        let assignee = assignee.map(str::trim).filter(|a| !a.is_empty());
        if assignee.is_some_and(|a| a.len() > 120) {
            return Err(SocError::Invalid(
                "assignee must be at most 120 characters".into(),
            ));
        }
        let current = self.incident(id)?;
        let now = now_ms();
        self.conn.execute(
            "UPDATE soc_incidents SET assignee = ?2, updated_ms = ?3 WHERE id = ?1",
            params![id, assignee, now],
        )?;
        record_history(
            self.conn,
            id,
            now,
            actor,
            "assign",
            current.assignee.as_deref(),
            assignee,
            None,
        )?;
        self.incident(id)
    }

    /// Re-run severity/time recomputation, e.g. after a manual link.
    pub fn refresh_incident(&self, id: &str) -> Result<()> {
        refresh_incident(self.conn, id, now_ms(), &mut IngestReport::default())
    }

    // --------------------------------------------------------- notifications

    pub fn notifications(
        &self,
        include_acknowledged: bool,
        limit: i64,
    ) -> Result<Vec<NotificationRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, severity, title, body, incident_id, alert_id, created_ms, acknowledged_ms, acknowledged_by
             FROM soc_notifications WHERE (?1 OR acknowledged_ms IS NULL) ORDER BY created_ms DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![include_acknowledged, limit.clamp(1, 500)], |r| {
            Ok(NotificationRecord {
                id: r.get(0)?,
                severity: r.get(1)?,
                title: r.get(2)?,
                body: r.get(3)?,
                incident_id: r.get(4)?,
                alert_id: r.get(5)?,
                created_ms: r.get(6)?,
                acknowledged_ms: r.get(7)?,
                acknowledged_by: r.get(8)?,
                deliveries: Vec::new(),
            })
        })?;
        let mut out = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        let mut stmt = self.conn.prepare(
            "SELECT channel, attempt, state, error, at_ms FROM soc_notification_deliveries WHERE notification_id = ?1 ORDER BY id",
        )?;
        for n in &mut out {
            n.deliveries = stmt
                .query_map([&n.id], |r| {
                    Ok(json!({
                        "channel": r.get::<_, String>(0)?, "attempt": r.get::<_, i64>(1)?,
                        "state": r.get::<_, String>(2)?, "error": r.get::<_, Option<String>>(3)?,
                        "at_ms": r.get::<_, i64>(4)?,
                    }))
                })?
                .collect::<std::result::Result<_, _>>()?;
        }
        Ok(out)
    }

    /// Notifications not yet delivered on `channel` (for desktop delivery).
    pub fn undelivered(
        &self,
        channel: &str,
        min_severity: Severity,
    ) -> Result<Vec<NotificationRecord>> {
        let all = self.notifications(false, 100)?;
        Ok(all
            .into_iter()
            .filter(|n| Severity::parse(&n.severity).unwrap_or(Severity::Info) >= min_severity)
            .filter(|n| {
                !n.deliveries
                    .iter()
                    .any(|d| d["channel"] == channel && d["state"] == "delivered")
            })
            .filter(|n| {
                n.deliveries
                    .iter()
                    .filter(|d| d["channel"] == channel)
                    .count()
                    < 3
            })
            .collect())
    }

    pub fn record_delivery(
        &self,
        notification_id: &str,
        channel: &str,
        error: Option<&str>,
    ) -> Result<()> {
        let attempt: i64 = self.conn.query_row(
            "SELECT COUNT(*) + 1 FROM soc_notification_deliveries WHERE notification_id = ?1 AND channel = ?2",
            params![notification_id, channel],
            |r| r.get(0),
        )?;
        self.conn.execute(
            "INSERT INTO soc_notification_deliveries (notification_id, channel, attempt, state, error, at_ms)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                notification_id,
                channel,
                attempt,
                if error.is_some() { "failed" } else { "delivered" },
                error.map(|e| truncate(e, 500)),
                now_ms()
            ],
        )?;
        Ok(())
    }

    pub fn acknowledge_notification(&self, id: &str, actor: &str) -> Result<()> {
        check_actor(actor)?;
        self.conn.execute(
            "UPDATE soc_notifications SET acknowledged_ms = ?2, acknowledged_by = ?3 WHERE id = ?1 AND acknowledged_ms IS NULL",
            params![id, now_ms(), actor],
        )?;
        Ok(())
    }

    // ------------------------------------------------------ settings/overview

    pub fn settings(&self) -> Result<HashMap<String, String>> {
        let mut stmt = self.conn.prepare("SELECT key, value FROM soc_settings")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut map: HashMap<String, String> = rows.collect::<std::result::Result<_, _>>()?;
        for (k, v) in [
            (
                "event_retention_days",
                DEFAULT_EVENT_RETENTION_DAYS.to_string(),
            ),
            ("max_events", DEFAULT_MAX_EVENTS.to_string()),
            (
                "correlation_window_secs",
                crate::detect::DEFAULT_CORRELATION_WINDOW_SECS.to_string(),
            ),
            ("desktop_notification_min_severity", "high".to_string()),
            ("osv_online_updates", "false".to_string()),
            (
                "osv_max_age_hours",
                crate::feeds::DEFAULT_MAX_AGE_HOURS.to_string(),
            ),
        ] {
            map.entry(k.to_string()).or_insert(v);
        }
        Ok(map)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let valid = match key {
            "event_retention_days" => value.parse::<i64>().is_ok_and(|v| (1..=3650).contains(&v)),
            "max_events" => value
                .parse::<i64>()
                .is_ok_and(|v| (1000..=50_000_000).contains(&v)),
            "correlation_window_secs" => value
                .parse::<i64>()
                .is_ok_and(|v| (60..=604_800).contains(&v)),
            "desktop_notification_min_severity" => Severity::parse(value).is_some(),
            // Sending package names to OSV.dev requires this explicit opt-in.
            "osv_online_updates" => value == "true" || value == "false",
            "osv_max_age_hours" => value.parse::<i64>().is_ok_and(|v| (1..=720).contains(&v)),
            _ => return Err(SocError::Invalid(format!("unknown setting {key:?}"))),
        };
        if !valid {
            return Err(SocError::Invalid(format!("value out of range for {key}")));
        }
        self.conn.execute(
            "INSERT INTO soc_settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Delete old events and matches. Events still referenced by an alert
    /// are kept as evidence until that alert itself ages out.
    pub fn apply_retention(&self) -> Result<RetentionReport> {
        let days = setting_i64(
            self.conn,
            "event_retention_days",
            DEFAULT_EVENT_RETENTION_DAYS,
        )?;
        let max_events = setting_i64(self.conn, "max_events", DEFAULT_MAX_EVENTS)?;
        let now = now_ms();
        let cutoff = now - days * 86_400_000;
        let alert_cutoff = now - (days * 3).max(90) * 86_400_000;
        let tx = self.conn.unchecked_transaction()?;
        let matches_deleted =
            tx.execute("DELETE FROM soc_rule_matches WHERE event_ms < ?1", [cutoff])?;
        let alerts_deleted = tx.execute(
            "DELETE FROM soc_alerts WHERE status IN ('resolved','false_positive') AND incident_id IS NULL AND updated_ms < ?1",
            [alert_cutoff],
        )?;
        let mut events_deleted = tx.execute(
            "DELETE FROM soc_events WHERE event_ms < ?1 AND id NOT IN (SELECT event_id FROM soc_alert_events)",
            [cutoff],
        )?;
        let total: i64 = tx.query_row("SELECT COUNT(*) FROM soc_events", [], |r| r.get(0))?;
        if total > max_events {
            events_deleted += tx.execute(
                "DELETE FROM soc_events WHERE id IN (SELECT id FROM soc_events WHERE id NOT IN
                   (SELECT event_id FROM soc_alert_events) ORDER BY event_ms LIMIT ?1)",
                [total - max_events],
            )?;
        }
        let notifications_deleted = tx.execute(
            "DELETE FROM soc_notifications WHERE acknowledged_ms IS NOT NULL AND created_ms < ?1",
            [alert_cutoff],
        )?;
        tx.commit()?;
        Ok(RetentionReport {
            events_deleted,
            matches_deleted,
            alerts_deleted,
            notifications_deleted,
            cutoff_ms: cutoff,
        })
    }

    pub fn overview(&self) -> Result<Overview> {
        let now = now_ms();
        let group = |sql: &str, arg: Option<i64>| -> Result<HashMap<String, i64>> {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = match arg {
                Some(a) => stmt
                    .query_map([a], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<std::result::Result<_, _>>()?,
                None => stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<std::result::Result<_, _>>()?,
            };
            Ok(rows)
        };
        let since = now - 86_400_000;
        let events_by_severity_24h = group(
            "SELECT severity, COUNT(*) FROM soc_events WHERE event_ms >= ?1 GROUP BY severity",
            Some(since),
        )?;
        let count = |sql: &str| -> Result<i64> { Ok(self.conn.query_row(sql, [], |r| r.get(0))?) };
        let agents = self.agents()?;
        let detector = Detector::load(self.conn, now)?;
        Ok(Overview {
            generated_ms: now,
            events_24h: events_by_severity_24h.values().sum(),
            events_by_severity_24h,
            open_alerts_by_severity: group(
                "SELECT severity, COUNT(*) FROM soc_alerts WHERE status IN ('open','acknowledged') GROUP BY severity",
                None,
            )?,
            open_incidents_by_severity: group(
                "SELECT severity, COUNT(*) FROM soc_incidents WHERE status IN ('open','investigating','contained') GROUP BY severity",
                None,
            )?,
            assets: count("SELECT COUNT(*) FROM soc_assets WHERE revoked_ms IS NULL")?,
            background_monitoring_active: agents.iter().any(|a| a.alive && a.mode != "desktop"),
            agents,
            unacknowledged_notifications: count("SELECT COUNT(*) FROM soc_notifications WHERE acknowledged_ms IS NULL")?,
            ingest: self.ingest_stats()?,
            fim_paths: count("SELECT COUNT(*) FROM soc_fim_paths WHERE enabled = 1")?,
            open_vulnerabilities: count("SELECT COUNT(*) FROM soc_vuln_observations WHERE status = 'open'")?,
            failing_posture_checks: count("SELECT COUNT(*) FROM soc_posture_findings WHERE status = 'fail'")?,
            invalid_rules: detector.invalid_rules,
        })
    }

    /// Events, alerts and incidents of one asset for its history view.
    pub fn asset_history(&self, asset_id: &str, limit: i64) -> Result<Value> {
        if !valid_asset_id(asset_id) {
            return Err(SocError::Invalid("invalid asset id".into()));
        }
        let asset = self.asset(asset_id)?;
        let events = self.events(&EventFilter {
            asset_id: Some(asset_id.into()),
            limit: Some(limit),
            ..Default::default()
        })?;
        let alerts = self.alerts(&AlertFilter {
            asset_id: Some(asset_id.into()),
            limit: Some(limit),
            ..Default::default()
        })?;
        let incidents: Vec<IncidentRecord> = self
            .incidents(None, None, 1000)?
            .into_iter()
            .filter(|i| i.asset_id == asset_id)
            .collect();
        Ok(json!({ "asset": asset, "events": events, "alerts": alerts, "incidents": incidents }))
    }

    /// Redacted JSON export of an incident with its evidence and audit trail.
    pub fn export_incident(&self, id: &str) -> Result<Value> {
        let detail = self.incident_detail(id)?;
        let investigations = crate::analyst::investigations(self.conn, id)?;
        let responses = crate::response::list(self.conn, Some(id))?;
        let body = json!({
            "format": "codetwin.incident.v1",
            "exported_ms": now_ms(),
            "detail": detail,
            "investigations": investigations,
            "responses": responses,
        });
        let digest = sha256_hex(crate::util::canonical_json(&body).as_bytes());
        Ok(json!({ "sha256": digest, "report": body }))
    }
}

/// Deterministic root-cause candidates: the earliest correlated event and
/// the most repeated actors/objects across the timeline. Each candidate
/// lists the events it is based on; none is asserted as the cause.
fn root_cause_candidates(timeline: &[TimelineEntry]) -> Vec<RootCauseCandidate> {
    let mut out = Vec::new();
    if let Some(first) = timeline.first() {
        out.push(RootCauseCandidate {
            kind: "earliest_activity".into(),
            value: first.event.summary.clone(),
            basis: "earliest event linked to this incident".into(),
            event_ids: vec![first.event.id.clone()],
        });
    }
    for (field, kind) in [
        ("user", "account"),
        ("process_name", "process"),
        ("path", "file"),
        ("source_ip", "source_address"),
        ("location", "startup_location"),
    ] {
        let mut counts: HashMap<String, Vec<String>> = HashMap::new();
        for t in timeline {
            if let Some(v) = t.event.fields.get(field).and_then(Value::as_str) {
                counts
                    .entry(v.to_string())
                    .or_default()
                    .push(t.event.id.clone());
            }
        }
        if let Some((value, ids)) = counts
            .into_iter()
            .max_by_key(|(v, ids)| (ids.len(), std::cmp::Reverse(v.clone())))
        {
            out.push(RootCauseCandidate {
                kind: kind.into(),
                basis: format!(
                    "appears in {} of {} correlated events",
                    ids.len(),
                    timeline.len()
                ),
                value,
                event_ids: ids.into_iter().take(20).collect(),
            });
        }
    }
    out
}
