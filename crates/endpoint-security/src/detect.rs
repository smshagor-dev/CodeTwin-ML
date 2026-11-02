//! Rule evaluation on newly ingested events, alert deduplication and
//! incident correlation. Runs inside the ingestion transaction so an event,
//! its matches, alerts and incident links commit together or not at all.
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::json;

use crate::rules::{compile, CompiledRule, IocKind, IocSet, RuleDefinition, RuleKind};
use crate::schema::{SecurityEvent, Severity};
use crate::store::{notify, record_history};
use crate::util::stable_id;
use crate::Result;

pub const ENGINE_ACTOR: &str = "detection-engine";
pub const DEFAULT_CORRELATION_WINDOW_SECS: i64 = 3600;
/// Distinct rules on one incident that raise its severity one level.
const ESCALATE_DISTINCT_RULES: i64 = 3;

#[derive(Debug, Default, Clone, Serialize)]
pub struct Rejection {
    pub index: usize,
    pub reason: String,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct IngestReport {
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: Vec<Rejection>,
    pub dropped: usize,
    pub suppressed: usize,
    pub event_ids: Vec<String>,
    pub alerts_created: Vec<String>,
    pub alerts_updated: Vec<String>,
    pub incidents_created: Vec<String>,
    pub incidents_updated: Vec<String>,
    pub notifications: Vec<String>,
}

pub struct Detector {
    pub rules: Vec<CompiledRule>,
    pub iocs: IocSet,
    pub correlation_window_ms: i64,
    /// Stored rules that no longer compile; they are skipped, not guessed at.
    pub invalid_rules: Vec<(String, String)>,
}

impl Detector {
    pub fn load(conn: &Connection, now: i64) -> Result<Self> {
        let mut rules = Vec::new();
        let mut invalid_rules = Vec::new();
        let mut stmt = conn
            .prepare("SELECT id, definition_json FROM soc_rules WHERE enabled = 1 ORDER BY id")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (id, json) = row?;
            match serde_json::from_str::<RuleDefinition>(&json)
                .map_err(|e| e.to_string())
                .and_then(compile)
            {
                Ok(rule) => rules.push(rule),
                Err(e) => invalid_rules.push((id, e)),
            }
        }
        let mut iocs = IocSet::default();
        let mut stmt = conn.prepare(
            "SELECT kind, value FROM soc_iocs WHERE expires_ms IS NULL OR expires_ms > ?1 LIMIT 200000",
        )?;
        let rows = stmt.query_map([now], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (kind, value) = row?;
            if let Some(kind) = IocKind::parse(&kind) {
                iocs.insert(kind, &value);
            }
        }
        let window_secs: i64 = crate::store::setting_i64(
            conn,
            "correlation_window_secs",
            DEFAULT_CORRELATION_WINDOW_SECS,
        )?;
        Ok(Self {
            rules,
            iocs,
            correlation_window_ms: window_secs.clamp(60, 7 * 86400) * 1000,
            invalid_rules,
        })
    }

    pub fn process(
        &self,
        conn: &Connection,
        ev: &SecurityEvent,
        now: i64,
        report: &mut IngestReport,
    ) -> Result<()> {
        for rule in &self.rules {
            match &rule.kind {
                RuleKind::Match(condition) => {
                    let mut trace = Vec::new();
                    if !condition.eval(ev, &self.iocs, &mut trace) {
                        continue;
                    }
                    let group = rule.group_key(ev);
                    if !record_match(conn, rule, 0, ev, &group, now)? {
                        report.suppressed += 1;
                        continue;
                    }
                    self.raise(
                        conn,
                        rule,
                        ev,
                        &group,
                        trace,
                        vec![ev.id.clone()],
                        now,
                        report,
                    )?;
                }
                RuleKind::Threshold(condition, threshold) => {
                    let mut trace = Vec::new();
                    if !condition.eval(ev, &self.iocs, &mut trace) {
                        continue;
                    }
                    let group = rule.group_key(ev);
                    if !record_match(conn, rule, 0, ev, &group, now)? {
                        report.suppressed += 1;
                        continue;
                    }
                    let since = ev.event_ms - threshold.window_secs as i64 * 1000;
                    let count: i64 = conn.query_row(
                        "SELECT COUNT(*) FROM soc_rule_matches WHERE rule_id = ?1 AND group_key = ?2
                         AND step = 0 AND suppressed = 0 AND event_ms BETWEEN ?3 AND ?4",
                        params![rule.definition.id, group, since, ev.event_ms],
                        |r| r.get(0),
                    )?;
                    if count < threshold.count as i64 {
                        continue;
                    }
                    let mut stmt = conn.prepare(
                        "SELECT event_id FROM soc_rule_matches WHERE rule_id = ?1 AND group_key = ?2
                         AND step = 0 AND suppressed = 0 AND event_ms BETWEEN ?3 AND ?4
                         ORDER BY event_ms LIMIT 200",
                    )?;
                    let ids = stmt
                        .query_map(
                            params![rule.definition.id, group, since, ev.event_ms],
                            |r| r.get(0),
                        )?
                        .collect::<std::result::Result<Vec<String>, _>>()?;
                    trace.push(format!(
                        "{count} matching events within {}s (threshold {})",
                        threshold.window_secs, threshold.count
                    ));
                    self.raise(conn, rule, ev, &group, trace, ids, now, report)?;
                }
                RuleKind::Sequence(steps, window_secs) => {
                    let group = rule.group_key(ev);
                    let last = steps.len() - 1;
                    let mut final_trace = None;
                    let mut suppressed = false;
                    for (i, step) in steps.iter().enumerate() {
                        let mut trace = Vec::new();
                        if !step.eval(ev, &self.iocs, &mut trace) {
                            continue;
                        }
                        if !record_match(conn, rule, i as i64, ev, &group, now)? {
                            suppressed = true;
                        }
                        if i == last {
                            final_trace = Some(trace);
                        }
                    }
                    if suppressed {
                        report.suppressed += 1;
                        continue;
                    }
                    let Some(mut trace) = final_trace else {
                        continue;
                    };
                    let floor = ev.event_ms - *window_secs as i64 * 1000;
                    let mut cursor = ev.event_ms;
                    let mut chain = vec![ev.id.clone()];
                    let mut complete = true;
                    for step in (0..last).rev() {
                        let found: Option<(String, i64)> = conn
                            .query_row(
                                "SELECT event_id, event_ms FROM soc_rule_matches
                                 WHERE rule_id = ?1 AND group_key = ?2 AND step = ?3 AND suppressed = 0
                                 AND event_ms <= ?4 AND event_ms >= ?5 AND event_id <> ?6
                                 ORDER BY event_ms DESC LIMIT 1",
                                params![rule.definition.id, group, step as i64, cursor, floor, ev.id],
                                |r| Ok((r.get(0)?, r.get(1)?)),
                            )
                            .optional()?;
                        match found {
                            Some((id, ms)) => {
                                chain.push(id);
                                cursor = ms;
                            }
                            None => {
                                complete = false;
                                break;
                            }
                        }
                    }
                    if !complete {
                        continue;
                    }
                    chain.reverse();
                    trace.push(format!(
                        "ordered sequence of {} steps completed within {}s",
                        steps.len(),
                        window_secs
                    ));
                    self.raise(conn, rule, ev, &group, trace, chain, now, report)?;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn raise(
        &self,
        conn: &Connection,
        rule: &CompiledRule,
        ev: &SecurityEvent,
        group: &str,
        trace: Vec<String>,
        event_ids: Vec<String>,
        now: i64,
        report: &mut IngestReport,
    ) -> Result<()> {
        let def = &rule.definition;
        let window_start = ev.event_ms - def.suppress_secs as i64 * 1000;
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM soc_alerts WHERE rule_id = ?1 AND group_key = ?2
                 AND status IN ('open','acknowledged') AND last_ms >= ?3
                 ORDER BY last_ms DESC LIMIT 1",
                params![def.id, group, window_start],
                |r| r.get(0),
            )
            .optional()?;
        let alert_id = match existing {
            Some(id) => {
                if !report.alerts_updated.contains(&id) && !report.alerts_created.contains(&id) {
                    report.alerts_updated.push(id.clone());
                }
                id
            }
            None => {
                let id = stable_id("alt", &format!("{}|{}|{}", def.id, group, ev.id));
                let evidence = json!({
                    "kind": "deterministic_rule_match",
                    "rule_id": def.id,
                    "rule_version": def.version,
                    "rule_sha256": rule.sha256,
                    "group_key": group,
                    "matched_conditions": trace,
                    "trigger_event_id": ev.id,
                    "event_ids": event_ids,
                });
                conn.execute(
                    "INSERT INTO soc_alerts (id, rule_id, rule_version, asset_id, group_key, title,
                       severity, severity_rank, confidence, status, event_count, first_ms, last_ms,
                       mitre_json, evidence_json, created_ms, updated_ms)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'open',0,?10,?10,?11,?12,?13,?13)",
                    params![
                        id,
                        def.id,
                        def.version,
                        ev.asset_id,
                        group,
                        format!("{} on {}", def.name, ev.asset_id),
                        def.severity.as_str(),
                        def.severity.rank(),
                        def.confidence,
                        ev.event_ms,
                        serde_json::to_string(&def.mitre)?,
                        evidence.to_string(),
                        now
                    ],
                )?;
                report.alerts_created.push(id.clone());
                id
            }
        };
        for event_id in &event_ids {
            conn.execute(
                "INSERT OR IGNORE INTO soc_alert_events (alert_id, event_id) VALUES (?1, ?2)",
                params![alert_id, event_id],
            )?;
        }
        conn.execute(
            "UPDATE soc_alerts SET
               event_count = (SELECT COUNT(*) FROM soc_alert_events WHERE alert_id = ?1),
               first_ms = (SELECT MIN(e.event_ms) FROM soc_alert_events ae JOIN soc_events e ON e.id = ae.event_id WHERE ae.alert_id = ?1),
               last_ms = (SELECT MAX(e.event_ms) FROM soc_alert_events ae JOIN soc_events e ON e.id = ae.event_id WHERE ae.alert_id = ?1),
               updated_ms = ?2
             WHERE id = ?1",
            params![alert_id, now],
        )?;
        self.correlate(conn, &alert_id, rule, ev, now, report)
    }

    fn correlate(
        &self,
        conn: &Connection,
        alert_id: &str,
        rule: &CompiledRule,
        ev: &SecurityEvent,
        now: i64,
        report: &mut IngestReport,
    ) -> Result<()> {
        let linked: Option<String> = conn.query_row(
            "SELECT incident_id FROM soc_alerts WHERE id = ?1",
            [alert_id],
            |r| r.get(0),
        )?;
        if let Some(incident_id) = linked {
            return refresh_incident(conn, &incident_id, now, report);
        }
        let candidate: Option<String> = conn
            .query_row(
                "SELECT id FROM soc_incidents WHERE asset_id = ?1
                 AND status IN ('open','investigating','contained') AND last_ms >= ?2
                 ORDER BY last_ms DESC LIMIT 1",
                params![ev.asset_id, ev.event_ms - self.correlation_window_ms],
                |r| r.get(0),
            )
            .optional()?;
        let def = &rule.definition;
        let incident_id = match candidate {
            Some(id) => id,
            None if def.severity >= Severity::Medium => {
                let id = stable_id("inc", alert_id);
                conn.execute(
                    "INSERT INTO soc_incidents (id, title, asset_id, status, severity, severity_rank,
                       confidence, first_ms, last_ms, created_ms, updated_ms)
                     VALUES (?1,?2,?3,'open',?4,?5,?6,?7,?7,?8,?8)",
                    params![
                        id,
                        format!("{} on {}", def.name, ev.asset_id),
                        ev.asset_id,
                        def.severity.as_str(),
                        def.severity.rank(),
                        def.confidence,
                        ev.event_ms,
                        now
                    ],
                )?;
                record_history(
                    conn,
                    &id,
                    now,
                    ENGINE_ACTOR,
                    "created",
                    None,
                    Some("open"),
                    Some(&format!("Opened from alert {alert_id} ({})", def.id)),
                )?;
                report.incidents_created.push(id.clone());
                if def.severity >= Severity::High {
                    if let Some(n) = notify(
                        conn,
                        &format!("incident:{id}:{}", def.severity.as_str()),
                        def.severity,
                        &format!("New {} incident: {}", def.severity.as_str(), def.name),
                        &format!("Asset {} — opened from alert {alert_id}.", ev.asset_id),
                        Some(&id),
                        Some(alert_id),
                        now,
                    )? {
                        report.notifications.push(n);
                    }
                }
                id
            }
            None => return Ok(()),
        };
        conn.execute(
            "INSERT OR IGNORE INTO soc_incident_alerts (incident_id, alert_id, linked_ms) VALUES (?1, ?2, ?3)",
            params![incident_id, alert_id, now],
        )?;
        conn.execute(
            "UPDATE soc_alerts SET incident_id = ?1 WHERE id = ?2",
            params![incident_id, alert_id],
        )?;
        record_history(
            conn,
            &incident_id,
            now,
            ENGINE_ACTOR,
            "link",
            None,
            Some(alert_id),
            Some(&format!(
                "Linked alert from rule {} v{}",
                def.id, def.version
            )),
        )?;
        refresh_incident(conn, &incident_id, now, report)
    }
}

/// Recompute an incident's time span, confidence and severity from its
/// linked alerts, escalating (never lowering) severity automatically.
pub fn refresh_incident(
    conn: &Connection,
    incident_id: &str,
    now: i64,
    report: &mut IngestReport,
) -> Result<()> {
    let (current_rank, title, asset_id): (i64, String, String) = conn.query_row(
        "SELECT severity_rank, title, asset_id FROM soc_incidents WHERE id = ?1",
        [incident_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let (max_rank, max_conf, first, last, distinct_rules): (i64, f64, i64, i64, i64) = conn.query_row(
        "SELECT MAX(severity_rank), MAX(confidence), MIN(first_ms), MAX(last_ms), COUNT(DISTINCT rule_id)
         FROM soc_alerts WHERE incident_id = ?1",
        [incident_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    let mut target = max_rank;
    let mut reason = format!(
        "highest linked alert severity is {}",
        Severity::from_rank(max_rank).as_str()
    );
    if distinct_rules >= ESCALATE_DISTINCT_RULES && target < Severity::Critical.rank() {
        target += 1;
        reason = format!("{distinct_rules} distinct detection rules correlated on this asset");
    }
    conn.execute(
        "UPDATE soc_incidents SET first_ms = MIN(first_ms, ?2), last_ms = MAX(last_ms, ?3),
           confidence = MAX(confidence, ?4), updated_ms = ?5 WHERE id = ?1",
        params![incident_id, first, last, max_conf, now],
    )?;
    if target > current_rank {
        let from = Severity::from_rank(current_rank);
        let to = Severity::from_rank(target);
        conn.execute(
            "UPDATE soc_incidents SET severity = ?2, severity_rank = ?3 WHERE id = ?1",
            params![incident_id, to.as_str(), to.rank()],
        )?;
        record_history(
            conn,
            incident_id,
            now,
            ENGINE_ACTOR,
            "escalate",
            Some(from.as_str()),
            Some(to.as_str()),
            Some(&format!("Severity raised: {reason}")),
        )?;
        if to >= Severity::High {
            if let Some(n) = notify(
                conn,
                &format!("incident:{incident_id}:{}", to.as_str()),
                to,
                &format!("Incident escalated to {}: {title}", to.as_str()),
                &format!("Asset {asset_id} — {reason}."),
                Some(incident_id),
                None,
                now,
            )? {
                report.notifications.push(n);
            }
        }
    }
    if !report.incidents_created.iter().any(|i| i == incident_id)
        && !report.incidents_updated.iter().any(|i| i == incident_id)
    {
        report.incidents_updated.push(incident_id.to_string());
    }
    Ok(())
}

/// Persist one rule hit. Returns false when an active suppression covers
/// the rule and group (the hit is still recorded, flagged as suppressed).
fn record_match(
    conn: &Connection,
    rule: &CompiledRule,
    step: i64,
    ev: &SecurityEvent,
    group: &str,
    now: i64,
) -> Result<bool> {
    let suppressed: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM soc_suppressions WHERE rule_id = ?1 AND group_key = ?2
         AND (expires_ms IS NULL OR expires_ms > ?3))",
        params![rule.definition.id, group, now],
        |r| r.get(0),
    )?;
    conn.execute(
        "INSERT OR IGNORE INTO soc_rule_matches (rule_id, rule_version, step, event_id, group_key, event_ms, suppressed)
         VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![
            rule.definition.id,
            rule.definition.version,
            step,
            ev.id,
            group,
            ev.event_ms,
            suppressed as i64
        ],
    )?;
    Ok(!suppressed)
}

#[derive(Debug, Clone, Serialize)]
pub struct SimulatedHit {
    pub event_index: usize,
    pub fired: bool,
    pub group_key: String,
    pub matched_conditions: Vec<String>,
}

/// Evaluate a rule against fixture events without touching storage, so a
/// custom rule can be tested before it is enabled. Events are processed in
/// time order; threshold and sequence state is kept in memory.
pub fn simulate(rule: &CompiledRule, events: &[SecurityEvent], iocs: &IocSet) -> Vec<SimulatedHit> {
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by_key(|&i| events[i].event_ms);
    let mut hits = Vec::new();
    // (group, step) -> event times that matched
    let mut state: std::collections::HashMap<(String, usize), Vec<i64>> = Default::default();
    for i in order {
        let ev = &events[i];
        let group = rule.group_key(ev);
        match &rule.kind {
            RuleKind::Match(c) => {
                let mut trace = Vec::new();
                if c.eval(ev, iocs, &mut trace) {
                    hits.push(SimulatedHit {
                        event_index: i,
                        fired: true,
                        group_key: group,
                        matched_conditions: trace,
                    });
                }
            }
            RuleKind::Threshold(c, t) => {
                let mut trace = Vec::new();
                if c.eval(ev, iocs, &mut trace) {
                    let times = state.entry((group.clone(), 0)).or_default();
                    times.push(ev.event_ms);
                    let since = ev.event_ms - t.window_secs as i64 * 1000;
                    let count = times.iter().filter(|&&t| t >= since).count();
                    hits.push(SimulatedHit {
                        event_index: i,
                        fired: count >= t.count as usize,
                        group_key: group,
                        matched_conditions: trace,
                    });
                }
            }
            RuleKind::Sequence(steps, window) => {
                let mut last_trace = None;
                for (s, step) in steps.iter().enumerate() {
                    let mut trace = Vec::new();
                    if step.eval(ev, iocs, &mut trace) {
                        state
                            .entry((group.clone(), s))
                            .or_default()
                            .push(ev.event_ms);
                        if s == steps.len() - 1 {
                            last_trace = Some(trace);
                        }
                    }
                }
                if let Some(trace) = last_trace {
                    let floor = ev.event_ms - *window as i64 * 1000;
                    let mut cursor = ev.event_ms;
                    let mut complete = true;
                    for s in (0..steps.len() - 1).rev() {
                        let found = state.get(&(group.clone(), s)).and_then(|ts| {
                            ts.iter()
                                .copied()
                                .filter(|&t| t <= cursor && t >= floor)
                                .max()
                        });
                        match found {
                            Some(t) => cursor = t,
                            None => {
                                complete = false;
                                break;
                            }
                        }
                    }
                    hits.push(SimulatedHit {
                        event_index: i,
                        fired: complete,
                        group_key: group,
                        matched_conditions: trace,
                    });
                }
            }
        }
    }
    hits
}
