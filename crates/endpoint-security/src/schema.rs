//! Versioned, normalized security event schema (v1).
//!
//! Collectors and importers submit [`RawEvent`]s; [`normalize`] validates
//! them, normalizes the timestamp, redacts sensitive values and derives a
//! deterministic dedup key and id. Only normalized events are persisted.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::redact::{redact_map, redact_text};
use crate::util::{canonical_json, sha256_hex, truncate};

pub const EVENT_SCHEMA_VERSION: u32 = 1;
const MAX_FIELDS: usize = 64;
const MAX_FIELDS_BYTES: usize = 32 * 1024;
const MAX_SUMMARY_CHARS: usize = 512;
/// 2000-01-01T00:00:00Z; anything earlier is a broken clock or a bad parse.
const MIN_EVENT_MS: i64 = 946_684_800_000;
const MAX_FUTURE_MS: i64 = 24 * 3600 * 1000;
const SKEW_NOTE_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn rank(self) -> i64 {
        self as i64
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }
    pub fn from_rank(rank: i64) -> Self {
        match rank {
            i64::MIN..=0 => Severity::Info,
            1 => Severity::Low,
            2 => Severity::Medium,
            3 => Severity::High,
            _ => Severity::Critical,
        }
    }
    pub fn bump(self) -> Self {
        Self::from_rank(self.rank() + 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    File,
    Host,
    System,
    Application,
    Agent,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::File => "file",
            SourceKind::Host => "host",
            SourceKind::System => "system",
            SourceKind::Application => "application",
            SourceKind::Agent => "agent",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "file" => SourceKind::File,
            "host" => SourceKind::Host,
            "system" => SourceKind::System,
            "application" => SourceKind::Application,
            "agent" => SourceKind::Agent,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventSource {
    pub kind: SourceKind,
    pub collector: String,
    #[serde(default)]
    pub host: Option<String>,
}

/// Epoch milliseconds (seconds are accepted and scaled) or RFC 3339 text.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Timestamp {
    Millis(i64),
    Text(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEvent {
    #[serde(default)]
    pub schema_version: Option<u32>,
    pub asset_id: String,
    pub source: EventSource,
    pub category: String,
    pub action: String,
    #[serde(default)]
    pub severity: Option<Severity>,
    pub timestamp: Timestamp,
    pub summary: String,
    #[serde(default)]
    pub fields: Map<String, Value>,
    #[serde(default)]
    pub dedup_key: Option<String>,
}

impl RawEvent {
    /// Convenience constructor used by native collectors.
    pub fn new(
        asset_id: &str,
        kind: SourceKind,
        collector: &str,
        category: &str,
        action: &str,
        event_ms: i64,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: Some(EVENT_SCHEMA_VERSION),
            asset_id: asset_id.into(),
            source: EventSource {
                kind,
                collector: collector.into(),
                host: None,
            },
            category: category.into(),
            action: action.into(),
            severity: None,
            timestamp: Timestamp::Millis(event_ms),
            summary: summary.into(),
            fields: Map::new(),
            dedup_key: None,
        }
    }
    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }
    pub fn field(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.fields.insert(key.into(), value.into());
        self
    }
    pub fn dedup(mut self, key: impl Into<String>) -> Self {
        self.dedup_key = Some(key.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecurityEvent {
    pub id: String,
    pub schema_version: u32,
    pub dedup_key: String,
    pub asset_id: String,
    pub source_kind: SourceKind,
    pub collector: String,
    pub category: String,
    pub action: String,
    pub severity: Severity,
    pub event_ms: i64,
    pub ingested_ms: i64,
    pub summary: String,
    pub fields: Map<String, Value>,
    pub redacted: Vec<String>,
}

fn valid_token(s: &str, max: usize, extra: &[char]) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || extra.contains(&c))
}

pub fn valid_asset_id(s: &str) -> bool {
    valid_token(s, 128, &['.', ':'])
}

pub fn parse_timestamp(ts: &Timestamp) -> Result<i64, String> {
    let ms = match ts {
        Timestamp::Millis(n) => *n,
        Timestamp::Text(text) => {
            let text = text.trim();
            if let Ok(n) = text.parse::<i64>() {
                n
            } else {
                chrono::DateTime::parse_from_rfc3339(text)
                    .map_err(|e| format!("timestamp is not RFC 3339 or epoch: {e}"))?
                    .timestamp_millis()
            }
        }
    };
    // Values below 1e11 can only be seconds (1e11 ms is 1973).
    Ok(if ms.abs() < 100_000_000_000 {
        ms * 1000
    } else {
        ms
    })
}

/// Validate and normalize one event. The error is a human-readable reason
/// suitable for rejection accounting; it never echoes field values.
pub fn normalize(raw: RawEvent, now_ms: i64) -> Result<SecurityEvent, String> {
    let version = raw.schema_version.unwrap_or(EVENT_SCHEMA_VERSION);
    if version != EVENT_SCHEMA_VERSION {
        return Err(format!("unsupported schema_version {version}"));
    }
    if !valid_asset_id(&raw.asset_id) {
        return Err("asset_id must be 1-128 characters of [A-Za-z0-9._:-]".into());
    }
    if !valid_token(&raw.source.collector, 64, &['.']) {
        return Err("source.collector must be 1-64 characters of [A-Za-z0-9._-]".into());
    }
    let lower = |s: &str| s.chars().all(|c| !c.is_ascii_uppercase());
    if !valid_token(&raw.category, 64, &['.']) || !lower(&raw.category) {
        return Err("category must be 1-64 lowercase characters of [a-z0-9._-]".into());
    }
    if !valid_token(&raw.action, 64, &['.']) || !lower(&raw.action) {
        return Err("action must be 1-64 lowercase characters of [a-z0-9._-]".into());
    }
    let summary = raw.summary.trim();
    if summary.is_empty() {
        return Err("summary is required".into());
    }
    if raw.fields.len() > MAX_FIELDS {
        return Err(format!("at most {MAX_FIELDS} top-level fields are allowed"));
    }
    if let Some(key) = raw.fields.keys().find(|k| !valid_token(k, 64, &['.'])) {
        return Err(format!(
            "field name {:?} must be 1-64 characters of [A-Za-z0-9._-]",
            truncate(key, 40)
        ));
    }
    let mut event_ms = parse_timestamp(&raw.timestamp)?;
    if event_ms < MIN_EVENT_MS {
        return Err("timestamp is before 2000-01-01".into());
    }
    if event_ms > now_ms + MAX_FUTURE_MS {
        return Err("timestamp is more than 24 hours in the future".into());
    }
    let mut fields = raw.fields;
    if event_ms > now_ms + SKEW_NOTE_MS {
        // Keep the event but record the skew and clamp to ingestion time so
        // time-window detections are not distorted by a fast clock.
        fields.insert("clock_skew_ms".into(), Value::from(event_ms - now_ms));
        event_ms = now_ms;
    }
    if let Some(host) = raw.source.host.filter(|h| !h.trim().is_empty()) {
        fields.insert("source_host".into(), Value::String(truncate(&host, 255)));
    }
    let mut redacted = Vec::new();
    redact_map(&mut fields, "", &mut redacted);
    let (summary, summary_redacted) = redact_text(summary);
    if summary_redacted {
        redacted.push("summary".into());
    }
    let fields_json = canonical_json(&Value::Object(fields.clone()));
    if fields_json.len() > MAX_FIELDS_BYTES {
        return Err(format!("fields exceed {MAX_FIELDS_BYTES} bytes"));
    }
    let dedup_key = match raw.dedup_key {
        Some(key) if !key.trim().is_empty() => {
            if key.len() > 256 {
                return Err("dedup_key exceeds 256 characters".into());
            }
            format!("{}|{}|{}", raw.asset_id, raw.source.collector, key.trim())
        }
        _ => sha256_hex(
            format!(
                "{}|{}|{}|{}|{}|{}|{}",
                raw.asset_id,
                raw.source.kind.as_str(),
                raw.source.collector,
                raw.category,
                raw.action,
                event_ms,
                fields_json
            )
            .as_bytes(),
        ),
    };
    let id = format!("evt_{}", &sha256_hex(dedup_key.as_bytes())[..24]);
    Ok(SecurityEvent {
        id,
        schema_version: version,
        dedup_key,
        asset_id: raw.asset_id,
        source_kind: raw.source.kind,
        collector: raw.source.collector,
        category: raw.category,
        action: raw.action,
        severity: raw.severity.unwrap_or(Severity::Info),
        event_ms,
        ingested_ms: now_ms,
        summary: truncate(&summary, MAX_SUMMARY_CHARS),
        fields,
        redacted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw() -> RawEvent {
        RawEvent::new(
            "host-1",
            SourceKind::Host,
            "test",
            "auth",
            "login_failed",
            1_700_000_000,
            "x",
        )
    }

    #[test]
    fn scales_seconds_and_parses_rfc3339() {
        let now = 1_800_000_000_000;
        let ev = normalize(raw(), now).unwrap();
        assert_eq!(ev.event_ms, 1_700_000_000_000);
        let mut r = raw();
        r.timestamp = Timestamp::Text("2023-11-14T22:13:20Z".into());
        assert_eq!(normalize(r, now).unwrap().event_ms, 1_700_000_000_000);
    }

    #[test]
    fn rejects_bad_identity_and_time() {
        let now = 1_800_000_000_000;
        let mut r = raw();
        r.asset_id = "bad id with spaces".into();
        assert!(normalize(r, now).is_err());
        let mut r = raw();
        r.category = "Auth".into();
        assert!(normalize(r, now).is_err());
        let mut r = raw();
        r.timestamp = Timestamp::Millis(now + 2 * MAX_FUTURE_MS);
        assert!(normalize(r, now).is_err());
        let mut r = raw();
        r.timestamp = Timestamp::Text("yesterday".into());
        assert!(normalize(r, now).is_err());
        let mut r = raw();
        r.schema_version = Some(2);
        assert!(normalize(r, now).is_err());
    }

    #[test]
    fn identical_events_share_a_dedup_key() {
        let now = 1_800_000_000_000;
        let a = normalize(raw().field("user", "bob"), now).unwrap();
        let b = normalize(raw().field("user", "bob"), now + 5).unwrap();
        let c = normalize(raw().field("user", "eve"), now).unwrap();
        assert_eq!(a.id, b.id);
        assert_ne!(a.id, c.id);
    }

    #[test]
    fn clamps_and_records_small_clock_skew() {
        let now = 1_800_000_000_000;
        let mut r = raw();
        r.timestamp = Timestamp::Millis(now + 3_600_000);
        let ev = normalize(r, now).unwrap();
        assert_eq!(ev.event_ms, now);
        assert_eq!(ev.fields["clock_skew_ms"], 3_600_000);
    }
}
