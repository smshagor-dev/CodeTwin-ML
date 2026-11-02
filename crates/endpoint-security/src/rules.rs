//! Declarative, versioned detection rules.
//!
//! A rule is data: a condition tree over normalized event fields, optionally
//! a count threshold within a time window, or an ordered sequence of
//! conditions. Nothing in the language can run a command, load code or reach
//! the network, and validation bounds regex size, nesting and list lengths.
//!
//! Built-in rules are CodeTwin's own; they are not derived from Sigma or any
//! other rule corpus.
use std::collections::{HashMap, HashSet};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::schema::{SecurityEvent, Severity};
use crate::util::{canonical_json, sha256_hex, truncate};

const MAX_DEPTH: usize = 8;
const MAX_LEAVES: usize = 64;
const MAX_LIST: usize = 256;
const MAX_STRING: usize = 1024;
const MAX_REGEX_BYTES: usize = 1 << 18;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MitreRef {
    pub technique: String,
    pub tactic: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    pub count: u32,
    pub window_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Sequence {
    pub steps: Vec<Value>,
    pub window_secs: u64,
}

fn yes() -> bool {
    true
}
fn default_suppress() -> u64 {
    3600
}

/// The persisted, user-visible rule definition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuleDefinition {
    pub id: String,
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    pub confidence: f64,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub mitre: Vec<MitreRef>,
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub condition: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<Threshold>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<Sequence>,
    #[serde(default)]
    pub group_by: Vec<String>,
    #[serde(default = "default_suppress")]
    pub suppress_secs: u64,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Investigation guidance shown to analysts; plain text, never executed.
    #[serde(default)]
    pub playbook: Vec<String>,
}

impl RuleDefinition {
    pub fn sha256(&self) -> String {
        sha256_hex(canonical_json(&serde_json::to_value(self).expect("rule serializes")).as_bytes())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Sha256,
    Ip,
    Domain,
    Path,
    ProcessName,
}

impl IocKind {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "sha256" => IocKind::Sha256,
            "ip" => IocKind::Ip,
            "domain" => IocKind::Domain,
            "path" => IocKind::Path,
            "process_name" => IocKind::ProcessName,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            IocKind::Sha256 => "sha256",
            IocKind::Ip => "ip",
            IocKind::Domain => "domain",
            IocKind::Path => "path",
            IocKind::ProcessName => "process_name",
        }
    }
}

/// Indicator values loaded for one evaluation pass, lowercased.
#[derive(Debug, Default, Clone)]
pub struct IocSet {
    pub values: HashMap<IocKind, HashSet<String>>,
}

impl IocSet {
    pub fn contains(&self, kind: IocKind, value: &str) -> bool {
        self.values
            .get(&kind)
            .is_some_and(|set| set.contains(&value.trim().to_ascii_lowercase()))
    }
    pub fn insert(&mut self, kind: IocKind, value: &str) {
        self.values
            .entry(kind)
            .or_default()
            .insert(value.trim().to_ascii_lowercase());
    }
}

#[derive(Debug, Clone)]
pub enum Op {
    Eq(Value),
    Ne(Value),
    In(Vec<Value>),
    Contains(String),
    StartsWith(String),
    EndsWith(String),
    Regex(Regex),
    Gt(f64),
    Gte(f64),
    Lt(f64),
    Lte(f64),
    Exists,
    Ioc(IocKind),
}

#[derive(Debug, Clone)]
pub enum Condition {
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
    Leaf { field: String, op: Op, text: String },
}

pub fn valid_field_path(path: &str) -> bool {
    const TOP: &[&str] = &[
        "asset_id",
        "category",
        "action",
        "severity",
        "source.kind",
        "source.collector",
        "summary",
    ];
    if TOP.contains(&path) {
        return true;
    }
    let Some(rest) = path.strip_prefix("fields.") else {
        return false;
    };
    let segments: Vec<&str> = rest.split('.').collect();
    segments.len() <= 6
        && segments.iter().all(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        })
}

pub fn resolve(event: &SecurityEvent, path: &str) -> Option<Value> {
    Some(match path {
        "asset_id" => Value::String(event.asset_id.clone()),
        "category" => Value::String(event.category.clone()),
        "action" => Value::String(event.action.clone()),
        "severity" => Value::String(event.severity.as_str().into()),
        "source.kind" => Value::String(event.source_kind.as_str().into()),
        "source.collector" => Value::String(event.collector.clone()),
        "summary" => Value::String(event.summary.clone()),
        _ => {
            let rest = path.strip_prefix("fields.")?;
            let mut segments = rest.split('.');
            let mut current = event.fields.get(segments.next()?)?;
            for segment in segments {
                current = current.as_object()?.get(segment)?;
            }
            current.clone()
        }
    })
}

fn check_string(value: &Value, what: &str) -> Result<String, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{what} requires a string value"))?;
    if s.len() > MAX_STRING {
        return Err(format!("{what} value exceeds {MAX_STRING} characters"));
    }
    Ok(s.to_string())
}

fn check_scalar(value: &Value) -> Result<(), String> {
    match value {
        Value::String(s) if s.len() <= MAX_STRING => Ok(()),
        Value::String(_) => Err(format!("value exceeds {MAX_STRING} characters")),
        Value::Number(_) | Value::Bool(_) => Ok(()),
        _ => Err("comparison values must be strings, numbers or booleans".into()),
    }
}

fn parse_condition(value: &Value, depth: usize, leaves: &mut usize) -> Result<Condition, String> {
    if depth > MAX_DEPTH {
        return Err(format!("conditions nest deeper than {MAX_DEPTH}"));
    }
    let object = value
        .as_object()
        .ok_or("each condition must be a JSON object")?;
    let list = |v: &Value, leaves: &mut usize| -> Result<Vec<Condition>, String> {
        let items = v.as_array().ok_or("all/any require an array")?;
        if items.is_empty() {
            return Err("all/any require at least one condition".into());
        }
        items
            .iter()
            .map(|c| parse_condition(c, depth + 1, leaves))
            .collect()
    };
    if object.len() == 1 {
        if let Some(v) = object.get("all") {
            return Ok(Condition::All(list(v, leaves)?));
        }
        if let Some(v) = object.get("any") {
            return Ok(Condition::Any(list(v, leaves)?));
        }
        if let Some(v) = object.get("not") {
            return Ok(Condition::Not(Box::new(parse_condition(
                v,
                depth + 1,
                leaves,
            )?)));
        }
    }
    if let Some(unknown) = object
        .keys()
        .find(|k| !["field", "op", "value"].contains(&k.as_str()))
    {
        return Err(format!("unknown condition key {unknown:?}"));
    }
    *leaves += 1;
    if *leaves > MAX_LEAVES {
        return Err(format!(
            "a rule may contain at most {MAX_LEAVES} conditions"
        ));
    }
    let field = object
        .get("field")
        .and_then(Value::as_str)
        .ok_or("condition requires a string \"field\"")?;
    if !valid_field_path(field) {
        return Err(format!(
            "unknown or malformed field path {:?}",
            truncate(field, 80)
        ));
    }
    let op_name = object
        .get("op")
        .and_then(Value::as_str)
        .ok_or("condition requires a string \"op\"")?;
    let value = object.get("value").cloned().unwrap_or(Value::Null);
    let number = |v: &Value| {
        v.as_f64()
            .ok_or_else(|| format!("{op_name} requires a number"))
    };
    let op = match op_name {
        "eq" => {
            check_scalar(&value)?;
            Op::Eq(value.clone())
        }
        "ne" => {
            check_scalar(&value)?;
            Op::Ne(value.clone())
        }
        "in" => {
            let items = value.as_array().ok_or("in requires an array value")?;
            if items.is_empty() || items.len() > MAX_LIST {
                return Err(format!("in requires 1-{MAX_LIST} values"));
            }
            for item in items {
                check_scalar(item)?;
            }
            Op::In(items.clone())
        }
        "contains" => Op::Contains(check_string(&value, "contains")?.to_lowercase()),
        "starts_with" => Op::StartsWith(check_string(&value, "starts_with")?.to_lowercase()),
        "ends_with" => Op::EndsWith(check_string(&value, "ends_with")?.to_lowercase()),
        "regex" => {
            let pattern = check_string(&value, "regex")?;
            Op::Regex(
                RegexBuilder::new(&pattern)
                    .size_limit(MAX_REGEX_BYTES)
                    .dfa_size_limit(MAX_REGEX_BYTES)
                    .build()
                    .map_err(|e| format!("invalid regex: {}", truncate(&e.to_string(), 200)))?,
            )
        }
        "gt" => Op::Gt(number(&value)?),
        "gte" => Op::Gte(number(&value)?),
        "lt" => Op::Lt(number(&value)?),
        "lte" => Op::Lte(number(&value)?),
        "exists" => Op::Exists,
        "ioc" => Op::Ioc(
            value
                .as_str()
                .and_then(IocKind::parse)
                .ok_or("ioc requires one of sha256, ip, domain, path, process_name")?,
        ),
        other => return Err(format!("unknown operator {:?}", truncate(other, 40))),
    };
    let text = format!("{field} {op_name} {}", truncate(&value.to_string(), 120));
    Ok(Condition::Leaf {
        field: field.to_string(),
        op,
        text,
    })
}

fn loose_eq(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::String(a), Value::String(b)) => a.eq_ignore_ascii_case(b),
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::String(a), Value::Number(b)) => a.parse::<f64>().ok() == b.as_f64(),
        (a, b) => a == b,
    }
}

fn as_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

impl Condition {
    /// Evaluates the condition; leaf conditions that matched are appended
    /// to `trace` as deterministic evidence.
    pub fn eval(&self, event: &SecurityEvent, iocs: &IocSet, trace: &mut Vec<String>) -> bool {
        match self {
            Condition::All(items) => {
                let mark = trace.len();
                let ok = items.iter().all(|c| c.eval(event, iocs, trace));
                if !ok {
                    trace.truncate(mark);
                }
                ok
            }
            Condition::Any(items) => items.iter().any(|c| c.eval(event, iocs, trace)),
            Condition::Not(inner) => {
                let mut scratch = Vec::new();
                let ok = !inner.eval(event, iocs, &mut scratch);
                if ok {
                    trace.push(format!(
                        "not ({})",
                        scratch.join(", ").chars().take(200).collect::<String>()
                    ));
                }
                ok
            }
            Condition::Leaf { field, op, text } => {
                let actual = resolve(event, field);
                let ok = match (op, actual.as_ref()) {
                    (Op::Exists, a) => a.is_some_and(|v| !v.is_null()),
                    (_, None) => false,
                    (Op::Eq(expected), Some(a)) => loose_eq(a, expected),
                    (Op::Ne(expected), Some(a)) => !loose_eq(a, expected),
                    (Op::In(options), Some(a)) => options.iter().any(|o| loose_eq(a, o)),
                    (Op::Contains(n), Some(a)) => {
                        as_text(a).is_some_and(|t| t.to_lowercase().contains(n.as_str()))
                    }
                    (Op::StartsWith(n), Some(a)) => {
                        as_text(a).is_some_and(|t| t.to_lowercase().starts_with(n.as_str()))
                    }
                    (Op::EndsWith(n), Some(a)) => {
                        as_text(a).is_some_and(|t| t.to_lowercase().ends_with(n.as_str()))
                    }
                    (Op::Regex(re), Some(a)) => as_text(a).is_some_and(|t| re.is_match(&t)),
                    (Op::Gt(n), Some(a)) => numeric(a).is_some_and(|v| v > *n),
                    (Op::Gte(n), Some(a)) => numeric(a).is_some_and(|v| v >= *n),
                    (Op::Lt(n), Some(a)) => numeric(a).is_some_and(|v| v < *n),
                    (Op::Lte(n), Some(a)) => numeric(a).is_some_and(|v| v <= *n),
                    (Op::Ioc(kind), Some(a)) => {
                        as_text(a).is_some_and(|t| iocs.contains(*kind, &t))
                    }
                };
                if ok {
                    let shown = actual
                        .as_ref()
                        .and_then(as_text)
                        .map(|t| truncate(&t, 160))
                        .unwrap_or_default();
                    trace.push(format!("{text} (observed {shown:?})"));
                }
                ok
            }
        }
    }
}

fn numeric(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
}

#[derive(Debug, Clone)]
pub enum RuleKind {
    Match(Condition),
    Threshold(Condition, Threshold),
    Sequence(Vec<Condition>, u64),
}

/// A validated rule ready to evaluate.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub definition: RuleDefinition,
    pub sha256: String,
    pub kind: RuleKind,
    pub group_by: Vec<String>,
}

impl CompiledRule {
    pub fn group_key(&self, event: &SecurityEvent) -> String {
        let key = self
            .group_by
            .iter()
            .map(|field| {
                let v = resolve(event, field)
                    .and_then(|v| as_text(&v))
                    .unwrap_or_else(|| "-".into());
                format!("{field}={}", v.to_lowercase())
            })
            .collect::<Vec<_>>()
            .join("|");
        if key.len() > 512 {
            format!("sha256:{}", sha256_hex(key.as_bytes()))
        } else {
            key
        }
    }
}

fn valid_rule_id(id: &str) -> bool {
    (3..=96).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

fn valid_technique(t: &str) -> bool {
    let b = t.as_bytes();
    (b.len() == 5 || b.len() == 9)
        && b[0] == b'T'
        && b[1..5].iter().all(u8::is_ascii_digit)
        && (b.len() == 5 || (b[5] == b'.' && b[6..].iter().all(u8::is_ascii_digit)))
}

/// Strictly validate and compile a rule definition.
pub fn compile(definition: RuleDefinition) -> Result<CompiledRule, String> {
    if !valid_rule_id(&definition.id) {
        return Err("id must be 3-96 characters of [a-z0-9._-]".into());
    }
    if definition.version == 0 {
        return Err("version must be at least 1".into());
    }
    let name_len = definition.name.trim().chars().count();
    if !(3..=160).contains(&name_len) {
        return Err("name must be 3-160 characters".into());
    }
    if definition.description.len() > 4000 {
        return Err("description exceeds 4000 characters".into());
    }
    if !(0.0..=1.0).contains(&definition.confidence) || definition.confidence.is_nan() {
        return Err("confidence must be between 0 and 1".into());
    }
    if definition.mitre.len() > 16 {
        return Err("at most 16 MITRE references".into());
    }
    for m in &definition.mitre {
        if !valid_technique(&m.technique) {
            return Err(format!(
                "MITRE technique {:?} must look like T1234 or T1234.001",
                truncate(&m.technique, 20)
            ));
        }
        if m.tactic.len() > 64 || m.name.len() > 160 {
            return Err("MITRE tactic/name too long".into());
        }
    }
    if definition.suppress_secs > 30 * 86400 {
        return Err("suppress_secs may be at most 30 days".into());
    }
    if definition.group_by.len() > 4 {
        return Err("group_by accepts at most 4 fields".into());
    }
    if let Some(bad) = definition.group_by.iter().find(|f| !valid_field_path(f)) {
        return Err(format!(
            "group_by field {:?} is not a valid field path",
            truncate(bad, 80)
        ));
    }
    if definition.tags.len() > 16 || definition.playbook.len() > 16 {
        return Err("at most 16 tags and 16 playbook steps".into());
    }
    if definition.playbook.iter().any(|s| s.len() > 500)
        || definition.tags.iter().any(|s| s.len() > 64)
    {
        return Err("playbook steps are limited to 500 and tags to 64 characters".into());
    }
    let mut leaves = 0;
    let window_ok = |w: u64| (1..=86_400).contains(&w);
    let kind = match (
        &definition.condition,
        &definition.threshold,
        &definition.sequence,
    ) {
        (Some(c), None, None) => RuleKind::Match(parse_condition(c, 0, &mut leaves)?),
        (Some(c), Some(t), None) => {
            if !(2..=10_000).contains(&t.count) {
                return Err("threshold.count must be 2-10000".into());
            }
            if !window_ok(t.window_secs) {
                return Err("threshold.window_secs must be 1-86400".into());
            }
            RuleKind::Threshold(parse_condition(c, 0, &mut leaves)?, t.clone())
        }
        (None, None, Some(s)) => {
            if !(2..=8).contains(&s.steps.len()) {
                return Err("sequence requires 2-8 steps".into());
            }
            if !window_ok(s.window_secs) {
                return Err("sequence.window_secs must be 1-86400".into());
            }
            let steps = s
                .steps
                .iter()
                .map(|c| parse_condition(c, 0, &mut leaves))
                .collect::<Result<Vec<_>, _>>()?;
            RuleKind::Sequence(steps, s.window_secs)
        }
        _ => {
            return Err("a rule needs exactly one of: match, match + threshold, or sequence".into())
        }
    };
    let group_by = if definition.group_by.is_empty() {
        vec!["asset_id".to_string()]
    } else {
        definition.group_by.clone()
    };
    Ok(CompiledRule {
        sha256: definition.sha256(),
        definition,
        kind,
        group_by,
    })
}

pub fn parse_rule_json(json: &str) -> Result<RuleDefinition, String> {
    if json.len() > 64 * 1024 {
        return Err("rule definition exceeds 64 KiB".into());
    }
    serde_json::from_str(json).map_err(|e| format!("rule JSON is invalid: {e}"))
}

/// CodeTwin's built-in endpoint rules.
pub fn builtin_rules() -> Vec<RuleDefinition> {
    let json = serde_json::json!([
        {
            "id": "ct.fim.monitored_file_changed",
            "version": 1,
            "name": "Monitored file changed",
            "description": "A file under an explicitly monitored path was modified, deleted or had its permissions changed.",
            "severity": "medium",
            "confidence": 0.9,
            "mitre": [{"technique": "T1565.001", "tactic": "impact", "name": "Stored Data Manipulation"}],
            "match": {"all": [
                {"field": "source.collector", "op": "eq", "value": "fim"},
                {"field": "category", "op": "eq", "value": "file"},
                {"field": "action", "op": "in", "value": ["modified", "deleted", "permissions_changed", "created"]}
            ]},
            "group_by": ["asset_id", "fields.path"],
            "suppress_secs": 3600,
            "tags": ["fim"],
            "playbook": [
                "Compare sha256_before and sha256_after with a known-good copy or package manifest.",
                "Check which account and process had write access to the file at the change time.",
                "If the change is expected, approve a FIM rebaseline; otherwise quarantine the file for review."
            ]
        },
        {
            "id": "ct.persistence.startup_entry_added",
            "version": 1,
            "name": "New startup or autorun entry",
            "description": "A new or modified entry appeared in an OS startup location (Run keys, startup folder, cron, systemd or autostart).",
            "severity": "high",
            "confidence": 0.75,
            "mitre": [
                {"technique": "T1547.001", "tactic": "persistence", "name": "Registry Run Keys / Startup Folder"},
                {"technique": "T1053.003", "tactic": "persistence", "name": "Cron"}
            ],
            "match": {"all": [
                {"field": "category", "op": "eq", "value": "startup"},
                {"field": "action", "op": "in", "value": ["added", "modified"]}
            ]},
            "group_by": ["asset_id", "fields.location", "fields.name"],
            "tags": ["persistence"],
            "playbook": [
                "Identify the binary or script the entry launches and check its signature and hash.",
                "Confirm with the asset owner whether the software was intentionally installed."
            ]
        },
        {
            "id": "ct.service.created",
            "version": 1,
            "name": "New system service installed",
            "description": "A service or systemd unit that was not present in the previous inventory appeared.",
            "severity": "medium",
            "confidence": 0.6,
            "mitre": [
                {"technique": "T1543.003", "tactic": "persistence", "name": "Windows Service"},
                {"technique": "T1543.002", "tactic": "persistence", "name": "Systemd Service"}
            ],
            "match": {"all": [
                {"field": "category", "op": "eq", "value": "service"},
                {"field": "action", "op": "eq", "value": "created"}
            ]},
            "group_by": ["asset_id", "fields.name"],
            "tags": ["persistence"],
            "playbook": ["Review the service binary path and account; verify it belongs to approved software."]
        },
        {
            "id": "ct.auth.repeated_failures",
            "version": 1,
            "name": "Repeated authentication failures",
            "description": "Five or more failed logons for the same account within five minutes.",
            "severity": "high",
            "confidence": 0.8,
            "mitre": [{"technique": "T1110", "tactic": "credential-access", "name": "Brute Force"}],
            "match": {"all": [
                {"field": "category", "op": "eq", "value": "auth"},
                {"field": "action", "op": "eq", "value": "login_failed"}
            ]},
            "threshold": {"count": 5, "window_secs": 300},
            "group_by": ["asset_id", "fields.user"],
            "suppress_secs": 1800,
            "tags": ["auth"],
            "playbook": [
                "Check the source addresses of the failures and whether they are internal.",
                "Verify whether the account was subsequently logged on successfully."
            ]
        },
        {
            "id": "ct.auth.failures_then_success",
            "version": 1,
            "name": "Successful logon after failures",
            "description": "A failed logon followed by a successful logon for the same account within ten minutes.",
            "severity": "critical",
            "confidence": 0.7,
            "mitre": [
                {"technique": "T1110", "tactic": "credential-access", "name": "Brute Force"},
                {"technique": "T1078", "tactic": "initial-access", "name": "Valid Accounts"}
            ],
            "sequence": {"window_secs": 600, "steps": [
                {"all": [{"field": "category", "op": "eq", "value": "auth"}, {"field": "action", "op": "eq", "value": "login_failed"}]},
                {"all": [{"field": "category", "op": "eq", "value": "auth"}, {"field": "action", "op": "eq", "value": "login_success"}]}
            ]},
            "group_by": ["asset_id", "fields.user"],
            "tags": ["auth"],
            "playbook": [
                "Confirm with the account owner that the successful logon was theirs.",
                "Review activity performed by the account after the logon."
            ]
        },
        {
            "id": "ct.ioc.known_bad_hash",
            "version": 1,
            "name": "File matches a known-bad hash indicator",
            "description": "An observed file hash is present in the local indicator list.",
            "severity": "critical",
            "confidence": 0.95,
            "mitre": [{"technique": "T1204.002", "tactic": "execution", "name": "Malicious File"}],
            "match": {"any": [
                {"field": "fields.sha256_after", "op": "ioc", "value": "sha256"},
                {"field": "fields.sha256", "op": "ioc", "value": "sha256"}
            ]},
            "group_by": ["asset_id", "fields.path"],
            "tags": ["ioc"],
            "playbook": ["Quarantine the file and identify how it arrived on the host."]
        },
        {
            "id": "ct.process.encoded_powershell",
            "version": 1,
            "name": "PowerShell launched with an encoded command",
            "description": "A process command line runs PowerShell with -EncodedCommand, often used to hide script content.",
            "severity": "high",
            "confidence": 0.7,
            "mitre": [{"technique": "T1059.001", "tactic": "execution", "name": "PowerShell"}],
            "match": {"all": [
                {"field": "category", "op": "eq", "value": "process"},
                {"field": "fields.command_line", "op": "regex", "value": "(?i)\\b(powershell|pwsh)(\\.exe)?\\b.*\\s-(e|ec|enc|encodedcommand)\\s+[A-Za-z0-9+/=]{16,}"}
            ]},
            "group_by": ["asset_id", "fields.process_name"],
            "tags": ["execution"],
            "playbook": ["Decode the Base64 argument offline and review the script.", "Identify the parent process."]
        },
        {
            "id": "ct.ioc.known_bad_process",
            "version": 1,
            "name": "Process name matches an indicator",
            "description": "A running process name is present in the local indicator list.",
            "severity": "high",
            "confidence": 0.7,
            "mitre": [{"technique": "T1204", "tactic": "execution", "name": "User Execution"}],
            "match": {"field": "fields.process_name", "op": "ioc", "value": "process_name"},
            "group_by": ["asset_id", "fields.process_name"],
            "tags": ["ioc"]
        },
        {
            "id": "ct.posture.regressed",
            "version": 1,
            "name": "Security setting regressed",
            "description": "A host hardening check that previously passed now fails (for example the firewall or real-time protection was turned off).",
            "severity": "medium",
            "confidence": 0.85,
            "mitre": [{"technique": "T1562", "tactic": "defense-evasion", "name": "Impair Defenses"}],
            "match": {"all": [
                {"field": "category", "op": "eq", "value": "config"},
                {"field": "action", "op": "eq", "value": "posture_regressed"}
            ]},
            "group_by": ["asset_id", "fields.check_id"],
            "tags": ["posture"],
            "playbook": ["Confirm who changed the setting and whether a change ticket exists; restore the setting if not."]
        },
        {
            "id": "ct.agent.collector_failure",
            "version": 1,
            "name": "Endpoint collector failing",
            "description": "A native collector failed repeatedly; monitoring coverage is reduced.",
            "severity": "low",
            "confidence": 1.0,
            "match": {"all": [
                {"field": "category", "op": "eq", "value": "agent"},
                {"field": "action", "op": "eq", "value": "collector_failed"}
            ]},
            "group_by": ["asset_id", "fields.task"],
            "suppress_secs": 21600,
            "tags": ["health"]
        }
    ]);
    serde_json::from_value(json).expect("built-in rules deserialize")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{normalize, RawEvent, SourceKind};
    use serde_json::json;

    #[test]
    fn builtin_rules_compile() {
        for rule in builtin_rules() {
            let id = rule.id.clone();
            compile(rule).unwrap_or_else(|e| panic!("{id}: {e}"));
        }
    }

    fn rule(json: serde_json::Value) -> Result<CompiledRule, String> {
        compile(serde_json::from_value(json).map_err(|e| e.to_string())?)
    }

    #[test]
    fn rejects_malformed_rules() {
        let base = json!({"id": "x.test", "version": 1, "name": "Test", "severity": "low", "confidence": 0.5});
        let with = |k: &str, v: serde_json::Value| {
            let mut r = base.clone();
            r[k] = v;
            r
        };
        assert!(rule(base.clone()).is_err(), "no condition");
        assert!(rule(with(
            "match",
            json!({"field": "fields.x", "op": "exec", "value": "rm"})
        ))
        .is_err());
        assert!(rule(with(
            "match",
            json!({"field": "../etc", "op": "eq", "value": "1"})
        ))
        .is_err());
        assert!(rule(with(
            "match",
            json!({"field": "fields.x", "op": "regex", "value": "(("})
        ))
        .is_err());
        assert!(rule(with(
            "match",
            json!({"field": "fields.x", "op": "eq", "value": "1", "command": "x"})
        ))
        .is_err());
        let mut deep = json!({"field": "fields.x", "op": "exists"});
        for _ in 0..12 {
            deep = json!({"not": deep});
        }
        assert!(rule(with("match", deep)).is_err());
        let mut bad = with("match", json!({"field": "fields.x", "op": "exists"}));
        bad["mitre"] = json!([{"technique": "X1", "tactic": "a", "name": "b"}]);
        assert!(rule(bad).is_err());
        let mut unknown = base.clone();
        unknown["shell"] = json!("whoami");
        assert!(serde_json::from_value::<RuleDefinition>(unknown).is_err());
        assert!(rule(with("match", json!({"field": "fields.x", "op": "exists"}))).is_ok());
    }

    #[test]
    fn evaluates_conditions_with_trace() {
        let r = rule(json!({
            "id": "x.test", "version": 1, "name": "Test", "severity": "low", "confidence": 0.5,
            "match": {"all": [
                {"field": "category", "op": "eq", "value": "PROCESS"},
                {"field": "fields.cmd", "op": "contains", "value": "-enc"},
                {"not": {"field": "fields.user", "op": "in", "value": ["system"]}}
            ]}
        }))
        .unwrap();
        let ev = normalize(
            RawEvent::new(
                "h",
                SourceKind::Host,
                "t",
                "process",
                "observed",
                1_700_000_000_000,
                "p",
            )
            .field("cmd", "powershell -ENC abc")
            .field("user", "bob"),
            1_800_000_000_000,
        )
        .unwrap();
        let RuleKind::Match(c) = &r.kind else {
            panic!()
        };
        let mut trace = Vec::new();
        assert!(c.eval(&ev, &IocSet::default(), &mut trace));
        assert_eq!(trace.len(), 3, "{trace:?}");
    }
}
