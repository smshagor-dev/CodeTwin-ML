//! Sensitive-field redaction applied before an event is persisted.
//!
//! Keys that name credentials are replaced wholesale; string values are
//! scanned for well-known secret shapes. Redacted paths are recorded on the
//! event so an analyst knows something was removed, never what it was.
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

pub const REDACTED: &str = "[REDACTED]";

const SENSITIVE_KEY_PARTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "credential",
];

fn patterns() -> &'static [(Regex, &'static str)] {
    static P: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    P.get_or_init(|| {
        [
            (r"AKIA[0-9A-Z]{16}", REDACTED),
            (
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)",
                REDACTED,
            ),
            (r"(?i)\bbearer\s+[a-z0-9._~+/-]{12,}=*", "Bearer [REDACTED]"),
            (r"\bgh[pousr]_[A-Za-z0-9]{36,}", REDACTED),
            (
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
                REDACTED,
            ),
            (
                r"(?i)\b(password|passwd|pwd|secret|token)(\s*[=:]\s*|\s+)[^\s&;]+",
                "$1=[REDACTED]",
            ),
        ]
        .into_iter()
        .map(|(p, r)| (Regex::new(p).expect("static redaction pattern"), r))
        .collect()
    })
}

pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_PARTS.iter().any(|part| lower.contains(part))
}

/// Returns the text with secret-shaped substrings replaced.
pub fn redact_text(text: &str) -> (String, bool) {
    let mut out = text.to_string();
    let mut changed = false;
    for (re, replacement) in patterns() {
        if re.is_match(&out) {
            out = re.replace_all(&out, *replacement).into_owned();
            changed = true;
        }
    }
    (out, changed)
}

/// Redacts a field map in place, appending each redacted path.
pub fn redact_map(map: &mut Map<String, Value>, prefix: &str, redacted: &mut Vec<String>) {
    for (key, value) in map.iter_mut() {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        if is_sensitive_key(key) && !value.is_null() {
            *value = Value::String(REDACTED.into());
            redacted.push(path);
            continue;
        }
        redact_value(value, &path, redacted);
    }
}

fn redact_value(value: &mut Value, path: &str, redacted: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            let (clean, changed) = redact_text(s);
            if changed {
                *s = clean;
                redacted.push(path.to_string());
            }
        }
        Value::Object(map) => redact_map(map, path, redacted),
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                redact_value(item, &format!("{path}[{i}]"), redacted);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_sensitive_keys_and_secret_shapes() {
        let mut map = json!({
            "user": "alice",
            "password": "hunter2",
            "command_line": "curl -H 'Authorization: Bearer abcdefghijklmnop123' --password=topsecret",
            "nested": {"api_token": "x", "note": "key AKIAABCDEFGHIJKLMNOP"}
        })
        .as_object()
        .cloned()
        .unwrap();
        let mut paths = Vec::new();
        redact_map(&mut map, "", &mut paths);
        assert_eq!(map["user"], "alice");
        assert_eq!(map["password"], REDACTED);
        let cmd = map["command_line"].as_str().unwrap();
        assert!(!cmd.contains("abcdefghijklmnop123"), "{cmd}");
        assert!(!cmd.contains("topsecret"), "{cmd}");
        assert_eq!(map["nested"]["api_token"], REDACTED);
        assert!(!map["nested"]["note"].as_str().unwrap().contains("AKIA"));
        assert!(paths.contains(&"password".to_string()));
        assert!(paths.contains(&"nested.api_token".to_string()));
    }
}
