//! Conservative default redaction for *shareable security reports*.
//!
//! The authorized scanner's private data remains intact for deterministic
//! retries and debugging. Exported JSON/Markdown must not blindly serialize
//! credential-bearing URLs and legacy response/request metadata.
//!
//! This is not a replacement for reviewing sensitive free-text before
//! distributing a report outside an authorized security team.

use serde_json::Value;
use url::Url;

const REDACTED: &str = "[redacted]";
const INVALID_METADATA: &str = "[invalid metadata omitted]";

fn secret_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase().replace('-', "_");
    [
        "password",
        "secret",
        "token",
        "cookie",
        "authorization",
        "credential",
        "api_key",
        "access_key",
        "private_key",
        "bearer",
        "session",
        "csrf",
        "otp",
        "body_excerpt",
        "request_body",
        "response_body",
        "raw_body",
        "headers",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Keep origin and path for route analysis, but omit ALL query values,
/// fragments and URL user-info. This includes unrecognized secret names.
pub(crate) fn redact_url(raw: &str) -> Option<String> {
    let mut url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    if url.set_username("").is_err() || url.set_password(None).is_err() {
        return None;
    }
    url.set_query(None);
    url.set_fragment(None);
    Some(url.to_string())
}

/// Known route/location fields may contain relative paths. Never allow a
/// query or fragment from those paths into a shareable report either.
pub(crate) fn redact_location(raw: &str) -> String {
    if let Some(safe) = redact_url(raw) {
        return safe;
    }
    if !raw.chars().any(char::is_whitespace)
        && !raw.contains("://")
        && (raw.starts_with('/')
            || raw.starts_with("./")
            || raw.starts_with("../")
            || raw.contains('?'))
    {
        return raw.split(['?', '#']).next().unwrap_or("").to_string();
    }
    redact_text(raw)
}

fn location_field(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "url"
            | "target_url"
            | "endpoint_url"
            | "redirect_to"
            | "route_template"
            | "source_path_template"
            | "path_template"
            | "uri"
            | "href"
            | "location"
            | "request_url"
            | "discovery_url"
    )
}

/// Redact absolute HTTP(S) URL literals in explanations and legacy evidence
/// summaries. Unknown non-URL text is left untouched and requires manual
/// review before a shareable report is distributed.
pub(crate) fn redact_text(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    while cursor < input.len() {
        let rest = &input[cursor..];
        let http = rest.find("http://");
        let https = rest.find("https://");
        let position = match (http, https) {
            (None, None) => break,
            (Some(a), None) | (None, Some(a)) => a,
            (Some(a), Some(b)) => a.min(b),
        };
        let start = cursor + position;
        output.push_str(&input[cursor..start]);
        let suffix = &input[start..];
        let end = suffix
            .find(|ch: char| {
                ch.is_whitespace()
                    || matches!(ch, '"' | '\'' | '\x60' | '<' | '>' | ')' | ']' | '}' | '\\')
            })
            .unwrap_or(suffix.len());
        if end == 0 {
            output.push_str(&input[start..start + 1]);
            cursor = start + 1;
            continue;
        }
        let candidate = &suffix[..end];
        // Typical sentence punctuation is not part of a URL. The scanner
        // preserves punctuation and does not alter the surrounding prose.
        let trimmed = candidate.trim_end_matches(&['.', ',', ';'][..]);
        if let Some(safe) = redact_url(trimmed) {
            output.push_str(&safe);
            output.push_str(&candidate[trimmed.len()..]);
        } else {
            output.push_str(candidate);
        }
        cursor = start + end;
    }
    output.push_str(&input[cursor..]);
    output
}

/// Redact known sensitive JSON keys, URL literals and JSON encoded *inside*
/// legacy string fields (scope_json, auth_metadata_json and evidence JSON).
pub(crate) fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if secret_field(key) {
                    *child = Value::String(REDACTED.into());
                } else if location_field(key) {
                    if let Value::String(raw) = child {
                        *raw = redact_location(raw);
                    } else {
                        redact_value(child);
                    }
                } else {
                    redact_value(child);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item);
            }
        }
        Value::String(raw) => {
            // Legacy reports encode JSON documents within JSON string fields.
            // Parse them again to stop sensitive keys leaking through escaping.
            let trimmed = raw.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(mut nested) => {
                        redact_value(&mut nested);
                        *raw = serde_json::to_string(&nested)
                            .unwrap_or_else(|_| INVALID_METADATA.into());
                    }
                    Err(_) => {
                        // Unknown free text may start with '{'; preserve it,
                        // but still redact recognizable URL literals.
                        *raw = redact_text(raw);
                    }
                }
            } else {
                *raw = redact_text(raw);
            }
        }
        _ => {}
    }
}

/// Report Markdown embeds the same JSON string metadata as the JSON report.
pub(crate) fn redact_json_string(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(mut value) => {
            redact_value(&mut value);
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| INVALID_METADATA.into())
        }
        Err(_) => INVALID_METADATA.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_redaction_strips_unknown_query_names_and_credentials() {
        assert_eq!(
            redact_url("https://alice:password@example.test/api/search?campaign=HIDDEN#fragment"),
            Some("https://example.test/api/search".into())
        );
        assert!(redact_url("file:///tmp/secret").is_none());
    }

    #[test]
    fn nested_json_evidence_and_scope_are_redacted_without_mutation() {
        let mut raw = serde_json::json!({
            "target_url":"https://alice:password@example.test/?campaign=HIDDEN",
            "scope_json": r#"{"target_url":"https://example.test/p?ticket=HIDDEN","access_token":"HIDDEN"}"#,
            "findings": [{
                "target":"https://example.test/a?custom=HIDDEN",
                "evidence":[{
                    "request_metadata_json":r#"{"url":"https://example.test/api?custom=HIDDEN","Authorization":"Bearer HIDDEN"}"#,
                    "response_metadata_json":r#"{"body_excerpt":"HIDDEN","session_id":"HIDDEN","status":200}"#
                }]
            }]
        });
        redact_value(&mut raw);
        let serialized = raw.to_string();
        assert!(!serialized.contains("HIDDEN"));
        assert!(!serialized.contains("password@"));
        assert!(serialized.contains("https://example.test/api"));
        assert!(serialized.contains("200"));
        assert_eq!(raw["findings"][0]["target"], "https://example.test/a");
    }

    #[test]
    fn markdown_literal_urls_and_encoded_json_are_redacted() {
        let text =
            "GET https://example.test/private?q=HIDDEN. Then https://a:b@other.test/z?t=HIDDEN";
        let safe = redact_text(text);
        assert!(!safe.contains("HIDDEN"));
        assert!(!safe.contains("a:b@"));
        assert!(safe.contains("https://example.test/private."));
        let scope = redact_json_string(
            r#"{"target_url":"https://example.test/path?q=HIDDEN","api_key":"HIDDEN"}"#,
        );
        assert!(!scope.contains("HIDDEN"));
        assert!(scope.contains("[redacted]"));
    }

    #[test]
    fn relative_route_templates_never_export_query_values() {
        assert_eq!(
            redact_location("/api/users?access_token=HIDDEN"),
            "/api/users"
        );
        assert_eq!(redact_location("items?private=HIDDEN#fragment"), "items");
        let mut report = serde_json::json!({
            "source_path_template":"/api/orders?ticket=HIDDEN",
            "route_template":"items?ticket=HIDDEN",
            "redirect_to":"/continue?ticket=HIDDEN"
        });
        redact_value(&mut report);
        assert!(!report.to_string().contains("HIDDEN"));
        assert_eq!(report["source_path_template"], "/api/orders");
    }

    #[test]
    fn malformed_embedded_metadata_fails_closed_for_markdown() {
        assert_eq!(redact_json_string("{broken"), INVALID_METADATA);
        // Standalone text is not a URL: it is not silently changed.
        assert_eq!(redact_text("Plain result label"), "Plain result label");
    }
}
