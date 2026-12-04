//! Retrieval-augmented access to locally installed security datasets.
//!
//! Given a CWE (and optionally a language), return a few labeled examples from
//! the installed datasets so a specialist agent can reason with reference
//! material. This is **retrieval only** — it is not model training, it uploads
//! nothing, and the returned examples are clearly marked as labeled dataset
//! samples, never as vulnerabilities found in the user's project.
//!
//! Provenance (dataset id/name/license/revision) travels with every example,
//! and each dataset file's SHA-256 is verified against the catalog before its
//! rows are used; a tampered or mismatched file is skipped and reported, never
//! silently trusted. Everything reads the local datasets root — offline-first.

use crate::catalog::{BenchmarkTask, Catalog};
use crate::table::{normalize_language, parse_cwes, resolve_columns, Table};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Upper bound on rows scanned per dataset file, to keep retrieval bounded.
const SCAN_CAP: usize = 20_000;
/// Max characters of a code example returned (examples are references, trimmed).
const EXCERPT_CHARS: usize = 600;

const DISCLAIMER: &str = "Labeled examples from public security datasets, provided for reference only. \
These are NOT vulnerabilities found in your project. Retrieval only — this is not model training, and no project source is uploaded.";

/// One labeled example retrieved from a dataset, with full provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetrievedExample {
    pub dataset_id: String,
    pub dataset_name: String,
    pub license: String,
    pub license_url: String,
    pub revision: String,
    pub cwe: String,
    pub language: Option<String>,
    pub code_excerpt: String,
    /// The dataset file this example came from passed SHA-256 integrity.
    pub integrity_verified: bool,
}

/// Result of a retrieval query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetrievalResult {
    /// At least one catalog dataset file was present locally.
    pub datasets_available: bool,
    pub query_cwe: String,
    pub query_language: Option<String>,
    pub examples: Vec<RetrievedExample>,
    /// Dataset ids skipped because their file failed SHA-256 integrity.
    pub integrity_failures: Vec<String>,
    /// Explicit note that these are reference examples, not project findings.
    pub disclaimer: String,
}

/// Normalize a CWE token to the canonical `CWE-<n>` form the datasets use.
fn normalize_cwe(raw: &str) -> String {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        raw.trim().to_uppercase()
    } else {
        format!("CWE-{digits}")
    }
}

fn sha256_hex(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

fn truncate(code: &str, max: usize) -> String {
    let trimmed = code.trim();
    if trimmed.chars().count() > max {
        let capped: String = trimmed.chars().take(max.saturating_sub(3)).collect();
        format!("{capped}...")
    } else {
        trimmed.to_string()
    }
}

/// Retrieve up to `limit` labeled examples matching `cwe` (and `language`, if
/// given) from the datasets installed under `datasets_root`.
pub fn retrieve_by_cwe(
    catalog: &Catalog,
    datasets_root: &Path,
    cwe: &str,
    language: Option<&str>,
    limit: usize,
) -> RetrievalResult {
    let target_cwe = normalize_cwe(cwe);
    let target_language = language.map(normalize_language);
    let mut examples: Vec<RetrievedExample> = Vec::new();
    let mut integrity_failures: Vec<String> = Vec::new();
    let mut datasets_available = false;

    'datasets: for dataset in &catalog.datasets {
        // Only vulnerability-detection datasets carry (code, cwe) rows.
        let Some(profile) = &dataset.benchmark else {
            continue;
        };
        if profile.task != BenchmarkTask::VulnerabilityDetection {
            continue;
        }
        for file in &dataset.files {
            let path = datasets_root
                .join(&dataset.id)
                .join(&dataset.revision)
                .join(&file.path);
            if !path.is_file() {
                continue;
            }
            datasets_available = true;

            // Integrity: never use a file whose hash does not match the catalog.
            let integrity_verified = match (&file.sha256, sha256_hex(&path)) {
                (Some(expected), Some(actual)) => {
                    if &actual != expected {
                        integrity_failures.push(dataset.id.clone());
                        continue;
                    }
                    true
                }
                _ => false,
            };

            let Ok(table) = Table::open(&path) else {
                continue;
            };
            let columns = table.columns();
            let Ok(mapping) = resolve_columns(profile, &columns) else {
                continue;
            };
            let wanted = mapping.wanted();
            let position = |name: &Option<String>| {
                name.as_ref()
                    .and_then(|n| wanted.iter().position(|w| w == n))
            };
            let code_i = position(&mapping.code);
            let cwe_i = position(&mapping.cwe);
            let lang_i = position(&mapping.language);
            let (Some(code_i), Some(cwe_i)) = (code_i, cwe_i) else {
                continue;
            };

            let default_language = profile.default_language.clone();
            let _ = table.for_each_row(&wanted, 1, SCAN_CAP, |_index, values| {
                if examples.len() >= limit {
                    return;
                }
                let cwes = values.get(cwe_i).map(parse_cwes).unwrap_or_default();
                if !cwes.contains(&target_cwe) {
                    return;
                }
                let row_language = lang_i
                    .and_then(|i| values.get(i))
                    .and_then(|v| v.as_text())
                    .map(normalize_language)
                    .or_else(|| default_language.clone());
                if let Some(want) = &target_language {
                    if row_language.as_deref() != Some(want.as_str()) {
                        return;
                    }
                }
                let Some(code) = values.get(code_i).and_then(|v| v.as_text()) else {
                    return;
                };
                examples.push(RetrievedExample {
                    dataset_id: dataset.id.clone(),
                    dataset_name: dataset.name.clone(),
                    license: dataset.license.clone(),
                    license_url: dataset.license_url.clone(),
                    revision: dataset.revision.clone(),
                    cwe: target_cwe.clone(),
                    language: row_language,
                    code_excerpt: truncate(code, EXCERPT_CHARS),
                    integrity_verified,
                });
            });

            if examples.len() >= limit {
                break 'datasets;
            }
        }
    }

    RetrievalResult {
        datasets_available,
        query_cwe: target_cwe,
        query_language: target_language,
        examples,
        integrity_failures,
        disclaimer: DISCLAIMER.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn normalize_cwe_forms() {
        assert_eq!(normalize_cwe("89"), "CWE-89");
        assert_eq!(normalize_cwe("CWE-89"), "CWE-89");
        assert_eq!(normalize_cwe("cwe_89"), "CWE-89");
    }

    #[test]
    fn missing_datasets_root_is_offline_graceful() {
        let catalog =
            Catalog::parse(&serde_json::json!({"schema_version": 1, "datasets": []}).to_string())
                .expect("catalog");
        let result = retrieve_by_cwe(&catalog, Path::new("/no/such/datasets"), "CWE-89", None, 5);
        assert!(!result.datasets_available);
        assert!(result.examples.is_empty());
        assert!(result.disclaimer.contains("not model training"));
    }
}
