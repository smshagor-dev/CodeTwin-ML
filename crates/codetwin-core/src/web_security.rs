use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::{web_report_redaction, Database};

const MAX_LIST: usize = 500;
const MAX_SOURCE_ROUTES: usize = 2_000;

#[derive(Debug, Error)]
pub enum WebSecurityStoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("report I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid web security scan configuration: {0}")]
    InvalidConfig(String),
    #[error("web security scan not found: {0}")]
    NotFound(String),
    #[error("invalid web security scan state: {0}")]
    State(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebScanCreate {
    pub website_id: Option<String>,
    pub project_id: Option<String>,
    pub target_url: String,
    pub authorization_confirmed: bool,
    pub scope_json: String,
    pub config_json: String,
    pub auth_metadata_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebScanRecord {
    pub id: String,
    pub website_id: Option<String>,
    pub project_id: Option<String>,
    pub target_url: String,
    pub status: String,
    pub phase: String,
    pub authorization_confirmed: bool,
    pub scope_json: String,
    pub config_json: String,
    pub auth_metadata_json: String,
    pub endpoints_discovered: usize,
    pub requests_performed: usize,
    pub findings_count: usize,
    pub last_error: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub cancelled_at: Option<String>,
}

/// Persisted observed-scope coverage; 'execution_finished' is never a certification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebScanCoverageRecord {
    pub scan_id: String,
    pub execution_finished: bool,
    pub coverage_complete: bool,
    pub discovered_urls: usize,
    pub visited_urls: usize,
    pub failed_urls: usize,
    pub skipped_urls: usize,
    pub pending_urls: usize,
    pub truncated_responses: usize,
    pub request_budget_exhausted: bool,
    pub limitation_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebEndpointInput {
    pub url: String,
    pub route_template: Option<String>,
    pub method: String,
    pub depth: usize,
    pub source: String,
    pub parameter_names: Vec<String>,
    pub parameter_locations: BTreeMap<String, Vec<String>>,
    pub response_header_names: Vec<String>,
    pub cookie_names: Vec<String>,
    pub content_type: Option<String>,
    pub status_code: Option<u16>,
    pub redirect_to: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebEndpointRecord {
    pub id: String,
    pub scan_id: String,
    pub url: String,
    pub route_template: Option<String>,
    pub method: String,
    pub depth: usize,
    pub source: String,
    pub parameter_names: Vec<String>,
    pub parameter_locations: BTreeMap<String, Vec<String>>,
    pub response_header_names: Vec<String>,
    pub cookie_names: Vec<String>,
    pub content_type: Option<String>,
    pub status_code: Option<u16>,
    pub redirect_to: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebSourceCorrelation {
    pub file_id: String,
    pub relative_path: String,
    pub symbol_id: Option<String>,
    pub symbol_name: Option<String>,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceRouteRecord {
    pub id: String,
    pub project_id: String,
    pub file_id: String,
    pub relative_path: String,
    pub symbol_id: Option<String>,
    pub symbol_name: Option<String>,
    pub handler_file_id: Option<String>,
    pub handler_relative_path: Option<String>,
    pub handler_symbol_id: Option<String>,
    pub handler_symbol_name: Option<String>,
    pub framework: String,
    pub router_name: String,
    pub router_prefix: String,
    pub http_method: String,
    pub path_template: String,
    pub handler_name: Option<String>,
    pub parameter_names: Vec<String>,
    pub parameter_locations: BTreeMap<String, Vec<String>>,
    pub request_content_type: Option<String>,
    pub source_content_hash: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Deserialize)]
struct ImportBindingEvidence {
    local_name: String,
    imported_name: String,
}

#[derive(Debug, Clone)]
struct ResolvedRouteMount {
    source_file_id: String,
    target_file_id: String,
    framework: String,
    parent_router: String,
    mounted_binding: String,
    imported_name: String,
    prefix: String,
    prefix_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebSourceEndpointLinkRecord {
    pub id: String,
    pub scan_id: String,
    pub endpoint_id: String,
    pub source_route_id: String,
    pub source_relative_path: String,
    pub handler_relative_path: Option<String>,
    pub source_framework: String,
    pub source_method: String,
    pub source_path_template: String,
    pub source_handler_name: Option<String>,
    pub match_kind: String,
    pub confidence: f64,
    pub parameter_overlap: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebFindingInput {
    pub fingerprint: String,
    pub category: String,
    pub severity: String,
    pub confidence: String,
    pub target: String,
    pub endpoint_url: String,
    pub method: String,
    pub parameter_name: Option<String>,
    pub title: String,
    pub description: String,
    pub reproduction_summary: String,
    pub impact: String,
    pub remediation: String,
    pub references: Vec<String>,
    pub source: Option<WebSourceCorrelation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebFindingRecord {
    pub id: String,
    pub scan_id: String,
    pub fingerprint: String,
    pub category: String,
    pub severity: String,
    pub confidence: String,
    pub target: String,
    pub endpoint_url: String,
    pub method: String,
    pub parameter_name: Option<String>,
    pub title: String,
    pub description: String,
    pub reproduction_summary: String,
    pub impact: String,
    pub remediation: String,
    pub references: Vec<String>,
    pub source_file_id: Option<String>,
    pub source_relative_path: Option<String>,
    pub source_symbol_id: Option<String>,
    pub source_symbol_name: Option<String>,
    pub source_confidence: Option<f64>,
    pub status: String,
    pub first_detected: String,
    pub last_detected: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebEvidenceInput {
    pub summary: String,
    pub request_metadata_json: String,
    pub response_metadata_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebEvidenceRecord {
    pub id: String,
    pub finding_id: String,
    pub summary: String,
    pub request_metadata_json: String,
    pub response_metadata_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct WebFindingFilter {
    pub severity: Option<String>,
    pub category: Option<String>,
    pub confidence: Option<String>,
    pub endpoint: Option<String>,
    pub status: Option<String>,
}

/// Streaming export counters. Only returned after the final JSONL line has
/// been successfully written; no arbitrary 200/500-row report detail cap.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FullWebSecurityExportReceipt {
    pub endpoints: u64,
    pub findings: u64,
    pub evidence: u64,
    pub source_links: u64,
}

fn write_redacted_jsonl_row<W: Write>(
    writer: &mut W,
    mut row: serde_json::Value,
) -> Result<(), WebSecurityStoreError> {
    web_report_redaction::redact_value(&mut row);
    serde_json::to_writer(&mut *writer, &row)?;
    writer.write_all(b"\n")?;
    Ok(())
}

pub struct AuthorizedWebSecurityStore<'a> {
    database: &'a Database,
}

impl<'a> AuthorizedWebSecurityStore<'a> {
    pub const fn new(database: &'a Database) -> Self {
        Self { database }
    }

    pub fn recover_interrupted_scans(&self) -> Result<usize, WebSecurityStoreError> {
        Ok(self.database.connection().execute(
            "UPDATE web_security_scans
             SET status='failed', phase='failed',
                 last_error='CodeTwin restarted before this scan completed.',
                 finished_at=COALESCE(finished_at, CURRENT_TIMESTAMP)
             WHERE status IN ('queued','running')",
            [],
        )?)
    }

    pub fn create_scan(
        &self,
        input: &WebScanCreate,
    ) -> Result<WebScanRecord, WebSecurityStoreError> {
        if !input.authorization_confirmed {
            return Err(WebSecurityStoreError::InvalidConfig(
                "explicit authorization confirmation is required".to_string(),
            ));
        }
        let target = Url::parse(input.target_url.trim())
            .map_err(|error| WebSecurityStoreError::InvalidConfig(error.to_string()))?;
        if !matches!(target.scheme(), "http" | "https") || target.host_str().is_none() {
            return Err(WebSecurityStoreError::InvalidConfig(
                "target must be an absolute HTTP(S) URL".to_string(),
            ));
        }
        if !target.username().is_empty() || target.password().is_some() {
            return Err(WebSecurityStoreError::InvalidConfig(
                "credentials must not be embedded in target URLs".to_string(),
            ));
        }
        serde_json::from_str::<serde_json::Value>(&input.scope_json)?;
        serde_json::from_str::<serde_json::Value>(&input.config_json)?;
        serde_json::from_str::<serde_json::Value>(&input.auth_metadata_json)?;

        let id = self.random_id("webscan")?;
        self.database.connection().execute(
            "INSERT INTO web_security_scans(
                id, website_id, project_id, target_url, status, phase,
                authorization_confirmed, scope_json, config_json, auth_metadata_json
             ) VALUES (?1, ?2, ?3, ?4, 'queued', 'queued', 1, ?5, ?6, ?7)",
            params![
                id,
                input.website_id,
                input.project_id,
                target.to_string(),
                input.scope_json,
                input.config_json,
                input.auth_metadata_json,
            ],
        )?;
        self.get_scan(&id)?
            .ok_or_else(|| WebSecurityStoreError::NotFound(id))
    }

    pub fn record_object_policy_result(
        &self,
        scan_id: &str,
        metadata: &serde_json::Value,
    ) -> Result<(), WebSecurityStoreError> {
        let scan = self
            .get_scan(scan_id)?
            .ok_or_else(|| WebSecurityStoreError::NotFound(scan_id.into()))?;
        let allowed = [
            "status",
            "reason",
            "identity_url",
            "object_url",
            "identity_json_pointer",
            "object_json_pointer",
            "secondary_access_allowed",
        ];
        let object = metadata.as_object().ok_or_else(|| {
            WebSecurityStoreError::InvalidConfig("object policy result must be an object".into())
        })?;
        if object.keys().any(|key| !allowed.contains(&key.as_str()))
            || !matches!(
                metadata["status"].as_str(),
                Some(
                    "ViolationConfirmed"
                        | "AccessDenied"
                        | "SharedAccessObserved"
                        | "UnableToVerify"
                )
            )
            || allowed[..6].iter().any(|key| !metadata[*key].is_string())
            || !metadata["secondary_access_allowed"].is_boolean()
        {
            return Err(WebSecurityStoreError::InvalidConfig(
                "invalid object policy report metadata".into(),
            ));
        }
        let mut config: serde_json::Value = serde_json::from_str(&scan.config_json)?;
        let config = config.as_object_mut().ok_or_else(|| {
            WebSecurityStoreError::InvalidConfig("scan config must be an object".into())
        })?;
        config.insert("object_policy_result".into(), metadata.clone());
        let changed = self.database.connection().execute("UPDATE web_security_scans SET config_json = ?1 WHERE id = ?2 AND status IN ('queued','running')", params![serde_json::to_string(&config)?, scan_id])?;
        if changed != 1 {
            return Err(WebSecurityStoreError::State(
                "policy outcomes can only be recorded on an active scan".into(),
            ));
        }
        Ok(())
    }

    pub fn get_scan(&self, scan_id: &str) -> Result<Option<WebScanRecord>, WebSecurityStoreError> {
        self.database
            .connection()
            .query_row(
                "SELECT id, website_id, project_id, target_url, status, phase,
                        authorization_confirmed, scope_json, config_json, auth_metadata_json,
                        endpoints_discovered, requests_performed, findings_count, last_error,
                        created_at, started_at, finished_at, cancelled_at
                 FROM web_security_scans WHERE id = ?1",
                [scan_id],
                map_scan,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_scans(
        &self,
        website_id: Option<&str>,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<WebScanRecord>, WebSecurityStoreError> {
        let mut statement = self.database.connection().prepare(
            "SELECT id, website_id, project_id, target_url, status, phase,
                    authorization_confirmed, scope_json, config_json, auth_metadata_json,
                    endpoints_discovered, requests_performed, findings_count, last_error,
                    created_at, started_at, finished_at, cancelled_at
             FROM web_security_scans
             WHERE (?1 IS NULL OR website_id = ?1)
               AND (?2 IS NULL OR project_id = ?2)
             ORDER BY created_at DESC, id DESC LIMIT ?3",
        )?;
        let rows = statement.query_map(
            params![website_id, project_id, bounded(limit) as i64],
            map_scan,
        )?;
        let mut values = Vec::new();
        for row in rows {
            values.push(row?);
        }
        Ok(values)
    }

    /// Coverage is a durable, independently queried fact. A completed scan with
    /// incomplete observed coverage must remain explicitly partial in the UI/report.
    pub fn record_coverage(
        &self,
        scan_id: &str,
        coverage: &WebScanCoverageRecord,
    ) -> Result<(), WebSecurityStoreError> {
        if coverage.scan_id != scan_id
            || (coverage.coverage_complete
                && (!coverage.execution_finished
                    || coverage.failed_urls > 0
                    || coverage.skipped_urls > 0
                    || coverage.pending_urls > 0
                    || coverage.truncated_responses > 0
                    || coverage.request_budget_exhausted))
        {
            return Err(WebSecurityStoreError::InvalidConfig(
                "inconsistent scan coverage receipt".into(),
            ));
        }
        let count = self.database.connection().execute(
            "INSERT INTO web_security_scan_coverage(
               scan_id, execution_finished, coverage_complete, discovered_urls,
               visited_urls, failed_urls, skipped_urls, pending_urls,
               truncated_responses, request_budget_exhausted, limitation_reason
             )
             SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11
             WHERE EXISTS(SELECT 1 FROM web_security_scans
                          WHERE id=?1 AND status IN ('queued','running'))
             ON CONFLICT(scan_id) DO UPDATE SET
               execution_finished=excluded.execution_finished,
               coverage_complete=excluded.coverage_complete,
               discovered_urls=excluded.discovered_urls,
               visited_urls=excluded.visited_urls,
               failed_urls=excluded.failed_urls,
               skipped_urls=excluded.skipped_urls,
               pending_urls=excluded.pending_urls,
               truncated_responses=excluded.truncated_responses,
               request_budget_exhausted=excluded.request_budget_exhausted,
               limitation_reason=excluded.limitation_reason,
               updated_at=CURRENT_TIMESTAMP",
            params![
                scan_id,
                i64::from(coverage.execution_finished),
                i64::from(coverage.coverage_complete),
                coverage.discovered_urls as i64,
                coverage.visited_urls as i64,
                coverage.failed_urls as i64,
                coverage.skipped_urls as i64,
                coverage.pending_urls as i64,
                coverage.truncated_responses as i64,
                i64::from(coverage.request_budget_exhausted),
                coverage.limitation_reason,
            ],
        )?;
        if count != 1 {
            return Err(WebSecurityStoreError::State(
                "scan is missing or terminal; coverage receipt was not saved".into(),
            ));
        }
        Ok(())
    }

    pub fn scan_coverage(
        &self,
        scan_id: &str,
    ) -> Result<Option<WebScanCoverageRecord>, WebSecurityStoreError> {
        self.database
            .connection()
            .query_row(
                "SELECT scan_id, execution_finished, coverage_complete,
                    discovered_urls, visited_urls, failed_urls, skipped_urls,
                    pending_urls, truncated_responses, request_budget_exhausted,
                    limitation_reason
             FROM web_security_scan_coverage WHERE scan_id=?1",
                [scan_id],
                |row| {
                    Ok(WebScanCoverageRecord {
                        scan_id: row.get(0)?,
                        execution_finished: row.get::<_, i64>(1)? != 0,
                        coverage_complete: row.get::<_, i64>(2)? != 0,
                        discovered_urls: nonnegative(row.get(3)?),
                        visited_urls: nonnegative(row.get(4)?),
                        failed_urls: nonnegative(row.get(5)?),
                        skipped_urls: nonnegative(row.get(6)?),
                        pending_urls: nonnegative(row.get(7)?),
                        truncated_responses: nonnegative(row.get(8)?),
                        request_budget_exhausted: row.get::<_, i64>(9)? != 0,
                        limitation_reason: row.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Commit coverage and terminal status atomically. A crash must never
    /// leave a completed scan without its independent coverage receipt.
    pub fn complete_with_coverage(
        &self,
        scan_id: &str,
        endpoints: usize,
        requests: usize,
        findings: usize,
        coverage: &WebScanCoverageRecord,
    ) -> Result<(), WebSecurityStoreError> {
        if !coverage.execution_finished {
            return Err(WebSecurityStoreError::InvalidConfig(
                "terminal coverage receipt must represent finished execution".into(),
            ));
        }
        let transaction = self.database.connection().unchecked_transaction()?;
        self.record_coverage(scan_id, coverage)?;
        self.update_progress(
            scan_id,
            "completed",
            "completed",
            endpoints,
            requests,
            findings,
        )?;
        transaction.commit()?;
        Ok(())
    }

    pub fn update_progress(
        &self,
        scan_id: &str,
        status: &str,
        phase: &str,
        endpoints: usize,
        requests: usize,
        findings: usize,
    ) -> Result<(), WebSecurityStoreError> {
        validate_status(status, phase)?;
        let changed = self.database.connection().execute(
            "UPDATE web_security_scans
             SET status = ?2, phase = ?3,
                 endpoints_discovered = ?4,
                 requests_performed = ?5,
                 findings_count = ?6,
                 started_at = CASE WHEN started_at IS NULL AND ?2 = 'running' THEN CURRENT_TIMESTAMP ELSE started_at END,
                 finished_at = CASE WHEN ?2 = 'completed' THEN CURRENT_TIMESTAMP ELSE finished_at END
             WHERE id = ?1 AND status IN ('queued','running')",
            params![scan_id, status, phase, endpoints as i64, requests as i64, findings as i64],
        )?;
        if changed == 1 {
            return Ok(());
        }

        let current_status: Option<String> = self
            .database
            .connection()
            .query_row(
                "SELECT status FROM web_security_scans WHERE id=?1",
                [scan_id],
                |row| row.get(0),
            )
            .optional()?;
        match current_status {
            Some(current) => Err(WebSecurityStoreError::State(format!(
                "scan {scan_id} is already terminal in status {current}; refusing transition to {status}"
            ))),
            None => Err(WebSecurityStoreError::NotFound(scan_id.to_string())),
        }
    }

    pub fn fail_scan(&self, scan_id: &str, error: &str) -> Result<(), WebSecurityStoreError> {
        self.database.connection().execute(
            "UPDATE web_security_scans
             SET status='failed', phase='failed', last_error=?2, finished_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND status IN ('queued','running')",
            params![scan_id, bounded_text(error, 2_000)],
        )?;
        Ok(())
    }

    pub fn cancel_scan(&self, scan_id: &str) -> Result<(), WebSecurityStoreError> {
        self.database.connection().execute(
            "UPDATE web_security_scans
             SET status='cancelled', phase='cancelled', cancelled_at=CURRENT_TIMESTAMP,
                 finished_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND status IN ('queued','running')",
            [scan_id],
        )?;
        Ok(())
    }

    pub fn record_endpoint(
        &self,
        scan_id: &str,
        endpoint: &WebEndpointInput,
    ) -> Result<WebEndpointRecord, WebSecurityStoreError> {
        let endpoint = match self.endpoint_by_identity(scan_id, &endpoint.method, &endpoint.url)? {
            Some(existing) => merge_endpoint_input(existing, endpoint.clone()),
            None => normalize_endpoint_input(endpoint.clone()),
        };
        let id = stable_id("webendpoint", &[scan_id, &endpoint.method, &endpoint.url]);
        let parameters_json = serde_json::to_string(&endpoint.parameter_names)?;
        let locations_json = serde_json::to_string(&endpoint.parameter_locations)?;
        let response_headers_json = serde_json::to_string(&endpoint.response_header_names)?;
        let cookie_names_json = serde_json::to_string(&endpoint.cookie_names)?;
        self.database.connection().execute(
            "INSERT INTO web_security_endpoints(
                id, scan_id, url, method, depth, source, parameter_names_json,
                parameter_locations_json, response_header_names_json, cookie_names_json,
                content_type, status_code, redirect_to, route_template
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(scan_id, method, url) DO UPDATE SET
                depth = MIN(web_security_endpoints.depth, excluded.depth),
                source = excluded.source,
                parameter_names_json = excluded.parameter_names_json,
                parameter_locations_json = excluded.parameter_locations_json,
                response_header_names_json = excluded.response_header_names_json,
                cookie_names_json = excluded.cookie_names_json,
                content_type = COALESCE(excluded.content_type, web_security_endpoints.content_type),
                status_code = COALESCE(excluded.status_code, web_security_endpoints.status_code),
                redirect_to = COALESCE(excluded.redirect_to, web_security_endpoints.redirect_to),
                route_template = COALESCE(excluded.route_template, web_security_endpoints.route_template)",
            params![
                id,
                scan_id,
                endpoint.url,
                endpoint.method,
                endpoint.depth as i64,
                endpoint.source,
                parameters_json,
                locations_json,
                response_headers_json,
                cookie_names_json,
                endpoint.content_type,
                endpoint.status_code.map(i64::from),
                endpoint.redirect_to,
                endpoint.route_template,
            ],
        )?;
        self.database
            .connection()
            .query_row(
                "SELECT id, scan_id, url, method, depth, source, parameter_names_json,
                        parameter_locations_json, response_header_names_json, cookie_names_json,
                        content_type, status_code, redirect_to, route_template, created_at
                 FROM web_security_endpoints WHERE scan_id=?1 AND method=?2 AND url=?3",
                params![scan_id, endpoint.method, endpoint.url],
                map_endpoint,
            )
            .map_err(Into::into)
    }

    fn endpoint_by_identity(
        &self,
        scan_id: &str,
        method: &str,
        url: &str,
    ) -> Result<Option<WebEndpointRecord>, WebSecurityStoreError> {
        self.database
            .connection()
            .query_row(
                "SELECT id, scan_id, url, method, depth, source, parameter_names_json,
                        parameter_locations_json, response_header_names_json, cookie_names_json,
                        content_type, status_code, redirect_to, route_template, created_at
                 FROM web_security_endpoints
                 WHERE scan_id=?1 AND method=?2 AND url=?3",
                params![scan_id, method, url],
                map_endpoint,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_endpoints(
        &self,
        scan_id: &str,
        limit: usize,
    ) -> Result<Vec<WebEndpointRecord>, WebSecurityStoreError> {
        let mut statement = self.database.connection().prepare(
            "SELECT id, scan_id, url, method, depth, source, parameter_names_json,
                    parameter_locations_json, response_header_names_json, cookie_names_json,
                    content_type, status_code, redirect_to, route_template, created_at
             FROM web_security_endpoints WHERE scan_id=?1
             ORDER BY depth, url, method LIMIT ?2",
        )?;
        let rows = statement.query_map(params![scan_id, bounded(limit) as i64], map_endpoint)?;
        let mut values = Vec::new();
        for row in rows {
            values.push(row?);
        }
        Ok(values)
    }

    pub fn record_finding(
        &self,
        scan_id: &str,
        finding: &WebFindingInput,
    ) -> Result<WebFindingRecord, WebSecurityStoreError> {
        validate_finding(finding)?;
        let id = stable_id("webfinding", &[scan_id, &finding.fingerprint]);
        let references_json = serde_json::to_string(&finding.references)?;
        let source_file_id = finding
            .source
            .as_ref()
            .map(|source| source.file_id.as_str());
        let source_symbol_id = finding
            .source
            .as_ref()
            .and_then(|source| source.symbol_id.as_deref());
        let source_confidence = finding.source.as_ref().map(|source| source.confidence);
        let first_detected: Option<String> = self.database.connection().query_row(
            "SELECT MIN(previous.first_detected)
             FROM web_security_findings previous
             JOIN web_security_scans previous_scan ON previous_scan.id=previous.scan_id
             JOIN web_security_scans current_scan ON current_scan.id=?1
             WHERE previous.fingerprint=?2
               AND previous_scan.target_url=current_scan.target_url
               AND COALESCE(previous_scan.project_id,'')=COALESCE(current_scan.project_id,'')",
            params![scan_id, finding.fingerprint],
            |row| row.get(0),
        )?;
        self.database.connection().execute(
            "INSERT INTO web_security_findings(
                id, scan_id, fingerprint, category, severity, confidence, target,
                endpoint_url, method, parameter_name, title, description,
                reproduction_summary, impact, remediation, references_json,
                source_file_id, source_symbol_id, source_confidence, first_detected
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,COALESCE(?20,CURRENT_TIMESTAMP))
             ON CONFLICT(scan_id, fingerprint) DO UPDATE SET
                severity=excluded.severity,
                confidence=excluded.confidence,
                description=excluded.description,
                reproduction_summary=excluded.reproduction_summary,
                impact=excluded.impact,
                remediation=excluded.remediation,
                references_json=excluded.references_json,
                source_file_id=COALESCE(excluded.source_file_id, web_security_findings.source_file_id),
                source_symbol_id=COALESCE(excluded.source_symbol_id, web_security_findings.source_symbol_id),
                source_confidence=COALESCE(excluded.source_confidence, web_security_findings.source_confidence),
                last_detected=CURRENT_TIMESTAMP",
            params![
                id,
                scan_id,
                finding.fingerprint,
                finding.category,
                finding.severity,
                finding.confidence,
                finding.target,
                finding.endpoint_url,
                finding.method,
                finding.parameter_name,
                finding.title,
                finding.description,
                finding.reproduction_summary,
                finding.impact,
                finding.remediation,
                references_json,
                source_file_id,
                source_symbol_id,
                source_confidence,
                first_detected,
            ],
        )?;
        self.get_finding_by_id(&id)?
            .ok_or_else(|| WebSecurityStoreError::NotFound(id))
    }

    pub fn record_evidence(
        &self,
        finding_id: &str,
        evidence: &WebEvidenceInput,
    ) -> Result<WebEvidenceRecord, WebSecurityStoreError> {
        serde_json::from_str::<serde_json::Value>(&evidence.request_metadata_json)?;
        serde_json::from_str::<serde_json::Value>(&evidence.response_metadata_json)?;
        let id = stable_id(
            "webevidence",
            &[
                finding_id,
                &evidence.summary,
                &evidence.request_metadata_json,
                &evidence.response_metadata_json,
            ],
        );
        self.database.connection().execute(
            "INSERT OR IGNORE INTO web_security_evidence(
                id, finding_id, summary, request_metadata_json, response_metadata_json
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                id,
                finding_id,
                bounded_text(&evidence.summary, 2_000),
                evidence.request_metadata_json,
                evidence.response_metadata_json,
            ],
        )?;
        self.database
            .connection()
            .query_row(
                "SELECT id, finding_id, summary, request_metadata_json, response_metadata_json, created_at
                 FROM web_security_evidence WHERE id=?1",
                [id],
                map_evidence,
            )
            .map_err(Into::into)
    }

    pub fn list_findings(
        &self,
        scan_id: &str,
        filter: &WebFindingFilter,
        limit: usize,
    ) -> Result<Vec<WebFindingRecord>, WebSecurityStoreError> {
        let endpoint_pattern = filter
            .endpoint
            .as_ref()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let mut statement = self.database.connection().prepare(
            "SELECT wf.id, wf.scan_id, wf.fingerprint, wf.category, wf.severity, wf.confidence, wf.target,
                    wf.endpoint_url, wf.method, wf.parameter_name, wf.title, wf.description,
                    wf.reproduction_summary, wf.impact, wf.remediation, wf.references_json,
                    wf.source_file_id, sf.relative_path, wf.source_symbol_id, ss.name,
                    wf.source_confidence, wf.status, wf.first_detected, wf.last_detected
             FROM web_security_findings wf
             LEFT JOIN files sf ON sf.id=wf.source_file_id
             LEFT JOIN symbols ss ON ss.id=wf.source_symbol_id
             WHERE wf.scan_id=?1
               AND (?2 IS NULL OR wf.severity=?2)
               AND (?3 IS NULL OR wf.category=?3)
               AND (?4 IS NULL OR wf.confidence=?4)
               AND (?5 IS NULL OR instr(lower(wf.endpoint_url), lower(?5)) > 0)
               AND (?6 IS NULL OR wf.status=?6)
             ORDER BY
               CASE wf.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC,
               wf.last_detected DESC
             LIMIT ?7",
        )?;
        let rows = statement.query_map(
            params![
                scan_id,
                filter.severity,
                filter.category,
                filter.confidence,
                endpoint_pattern,
                filter.status,
                bounded(limit) as i64,
            ],
            map_finding,
        )?;
        let mut values = Vec::new();
        for row in rows {
            values.push(row?);
        }
        Ok(values)
    }

    pub fn finding_evidence(
        &self,
        finding_id: &str,
        limit: usize,
    ) -> Result<Vec<WebEvidenceRecord>, WebSecurityStoreError> {
        let mut statement = self.database.connection().prepare(
            "SELECT id, finding_id, summary, request_metadata_json, response_metadata_json, created_at
             FROM web_security_evidence WHERE finding_id=?1
             ORDER BY created_at, id LIMIT ?2",
        )?;
        let rows = statement.query_map(params![finding_id, bounded(limit) as i64], map_evidence)?;
        let mut values = Vec::new();
        for row in rows {
            values.push(row?);
        }
        Ok(values)
    }

    pub fn update_finding_status(
        &self,
        finding_id: &str,
        status: &str,
    ) -> Result<bool, WebSecurityStoreError> {
        if !matches!(
            status,
            "open" | "resolved" | "accepted_risk" | "false_positive"
        ) {
            return Err(WebSecurityStoreError::InvalidConfig(
                "invalid finding status".to_string(),
            ));
        }
        Ok(self.database.connection().execute(
            "UPDATE web_security_findings SET status=?2 WHERE id=?1",
            params![finding_id, status],
        )? > 0)
    }

    pub fn list_source_routes(
        &self,
        project_id: &str,
        limit: usize,
    ) -> Result<Vec<SourceRouteRecord>, WebSecurityStoreError> {
        let requested_limit = limit.clamp(1, MAX_SOURCE_ROUTES);
        let mut statement = self.database.connection().prepare(
            "SELECT sr.id, sr.project_id, sr.file_id, f.relative_path,
                    sr.symbol_id, s.name,
                    sr.handler_file_id, hf.relative_path,
                    sr.handler_symbol_id, hs.name,
                    sr.framework, sr.router_name, sr.router_prefix,
                    sr.http_method, sr.path_template,
                    sr.handler_name, sr.parameter_names_json, sr.parameter_locations_json,
                    sr.request_content_type, sr.source_content_hash,
                    sr.start_line, sr.end_line
             FROM source_routes sr
             JOIN files f ON f.id = sr.file_id
             LEFT JOIN symbols s ON s.id = sr.symbol_id AND s.is_active = 1
             LEFT JOIN files hf ON hf.id = sr.handler_file_id AND hf.is_active = 1
             LEFT JOIN symbols hs ON hs.id = sr.handler_symbol_id AND hs.is_active = 1
             WHERE sr.project_id = ?1 AND sr.is_active = 1 AND f.is_active = 1
             ORDER BY sr.path_template, sr.http_method, sr.start_line
             LIMIT ?2",
        )?;
        let rows = statement.query_map(params![project_id, MAX_SOURCE_ROUTES as i64], |row| {
            let parameter_names_json: String = row.get(16)?;
            let parameter_locations_json: String = row.get(17)?;
            Ok(SourceRouteRecord {
                id: row.get(0)?,
                project_id: row.get(1)?,
                file_id: row.get(2)?,
                relative_path: row.get(3)?,
                symbol_id: row.get(4)?,
                symbol_name: row.get(5)?,
                handler_file_id: row.get(6)?,
                handler_relative_path: row.get(7)?,
                handler_symbol_id: row.get(8)?,
                handler_symbol_name: row.get(9)?,
                framework: row.get(10)?,
                router_name: row.get(11)?,
                router_prefix: row.get(12)?,
                http_method: row.get(13)?,
                path_template: row.get(14)?,
                handler_name: row.get(15)?,
                parameter_names: serde_json::from_str(&parameter_names_json).unwrap_or_default(),
                parameter_locations: parse_parameter_locations_json(&parameter_locations_json),
                request_content_type: row.get(18)?,
                source_content_hash: row.get(19)?,
                start_line: row.get::<_, i64>(20)?.max(0) as usize,
                end_line: row.get::<_, i64>(21)?.max(0) as usize,
            })
        })?;
        let mut values = Vec::new();
        for row in rows {
            values.push(row?);
        }
        drop(statement);

        let mounts = self.resolved_route_mounts(project_id)?;
        let mut expanded = expand_source_route_mounts(values, &mounts);
        expanded.truncate(requested_limit);
        Ok(expanded)
    }

    fn resolved_route_mounts(
        &self,
        project_id: &str,
    ) -> Result<Vec<ResolvedRouteMount>, WebSecurityStoreError> {
        let mut statement = self.database.connection().prepare(
            "SELECT m.source_file_id, m.framework, m.parent_router,
                    m.mounted_binding, m.prefix, m.prefix_mode,
                    i.resolved_target_file_id, i.bindings_json
             FROM source_route_mounts m
             JOIN import_references i
               ON i.project_id=m.project_id
              AND i.source_file_id=m.source_file_id
             WHERE m.project_id=?1
               AND m.is_active=1
               AND i.resolution_state='resolved_local'
               AND i.resolved_target_file_id IS NOT NULL
             ORDER BY m.source_file_id, m.start_line, i.start_line",
        )?;
        let rows = statement.query_map([project_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;
        let mut output = Vec::new();
        let mut seen = BTreeSet::new();
        for row in rows {
            let (
                source_file_id,
                framework,
                parent_router,
                mounted_binding,
                prefix,
                prefix_mode,
                target_file_id,
                bindings_json,
            ) = row?;
            let bindings: Vec<ImportBindingEvidence> =
                serde_json::from_str(&bindings_json).unwrap_or_default();
            for binding in bindings {
                if binding.local_name != mounted_binding {
                    continue;
                }
                let identity = (
                    source_file_id.clone(),
                    target_file_id.clone(),
                    framework.clone(),
                    parent_router.clone(),
                    mounted_binding.clone(),
                    binding.imported_name.clone(),
                    prefix.clone(),
                    prefix_mode.clone(),
                );
                if !seen.insert(identity) {
                    continue;
                }
                output.push(ResolvedRouteMount {
                    source_file_id: source_file_id.clone(),
                    target_file_id: target_file_id.clone(),
                    framework: framework.clone(),
                    parent_router: parent_router.clone(),
                    mounted_binding: mounted_binding.clone(),
                    imported_name: binding.imported_name,
                    prefix: prefix.clone(),
                    prefix_mode: prefix_mode.clone(),
                });
            }
        }
        Ok(output)
    }

    pub fn link_endpoint_to_source_route(
        &self,
        project_id: Option<&str>,
        endpoint: &WebEndpointRecord,
    ) -> Result<Option<WebSourceEndpointLinkRecord>, WebSecurityStoreError> {
        let Some(project_id) = project_id else {
            return Ok(None);
        };
        let url = Url::parse(&endpoint.url)
            .map_err(|error| WebSecurityStoreError::InvalidConfig(error.to_string()))?;
        let routes = self.list_source_routes(project_id, 1_000)?;
        let mut best: Option<(f64, bool, SourceRouteRecord, Vec<String>)> = None;

        for route in routes {
            if route.http_method != endpoint.method {
                continue;
            }
            let Some(exact_path) = route_template_match(&route.path_template, url.path()) else {
                continue;
            };
            let mut overlap: Vec<String> = endpoint
                .parameter_names
                .iter()
                .filter(|name| {
                    route
                        .parameter_names
                        .iter()
                        .any(|candidate| candidate.eq_ignore_ascii_case(name))
                })
                .cloned()
                .collect();
            overlap.sort();
            overlap.dedup();
            let seeded = endpoint.source.starts_with("source_route:");
            let mut confidence: f64 = if seeded {
                0.995
            } else if exact_path {
                0.98
            } else {
                0.93
            };
            if !overlap.is_empty() {
                confidence = (confidence + 0.005).min(0.999);
            }
            if best
                .as_ref()
                .is_none_or(|(score, _, _, _)| confidence > *score)
            {
                best = Some((confidence, exact_path, route, overlap));
            }
        }

        let Some((confidence, exact_path, route, overlap)) = best else {
            return Ok(None);
        };
        let match_kind = if endpoint.source.starts_with("source_route:") {
            "seeded"
        } else if exact_path {
            "exact_static"
        } else {
            "template"
        };
        let id = stable_id(
            "web-source-endpoint",
            &[&endpoint.scan_id, &endpoint.id, &route.id],
        );
        let overlap_json = serde_json::to_string(&overlap)?;
        self.database.connection().execute(
            "INSERT INTO web_source_endpoint_links(
               id, scan_id, endpoint_id, source_route_id, effective_path_template,
               match_kind, confidence, parameter_overlap_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(scan_id, endpoint_id, source_route_id) DO UPDATE SET
               effective_path_template = excluded.effective_path_template,
               match_kind = excluded.match_kind,
               confidence = excluded.confidence,
               parameter_overlap_json = excluded.parameter_overlap_json",
            params![
                id,
                endpoint.scan_id,
                endpoint.id,
                route.id,
                route.path_template,
                match_kind,
                confidence,
                overlap_json,
            ],
        )?;
        let created_at: String = self.database.connection().query_row(
            "SELECT created_at FROM web_source_endpoint_links WHERE id=?1",
            [&id],
            |row| row.get(0),
        )?;
        Ok(Some(WebSourceEndpointLinkRecord {
            id,
            scan_id: endpoint.scan_id.clone(),
            endpoint_id: endpoint.id.clone(),
            source_route_id: route.id,
            source_relative_path: route.relative_path,
            handler_relative_path: route.handler_relative_path,
            source_framework: route.framework,
            source_method: route.http_method,
            source_path_template: route.path_template,
            source_handler_name: route.handler_name,
            match_kind: match_kind.to_string(),
            confidence,
            parameter_overlap: overlap,
            created_at,
        }))
    }

    pub fn list_source_endpoint_links(
        &self,
        scan_id: &str,
        limit: usize,
    ) -> Result<Vec<WebSourceEndpointLinkRecord>, WebSecurityStoreError> {
        let mut statement = self.database.connection().prepare(
            "SELECT l.id, l.scan_id, l.endpoint_id, l.source_route_id,
                    f.relative_path, hf.relative_path,
                    sr.framework, sr.http_method, l.effective_path_template,
                    sr.handler_name, l.match_kind, l.confidence,
                    l.parameter_overlap_json, l.created_at
             FROM web_source_endpoint_links l
             JOIN source_routes sr ON sr.id=l.source_route_id
             JOIN files f ON f.id=sr.file_id
             LEFT JOIN files hf ON hf.id=sr.handler_file_id
             WHERE l.scan_id=?1
             ORDER BY l.confidence DESC, l.endpoint_id, l.source_route_id
             LIMIT ?2",
        )?;
        let rows = statement.query_map(params![scan_id, bounded(limit) as i64], |row| {
            let overlap_json: String = row.get(12)?;
            Ok(WebSourceEndpointLinkRecord {
                id: row.get(0)?,
                scan_id: row.get(1)?,
                endpoint_id: row.get(2)?,
                source_route_id: row.get(3)?,
                source_relative_path: row.get(4)?,
                handler_relative_path: row.get(5)?,
                source_framework: row.get(6)?,
                source_method: row.get(7)?,
                source_path_template: row.get(8)?,
                source_handler_name: row.get(9)?,
                match_kind: row.get(10)?,
                confidence: row.get(11)?,
                parameter_overlap: serde_json::from_str(&overlap_json).unwrap_or_default(),
                created_at: row.get(13)?,
            })
        })?;
        let mut values = Vec::new();
        for row in rows {
            values.push(row?);
        }
        Ok(values)
    }

    pub fn correlate_source(
        &self,
        project_id: Option<&str>,
        endpoint_url: &str,
        parameter_name: Option<&str>,
    ) -> Result<Option<WebSourceCorrelation>, WebSecurityStoreError> {
        self.correlate_source_for_request(project_id, endpoint_url, None, parameter_name)
    }

    pub fn correlate_source_for_request(
        &self,
        project_id: Option<&str>,
        endpoint_url: &str,
        method: Option<&str>,
        parameter_name: Option<&str>,
    ) -> Result<Option<WebSourceCorrelation>, WebSecurityStoreError> {
        let Some(project_id) = project_id else {
            return Ok(None);
        };
        let url = Url::parse(endpoint_url)
            .map_err(|error| WebSecurityStoreError::InvalidConfig(error.to_string()))?;
        let request_method = method.unwrap_or("").trim().to_ascii_uppercase();
        let parameter = parameter_name.unwrap_or("").trim();

        let routes = self.list_source_routes(project_id, 1_000)?;
        let mut best: Option<(f64, SourceRouteRecord)> = None;
        for route in routes {
            if !request_method.is_empty() && route.http_method != request_method {
                continue;
            }
            let Some(exact_path) = route_template_match(&route.path_template, url.path()) else {
                continue;
            };
            // A method + route-template match is strong evidence (0.95 base -> 0.98 with a
            // method and parameter hit); an exact literal path still ranks higher.
            let mut confidence: f64 = if exact_path { 0.96 } else { 0.95 };
            if !request_method.is_empty() {
                confidence += 0.02;
            }
            if !parameter.is_empty()
                && route
                    .parameter_names
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(parameter))
            {
                confidence += 0.01;
            }
            confidence = confidence.min(0.99);
            if best.as_ref().is_none_or(|(score, _)| confidence > *score) {
                best = Some((confidence, route));
            }
        }

        if let Some((confidence, route)) = best {
            let handler_source = route.handler_file_id.zip(route.handler_relative_path).map(
                |(file_id, relative_path)| {
                    (
                        file_id,
                        relative_path,
                        route.handler_symbol_id,
                        route.handler_symbol_name.or(route.handler_name.clone()),
                    )
                },
            );
            let (file_id, relative_path, symbol_id, symbol_name) = handler_source.unwrap_or((
                route.file_id,
                route.relative_path,
                route.symbol_id,
                route.symbol_name.or(route.handler_name),
            ));
            return Ok(Some(WebSourceCorrelation {
                file_id,
                relative_path,
                symbol_id,
                symbol_name,
                confidence,
            }));
        }

        self.correlate_source_heuristic(project_id, &url, parameter)
    }

    fn correlate_source_heuristic(
        &self,
        project_id: &str,
        url: &Url,
        parameter: &str,
    ) -> Result<Option<WebSourceCorrelation>, WebSecurityStoreError> {
        let segment = url
            .path_segments()
            .into_iter()
            .flatten()
            .rev()
            .find(|segment| {
                segment.len() >= 3
                    && segment
                        .chars()
                        .any(|character| character.is_ascii_alphabetic())
                    && !matches!(*segment, "api" | "v1" | "v2" | "www")
            })
            .unwrap_or("")
            .to_string();
        if segment.is_empty() && parameter.is_empty() {
            return Ok(None);
        }

        self.database
            .connection()
            .query_row(
                "SELECT f.id, f.relative_path, s.id, s.name,
                        CASE
                          WHEN ?2 <> '' AND lower(s.name)=lower(?2) THEN 0.78
                          WHEN ?3 <> '' AND lower(s.name)=lower(?3) THEN 0.72
                          WHEN sf.id IS NOT NULL THEN 0.68
                          WHEN ?2 <> '' AND instr(lower(f.relative_path), lower(?2)) > 0 THEN 0.58
                          ELSE 0.42
                        END AS confidence
                 FROM files f
                 LEFT JOIN symbols s ON s.file_id=f.id AND s.is_active=1
                 LEFT JOIN findings sf
                   ON sf.project_id=f.project_id
                  AND sf.file_id=f.id
                  AND sf.analyzer_key='appsec'
                  AND sf.status='open'
                 WHERE f.project_id=?1 AND f.is_active=1
                   AND (
                     (?2 <> '' AND (instr(lower(f.relative_path), lower(?2)) > 0
                                    OR lower(s.name)=lower(?2)))
                     OR (?3 <> '' AND lower(s.name)=lower(?3))
                     OR sf.id IS NOT NULL
                   )
                 ORDER BY confidence DESC, f.relative_path, COALESCE(s.start_line, 0)
                 LIMIT 1",
                params![project_id, segment, parameter],
                |row| {
                    Ok(WebSourceCorrelation {
                        file_id: row.get(0)?,
                        relative_path: row.get(1)?,
                        symbol_id: row.get(2)?,
                        symbol_name: row.get(3)?,
                        confidence: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Write the complete persisted security report as redacted JSON Lines.
    /// Each SQLite cursor yields one record; only one record at a time is
    /// materialized in Rust. The read transaction gives a consistent snapshot
    /// while the scanner may be writing on other connections. An exported
    /// *known* inventory is not a guarantee of discovering every site route.
    ///
    /// The last "complete" row appears only after every selected record was
    /// successfully written. Callers MUST write to a fresh temporary file
    /// and atomically rename it after a successful flush/close; never expose
    /// a partially-written file as a valid report.
    pub fn write_full_report_jsonl<W: Write>(
        &self,
        scan_id: &str,
        writer: &mut W,
    ) -> Result<FullWebSecurityExportReceipt, WebSecurityStoreError> {
        let conn = self.database.connection();
        let tx = conn.unchecked_transaction()?;
        let scan = self
            .get_scan(scan_id)?
            .ok_or_else(|| WebSecurityStoreError::NotFound(scan_id.into()))?;
        let coverage = self.scan_coverage(scan_id)?;
        let generated_at: String =
            tx.query_row("SELECT CURRENT_TIMESTAMP", [], |row| row.get(0))?;
        let count_table = |table: &str| -> Result<u64, WebSecurityStoreError> {
            // Table names are internal compile-time literals, never IPC input.
            let query = match table {
                "endpoints" => "SELECT COUNT(*) FROM web_security_endpoints WHERE scan_id=?1",
                "findings" => "SELECT COUNT(*) FROM web_security_findings WHERE scan_id=?1",
                "evidence" => {
                    "SELECT COUNT(*) FROM web_security_evidence e
                    JOIN web_security_findings f ON f.id=e.finding_id WHERE f.scan_id=?1"
                }
                "source_links" => {
                    "SELECT COUNT(*) FROM web_source_endpoint_links l
                    JOIN source_routes sr ON sr.id=l.source_route_id
                    JOIN files f ON f.id=sr.file_id
                    WHERE l.scan_id=?1"
                }
                _ => {
                    return Err(WebSecurityStoreError::InvalidConfig(
                        "unknown export section".into(),
                    ))
                }
            };
            let value: i64 = tx.query_row(query, [scan_id], |row| row.get(0))?;
            Ok(u64::try_from(value).unwrap_or(0))
        };
        let expected = FullWebSecurityExportReceipt {
            endpoints: count_table("endpoints")?,
            findings: count_table("findings")?,
            evidence: count_table("evidence")?,
            source_links: count_table("source_links")?,
        };
        write_redacted_jsonl_row(
            writer,
            json!({
                "type":"manifest",
                "schema":"codetwin-security-jsonl-v1",
                "generated_at":generated_at,
                "scan":scan.clone(),
                "observed_scope_coverage":coverage.clone(),
                "expected_rows":expected.clone(),
                "data_snapshot":"single SQLite read transaction",
                "methodology":"authorized observed-scope evidence, not an exhaustive vulnerability certificate",
                "redaction":"URL queries and credentials stripped; recognized private metadata fields masked. Review arbitrary free text before sharing.",
            }),
        )?;
        let mut written = FullWebSecurityExportReceipt {
            endpoints: 0,
            findings: 0,
            evidence: 0,
            source_links: 0,
        };
        {
            let mut stmt = tx.prepare(
                "SELECT id,scan_id,url,method,depth,source,parameter_names_json,
                        parameter_locations_json,response_header_names_json,cookie_names_json,
                        content_type,status_code,redirect_to,route_template,created_at
                 FROM web_security_endpoints WHERE scan_id=?1",
            )?;
            let rows = stmt.query_map([scan_id], map_endpoint)?;
            for row in rows {
                write_redacted_jsonl_row(writer, json!({"type":"endpoint","record":row?}))?;
                written.endpoints += 1;
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT wf.id,wf.scan_id,wf.fingerprint,wf.category,wf.severity,
                        wf.confidence,wf.target,wf.endpoint_url,wf.method,
                        wf.parameter_name,wf.title,wf.description,wf.reproduction_summary,
                        wf.impact,wf.remediation,wf.references_json,
                        wf.source_file_id,sf.relative_path,wf.source_symbol_id,ss.name,
                        wf.source_confidence,wf.status,wf.first_detected,wf.last_detected
                 FROM web_security_findings wf
                 LEFT JOIN files sf ON sf.id=wf.source_file_id
                 LEFT JOIN symbols ss ON ss.id=wf.source_symbol_id
                 WHERE wf.scan_id=?1",
            )?;
            let rows = stmt.query_map([scan_id], map_finding)?;
            for row in rows {
                write_redacted_jsonl_row(writer, json!({"type":"finding","record":row?}))?;
                written.findings += 1;
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT e.id,e.finding_id,e.summary,e.request_metadata_json,
                        e.response_metadata_json,e.created_at
                 FROM web_security_evidence e
                 JOIN web_security_findings f ON f.id=e.finding_id
                 WHERE f.scan_id=?1",
            )?;
            let rows = stmt.query_map([scan_id], map_evidence)?;
            for row in rows {
                write_redacted_jsonl_row(writer, json!({"type":"evidence","record":row?}))?;
                written.evidence += 1;
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT l.id,l.scan_id,l.endpoint_id,l.source_route_id,
                        f.relative_path,hf.relative_path,
                        sr.framework,sr.http_method,l.effective_path_template,
                        sr.handler_name,l.match_kind,l.confidence,
                        l.parameter_overlap_json,l.created_at
                 FROM web_source_endpoint_links l
                 JOIN source_routes sr ON sr.id=l.source_route_id
                 JOIN files f ON f.id=sr.file_id
                 LEFT JOIN files hf ON hf.id=sr.handler_file_id
                 WHERE l.scan_id=?1",
            )?;
            let rows = stmt.query_map([scan_id], |row| {
                let overlap: String = row.get(12)?;
                Ok(WebSourceEndpointLinkRecord {
                    id: row.get(0)?,
                    scan_id: row.get(1)?,
                    endpoint_id: row.get(2)?,
                    source_route_id: row.get(3)?,
                    source_relative_path: row.get(4)?,
                    handler_relative_path: row.get(5)?,
                    source_framework: row.get(6)?,
                    source_method: row.get(7)?,
                    source_path_template: row.get(8)?,
                    source_handler_name: row.get(9)?,
                    match_kind: row.get(10)?,
                    confidence: row.get(11)?,
                    parameter_overlap: serde_json::from_str(&overlap).unwrap_or_default(),
                    created_at: row.get(13)?,
                })
            })?;
            for row in rows {
                write_redacted_jsonl_row(writer, json!({"type":"source_link","record":row?}))?;
                written.source_links += 1;
            }
        }
        if written != expected {
            return Err(WebSecurityStoreError::State(
                "export record totals differ from the SQLite snapshot".into(),
            ));
        }
        write_redacted_jsonl_row(
            writer,
            json!({
                "type":"complete",
                "schema":"codetwin-security-jsonl-v1",
                "written_rows":written,
                "all_stored_detail_rows_exported":true,
                "website_coverage_complete":coverage.as_ref().is_some_and(|c|
                    c.coverage_complete && scan.status=="completed"),
            }),
        )?;
        tx.commit()?;
        Ok(written)
    }

    pub fn generate_report(
        &self,
        scan_id: &str,
        format: &str,
    ) -> Result<String, WebSecurityStoreError> {
        let scan = self
            .get_scan(scan_id)?
            .ok_or_else(|| WebSecurityStoreError::NotFound(scan_id.to_string()))?;
        let coverage = self.scan_coverage(scan_id)?;
        let findings = self.list_findings(scan_id, &WebFindingFilter::default(), MAX_LIST)?;
        let endpoints = self.list_endpoints(scan_id, MAX_LIST)?;
        let source_endpoint_links = self.list_source_endpoint_links(scan_id, MAX_LIST)?;
        // Report records are capped per existing UI APIs. Always publish the
        // actual database totals instead of silently implying full inventory.
        let endpoint_total: i64 = self.database.connection().query_row(
            "SELECT COUNT(*) FROM web_security_endpoints WHERE scan_id=?1",
            [scan_id],
            |row| row.get(0),
        )?;
        let finding_total: i64 = self.database.connection().query_row(
            "SELECT COUNT(*) FROM web_security_findings WHERE scan_id=?1",
            [scan_id],
            |row| row.get(0),
        )?;
        let endpoint_total = nonnegative(endpoint_total);
        let finding_total = nonnegative(finding_total);
        let generated_at: String =
            self.database
                .connection()
                .query_row("SELECT CURRENT_TIMESTAMP", [], |row| row.get(0))?;
        // Full-database severity totals, not a misleading summary of only
        // the first MAX_LIST finding rows returned for report details.
        let mut severity_summary = std::collections::BTreeMap::<String, usize>::new();
        let mut severity_stmt = self.database.connection().prepare(
            "SELECT severity,COUNT(*) FROM web_security_findings
             WHERE scan_id=?1 GROUP BY severity ORDER BY severity",
        )?;
        let severity_rows = severity_stmt.query_map([scan_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in severity_rows {
            let (severity, total) = row?;
            severity_summary.insert(severity, nonnegative(total));
        }
        let mut report_findings = Vec::with_capacity(findings.len());
        for finding in &findings {
            report_findings.push(json!({
                "finding": finding,
                "evidence": self.finding_evidence(&finding.id, 20)?,
            }));
        }

        if format.eq_ignore_ascii_case("json") {
            // Export a sanitized copy: scoped worker URLs remain intact.
            let mut exported = json!({
                "title": "CodeTwin Authorized Application Security Report",
                "generated_at": generated_at,
                "scan": scan.clone(),
                "observed_scope_coverage": coverage.clone(),
                "coverage_warning": if scan.status == "completed" && coverage.as_ref().is_some_and(|c| c.coverage_complete)
                    { None } else { Some("Partial or unmeasured coverage. Completed execution does not establish comprehensive security testing.") },
                "methodology": "Bounded authorized crawling, passive response analysis, and non-destructive active probes.",
                "endpoint_inventory": endpoints,
                "source_endpoint_links": source_endpoint_links,
                "export_detail_coverage": {
                    "endpoint_rows_total": endpoint_total,
                    "endpoint_rows_included": endpoints.len(),
                    "endpoints_truncated": endpoint_total > endpoints.len(),
                    "finding_rows_total": finding_total,
                    "finding_rows_included": findings.len(),
                    "findings_truncated": finding_total > findings.len()
                },
                "severity_summary": severity_summary,
                "findings": report_findings,
                "limitations": [
                    "Automated testing can produce false positives and false negatives.",
                    "Potential and Likely findings require human review.",
                    "Confirmed is reserved for reproducible evidence observed by an implemented bounded probe.",
                    "Source correlation is heuristic unless independently verified.",
                    "Review free-text findings and legacy records before sharing externally."
                ],
                "export_redaction": "HTTP(S) URL queries and user-info removed; recognized sensitive metadata keys masked. Private scanner state is unchanged."
            });
            web_report_redaction::redact_value(&mut exported);
            return Ok(serde_json::to_string_pretty(&exported)?);
        }

        if !format.eq_ignore_ascii_case("markdown") {
            return Err(WebSecurityStoreError::InvalidConfig(
                "report format must be markdown or json".to_string(),
            ));
        }

        let mut report = String::new();
        report.push_str("# CodeTwin Authorized Application Security Report\n\n");
        report.push_str("## Executive Summary\n\n");
        report.push_str(&format!(
            "Generated: {}  \nTarget: {}  \nStatus: **{}**  \nEndpoints discovered: **{}**  \nRequests performed: **{}**  \nFindings: **{}**\n\n",
            generated_at,
            scan.target_url,
            scan.status,
            scan.endpoints_discovered,
            scan.requests_performed,
            finding_total
        ));
        report.push_str("## Observed Scope Coverage\n\n");
        match &coverage {
            Some(value) => {
                report.push_str(&format!(
                    "Coverage: **{}**  \nExecution finished: **{}**  \nDiscovered URLs: **{}**  \nVisited: **{}**  \nFailed: **{}**  \nSkipped: **{}**  \nPending: **{}**  \nTruncated responses: **{}**  \nRequest budget exhausted: **{}**\n\n",
                    if value.coverage_complete && scan.status == "completed" { "Complete for observed eligible scope" } else { "Partial Coverage / interrupted" },
                    value.execution_finished,
                    value.discovered_urls,
                    value.visited_urls,
                    value.failed_urls,
                    value.skipped_urls,
                    value.pending_urls,
                    value.truncated_responses,
                    value.request_budget_exhausted
                ));
                if let Some(reason) = &value.limitation_reason {
                    report.push_str(&format!("Limitations: {}\n\n", reason));
                }
            }
            None => report.push_str("Coverage: **Unknown** (legacy, interrupted, or still-running scan without a completion receipt).\n\n"),
        }
        report.push_str("Completion only refers to known, observed scope; undiscovered routes cannot be certified.\n\n");
        report.push_str("Severity summary: ");
        for (severity, count) in &severity_summary {
            report.push_str(&format!("**{}:** {}  ", severity, count));
        }
        report.push_str("\n\n");
        if let Some(policy) = serde_json::from_str::<serde_json::Value>(&scan.config_json)?
            .get("object_policy_result")
        {
            report.push_str("## Object Access Policy Check\n\n");
            let mut safe_policy = policy.clone();
            web_report_redaction::redact_value(&mut safe_policy);
            report.push_str(&format!("```json\n{}\n```\n\nEvidence is redacted for sharing. Rechecks require fresh sessions and policy evidence.\n\n", serde_json::to_string_pretty(&safe_policy)?));
        }
        report.push_str("## Scope & Authorization\n\n");
        report.push_str(
            "The scan record contains explicit authorization confirmation and the exact bounded scope/configuration used for execution. Authentication metadata records only whether credentials were supplied and custom header names; secret values are not persisted.\n\n",
        );
        report.push_str("Scope configuration JSON:\n\n");
        report.push_str(&web_report_redaction::redact_json_string(&scan.scope_json));
        report.push_str("\n\n");
        report.push_str("## Methodology\n\n");
        report.push_str(
            "Bounded target discovery and crawling, passive HTTP/header/cookie analysis, and explicitly enabled non-destructive active probes. CodeTwin does not perform password brute force, database dumping, unrelated record retrieval, persistence, destructive commands, lateral movement, monitoring evasion, or denial-of-service testing.\n\n",
        );
        report.push_str("## Target Inventory\n\n");
        report.push_str(&format!(
            "Stored endpoint rows: **{}**; listed in this Markdown report: **{}**.{}\n\n",
            endpoint_total,
            endpoints.len().min(200),
            if endpoint_total > endpoints.len().min(200) {
                " This is a partial detail export; the remaining rows are not shown."
            } else {
                ""
            },
        ));
        for endpoint in endpoints.iter().take(200) {
            report.push_str(&format!(
                "- {} {} — {}\n",
                endpoint.method,
                endpoint.url,
                endpoint
                    .status_code
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "not requested".to_string())
            ));
        }
        report.push_str("\n## Source to Live Endpoint Map\n\n");
        if source_endpoint_links.is_empty() {
            report.push_str("No durable source-route mapping was available for this scan.\n\n");
        } else {
            for link in &source_endpoint_links {
                report.push_str(&format!(
                    "- **{} {}** → `{}`{} — {} match, {:.0}% confidence",
                    link.source_method,
                    web_report_redaction::redact_location(&link.source_path_template),
                    link.source_relative_path,
                    link.source_handler_name
                        .as_ref()
                        .map(|handler| format!(" → `{}`", handler))
                        .unwrap_or_default(),
                    link.match_kind.replace('_', " "),
                    link.confidence * 100.0,
                ));
                if !link.parameter_overlap.is_empty() {
                    report.push_str(&format!(
                        "; overlapping inputs: {}",
                        link.parameter_overlap.join(", ")
                    ));
                }
                report.push('\n');
            }
            report.push('\n');
        }
        report.push_str("## Findings\n\n");
        report.push_str(&format!(
            "Stored finding rows: **{}**; listed in this report: **{}**.{}\n\n",
            finding_total,
            findings.len(),
            if finding_total > findings.len() {
                " This is a partial detail export; the remaining findings are not shown."
            } else {
                ""
            },
        ));
        if findings.is_empty() {
            report.push_str(
                "No findings were observed by the executed checks. This is not a guarantee that the application is vulnerability-free.\n\n",
            );
        }
        for finding in findings {
            report.push_str(&format!(
                "### [{} / {}] {}\n\n- Category: {}\n- Endpoint: {} {}\n- Parameter: {}\n- Status: {}\n- Source correlation: {}\n- Source correlation confidence: {}\n\n{}\n\n**Impact:** {}\n\n**Reproduction:** {}\n\n**Remediation:** {}\n\n",
                finding.severity.to_ascii_uppercase(),
                finding.confidence,
                finding.title,
                finding.category,
                finding.method,
                finding.endpoint_url,
                finding.parameter_name.as_deref().unwrap_or("n/a"),
                finding.status,
                finding
                    .source_relative_path
                    .as_deref()
                    .map(|path| match finding.source_symbol_name.as_deref() {
                        Some(symbol) => format!("{path} → {symbol}"),
                        None => path.to_string(),
                    })
                    .unwrap_or_else(|| "not correlated".to_string()),
                finding
                    .source_confidence
                    .map(|value| format!("{value:.2}"))
                    .unwrap_or_else(|| "not correlated".to_string()),
                finding.description,
                finding.impact,
                finding.reproduction_summary,
                finding.remediation,
            ));
            if !finding.references.is_empty() {
                report.push_str(&format!(
                    "References: {}\n\n",
                    finding.references.join(", ")
                ));
            }
            let evidence = self.finding_evidence(&finding.id, 20)?;
            if !evidence.is_empty() {
                report.push_str("**Observed evidence:**\n\n");
                for item in evidence {
                    report.push_str(&format!(
                        "- {} — request: `{}`; response: `{}`\n",
                        item.summary,
                        bounded_text(
                            &web_report_redaction::redact_json_string(&item.request_metadata_json),
                            800
                        ),
                        bounded_text(
                            &web_report_redaction::redact_json_string(&item.response_metadata_json),
                            1_200
                        ),
                    ));
                }
                report.push('\n');
            }
        }
        report.push_str("## Export Privacy\n\nURL query values and URL credentials are removed from exports; recognized sensitive JSON keys are masked. Review free-text and legacy records before external distribution. Private request records remain unchanged.\n\n");
        report.push_str("## Testing Limitations\n\n");
        report.push_str(
            "- Automated security testing can produce false positives and false negatives.\n- Potential and Likely findings require human review.\n- Confirmed is reserved for reproducible evidence observed by a bounded implemented probe; it does not imply broader compromise.\n- Source attribution may be exact/template-backed when a persisted source-route link exists; fallback filename/symbol correlation remains heuristic.\n",
        );
        Ok(web_report_redaction::redact_text(&report))
    }

    fn get_finding_by_id(
        &self,
        finding_id: &str,
    ) -> Result<Option<WebFindingRecord>, WebSecurityStoreError> {
        self.database
            .connection()
            .query_row(
                "SELECT wf.id, wf.scan_id, wf.fingerprint, wf.category, wf.severity, wf.confidence, wf.target,
                        wf.endpoint_url, wf.method, wf.parameter_name, wf.title, wf.description,
                        wf.reproduction_summary, wf.impact, wf.remediation, wf.references_json,
                        wf.source_file_id, sf.relative_path, wf.source_symbol_id, ss.name,
                        wf.source_confidence, wf.status, wf.first_detected, wf.last_detected
                 FROM web_security_findings wf
                 LEFT JOIN files sf ON sf.id=wf.source_file_id
                 LEFT JOIN symbols ss ON ss.id=wf.source_symbol_id
                 WHERE wf.id=?1",
                [finding_id],
                map_finding,
            )
            .optional()
            .map_err(Into::into)
    }

    fn random_id(&self, prefix: &str) -> Result<String, WebSecurityStoreError> {
        let random: String = self.database.connection().query_row(
            "SELECT lower(hex(randomblob(16)))",
            [],
            |row| row.get(0),
        )?;
        Ok(format!("{prefix}_{random}"))
    }
}

fn normalize_endpoint_input(mut endpoint: WebEndpointInput) -> WebEndpointInput {
    endpoint.parameter_names.sort();
    endpoint.parameter_names.dedup();
    endpoint.response_header_names.sort();
    endpoint.response_header_names.dedup();
    endpoint.cookie_names.sort();
    endpoint.cookie_names.dedup();
    for locations in endpoint.parameter_locations.values_mut() {
        locations.sort();
        locations.dedup();
    }
    endpoint
}

fn merge_endpoint_input(
    existing: WebEndpointRecord,
    incoming: WebEndpointInput,
) -> WebEndpointInput {
    let mut merged = WebEndpointInput {
        url: existing.url,
        route_template: existing.route_template,
        method: existing.method,
        depth: existing.depth,
        source: existing.source,
        parameter_names: existing.parameter_names,
        parameter_locations: existing.parameter_locations,
        response_header_names: existing.response_header_names,
        cookie_names: existing.cookie_names,
        content_type: existing.content_type,
        status_code: existing.status_code,
        redirect_to: existing.redirect_to,
    };
    let incoming = normalize_endpoint_input(incoming);
    let incoming_priority = endpoint_source_priority(&incoming.source);
    let existing_priority = endpoint_source_priority(&merged.source);
    let incoming_preferred = incoming_priority > existing_priority
        || (incoming_priority == existing_priority && incoming.source < merged.source);

    merged.depth = merged.depth.min(incoming.depth);
    merged.parameter_names.extend(incoming.parameter_names);
    merged.parameter_names.sort();
    merged.parameter_names.dedup();
    for (name, locations) in incoming.parameter_locations {
        for location in locations {
            insert_parameter_location(&mut merged.parameter_locations, name.clone(), location);
        }
    }
    merged
        .response_header_names
        .extend(incoming.response_header_names);
    merged.response_header_names.sort();
    merged.response_header_names.dedup();
    merged.cookie_names.extend(incoming.cookie_names);
    merged.cookie_names.sort();
    merged.cookie_names.dedup();

    if merged.route_template.is_none() || (incoming.route_template.is_some() && incoming_preferred)
    {
        merged.route_template = incoming.route_template;
    }
    merged.content_type = match (merged.content_type.take(), incoming.content_type) {
        (None, value) | (value, None) => value,
        (Some(left), Some(right)) if left.eq_ignore_ascii_case(&right) => Some(left),
        (Some(_), Some(right)) if incoming_preferred => Some(right),
        (Some(left), Some(_)) => Some(left),
    };
    if merged.status_code.is_none() {
        merged.status_code = incoming.status_code;
    }
    if merged.redirect_to.is_none() {
        merged.redirect_to = incoming.redirect_to;
    }
    if incoming_preferred {
        merged.source = incoming.source;
    }
    normalize_endpoint_input(merged)
}

fn endpoint_source_priority(source: &str) -> u8 {
    if source.starts_with("source_route:") {
        5
    } else {
        match source {
            "openapi" => 4,
            "form" => 3,
            "html" | "javascript_reference" => 2,
            "redirect" => 1,
            _ => 0,
        }
    }
}

fn map_scan(row: &rusqlite::Row<'_>) -> rusqlite::Result<WebScanRecord> {
    Ok(WebScanRecord {
        id: row.get(0)?,
        website_id: row.get(1)?,
        project_id: row.get(2)?,
        target_url: row.get(3)?,
        status: row.get(4)?,
        phase: row.get(5)?,
        authorization_confirmed: row.get::<_, i64>(6)? == 1,
        scope_json: row.get(7)?,
        config_json: row.get(8)?,
        auth_metadata_json: row.get(9)?,
        endpoints_discovered: nonnegative(row.get(10)?),
        requests_performed: nonnegative(row.get(11)?),
        findings_count: nonnegative(row.get(12)?),
        last_error: row.get(13)?,
        created_at: row.get(14)?,
        started_at: row.get(15)?,
        finished_at: row.get(16)?,
        cancelled_at: row.get(17)?,
    })
}

fn map_endpoint(row: &rusqlite::Row<'_>) -> rusqlite::Result<WebEndpointRecord> {
    let parameter_names_json: String = row.get(6)?;
    let parameter_locations_json: String = row.get(7)?;
    let response_header_names_json: String = row.get(8)?;
    let cookie_names_json: String = row.get(9)?;
    let parameter_names = serde_json::from_str(&parameter_names_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let parameter_locations = parse_parameter_locations_json(&parameter_locations_json);
    let response_header_names =
        serde_json::from_str(&response_header_names_json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                8,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
    let cookie_names = serde_json::from_str(&cookie_names_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(WebEndpointRecord {
        id: row.get(0)?,
        scan_id: row.get(1)?,
        url: row.get(2)?,
        route_template: row.get(13)?,
        method: row.get(3)?,
        depth: nonnegative(row.get(4)?),
        source: row.get(5)?,
        parameter_names,
        parameter_locations,
        response_header_names,
        cookie_names,
        content_type: row.get(10)?,
        status_code: row
            .get::<_, Option<i64>>(11)?
            .and_then(|value| u16::try_from(value).ok()),
        redirect_to: row.get(12)?,
        created_at: row.get(14)?,
    })
}

fn map_finding(row: &rusqlite::Row<'_>) -> rusqlite::Result<WebFindingRecord> {
    let references_json: String = row.get(15)?;
    let references = serde_json::from_str(&references_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(15, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(WebFindingRecord {
        id: row.get(0)?,
        scan_id: row.get(1)?,
        fingerprint: row.get(2)?,
        category: row.get(3)?,
        severity: row.get(4)?,
        confidence: row.get(5)?,
        target: row.get(6)?,
        endpoint_url: row.get(7)?,
        method: row.get(8)?,
        parameter_name: row.get(9)?,
        title: row.get(10)?,
        description: row.get(11)?,
        reproduction_summary: row.get(12)?,
        impact: row.get(13)?,
        remediation: row.get(14)?,
        references,
        source_file_id: row.get(16)?,
        source_relative_path: row.get(17)?,
        source_symbol_id: row.get(18)?,
        source_symbol_name: row.get(19)?,
        source_confidence: row.get(20)?,
        status: row.get(21)?,
        first_detected: row.get(22)?,
        last_detected: row.get(23)?,
    })
}

fn map_evidence(row: &rusqlite::Row<'_>) -> rusqlite::Result<WebEvidenceRecord> {
    Ok(WebEvidenceRecord {
        id: row.get(0)?,
        finding_id: row.get(1)?,
        summary: row.get(2)?,
        request_metadata_json: row.get(3)?,
        response_metadata_json: row.get(4)?,
        created_at: row.get(5)?,
    })
}

fn validate_status(status: &str, phase: &str) -> Result<(), WebSecurityStoreError> {
    if !matches!(
        status,
        "queued" | "running" | "completed" | "failed" | "cancelled"
    ) {
        return Err(WebSecurityStoreError::InvalidConfig(
            "invalid scan status".to_string(),
        ));
    }
    if !matches!(
        phase,
        "queued"
            | "discovering"
            | "crawling"
            | "passive_analysis"
            | "active_testing"
            | "correlating"
            | "completed"
            | "failed"
            | "cancelled"
    ) {
        return Err(WebSecurityStoreError::InvalidConfig(
            "invalid scan phase".to_string(),
        ));
    }
    Ok(())
}

fn validate_finding(finding: &WebFindingInput) -> Result<(), WebSecurityStoreError> {
    if !matches!(
        finding.severity.as_str(),
        "critical" | "high" | "medium" | "low" | "informational"
    ) {
        return Err(WebSecurityStoreError::InvalidConfig(
            "invalid finding severity".to_string(),
        ));
    }
    if !matches!(
        finding.confidence.as_str(),
        "Potential" | "Likely" | "Confirmed"
    ) {
        return Err(WebSecurityStoreError::InvalidConfig(
            "invalid finding confidence".to_string(),
        ));
    }
    Ok(())
}

fn stable_id(prefix: &str, parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    format!("{prefix}_{:x}", hasher.finalize())
}

fn expand_source_route_mounts(
    routes: Vec<SourceRouteRecord>,
    mounts: &[ResolvedRouteMount],
) -> Vec<SourceRouteRecord> {
    let mut output = Vec::new();
    let mut seen = BTreeSet::new();

    for route in routes {
        let mut prefixes = Vec::new();
        let mut path_edges = BTreeSet::new();
        collect_route_mount_prefixes(
            &route.file_id,
            &route.framework,
            &route.router_name,
            mounts,
            &mut path_edges,
            0,
            "",
            false,
            &mut prefixes,
        );
        if prefixes.is_empty() {
            prefixes.push((String::new(), false));
        }
        prefixes.sort();
        prefixes.dedup();

        for (prefix, override_router_prefix) in prefixes {
            let declared_path = if override_router_prefix {
                strip_route_router_prefix(&route.path_template, &route.router_prefix)
            } else {
                route.path_template.clone()
            };
            let effective_path = combine_route_paths(&prefix, &declared_path);
            let identity = (route.id.clone(), effective_path.clone());
            if !seen.insert(identity) {
                continue;
            }
            let mut expanded = route.clone();
            expanded.path_template = effective_path;
            output.push(expanded);
        }
    }

    output.sort_by(|left, right| {
        (
            &left.path_template,
            &left.http_method,
            &left.relative_path,
            left.start_line,
        )
            .cmp(&(
                &right.path_template,
                &right.http_method,
                &right.relative_path,
                right.start_line,
            ))
    });
    output
}

fn collect_route_mount_prefixes(
    current_file_id: &str,
    framework: &str,
    current_router: &str,
    mounts: &[ResolvedRouteMount],
    path_edges: &mut BTreeSet<String>,
    depth: usize,
    accumulated_prefix: &str,
    override_router_prefix: bool,
    output: &mut Vec<(String, bool)>,
) {
    if depth >= 8 {
        if !accumulated_prefix.is_empty() {
            output.push((accumulated_prefix.to_string(), override_router_prefix));
        }
        return;
    }

    let incoming: Vec<&ResolvedRouteMount> = mounts
        .iter()
        .filter(|mount| {
            mount.target_file_id == current_file_id
                && mount.framework == framework
                && import_binding_matches_router(&mount.imported_name, current_router)
        })
        .collect();

    if incoming.is_empty() {
        if !accumulated_prefix.is_empty() {
            output.push((accumulated_prefix.to_string(), override_router_prefix));
        }
        return;
    }

    let mut traversed = false;
    for mount in incoming {
        let edge_key = format!(
            "{}\0{}\0{}\0{}\0{}\0{}",
            mount.source_file_id,
            mount.target_file_id,
            mount.parent_router,
            mount.mounted_binding,
            mount.prefix,
            mount.prefix_mode
        );
        if !path_edges.insert(edge_key.clone()) {
            continue;
        }
        traversed = true;
        let next_prefix = combine_route_paths(&mount.prefix, accumulated_prefix);
        let next_override = override_router_prefix || mount.prefix_mode == "override_router_prefix";
        collect_route_mount_prefixes(
            &mount.source_file_id,
            framework,
            &mount.parent_router,
            mounts,
            path_edges,
            depth + 1,
            &next_prefix,
            next_override,
            output,
        );
        path_edges.remove(&edge_key);
    }

    if !traversed && !accumulated_prefix.is_empty() {
        output.push((accumulated_prefix.to_string(), override_router_prefix));
    }
}

fn import_binding_matches_router(imported_name: &str, router_name: &str) -> bool {
    matches!(imported_name, "default" | "*") || imported_name == router_name
}

fn strip_route_router_prefix(path: &str, router_prefix: &str) -> String {
    let path = normalize_route_path(path);
    let prefix = normalize_route_path(router_prefix);
    if router_prefix.trim().is_empty() || prefix == "/" {
        return path;
    }
    if path == prefix {
        return "/".to_string();
    }
    let marker = format!("{prefix}/");
    if let Some(rest) = path.strip_prefix(&marker) {
        return normalize_route_path(rest);
    }
    path
}

fn combine_route_paths(prefix: &str, path: &str) -> String {
    let prefix = prefix.trim();
    let path = path.trim();
    if prefix.is_empty() || prefix == "/" {
        return normalize_route_path(path);
    }
    if path.is_empty() || path == "/" {
        return normalize_route_path(prefix);
    }
    normalize_route_path(&format!(
        "{}/{}",
        prefix.trim_end_matches('/'),
        path.trim_start_matches('/')
    ))
}

fn normalize_route_path(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return "/".to_string();
    }
    let mut path = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    if path.len() > 1 {
        path = path.trim_end_matches('/').to_string();
    }
    path
}

fn route_template_match(template: &str, observed: &str) -> Option<bool> {
    let normalize = |value: &str| {
        let trimmed = value.trim();
        if trimmed.len() > 1 {
            trimmed.trim_end_matches('/').to_string()
        } else if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    };
    let template = normalize(template);
    let observed = normalize(observed);
    if template == observed {
        return Some(true);
    }

    let left: Vec<&str> = template.trim_matches('/').split('/').collect();
    let right: Vec<&str> = observed.trim_matches('/').split('/').collect();
    if left.len() != right.len() {
        return None;
    }
    for (expected, actual) in left.iter().zip(right.iter()) {
        let dynamic = (expected.starts_with(':') && expected.len() > 1)
            || (expected.starts_with('{') && expected.ends_with('}') && expected.len() > 2)
            || (expected.starts_with('<') && expected.ends_with('>') && expected.len() > 2);
        if !dynamic && expected != actual {
            return None;
        }
        if dynamic && actual.is_empty() {
            return None;
        }
    }
    Some(false)
}

fn insert_parameter_location(
    locations: &mut BTreeMap<String, Vec<String>>,
    name: impl Into<String>,
    location: impl Into<String>,
) {
    let values = locations.entry(name.into()).or_default();
    let location = location.into();
    if !values.iter().any(|value| value == &location) {
        values.push(location);
        values.sort();
    }
}

fn parse_parameter_locations_json(raw: &str) -> BTreeMap<String, Vec<String>> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return BTreeMap::new();
    };
    let Some(object) = value.as_object() else {
        return BTreeMap::new();
    };
    let mut locations = BTreeMap::new();
    for (name, raw_location) in object {
        match raw_location {
            serde_json::Value::String(location) => {
                insert_parameter_location(&mut locations, name.clone(), location.clone());
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    if let Some(location) = value.as_str() {
                        insert_parameter_location(
                            &mut locations,
                            name.clone(),
                            location.to_string(),
                        );
                    }
                }
            }
            _ => {}
        }
    }
    locations
}

fn bounded(value: usize) -> usize {
    value.clamp(1, MAX_LIST)
}

fn nonnegative(value: i64) -> usize {
    usize::try_from(value.max(0)).unwrap_or(usize::MAX)
}

fn bounded_text(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::{
        AuthorizedWebSecurityStore, WebEndpointInput, WebEvidenceInput, WebFindingFilter,
        WebFindingInput, WebScanCreate,
    };
    use std::fs;

    use tempfile::tempdir;

    use crate::{Database, ProjectIndexService};

    fn create() -> WebScanCreate {
        WebScanCreate {
            website_id: None,
            project_id: None,
            target_url: "http://localhost:8080".to_string(),
            authorization_confirmed: true,
            scope_json: r#"{"target_url":"http://localhost:8080"}"#.to_string(),
            config_json: r#"{"checks":{"sql_injection":true}}"#.to_string(),
            auth_metadata_json:
                r#"{"cookie_supplied":false,"bearer_supplied":false,"custom_header_names":[]}"#
                    .to_string(),
        }
    }

    #[test]
    fn route_template_match_supports_flask_converters() {
        assert_eq!(
            super::route_template_match("/api/users/<int:user_id>", "/api/users/42"),
            Some(false)
        );
        assert_eq!(
            super::route_template_match(
                "/api/users/<uuid:user_id>",
                "/api/users/00000000-0000-4000-8000-000000000001"
            ),
            Some(false)
        );
    }

    #[test]
    fn scan_history_endpoints_findings_and_evidence_persist() {
        let database = Database::open_in_memory().expect("database");
        let store = AuthorizedWebSecurityStore::new(&database);
        let scan = store.create_scan(&create()).expect("scan");
        store
            .update_progress(&scan.id, "running", "crawling", 1, 2, 0)
            .expect("progress");
        store
            .record_endpoint(
                &scan.id,
                &WebEndpointInput {
                    url: "http://localhost:8080/search?q=a".to_string(),
                    route_template: None,
                    method: "GET".to_string(),
                    depth: 1,
                    source: "html".to_string(),
                    parameter_names: vec!["q".to_string()],
                    parameter_locations: std::collections::BTreeMap::from([(
                        "q".to_string(),
                        vec!["query".to_string()],
                    )]),
                    response_header_names: vec!["content-type".to_string()],
                    cookie_names: Vec::new(),
                    content_type: Some("text/html".to_string()),
                    status_code: Some(200),
                    redirect_to: None,
                },
            )
            .expect("endpoint");
        let finding = store
            .record_finding(
                &scan.id,
                &WebFindingInput {
                    fingerprint: "fp1".to_string(),
                    category: "sql_injection".to_string(),
                    severity: "high".to_string(),
                    confidence: "Likely".to_string(),
                    target: scan.target_url.clone(),
                    endpoint_url: "http://localhost:8080/search?q=a".to_string(),
                    method: "GET".to_string(),
                    parameter_name: Some("q".to_string()),
                    title: "SQL behavior changed".to_string(),
                    description: "bounded evidence".to_string(),
                    reproduction_summary: "repeat bounded probe".to_string(),
                    impact: "query behavior may be controlled".to_string(),
                    remediation: "parameterize".to_string(),
                    references: vec!["CWE-89".to_string()],
                    source: None,
                },
            )
            .expect("finding");
        store
            .record_evidence(
                &finding.id,
                &WebEvidenceInput {
                    summary: "redacted".to_string(),
                    request_metadata_json: r#"{"Authorization":"<redacted>"}"#.to_string(),
                    response_metadata_json: r#"{"status":500}"#.to_string(),
                },
            )
            .expect("evidence");
        assert_eq!(
            store.list_endpoints(&scan.id, 20).expect("endpoints").len(),
            1
        );
        assert_eq!(
            store
                .list_findings(&scan.id, &WebFindingFilter::default(), 20)
                .expect("findings")
                .len(),
            1
        );
        assert_eq!(
            store
                .finding_evidence(&finding.id, 20)
                .expect("evidence")
                .len(),
            1
        );
        assert_eq!(store.list_scans(None, None, 20).expect("history").len(), 1);
    }

    #[test]
    fn repeated_endpoint_persistence_merges_metadata_instead_of_replacing_it() {
        let database = Database::open_in_memory().expect("database");
        let store = AuthorizedWebSecurityStore::new(&database);
        let scan = store.create_scan(&create()).expect("scan");
        let url = "http://localhost:8080/api/items/1?id=1";

        store
            .record_endpoint(
                &scan.id,
                &WebEndpointInput {
                    url: url.to_string(),
                    route_template: None,
                    method: "GET".to_string(),
                    depth: 2,
                    source: "html".to_string(),
                    parameter_names: vec!["id".to_string()],
                    parameter_locations: std::collections::BTreeMap::from([(
                        "id".to_string(),
                        vec!["query".to_string()],
                    )]),
                    response_header_names: vec!["content-type".to_string()],
                    cookie_names: vec!["session".to_string()],
                    content_type: Some("text/html".to_string()),
                    status_code: Some(200),
                    redirect_to: None,
                },
            )
            .expect("first endpoint");

        let merged = store
            .record_endpoint(
                &scan.id,
                &WebEndpointInput {
                    url: url.to_string(),
                    route_template: Some("http://localhost:8080/api/items/{id}?id=1".to_string()),
                    method: "GET".to_string(),
                    depth: 0,
                    source: "source_route:express:src/routes.ts:10".to_string(),
                    parameter_names: vec!["id".to_string(), "filter".to_string()],
                    parameter_locations: std::collections::BTreeMap::from([
                        ("id".to_string(), vec!["path".to_string()]),
                        ("filter".to_string(), vec!["query".to_string()]),
                    ]),
                    response_header_names: Vec::new(),
                    cookie_names: Vec::new(),
                    content_type: Some("application/json".to_string()),
                    status_code: None,
                    redirect_to: None,
                },
            )
            .expect("merged endpoint");

        assert_eq!(
            store.list_endpoints(&scan.id, 20).expect("endpoints").len(),
            1
        );
        assert_eq!(merged.depth, 0);
        assert!(merged.source.starts_with("source_route:"));
        assert_eq!(merged.status_code, Some(200));
        assert_eq!(merged.content_type.as_deref(), Some("application/json"));
        assert_eq!(
            merged.parameter_names,
            vec!["filter".to_string(), "id".to_string()]
        );
        assert_eq!(
            merged.parameter_locations.get("id"),
            Some(&vec!["path".to_string(), "query".to_string()])
        );
        assert_eq!(
            merged.parameter_locations.get("filter"),
            Some(&vec!["query".to_string()])
        );
        assert_eq!(merged.response_header_names, vec!["content-type"]);
        assert_eq!(merged.cookie_names, vec!["session"]);
        assert!(merged.route_template.is_some());
    }

    #[test]
    fn shareable_json_and_markdown_exports_hide_legacy_query_values_without_data_loss() {
        let database = Database::open_in_memory().unwrap();
        let store = AuthorizedWebSecurityStore::new(&database);
        let mut input = create();
        input.target_url = "https://example.test/root?campaign=EXPOSE_ME".into();
        input.scope_json = serde_json::json!({
            "target_url":input.target_url.clone(),
            "authorization_confirmed":true,
            "request_headers":{"Authorization":"Bearer EXPOSE_ME"}
        })
        .to_string();
        input.config_json = serde_json::json!({
            "scope":{"target_url":input.target_url.clone()},
            "api_key":"EXPOSE_ME",
            "checks":{"sql_injection":true}
        })
        .to_string();
        input.auth_metadata_json = serde_json::json!({
            "bearer_supplied":true,
            "client_secret":"EXPOSE_ME"
        })
        .to_string();
        let scan = store.create_scan(&input).unwrap();
        let url = "https://example.test/api/items?ticket=EXPOSE_ME";
        let endpoint = store
            .record_endpoint(
                &scan.id,
                &WebEndpointInput {
                    url: url.into(),
                    route_template: Some(url.into()),
                    method: "GET".into(),
                    depth: 1,
                    source: "html".into(),
                    parameter_names: vec!["ticket".into()],
                    parameter_locations: Default::default(),
                    response_header_names: vec!["content-type".into()],
                    cookie_names: vec!["session".into()],
                    content_type: Some("application/json".into()),
                    status_code: Some(200),
                    redirect_to: Some("https://example.test/next?next=EXPOSE_ME".into()),
                },
            )
            .unwrap();
        let finding = store
            .record_finding(
                &scan.id,
                &WebFindingInput {
                    fingerprint: "privacy-export".into(),
                    category: "information_disclosure".into(),
                    severity: "low".into(),
                    confidence: "Potential".into(),
                    target: scan.target_url.clone(),
                    endpoint_url: url.into(),
                    method: "GET".into(),
                    parameter_name: Some("ticket".into()),
                    title: "Potential exposed query".into(),
                    description: format!("Inspect GET {url} before sharing"),
                    reproduction_summary: "Authorized passive GET".into(),
                    impact: "Sensitive request values might be disclosed".into(),
                    remediation: "Remove secret query parameters".into(),
                    references: vec!["CWE-200".into()],
                    source: None,
                },
            )
            .unwrap();
        store
            .record_evidence(
                &finding.id,
                &WebEvidenceInput {
                    summary: format!("GET {url} returned an HTTP response"),
                    request_metadata_json: serde_json::json!({
                        "url":url,"Authorization":"Bearer EXPOSE_ME",
                        "query":"https://example.test/api/items?ticket=EXPOSE_ME"
                    })
                    .to_string(),
                    response_metadata_json: serde_json::json!({
                        "status":200,
                        "body_excerpt":"EXPOSE_ME",
                        "headers":{"Set-Cookie":"session=EXPOSE_ME"},
                        "redirect_to":"https://example.test/next?ticket=EXPOSE_ME"
                    })
                    .to_string(),
                },
            )
            .unwrap();
        for format in ["json", "markdown"] {
            let report = store.generate_report(&scan.id, format).unwrap();
            assert!(
                !report.contains("EXPOSE_ME"),
                "{format} leaked a query or secret"
            );
            assert!(!report.contains("Bearer EXPOSE_ME"));
            assert!(report.contains("https://example.test/api/items"));
            assert!(report.contains("https://example.test/root"));
            assert!(report.contains("CWE-200"));
            assert!(report.contains("200"));
        }
        let exported: serde_json::Value =
            serde_json::from_str(&store.generate_report(&scan.id, "json").unwrap()).unwrap();
        assert_eq!(exported["scan"]["target_url"], "https://example.test/root");
        assert_eq!(
            exported["endpoint_inventory"][0]["url"],
            "https://example.test/api/items"
        );
        assert_eq!(exported["endpoint_inventory"][0]["status_code"], 200);
        assert_eq!(
            exported["findings"][0]["finding"]["endpoint_url"],
            "https://example.test/api/items"
        );
        assert_eq!(exported["findings"][0]["finding"]["severity"], "low");
        assert_eq!(store.list_endpoints(&scan.id, 10).unwrap()[0].url, url);
        assert_eq!(endpoint.url, url);
        assert!(
            store
                .get_scan(&scan.id)
                .unwrap()
                .unwrap()
                .target_url
                .contains("EXPOSE_ME"),
            "only exported copy is redacted"
        );
        assert!(store.finding_evidence(&finding.id, 10).unwrap()[0]
            .response_metadata_json
            .contains("EXPOSE_ME"));
    }

    #[test]
    fn capped_report_details_disclose_true_totals_and_severity_summary() {
        let database = Database::open_in_memory().unwrap();
        let store = AuthorizedWebSecurityStore::new(&database);
        let scan = store.create_scan(&create()).unwrap();
        for index in 0..205 {
            let url = format!("http://localhost:8080/resource/{index}?value=EXPOSE_ME");
            store
                .record_endpoint(
                    &scan.id,
                    &WebEndpointInput {
                        url,
                        route_template: None,
                        method: "GET".into(),
                        depth: 1,
                        source: "observed".into(),
                        parameter_names: vec!["value".into()],
                        parameter_locations: Default::default(),
                        response_header_names: vec![],
                        cookie_names: vec![],
                        content_type: Some("text/html".into()),
                        status_code: Some(200),
                        redirect_to: None,
                    },
                )
                .unwrap();
        }
        for index in 0..501 {
            store
                .record_finding(
                    &scan.id,
                    &WebFindingInput {
                        fingerprint: format!("fp-{index}"),
                        category: "security_headers".into(),
                        severity: "low".into(),
                        confidence: "Potential".into(),
                        target: "http://localhost:8080".into(),
                        endpoint_url: "http://localhost:8080/".into(),
                        method: "GET".into(),
                        parameter_name: None,
                        title: format!("Header observation {index}"),
                        description: "Observed bounded response".into(),
                        reproduction_summary: "Review response".into(),
                        impact: "Potential defense-in-depth gap".into(),
                        remediation: "Add relevant header".into(),
                        references: vec![],
                        source: None,
                    },
                )
                .unwrap();
        }
        let report: serde_json::Value =
            serde_json::from_str(&store.generate_report(&scan.id, "json").unwrap()).unwrap();
        assert_eq!(report["endpoint_inventory"].as_array().unwrap().len(), 205);
        assert_eq!(report["export_detail_coverage"]["endpoint_rows_total"], 205);
        assert_eq!(
            report["export_detail_coverage"]["endpoints_truncated"],
            false
        );
        assert_eq!(report["export_detail_coverage"]["finding_rows_total"], 501);
        assert_eq!(
            report["export_detail_coverage"]["finding_rows_included"],
            500
        );
        assert_eq!(report["export_detail_coverage"]["findings_truncated"], true);
        assert_eq!(report["severity_summary"]["low"], 501);
        let markdown = store.generate_report(&scan.id, "markdown").unwrap();
        assert!(markdown.contains("Stored endpoint rows: **205**"));
        assert!(markdown.contains("listed in this Markdown report: **200**"));
        assert!(markdown.contains("Stored finding rows: **501**"));
        assert!(markdown.contains("listed in this report: **500**"));
        assert!(!markdown.contains("EXPOSE_ME"));
        assert_eq!(
            store
                .list_findings(&scan.id, &Default::default(), 500)
                .unwrap()
                .len(),
            500
        );
    }

    #[test]
    fn full_jsonl_streams_every_persisted_record_beyond_preview_caps() {
        let db = Database::open_in_memory().unwrap();
        let store = AuthorizedWebSecurityStore::new(&db);
        let scan = store.create_scan(&create()).unwrap();
        for index in 0..512 {
            let url = format!("http://localhost:8080/items/{index}?query=PRIVATE_IN_REPORT");
            store
                .record_endpoint(
                    &scan.id,
                    &WebEndpointInput {
                        url: url.clone(),
                        route_template: None,
                        method: "GET".into(),
                        depth: 1,
                        source: "html".into(),
                        parameter_names: vec!["query".into()],
                        parameter_locations: Default::default(),
                        response_header_names: vec![],
                        cookie_names: vec![],
                        content_type: Some("text/html".into()),
                        status_code: Some(200),
                        redirect_to: None,
                    },
                )
                .unwrap();
            let finding = store
                .record_finding(
                    &scan.id,
                    &WebFindingInput {
                        fingerprint: format!("full-serial-{index}"),
                        category: "security_headers".into(),
                        severity: "low".into(),
                        confidence: "Potential".into(),
                        target: url.clone(),
                        endpoint_url: url,
                        method: "GET".into(),
                        parameter_name: None,
                        title: "Missing header".into(),
                        description: "No CSP".into(),
                        reproduction_summary: "Inspect response headers".into(),
                        impact: "Reduced defense in depth".into(),
                        remediation: "Configure CSP".into(),
                        references: vec![],
                        source: None,
                    },
                )
                .unwrap();
            if index == 511 {
                store
                    .record_evidence(
                        &finding.id,
                        &WebEvidenceInput {
                            summary: "Final page metadata".into(),
                            request_metadata_json: serde_json::json!({
                                "url":"http://localhost:8080/items/511?query=PRIVATE_IN_REPORT",
                                "Authorization":"Bearer PRIVATE_IN_REPORT"
                            })
                            .to_string(),
                            response_metadata_json: serde_json::json!({
                                "status":200,"headers":{"Set-Cookie":"session=PRIVATE_IN_REPORT"}
                            })
                            .to_string(),
                        },
                    )
                    .unwrap();
            }
        }
        let mut bytes = Vec::new();
        let counts = store.write_full_report_jsonl(&scan.id, &mut bytes).unwrap();
        assert_eq!(counts.endpoints, 512);
        assert_eq!(counts.findings, 512);
        assert_eq!(counts.evidence, 1);
        assert_eq!(counts.source_links, 0);
        assert!(!String::from_utf8_lossy(&bytes).contains("PRIVATE_IN_REPORT"));
        let rows: Vec<serde_json::Value> = bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 1027); // manifest + 512 endpoints + 512 findings + 1 proof + complete
        assert_eq!(rows.first().unwrap()["type"], "manifest");
        assert_eq!(rows.last().unwrap()["type"], "complete");
        assert_eq!(rows.last().unwrap()["written_rows"]["endpoints"], 512);
        assert_eq!(rows.last().unwrap()["written_rows"]["findings"], 512);
        assert_eq!(
            rows.last().unwrap()["all_stored_detail_rows_exported"],
            true
        );
        assert_eq!(rows.last().unwrap()["website_coverage_complete"], false);
        // The internal persisted records still carry the exact scoped URL.
        assert!(store.list_endpoints(&scan.id, 1).unwrap()[0]
            .url
            .contains("PRIVATE_IN_REPORT"));
        let preview: serde_json::Value =
            serde_json::from_str(&store.generate_report(&scan.id, "json").unwrap()).unwrap();
        assert_eq!(
            preview["export_detail_coverage"]["endpoints_truncated"],
            true
        );
    }

    #[test]
    fn jsonl_writer_failure_never_writes_completion_receipt_or_changes_database() {
        struct FailAfter {
            data: Vec<u8>,
            allowed: usize,
        }
        impl std::io::Write for FailAfter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.allowed == 0 {
                    return Err(std::io::Error::other("synthetic disk full"));
                }
                let n = self.allowed.min(bytes.len());
                self.data.extend_from_slice(&bytes[..n]);
                self.allowed -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let db = Database::open_in_memory().unwrap();
        let store = AuthorizedWebSecurityStore::new(&db);
        let scan = store.create_scan(&create()).unwrap();
        let mut writer = FailAfter {
            data: Vec::new(),
            allowed: 120,
        };
        assert!(store
            .write_full_report_jsonl(&scan.id, &mut writer)
            .is_err());
        let output = String::from_utf8_lossy(&writer.data);
        assert!(!output.contains("\"type\":\"complete\""));
        assert_eq!(store.get_scan(&scan.id).unwrap().unwrap().status, "queued");
        assert!(store.list_endpoints(&scan.id, 1).unwrap().is_empty());
    }

    #[test]
    fn partial_coverage_survives_persistence_and_both_report_formats() {
        let database = Database::open_in_memory().expect("database");
        let store = AuthorizedWebSecurityStore::new(&database);
        let scan = store.create_scan(&create()).expect("scan");
        let receipt = super::WebScanCoverageRecord {
            scan_id: scan.id.clone(),
            execution_finished: true,
            coverage_complete: false,
            discovered_urls: 2_001,
            visited_urls: 100,
            failed_urls: 1,
            skipped_urls: 0,
            pending_urls: 1_900,
            truncated_responses: 0,
            request_budget_exhausted: true,
            limitation_reason: Some("request budget exhausted".into()),
        };
        let bad_receipt = super::WebScanCoverageRecord {
            coverage_complete: true,
            ..receipt.clone()
        };
        assert!(store
            .complete_with_coverage(&scan.id, 101, 100, 0, &bad_receipt)
            .is_err());
        assert_eq!(store.get_scan(&scan.id).unwrap().unwrap().status, "queued");
        assert!(store.scan_coverage(&scan.id).unwrap().is_none());

        store
            .complete_with_coverage(&scan.id, 101, 100, 0, &receipt)
            .expect("atomic coverage and completion");
        assert_eq!(store.scan_coverage(&scan.id).unwrap(), Some(receipt));

        let md = store
            .generate_report(&scan.id, "markdown")
            .expect("markdown report");
        assert!(md.contains("Partial Coverage"));
        assert!(!md.contains("1_900"));
        assert!(md.contains("1900"));
        let json: serde_json::Value = serde_json::from_str(
            &store
                .generate_report(&scan.id, "json")
                .expect("json report"),
        )
        .expect("valid json");
        assert_eq!(json["observed_scope_coverage"]["pending_urls"], 1_900);
        assert_eq!(json["observed_scope_coverage"]["coverage_complete"], false);
        assert!(json["coverage_warning"]
            .as_str()
            .unwrap()
            .contains("Partial"));

        let invalid = super::WebScanCoverageRecord {
            coverage_complete: true,
            ..store.scan_coverage(&scan.id).unwrap().unwrap()
        };
        assert!(store.record_coverage(&scan.id, &invalid).is_err());
    }

    #[test]
    fn interrupted_scans_are_recovered_as_failed() {
        let database = Database::open_in_memory().expect("database");
        let store = AuthorizedWebSecurityStore::new(&database);
        let scan = store.create_scan(&create()).expect("scan");
        store
            .update_progress(&scan.id, "running", "active_testing", 4, 9, 1)
            .expect("progress");
        assert_eq!(store.recover_interrupted_scans().expect("recover"), 1);
        let recovered = store
            .get_scan(&scan.id)
            .expect("scan lookup")
            .expect("scan");
        assert_eq!(recovered.status, "failed");
        assert_eq!(recovered.phase, "failed");
        assert!(recovered
            .last_error
            .as_deref()
            .is_some_and(|value| value.contains("restarted")));
    }

    #[test]
    fn cancelled_scan_cannot_be_revived_or_overwritten() {
        let database = Database::open_in_memory().expect("database");
        let store = AuthorizedWebSecurityStore::new(&database);
        let scan = store.create_scan(&create()).expect("scan");
        store
            .update_progress(&scan.id, "running", "crawling", 2, 3, 0)
            .expect("running");
        store.cancel_scan(&scan.id).expect("cancel");

        assert!(store
            .update_progress(&scan.id, "completed", "completed", 9, 12, 4)
            .is_err());
        store
            .fail_scan(&scan.id, "late persistence error")
            .expect("late failure is ignored for terminal scan");

        let persisted = store
            .get_scan(&scan.id)
            .expect("scan lookup")
            .expect("scan exists");
        assert_eq!(persisted.status, "cancelled");
        assert_eq!(persisted.phase, "cancelled");
        assert_eq!(persisted.endpoints_discovered, 2);
        assert_eq!(persisted.requests_performed, 3);
        assert_eq!(persisted.findings_count, 0);
        assert!(persisted.cancelled_at.is_some());
        assert!(persisted.last_error.is_none());
    }

    #[test]
    fn endpoint_filter_and_first_detection_history_are_persistent() {
        let database = Database::open_in_memory().expect("database");
        let store = AuthorizedWebSecurityStore::new(&database);
        let first_scan = store.create_scan(&create()).expect("first scan");
        let finding_input = WebFindingInput {
            fingerprint: "stable-fingerprint".to_string(),
            category: "xss".to_string(),
            severity: "medium".to_string(),
            confidence: "Likely".to_string(),
            target: first_scan.target_url.clone(),
            endpoint_url: "http://localhost:8080/search?q=a".to_string(),
            method: "GET".to_string(),
            parameter_name: Some("q".to_string()),
            title: "Reflection".to_string(),
            description: "bounded evidence".to_string(),
            reproduction_summary: "repeat marker".to_string(),
            impact: "context dependent".to_string(),
            remediation: "encode output".to_string(),
            references: vec!["CWE-79".to_string()],
            source: None,
        };
        let first = store
            .record_finding(&first_scan.id, &finding_input)
            .expect("first finding");
        let second_scan = store.create_scan(&create()).expect("second scan");
        let second = store
            .record_finding(&second_scan.id, &finding_input)
            .expect("second finding");
        assert_eq!(first.first_detected, second.first_detected);

        let filtered = store
            .list_findings(
                &second_scan.id,
                &WebFindingFilter {
                    endpoint: Some("SEARCH?Q".to_string()),
                    ..WebFindingFilter::default()
                },
                20,
            )
            .expect("filtered findings");
        assert_eq!(filtered.len(), 1);
    }

    #[test]
    fn source_correlation_is_heuristic_and_uses_the_existing_index() {
        let project = tempdir().expect("project");
        fs::create_dir_all(project.path().join("src")).expect("src");
        fs::write(
            project.path().join("src/search.ts"),
            "export function search(query: string) { return query; }",
        )
        .expect("source");

        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(project.path())
            .expect("index project");
        let correlated = AuthorizedWebSecurityStore::new(&database)
            .correlate_source(
                Some(&summary.project_id),
                "http://localhost:8080/api/search?q=a",
                Some("query"),
            )
            .expect("correlate")
            .expect("correlation");
        assert!(correlated.relative_path.ends_with("search.ts"));
        assert!(correlated.confidence < 1.0);
    }

    #[test]
    fn source_routes_persist_fields_and_drive_exact_live_correlation() {
        let project = tempdir().expect("project");
        fs::create_dir_all(project.path().join("src")).expect("src");
        fs::write(
            project.path().join("src/server.ts"),
            r#"
const app = express();
app.post("/api/login/:tenant", (req, res) => {
    const email = req.body.email;
    const password = req.body.password;
    return res.json({ tenant: req.params.tenant, email, password });
});
"#,
        )
        .expect("source");

        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(project.path())
            .expect("index project");
        let store = AuthorizedWebSecurityStore::new(&database);
        let routes = store
            .list_source_routes(&summary.project_id, 20)
            .expect("source routes");
        let route = routes
            .iter()
            .find(|route| route.path_template == "/api/login/:tenant")
            .expect("login route");
        assert_eq!(route.http_method, "POST");
        assert!(route
            .parameter_locations
            .get("tenant")
            .is_some_and(|values| values.iter().any(|value| value == "path")));
        assert!(route
            .parameter_locations
            .get("email")
            .is_some_and(|values| values.iter().any(|value| value == "json")));
        assert!(route
            .parameter_locations
            .get("password")
            .is_some_and(|values| values.iter().any(|value| value == "json")));

        let correlated = store
            .correlate_source_for_request(
                Some(&summary.project_id),
                "http://localhost:8080/api/login/acme",
                Some("POST"),
                Some("email"),
            )
            .expect("correlate")
            .expect("correlation");
        assert!(correlated.relative_path.ends_with("server.ts"));
        assert!(correlated.confidence >= 0.98);

        let mut scan_input = create();
        scan_input.project_id = Some(summary.project_id.clone());
        let scan = store.create_scan(&scan_input).expect("scan");
        let endpoint = store
            .record_endpoint(
                &scan.id,
                &WebEndpointInput {
                    url: "http://localhost:8080/api/login/acme".to_string(),
                    route_template: Some(
                        "http://localhost:8080/api/login/%7Btenant%7D".to_string(),
                    ),
                    method: "POST".to_string(),
                    depth: 0,
                    source: "source_route:express:src/server.ts:2".to_string(),
                    parameter_names: vec![
                        "tenant".to_string(),
                        "email".to_string(),
                        "password".to_string(),
                    ],
                    parameter_locations: std::collections::BTreeMap::from([
                        ("tenant".to_string(), vec!["path".to_string()]),
                        ("email".to_string(), vec!["json".to_string()]),
                        ("password".to_string(), vec!["json".to_string()]),
                    ]),
                    response_header_names: Vec::new(),
                    cookie_names: Vec::new(),
                    content_type: Some("application/json".to_string()),
                    status_code: None,
                    redirect_to: None,
                },
            )
            .expect("endpoint");
        let link = store
            .link_endpoint_to_source_route(Some(&summary.project_id), &endpoint)
            .expect("link")
            .expect("source route link");
        assert_eq!(link.source_route_id, route.id);
        assert_eq!(link.match_kind, "seeded");
        assert!(link.parameter_overlap.iter().any(|name| name == "email"));
        assert_eq!(
            store
                .list_source_endpoint_links(&scan.id, 20)
                .expect("source endpoint links")
                .len(),
            1
        );
    }

    #[test]
    fn cross_file_flask_registration_prefix_overrides_blueprint_constructor_prefix() {
        let project = tempdir().expect("project");
        fs::create_dir_all(project.path().join("app")).expect("app");
        fs::write(
            project.path().join("app/main.py"),
            r#"
from flask import Flask
from .users import users

app = Flask(__name__)
app.register_blueprint(users, url_prefix="/api")
"#,
        )
        .expect("main");
        fs::write(
            project.path().join("app/users.py"),
            r#"
from flask import Blueprint

users = Blueprint("users", __name__, url_prefix="/v1")

@users.get("/users/<int:user_id>")
def show_user(user_id):
    return {"id": user_id}
"#,
        )
        .expect("users");

        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(project.path())
            .expect("index project");
        let store = AuthorizedWebSecurityStore::new(&database);
        let routes = store
            .list_source_routes(&summary.project_id, 50)
            .expect("source routes");

        let route = routes
            .iter()
            .find(|route| {
                route.framework == "flask"
                    && route.http_method == "GET"
                    && route.path_template == "/api/users/<int:user_id>"
            })
            .expect("cross-file Flask override route");

        assert_eq!(route.router_prefix, "/v1");
        assert!(route.relative_path.ends_with("app/users.py"));
        assert!(!routes.iter().any(|route| {
            route.framework == "flask" && route.path_template == "/api/v1/users/<int:user_id>"
        }));

        let correlated = store
            .correlate_source_for_request(
                Some(&summary.project_id),
                "http://localhost:8080/api/users/42",
                Some("GET"),
                Some("user_id"),
            )
            .expect("correlate")
            .expect("source correlation");
        assert!(correlated.relative_path.ends_with("app/users.py"));
        assert!(correlated.confidence >= 0.98);
    }

    #[test]
    fn cross_file_express_router_mount_resolves_effective_live_path() {
        let project = tempdir().expect("project");
        fs::create_dir_all(project.path().join("src")).expect("src");
        fs::write(
            project.path().join("src/server.js"),
            r#"
import authRouter from "./auth";
const app = express();
app.use("/api/auth", authRouter);
"#,
        )
        .expect("server");
        fs::write(
            project.path().join("src/auth.js"),
            r#"
import { login } from "./controllers";
const router = express.Router();
router.post("/login/:tenant", login);
export default router;
"#,
        )
        .expect("auth");
        fs::write(
            project.path().join("src/controllers.js"),
            r#"
export function login(req, res) {
    const { email, password } = req.body;
    const tenant = req.params.tenant;
    return res.json({ tenant, email, password });
}
"#,
        )
        .expect("controller");

        let database = Database::open_in_memory().expect("database");
        let summary = ProjectIndexService::new(&database)
            .index_project(project.path())
            .expect("index project");
        let store = AuthorizedWebSecurityStore::new(&database);
        let routes = store
            .list_source_routes(&summary.project_id, 50)
            .expect("source routes");
        let route = routes
            .iter()
            .find(|route| {
                route.http_method == "POST" && route.path_template == "/api/auth/login/:tenant"
            })
            .expect("mounted login route");

        assert!(route.relative_path.ends_with("auth.js"));
        assert!(route
            .handler_relative_path
            .as_deref()
            .is_some_and(|path| path.ends_with("controllers.js")));
        assert_eq!(route.handler_symbol_name.as_deref(), Some("login"));
        assert!(route
            .parameter_locations
            .get("tenant")
            .is_some_and(|values| values.iter().any(|value| value == "path")));
        assert!(route
            .parameter_locations
            .get("email")
            .is_some_and(|values| values.iter().any(|value| value == "json")));
        assert!(route
            .parameter_locations
            .get("password")
            .is_some_and(|values| values.iter().any(|value| value == "json")));

        let correlated = store
            .correlate_source_for_request(
                Some(&summary.project_id),
                "http://localhost:8080/api/auth/login/acme",
                Some("POST"),
                Some("password"),
            )
            .expect("correlate")
            .expect("source correlation");
        assert!(correlated.relative_path.ends_with("controllers.js"));
        assert_eq!(correlated.symbol_name.as_deref(), Some("login"));
        assert!(correlated.confidence >= 0.98);

        fs::remove_file(project.path().join("src/controllers.js")).expect("remove controller");
        ProjectIndexService::new(&database)
            .index_project(project.path())
            .expect("re-index after controller removal");
        let routes_after_removal = store
            .list_source_routes(&summary.project_id, 50)
            .expect("source routes after removal");
        let route_after_removal = routes_after_removal
            .iter()
            .find(|route| {
                route.http_method == "POST" && route.path_template == "/api/auth/login/:tenant"
            })
            .expect("mounted route remains from router source");
        assert!(route_after_removal.handler_relative_path.is_none());
        assert!(route_after_removal
            .parameter_locations
            .get("tenant")
            .is_some_and(|locations| locations.iter().any(|location| location == "path")));
        assert!(!route_after_removal
            .parameter_locations
            .contains_key("email"));
        assert!(!route_after_removal
            .parameter_locations
            .contains_key("password"));
    }

    #[test]
    fn authorization_is_required_by_persistence_boundary() {
        let database = Database::open_in_memory().expect("database");
        let store = AuthorizedWebSecurityStore::new(&database);
        let mut input = create();
        input.authorization_confirmed = false;
        assert!(store.create_scan(&input).is_err());
    }
}
