//! Security relationship graph (Stage 8).
//!
//! Builds a bounded, honest graph of the persisted cross-boundary relationships
//! and security findings for a project at a chosen run (historical snapshot):
//!   * FFI edges          (`cross_language_edges`)          — category `ffi`
//!   * service boundaries (`service_boundary_edges`)        — `rest`/`grpc`/`ipc`
//!   * taint flows        (`security_flows`)                — category `taint`
//!   * authorization      (`authz_findings`)                — node-anchored markers
//!
//! The graph is READ-ONLY and never invents relationships: unresolved targets
//! are represented as explicit `external`/`unresolved` nodes, resolution states
//! and evidence rungs are carried through verbatim, and queries are bounded
//! (`max_edges`) so a large workspace cannot produce an unbounded result.

use rusqlite::{params, Connection};
use serde::Serialize;

/// Default and hard cap on edges returned by a single graph query.
pub const DEFAULT_MAX_EDGES: usize = 1500;
pub const MAX_EDGES_CAP: usize = 6000;

/// Default and hard cap on node-anchored findings (authorization) returned by a
/// single graph query. Like edges, authorization findings are bounded so a
/// workspace with a very large number of findings cannot produce an unbounded
/// in-memory result.
pub const DEFAULT_MAX_FINDINGS: usize = 2000;
pub const MAX_FINDINGS_CAP: usize = 8000;

/// Hard cap on rows a single category block will step from the database before
/// it stops and reports truncation. Post-SQL filters (search, resolution,
/// rung) can exclude most rows; without this guard a highly selective filter
/// over a huge table would scan unbounded rows even though `max_edges` was
/// never reached. The budget is generous enough that a legitimate result is
/// effectively never cut, but a pathological scan is always bounded.
const SCAN_BUDGET: usize = 50_000;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GraphNode {
    /// Stable id: `file:<path>` for an indexed file, `external:<label>` for an
    /// unresolved / external endpoint.
    pub id: String,
    pub kind: String, // "file" | "external"
    pub label: String,
    pub language: Option<String>,
    /// Count of authorization findings anchored at this node.
    pub finding_count: usize,
    /// Highest evidence rung among anchored findings (higher = stronger).
    pub max_finding_rung: Option<i64>,
    /// Edge categories incident to this node (ffi/rest/grpc/ipc/taint).
    pub categories: Vec<String>,
    /// Findings anchored directly at this node (authorization).
    pub findings: Vec<GraphFinding>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub category: String, // ffi | rest | grpc | ipc | taint
    pub subtype: String,  // boundary_type / rpc / sink_kind
    pub resolution_state: Option<String>,
    pub evidence_rung: Option<i64>,
    pub confidence: Option<f64>,
    pub cwe: Option<String>,
    pub sanitized: bool,
    pub label: String,
    pub detail: String,
    pub source_path: String,
    pub source_line: Option<i64>,
    pub target_path: Option<String>,
    pub target_line: Option<i64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GraphFinding {
    pub kind: String,  // "authorization"
    pub class: String, // finding_class
    pub cwe: Option<String>,
    pub rung: i64,
    pub file: String,
    pub line: Option<i64>,
    pub evidence: String,
    pub detail: Option<String>,
    pub guard_state: Option<String>,
    pub sensitive_operation: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct GraphSummary {
    pub node_count: usize,
    pub edge_count: usize,
    pub ffi_edges: usize,
    pub rest_edges: usize,
    pub grpc_edges: usize,
    pub ipc_edges: usize,
    pub taint_edges: usize,
    pub authz_findings: usize,
    pub resolved_edges: usize,
    pub unresolved_edges: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SecurityGraph {
    pub project_id: String,
    /// The run this snapshot was built from; empty when the project has no runs.
    pub run_id: String,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub summary: GraphSummary,
    /// True when the `max_edges` bound was reached and edges were omitted.
    pub truncated: bool,
}

/// A run that carries graph data, for run/snapshot selection in the UI.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GraphRun {
    pub run_id: String,
    pub status: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub ffi_edges: i64,
    pub service_edges: i64,
    pub taint_flows: i64,
    pub authz_findings: i64,
}

/// Query parameters. All filters are optional; `None`/empty means "no filter".
#[derive(Debug, Clone, Default)]
pub struct GraphQuery {
    pub run_id: Option<String>,
    /// Restrict to these categories (ffi/rest/grpc/ipc/taint/authz).
    pub categories: Option<Vec<String>>,
    /// Restrict edges to these resolution states (resolved/candidate/…).
    pub resolution_states: Option<Vec<String>>,
    /// Minimum evidence rung for taint flows and authz findings.
    pub min_rung: Option<i64>,
    /// Case-insensitive substring over node paths / labels.
    pub search: Option<String>,
    /// Include sanitized taint flows (default false: only live taint).
    pub include_sanitized: bool,
    /// Maximum edges to return (clamped to [1, MAX_EDGES_CAP]).
    pub max_edges: usize,
    /// Maximum node-anchored findings to return (clamped to [1, MAX_FINDINGS_CAP]).
    pub max_findings: usize,
}

impl GraphQuery {
    fn effective_max(&self) -> usize {
        if self.max_edges == 0 {
            DEFAULT_MAX_EDGES
        } else {
            self.max_edges.min(MAX_EDGES_CAP)
        }
    }
    fn effective_max_findings(&self) -> usize {
        if self.max_findings == 0 {
            DEFAULT_MAX_FINDINGS
        } else {
            self.max_findings.min(MAX_FINDINGS_CAP)
        }
    }
    fn wants(&self, category: &str) -> bool {
        match &self.categories {
            None => true,
            Some(c) => c.iter().any(|x| x == category),
        }
    }
    fn resolution_ok(&self, state: &str) -> bool {
        match &self.resolution_states {
            None => true,
            Some(s) => s.iter().any(|x| x == state),
        }
    }
    fn search_matches(&self, parts: &[&str]) -> bool {
        match &self.search {
            None => true,
            Some(q) if q.is_empty() => true,
            Some(q) => {
                let needle = q.to_ascii_lowercase();
                parts
                    .iter()
                    .any(|p| p.to_ascii_lowercase().contains(&needle))
            }
        }
    }
}

/// Resolve the run to build from: the explicit one, else the latest index run.
fn resolve_run(
    connection: &Connection,
    project_id: &str,
    query: &GraphQuery,
) -> Result<Option<String>, rusqlite::Error> {
    if let Some(run) = &query.run_id {
        return Ok(Some(run.clone()));
    }
    crate::line_ledger::latest_run_id(connection, project_id)
}

struct NodeBuilder {
    nodes: std::collections::BTreeMap<String, GraphNode>,
    order: Vec<String>,
}

impl NodeBuilder {
    fn new() -> Self {
        Self {
            nodes: std::collections::BTreeMap::new(),
            order: Vec::new(),
        }
    }

    fn file_node(&mut self, path: &str, language: Option<&str>) -> String {
        let id = format!("file:{path}");
        self.touch(&id, "file", path, language);
        id
    }

    /// An external/unresolved endpoint (no indexed file).
    fn external_node(&mut self, label: &str, language: Option<&str>) -> String {
        let id = format!("external:{label}");
        self.touch(&id, "external", label, language);
        id
    }

    fn touch(&mut self, id: &str, kind: &str, label: &str, language: Option<&str>) {
        if let Some(entry) = self.nodes.get_mut(id) {
            if entry.language.is_none() {
                if let Some(l) = language {
                    entry.language = Some(l.to_string());
                }
            }
            return;
        }
        self.order.push(id.to_string());
        self.nodes.insert(
            id.to_string(),
            GraphNode {
                id: id.to_string(),
                kind: kind.to_string(),
                label: label.to_string(),
                language: language.map(str::to_string),
                finding_count: 0,
                max_finding_rung: None,
                categories: Vec::new(),
                findings: Vec::new(),
            },
        );
    }

    fn mark_category(&mut self, id: &str, category: &str) {
        if let Some(n) = self.nodes.get_mut(id) {
            if !n.categories.iter().any(|c| c == category) {
                n.categories.push(category.to_string());
            }
        }
    }

    fn add_finding(&mut self, id: &str, finding: GraphFinding) {
        if let Some(n) = self.nodes.get_mut(id) {
            n.finding_count += 1;
            n.max_finding_rung = Some(
                n.max_finding_rung
                    .map_or(finding.rung, |m| m.max(finding.rung)),
            );
            n.findings.push(finding);
        }
    }

    fn into_nodes(self) -> Vec<GraphNode> {
        let NodeBuilder { mut nodes, order } = self;
        let mut out = Vec::with_capacity(order.len());
        for id in order {
            if let Some(n) = nodes.remove(&id) {
                out.push(n);
            }
        }
        out
    }
}

/// Build the security relationship graph for a project at a chosen run.
pub fn build_graph(
    connection: &Connection,
    project_id: &str,
    query: &GraphQuery,
) -> Result<SecurityGraph, rusqlite::Error> {
    let Some(run_id) = resolve_run(connection, project_id, query)? else {
        return Ok(SecurityGraph {
            project_id: project_id.to_string(),
            run_id: String::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            summary: GraphSummary::default(),
            truncated: false,
        });
    };

    let max_edges = query.effective_max();
    let mut builder = NodeBuilder::new();
    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut summary = GraphSummary::default();
    let mut truncated = false;

    // ---- FFI edges ----
    if query.wants("ffi") && edges.len() < max_edges {
        let mut stmt = connection.prepare(
            "SELECT source_relative_path, source_language, source_symbol, source_start_line, \
                    target_relative_path, target_language, target_symbol, boundary_type, \
                    resolution_state, resolution_detail, confidence, evidence \
             FROM cross_language_edges WHERE project_id = ?1 AND run_id = ?2 \
             ORDER BY source_relative_path, source_start_line, id",
        )?;
        let rows = stmt.query_map(params![project_id, run_id], |r| {
            Ok(FfiRow {
                source_path: r.get(0)?,
                source_lang: r.get(1)?,
                source_symbol: r.get(2)?,
                source_line: r.get(3)?,
                target_path: r.get(4)?,
                target_lang: r.get(5)?,
                target_symbol: r.get(6)?,
                boundary_type: r.get(7)?,
                resolution_state: r.get(8)?,
                resolution_detail: r.get(9)?,
                confidence: r.get(10)?,
                evidence: r.get(11)?,
            })
        })?;
        let mut scanned = 0usize;
        for row in rows {
            let row = row?;
            scanned += 1;
            if scanned > SCAN_BUDGET {
                truncated = true;
                break;
            }
            if !query.resolution_ok(&row.resolution_state) {
                continue;
            }
            let target_label = row
                .target_path
                .clone()
                .or_else(|| row.target_symbol.clone())
                .unwrap_or_else(|| format!("{} (unresolved)", row.boundary_type));
            if !query.search_matches(&[&row.source_path, &target_label]) {
                continue;
            }
            if edges.len() >= max_edges {
                truncated = true;
                break;
            }
            let src = builder.file_node(&row.source_path, Some(&row.source_lang));
            let tgt = if let Some(tp) = &row.target_path {
                builder.file_node(tp, row.target_lang.as_deref())
            } else {
                builder.external_node(&target_label, row.target_lang.as_deref())
            };
            builder.mark_category(&src, "ffi");
            builder.mark_category(&tgt, "ffi");
            count_resolution(&mut summary, &row.resolution_state);
            summary.ffi_edges += 1;
            edges.push(GraphEdge {
                id: format!("ffi:{}", edges.len()),
                source: src,
                target: tgt,
                category: "ffi".to_string(),
                subtype: row.boundary_type.clone(),
                resolution_state: Some(row.resolution_state),
                evidence_rung: None,
                confidence: Some(row.confidence),
                cwe: None,
                sanitized: false,
                label: row
                    .target_symbol
                    .clone()
                    .or_else(|| row.source_symbol.clone())
                    .unwrap_or_else(|| row.boundary_type.clone()),
                detail: row.resolution_detail.unwrap_or(row.evidence),
                source_path: row.source_path,
                source_line: row.source_line,
                target_path: row.target_path,
                target_line: None,
            });
        }
    }

    // ---- Service boundary edges (rest/grpc/ipc) ----
    if (query.wants("rest") || query.wants("grpc") || query.wants("ipc")) && edges.len() < max_edges
    {
        let mut stmt = connection.prepare(
            "SELECT source_relative_path, source_language, source_symbol, source_start_line, \
                    target_relative_path, target_language, target_symbol, category, http_method, \
                    route_template, address_evidence, resolution_state, resolution_detail, \
                    confidence, evidence \
             FROM service_boundary_edges WHERE project_id = ?1 AND run_id = ?2 \
             ORDER BY source_relative_path, source_start_line, id",
        )?;
        let rows = stmt.query_map(params![project_id, run_id], |r| {
            Ok(ServiceRow {
                source_path: r.get(0)?,
                source_lang: r.get(1)?,
                _source_symbol: r.get(2)?,
                source_line: r.get(3)?,
                target_path: r.get(4)?,
                target_lang: r.get(5)?,
                target_symbol: r.get(6)?,
                category: r.get(7)?,
                http_method: r.get(8)?,
                route_template: r.get(9)?,
                address_evidence: r.get(10)?,
                resolution_state: r.get(11)?,
                resolution_detail: r.get(12)?,
                confidence: r.get(13)?,
                evidence: r.get(14)?,
            })
        })?;
        let mut scanned = 0usize;
        for row in rows {
            let row = row?;
            scanned += 1;
            if scanned > SCAN_BUDGET {
                truncated = true;
                break;
            }
            if !query.wants(&row.category) || !query.resolution_ok(&row.resolution_state) {
                continue;
            }
            let target_label = row
                .target_path
                .clone()
                .or_else(|| row.route_template.clone())
                .or_else(|| row.address_evidence.clone())
                .unwrap_or_else(|| format!("{} (unresolved)", row.category));
            if !query.search_matches(&[&row.source_path, &target_label]) {
                continue;
            }
            if edges.len() >= max_edges {
                truncated = true;
                break;
            }
            let src = builder.file_node(&row.source_path, Some(&row.source_lang));
            let tgt = if let Some(tp) = &row.target_path {
                builder.file_node(tp, row.target_lang.as_deref())
            } else {
                builder.external_node(&target_label, row.target_lang.as_deref())
            };
            builder.mark_category(&src, &row.category);
            builder.mark_category(&tgt, &row.category);
            count_resolution(&mut summary, &row.resolution_state);
            match row.category.as_str() {
                "rest" => summary.rest_edges += 1,
                "grpc" => summary.grpc_edges += 1,
                "ipc" => summary.ipc_edges += 1,
                _ => {}
            }
            let label = match (&row.http_method, &row.route_template) {
                (Some(m), Some(t)) => format!("{m} {t}"),
                (_, Some(t)) => t.clone(),
                (Some(m), _) => m.clone(),
                _ => row.category.clone(),
            };
            edges.push(GraphEdge {
                id: format!("svc:{}", edges.len()),
                source: src,
                target: tgt,
                category: row.category,
                subtype: row
                    .target_symbol
                    .clone()
                    .or_else(|| row.route_template.clone())
                    .unwrap_or_default(),
                resolution_state: Some(row.resolution_state),
                evidence_rung: None,
                confidence: Some(row.confidence),
                cwe: None,
                sanitized: false,
                label,
                detail: row.resolution_detail.unwrap_or(row.evidence),
                source_path: row.source_path,
                source_line: row.source_line,
                target_path: row.target_path,
                target_line: None,
            });
        }
    }

    // ---- Taint flows (source → sink) ----
    if query.wants("taint") && edges.len() < max_edges {
        let mut stmt = connection.prepare(
            "SELECT source_relative_path, source_line, source_kind, sink_relative_path, sink_line, \
                    sink_kind, language, confidence_rung, sanitized, cwe, evidence, resolution_detail \
             FROM security_flows WHERE project_id = ?1 AND run_id = ?2 \
             ORDER BY source_relative_path, source_line, id",
        )?;
        let rows = stmt.query_map(params![project_id, run_id], |r| {
            Ok(TaintRow {
                source_path: r.get(0)?,
                source_line: r.get(1)?,
                source_kind: r.get(2)?,
                sink_path: r.get(3)?,
                sink_line: r.get(4)?,
                sink_kind: r.get(5)?,
                language: r.get(6)?,
                rung: r.get(7)?,
                sanitized: r.get::<_, i64>(8)? != 0,
                cwe: r.get(9)?,
                evidence: r.get(10)?,
                resolution_detail: r.get(11)?,
            })
        })?;
        let mut scanned = 0usize;
        for row in rows {
            let row = row?;
            scanned += 1;
            if scanned > SCAN_BUDGET {
                truncated = true;
                break;
            }
            if row.sanitized && !query.include_sanitized {
                continue;
            }
            if let Some(min) = query.min_rung {
                if row.rung < min {
                    continue;
                }
            }
            if !query.search_matches(&[&row.source_path, &row.sink_path]) {
                continue;
            }
            if edges.len() >= max_edges {
                truncated = true;
                break;
            }
            let src = builder.file_node(&row.source_path, Some(&row.language));
            let tgt = builder.file_node(&row.sink_path, Some(&row.language));
            builder.mark_category(&src, "taint");
            builder.mark_category(&tgt, "taint");
            summary.taint_edges += 1;
            edges.push(GraphEdge {
                id: format!("taint:{}", edges.len()),
                source: src,
                target: tgt,
                category: "taint".to_string(),
                subtype: format!("{} → {}", row.source_kind, row.sink_kind),
                resolution_state: None,
                evidence_rung: Some(row.rung),
                confidence: None,
                cwe: row.cwe.clone(),
                sanitized: row.sanitized,
                label: row.sink_kind.clone(),
                detail: row.resolution_detail.unwrap_or(row.evidence),
                source_path: row.source_path,
                source_line: row.source_line,
                target_path: Some(row.sink_path),
                target_line: row.sink_line,
            });
        }
    }

    // ---- Authorization findings (node-anchored) ----
    if query.wants("authz") {
        let max_findings = query.effective_max_findings();
        let mut stmt = connection.prepare(
            "SELECT relative_path, language, function_name, handler_line, finding_class, \
                    guard_state, sensitive_operation, confidence_rung, cwe, evidence, resolution_detail \
             FROM authz_findings WHERE project_id = ?1 AND run_id = ?2 \
             ORDER BY relative_path, handler_line, finding_class",
        )?;
        let rows = stmt.query_map(params![project_id, run_id], |r| {
            Ok(AuthzRow {
                path: r.get(0)?,
                language: r.get(1)?,
                _function: r.get::<_, Option<String>>(2)?,
                handler_line: r.get(3)?,
                finding_class: r.get(4)?,
                guard_state: r.get(5)?,
                sensitive_operation: r.get(6)?,
                rung: r.get(7)?,
                cwe: r.get(8)?,
                evidence: r.get(9)?,
                resolution_detail: r.get(10)?,
            })
        })?;
        let mut scanned = 0usize;
        for row in rows {
            let row = row?;
            scanned += 1;
            if scanned > SCAN_BUDGET {
                truncated = true;
                break;
            }
            if let Some(min) = query.min_rung {
                if row.rung < min {
                    continue;
                }
            }
            if !query.search_matches(&[&row.path, &row.finding_class]) {
                continue;
            }
            if summary.authz_findings >= max_findings {
                truncated = true;
                break;
            }
            let id = builder.file_node(&row.path, Some(&row.language));
            builder.mark_category(&id, "authz");
            summary.authz_findings += 1;
            builder.add_finding(
                &id,
                GraphFinding {
                    kind: "authorization".to_string(),
                    class: row.finding_class,
                    cwe: row.cwe,
                    rung: row.rung,
                    file: row.path,
                    line: row.handler_line,
                    evidence: row.evidence,
                    detail: row.resolution_detail,
                    guard_state: Some(row.guard_state),
                    sensitive_operation: Some(row.sensitive_operation),
                },
            );
        }
    }

    let nodes = builder.into_nodes();
    summary.edge_count = edges.len();
    summary.node_count = nodes.len();

    Ok(SecurityGraph {
        project_id: project_id.to_string(),
        run_id,
        nodes,
        edges,
        summary,
        truncated,
    })
}

fn count_resolution(summary: &mut GraphSummary, state: &str) {
    match state {
        "resolved" => summary.resolved_edges += 1,
        "unresolved" | "ambiguous" | "unsupported" => summary.unresolved_edges += 1,
        _ => {}
    }
}

/// List runs that carry any graph data, newest first, for snapshot selection.
pub fn list_graph_runs(
    connection: &Connection,
    project_id: &str,
) -> Result<Vec<GraphRun>, rusqlite::Error> {
    let mut stmt = connection.prepare(
        "WITH runs AS ( \
            SELECT DISTINCT run_id FROM cross_language_edges WHERE project_id = ?1 \
            UNION SELECT DISTINCT run_id FROM service_boundary_edges WHERE project_id = ?1 \
            UNION SELECT DISTINCT run_id FROM security_flows WHERE project_id = ?1 \
            UNION SELECT DISTINCT run_id FROM authz_findings WHERE project_id = ?1 \
         ) \
         SELECT r.run_id, ar.status, ar.started_at, ar.finished_at, \
            (SELECT COUNT(*) FROM cross_language_edges e WHERE e.project_id = ?1 AND e.run_id = r.run_id), \
            (SELECT COUNT(*) FROM service_boundary_edges e WHERE e.project_id = ?1 AND e.run_id = r.run_id), \
            (SELECT COUNT(*) FROM security_flows e WHERE e.project_id = ?1 AND e.run_id = r.run_id), \
            (SELECT COUNT(*) FROM authz_findings e WHERE e.project_id = ?1 AND e.run_id = r.run_id) \
         FROM runs r LEFT JOIN analysis_runs ar ON ar.id = r.run_id \
         ORDER BY ar.started_at DESC, ar.rowid DESC, r.run_id DESC",
    )?;
    let rows = stmt.query_map(params![project_id], |r| {
        Ok(GraphRun {
            run_id: r.get(0)?,
            status: r.get(1)?,
            started_at: r.get(2)?,
            finished_at: r.get(3)?,
            ffi_edges: r.get(4)?,
            service_edges: r.get(5)?,
            taint_flows: r.get(6)?,
            authz_findings: r.get(7)?,
        })
    })?;
    rows.collect()
}

struct FfiRow {
    source_path: String,
    source_lang: String,
    source_symbol: Option<String>,
    source_line: Option<i64>,
    target_path: Option<String>,
    target_lang: Option<String>,
    target_symbol: Option<String>,
    boundary_type: String,
    resolution_state: String,
    resolution_detail: Option<String>,
    confidence: f64,
    evidence: String,
}

struct ServiceRow {
    source_path: String,
    source_lang: String,
    _source_symbol: Option<String>,
    source_line: Option<i64>,
    target_path: Option<String>,
    target_lang: Option<String>,
    target_symbol: Option<String>,
    category: String,
    http_method: Option<String>,
    route_template: Option<String>,
    address_evidence: Option<String>,
    resolution_state: String,
    resolution_detail: Option<String>,
    confidence: f64,
    evidence: String,
}

struct TaintRow {
    source_path: String,
    source_line: Option<i64>,
    source_kind: String,
    sink_path: String,
    sink_line: Option<i64>,
    sink_kind: String,
    language: String,
    rung: i64,
    sanitized: bool,
    cwe: Option<String>,
    evidence: String,
    resolution_detail: Option<String>,
}

struct AuthzRow {
    path: String,
    language: String,
    _function: Option<String>,
    handler_line: Option<i64>,
    finding_class: String,
    guard_state: String,
    sensitive_operation: String,
    rung: i64,
    cwe: Option<String>,
    evidence: String,
    resolution_detail: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;

    fn seed(db: &Database) -> (String, String) {
        let conn = db.connection();
        conn.execute_batch(
            "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
             INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind,started_at) \
               VALUES ('r1','p','completed','v','source_index','2026-01-01T00:00:00Z');
             INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind,started_at) \
               VALUES ('r2','p','completed','v','source_index','2026-01-02T00:00:00Z');
             INSERT INTO source_line_ledger_file(id,project_id,run_id,file_id,relative_path,content_hash,language,analysis_tier,total_lines,accounted_lines,analyzed_lines,blocked_lines,created_at) \
               VALUES ('lf1','p','r2','f','a.py','h','Python','native',1,1,1,0,'2026-01-02T00:00:00Z');",
        )
        .unwrap();
        ("p".to_string(), "r2".to_string())
    }

    fn ffi(db: &Database, run: &str, id: &str, state: &str, target: Option<&str>) {
        db.connection().execute(
            "INSERT INTO cross_language_edges(id,project_id,run_id,source_relative_path,source_language,source_symbol,source_start_line,source_content_hash,target_relative_path,target_language,target_symbol,boundary_type,trust_boundary,resolution_state,resolution_detail,confidence,evidence,analyzer_id,analyzer_version) \
             VALUES (?1,'p',?2,'lib.rs','Rust',?1,10,'h',?3,'C',?4,'rust_c_import','managed_to_native',?5,'why',0.9,'ev','a','v')",
            params![id, run, target, target.map(|_| "native"), state],
        ).unwrap();
    }

    #[test]
    fn builds_graph_from_ffi_edges_with_nodes_and_summary() {
        let db = Database::open_in_memory().unwrap();
        let (p, r) = seed(&db);
        ffi(&db, &r, "e1", "resolved", Some("native.c"));
        ffi(&db, &r, "e2", "unresolved", None);
        let g = build_graph(db.connection(), &p, &GraphQuery::default()).unwrap();
        assert_eq!(g.run_id, r);
        assert_eq!(g.summary.ffi_edges, 2);
        assert_eq!(g.summary.resolved_edges, 1);
        assert_eq!(g.summary.unresolved_edges, 1);
        // lib.rs (shared source) + native.c + one external unresolved node.
        assert!(g.nodes.iter().any(|n| n.id == "file:lib.rs"));
        assert!(g.nodes.iter().any(|n| n.id == "file:native.c"));
        assert!(g.nodes.iter().any(|n| n.kind == "external"));
        assert!(g.edges.iter().all(|e| e.category == "ffi"));
    }

    #[test]
    fn category_filter_limits_edges() {
        let db = Database::open_in_memory().unwrap();
        let (p, r) = seed(&db);
        ffi(&db, &r, "e1", "resolved", Some("native.c"));
        let q = GraphQuery {
            categories: Some(vec!["rest".to_string()]),
            ..Default::default()
        };
        let g = build_graph(db.connection(), &p, &q).unwrap();
        assert_eq!(g.edges.len(), 0, "ffi excluded when only rest requested");
    }

    #[test]
    fn resolution_filter_and_search_apply() {
        let db = Database::open_in_memory().unwrap();
        let (p, r) = seed(&db);
        ffi(&db, &r, "e1", "resolved", Some("native.c"));
        ffi(&db, &r, "e2", "unresolved", None);
        let only_resolved = GraphQuery {
            resolution_states: Some(vec!["resolved".to_string()]),
            ..Default::default()
        };
        let g = build_graph(db.connection(), &p, &only_resolved).unwrap();
        assert_eq!(g.summary.ffi_edges, 1);
        let search = GraphQuery {
            search: Some("native.c".to_string()),
            ..Default::default()
        };
        let g2 = build_graph(db.connection(), &p, &search).unwrap();
        assert_eq!(g2.edges.len(), 1);
    }

    #[test]
    fn max_edges_bound_truncates() {
        let db = Database::open_in_memory().unwrap();
        let (p, r) = seed(&db);
        for i in 0..5 {
            ffi(&db, &r, &format!("e{i}"), "resolved", Some("native.c"));
        }
        let q = GraphQuery {
            max_edges: 2,
            ..Default::default()
        };
        let g = build_graph(db.connection(), &p, &q).unwrap();
        assert_eq!(g.edges.len(), 2);
        assert!(g.truncated);
    }

    #[test]
    fn authz_findings_anchor_to_file_nodes() {
        let db = Database::open_in_memory().unwrap();
        let (p, r) = seed(&db);
        db.connection().execute(
            "INSERT INTO authz_findings(id,project_id,run_id,relative_path,language,function_name,handler_line,sensitive_operation,operation_line,operation_evidence,finding_class,guard_state,confidence_rung,cwe,source_content_hash,evidence,analyzer_id,analyzer_version) \
             VALUES ('af1','p',?1,'c.rb','Ruby','refund',2,'refund',3,'process_refund','missing_authorization','missing',3,'CWE-862','h','ev','authz','v1')",
            params![r],
        ).unwrap();
        let g = build_graph(db.connection(), &p, &GraphQuery::default()).unwrap();
        assert_eq!(g.summary.authz_findings, 1);
        let node = g
            .nodes
            .iter()
            .find(|n| n.id == "file:c.rb")
            .expect("authz node");
        assert_eq!(node.finding_count, 1);
        assert_eq!(node.findings[0].class, "missing_authorization");
        assert_eq!(node.max_finding_rung, Some(3));
    }

    #[test]
    fn historical_run_selection_is_isolated() {
        let db = Database::open_in_memory().unwrap();
        let (p, _r) = seed(&db);
        ffi(&db, "r1", "old", "resolved", Some("old.c"));
        ffi(&db, "r2", "new", "resolved", Some("new.c"));
        let g1 = build_graph(
            db.connection(),
            &p,
            &GraphQuery {
                run_id: Some("r1".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(g1.nodes.iter().any(|n| n.id == "file:old.c"));
        assert!(!g1.nodes.iter().any(|n| n.id == "file:new.c"));
        // Default resolves to the latest index run (r2).
        let g_latest = build_graph(db.connection(), &p, &GraphQuery::default()).unwrap();
        assert_eq!(g_latest.run_id, "r2");
        assert!(g_latest.nodes.iter().any(|n| n.id == "file:new.c"));
        let runs = list_graph_runs(db.connection(), &p).unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].run_id, "r2", "newest first");
    }

    #[test]
    fn default_bound_holds_at_scale_and_is_marked_truncated() {
        // Stage 10 perf/hardening: a project with far more edges than the default
        // cap returns a bounded result (never the full set) with `truncated` set,
        // so a huge workspace cannot produce an unbounded graph.
        let db = Database::open_in_memory().unwrap();
        let (p, r) = seed(&db);
        let total = DEFAULT_MAX_EDGES + 200;
        {
            let conn = db.connection();
            let tx = conn.unchecked_transaction().unwrap();
            for i in 0..total {
                tx.execute(
                    "INSERT INTO cross_language_edges(id,project_id,run_id,source_relative_path,source_language,source_symbol,source_start_line,source_content_hash,target_relative_path,target_language,target_symbol,boundary_type,trust_boundary,resolution_state,resolution_detail,confidence,evidence,analyzer_id,analyzer_version) \
                     VALUES (?1,'p',?2,'lib.rs','Rust',?1,?3,'h','native.c','C','encrypt','rust_c_import','managed_to_native','resolved','why',0.9,'ev','a','v')",
                    params![format!("e{i}"), r, i as i64],
                ).unwrap();
            }
            tx.commit().unwrap();
        }
        let g = build_graph(db.connection(), &p, &GraphQuery::default()).unwrap();
        assert_eq!(
            g.edges.len(),
            DEFAULT_MAX_EDGES,
            "edges bounded to the default cap"
        );
        assert!(g.truncated, "the result reports it was truncated");
        // A caller can raise the cap but never beyond the hard maximum.
        let capped = GraphQuery {
            max_edges: usize::MAX,
            ..Default::default()
        };
        let g2 = build_graph(db.connection(), &p, &capped).unwrap();
        assert!(
            g2.edges.len() <= MAX_EDGES_CAP,
            "never exceeds the hard cap"
        );
    }

    #[test]
    fn authz_findings_are_bounded_and_marked_truncated() {
        // A project with far more authorization findings than the default cap
        // must return a bounded result (never the full set) with `truncated`
        // set — the authz block cannot produce an unbounded in-memory graph.
        let db = Database::open_in_memory().unwrap();
        let (p, r) = seed(&db);
        let total = DEFAULT_MAX_FINDINGS + 150;
        {
            let conn = db.connection();
            let tx = conn.unchecked_transaction().unwrap();
            for i in 0..total {
                tx.execute(
                    "INSERT INTO authz_findings(id,project_id,run_id,relative_path,language,function_name,handler_line,sensitive_operation,operation_line,operation_evidence,finding_class,guard_state,confidence_rung,cwe,source_content_hash,evidence,analyzer_id,analyzer_version) \
                     VALUES (?1,'p',?2,?3,'Ruby','refund',2,'refund',3,'process_refund','missing_authorization','missing',3,'CWE-862','h','ev','authz','v1')",
                    params![format!("af{i}"), r, format!("c{i}.rb")],
                ).unwrap();
            }
            tx.commit().unwrap();
        }
        let g = build_graph(db.connection(), &p, &GraphQuery::default()).unwrap();
        assert_eq!(
            g.summary.authz_findings, DEFAULT_MAX_FINDINGS,
            "findings bounded to the default cap"
        );
        assert!(g.truncated, "the result reports it was truncated");
        // A caller can raise the cap but never beyond the hard maximum.
        let capped = GraphQuery {
            max_findings: usize::MAX,
            ..Default::default()
        };
        let g2 = build_graph(db.connection(), &p, &capped).unwrap();
        assert!(
            g2.summary.authz_findings <= MAX_FINDINGS_CAP,
            "never exceeds the hard findings cap"
        );
    }

    #[test]
    fn empty_project_yields_empty_graph() {
        let db = Database::open_in_memory().unwrap();
        db.connection()
            .execute_batch("INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');")
            .unwrap();
        let g = build_graph(db.connection(), "p", &GraphQuery::default()).unwrap();
        assert!(g.run_id.is_empty());
        assert!(g.nodes.is_empty() && g.edges.is_empty());
    }
}
