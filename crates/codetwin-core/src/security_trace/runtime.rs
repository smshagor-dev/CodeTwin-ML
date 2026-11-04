//! Hybrid static/runtime correlation. Records from an owned application's test-only tracing
//! adapter (request → route → middleware → application call stack per SQL statement) are
//! joined to the static route trace. Only an observed call stack makes a relationship
//! `runtime_observed`; a source-only edge keeps its static status, so a candidate is never
//! presented as an executed path.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::analysis::RouteTrace;
use crate::evidence_trail::template_matches;

pub const MAX_RECORDS: usize = 5000;
const MAX_LINE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeFrame {
    pub class: String,
    pub function: String,
    pub call_file: Option<String>,
    pub call_line: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeSite {
    pub file: String,
    pub line: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeQuery {
    pub sql: String,
    #[serde(default)]
    pub site: Option<RuntimeSite>,
    /// Application frames, innermost first.
    #[serde(default)]
    pub stack: Vec<RuntimeFrame>,
}

/// One request recorded by the tracing adapter (format version 1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeRecord {
    pub version: u32,
    pub method: String,
    pub path: String,
    pub route_uri: Option<String>,
    pub action: Option<String>,
    #[serde(default)]
    pub middleware: Vec<String>,
    pub status: u16,
    #[serde(default)]
    pub queries: Vec<RuntimeQuery>,
    pub started_ms: u64,
    #[serde(default)]
    pub duration_ms: u64,
}

/// Parses adapter JSON lines. Malformed, oversized or unsupported lines are reported, never
/// silently dropped, and never turned into evidence.
pub fn parse_runtime_records(jsonl: &str) -> (Vec<RuntimeRecord>, Vec<String>) {
    let mut records = Vec::new();
    let mut diagnostics = Vec::new();
    for (n, line) in jsonl.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if records.len() >= MAX_RECORDS {
            diagnostics.push(format!(
                "record limit {MAX_RECORDS} reached at line {}; later records were not read",
                n + 1
            ));
            break;
        }
        if line.len() > MAX_LINE_BYTES {
            diagnostics.push(format!(
                "line {} exceeds {MAX_LINE_BYTES} bytes and was skipped",
                n + 1
            ));
            continue;
        }
        match serde_json::from_str::<RuntimeRecord>(line) {
            Ok(r) if r.version == 1 => records.push(r),
            Ok(r) => diagnostics.push(format!(
                "line {} has unsupported trace format version {}",
                n + 1,
                r.version
            )),
            Err(e) => diagnostics.push(format!("line {} is not a valid trace record: {e}", n + 1)),
        }
    }
    (records, diagnostics)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ObservedEdge {
    pub caller: String,
    pub callee: String,
    pub call_site: String,
    /// static_and_runtime (a resolved static edge was executed) | runtime_resolved (the static
    /// edge was a candidate or unresolved; execution chose this callee) | runtime_only
    pub status: String,
    /// resolved | candidate | unresolved | none
    pub static_status: String,
    pub static_resolution: Option<String>,
    pub requests: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ObservedOperation {
    pub operation: String,
    pub table: String,
    pub function: Option<String>,
    pub site: Option<String>,
    /// Location of the matching static data operation, if any.
    pub static_location: Option<String>,
    pub requests: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EdgeEvidence {
    pub caller: String,
    pub callee: String,
    pub location: String,
    /// runtime_observed | statically_resolved | candidate | ambiguous | unresolved
    pub class: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeCorrelation {
    pub method: String,
    pub path_template: String,
    pub requests: usize,
    pub statuses: BTreeMap<u16, usize>,
    pub first_seen_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
    pub action: Option<String>,
    /// Whether the observed controller action is the statically traced handler.
    pub handler_confirmed: Option<bool>,
    pub middleware_observed: Vec<String>,
    /// Observed middleware the static trace did not attribute to the route.
    pub middleware_not_in_source_trace: Vec<String>,
    pub edges: Vec<ObservedEdge>,
    pub operations: Vec<ObservedOperation>,
    /// Every static edge of the trace with the strongest evidence class it has.
    pub edge_evidence: Vec<EdgeEvidence>,
    /// SHA-256 of the indexed source files on the trace when the correlation was made.
    pub source_hashes: BTreeMap<String, String>,
    pub limitations: Vec<String>,
}

fn short(class: &str) -> &str {
    class.rsplit('\\').next().unwrap_or(class)
}

fn label(f: &RuntimeFrame) -> String {
    format!("{}.{}", short(&f.class), f.function)
}

/// Placeholder names differ between the router and the index (`{reference}` vs `{id}`).
fn normalize(template: &str) -> String {
    template
        .split('/')
        .map(|s| if s.starts_with('{') { "{}" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

/// Statement kind and table of one SQL statement; `None` for schema introspection.
fn sql_shape(sql: &str) -> Option<(String, String)> {
    let lower = sql.trim_start().to_ascii_lowercase();
    let op = lower.split_whitespace().next()?.to_ascii_uppercase();
    let marker = match op.as_str() {
        "SELECT" | "DELETE" => " from ",
        "INSERT" => " into ",
        "UPDATE" => "update ",
        _ => return None,
    };
    let at = if op == "UPDATE" {
        0
    } else {
        lower.find(marker)?
    };
    let rest = lower[at + marker.len()..].trim_start();
    let table: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '"' | '`' | '[' | ']'))
        .filter(|c| !matches!(c, '"' | '`' | '[' | ']'))
        .collect();
    // Schema-qualified names (`"main".sqlite_master`) keep only the table.
    let table = table.rsplit('.').next().unwrap_or_default().to_string();
    if table.is_empty()
        || table.starts_with("sqlite_")
        || table == "information_schema"
        || table.starts_with("pragma")
    {
        return None;
    }
    Some((op, table))
}

pub fn correlate(
    trace: &RouteTrace,
    records: &[RuntimeRecord],
    source_hashes: BTreeMap<String, String>,
) -> RuntimeCorrelation {
    let wanted = normalize(&trace.route.path_template);
    let matching: Vec<&RuntimeRecord> = records
        .iter()
        .filter(|r| r.method.eq_ignore_ascii_case(&trace.route.method))
        .filter(|r| match &r.route_uri {
            Some(uri) => normalize(uri) == wanted,
            None => template_matches(&trace.route.path_template, &r.path),
        })
        .collect();
    let mut out = RuntimeCorrelation {
        method: trace.route.method.clone(),
        path_template: trace.route.path_template.clone(),
        requests: matching.len(),
        statuses: BTreeMap::new(),
        first_seen_ms: matching.iter().map(|r| r.started_ms).min(),
        last_seen_ms: matching.iter().map(|r| r.started_ms).max(),
        action: None,
        handler_confirmed: None,
        middleware_observed: Vec::new(),
        middleware_not_in_source_trace: Vec::new(),
        edges: Vec::new(),
        operations: Vec::new(),
        edge_evidence: Vec::new(),
        source_hashes,
        limitations: Vec::new(),
    };
    if matching.is_empty() {
        out.limitations.push(
            "No runtime request was recorded for this route; every relationship is source-only."
                .into(),
        );
    }
    let mut middleware = BTreeSet::new();
    let mut edges: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut ops: BTreeMap<(String, String, Option<String>, Option<String>), usize> =
        BTreeMap::new();
    for r in &matching {
        *out.statuses.entry(r.status).or_default() += 1;
        if out.action.is_none() {
            out.action = r.action.clone();
        }
        middleware.extend(r.middleware.iter().cloned());
        for q in &r.queries {
            // Closures run inside their enclosing method; framework dispatch has no app call site.
            let frames: Vec<&RuntimeFrame> = q
                .stack
                .iter()
                .filter(|f| !f.function.contains("{closure"))
                .collect();
            for pair in frames.windows(2) {
                let (callee, caller) = (pair[0], pair[1]);
                if let (Some(file), Some(line)) = (&callee.call_file, callee.call_line) {
                    *edges
                        .entry((label(caller), label(callee), format!("{file}:{line}")))
                        .or_default() += 1;
                }
            }
            if let Some((op, table)) = sql_shape(&q.sql) {
                let site = q
                    .site
                    .as_ref()
                    .map(|s| format!("{}:{}", s.file, s.line.unwrap_or(0)));
                *ops.entry((op, table, frames.first().map(|f| label(f)), site))
                    .or_default() += 1;
            }
        }
    }
    if let (Some(action), Some(handler)) = (&out.action, &trace.route.handler) {
        // `App\Http\Controllers\OrderController@show` against `OrderController.show`.
        let observed = action
            .rsplit('\\')
            .next()
            .unwrap_or(action)
            .replace('@', ".");
        out.handler_confirmed = Some(&observed == handler);
    }
    let declared: Vec<String> = trace
        .middleware
        .iter()
        .flat_map(|m| [m.label.clone(), m.resolved.clone().unwrap_or_default()])
        .collect();
    for m in &middleware {
        let class = short(m.split(':').next().unwrap_or(m));
        if !declared.iter().any(|d| d == class || d == m) {
            out.middleware_not_in_source_trace.push(m.clone());
        }
    }
    out.middleware_observed = middleware.into_iter().collect();
    let node_label = |id: &str| {
        trace
            .nodes
            .iter()
            .find(|n| n.symbol_id == id)
            .map(|n| n.label.clone())
    };
    let mut confirmed = BTreeSet::new();
    for ((caller, callee, site), requests) in edges {
        let stat = trace.edges.iter().find(|e| {
            format!("{}:{}", e.path, e.line) == site
                && node_label(&e.caller).as_deref() == Some(caller.as_str())
                && (e.callee_label == callee
                    || e.candidates.contains(&callee)
                    || e.callee_label == callee.rsplit('.').next().unwrap_or_default())
        });
        let (status, static_status, resolution) = match stat {
            Some(e) if e.status == "resolved" && e.callee_label == callee => (
                "static_and_runtime",
                e.status.clone(),
                Some(e.resolution.clone()),
            ),
            Some(e) => (
                "runtime_resolved",
                e.status.clone(),
                Some(e.resolution.clone()),
            ),
            None => ("runtime_only", "none".to_string(), None),
        };
        if let Some(e) = stat {
            confirmed.insert(e.id.clone());
        }
        out.edges.push(ObservedEdge {
            caller,
            callee,
            call_site: site,
            status: status.into(),
            static_status,
            static_resolution: resolution,
            requests,
        });
    }
    for ((operation, table, function, site), requests) in ops {
        let static_location = trace
            .data_operations
            .iter()
            .find(|d| {
                d.table
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case(&table))
                    && (d.operation == operation || d.operation == "UNKNOWN")
                    && function.as_deref().is_none_or(|f| f == d.function)
            })
            .map(|d| d.location.clone());
        out.operations.push(ObservedOperation {
            operation,
            table,
            function,
            site,
            static_location,
            requests,
        });
    }
    for e in &trace.edges {
        let class = if confirmed.contains(&e.id) {
            "runtime_observed"
        } else {
            match e.status.as_str() {
                "resolved" => "statically_resolved",
                "candidate" => "candidate",
                _ if e.candidates.len() > 1 => "ambiguous",
                _ => "unresolved",
            }
        };
        out.edge_evidence.push(EdgeEvidence {
            caller: node_label(&e.caller).unwrap_or_else(|| e.caller.clone()),
            callee: e.callee_label.clone(),
            location: format!("{}:{}", e.path, e.line),
            class: class.into(),
        });
    }
    if out.operations.iter().any(|o| o.static_location.is_none()) {
        out.limitations.push("Some executed statements have no matching static data operation; see operations without a static location.".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_shapes_ignore_schema_introspection() {
        assert_eq!(
            sql_shape("insert into \"wallet_entries\" (\"user_id\") values (?)"),
            Some(("INSERT".into(), "wallet_entries".into()))
        );
        assert_eq!(
            sql_shape("update `orders` set `status` = ?"),
            Some(("UPDATE".into(), "orders".into()))
        );
        assert_eq!(
            sql_shape("select * from \"orders\" where \"reference\" = ? limit 1"),
            Some(("SELECT".into(), "orders".into()))
        );
        assert_eq!(
            sql_shape("select \"sql\" from \"main\".sqlite_master where type = 'table'"),
            None
        );
        assert_eq!(sql_shape("pragma foreign_keys = on"), None);
    }

    #[test]
    fn malformed_and_unsupported_records_are_reported() {
        let good = r#"{"version":1,"method":"GET","path":"/api/x","route_uri":"/api/x","action":null,"status":200,"started_ms":1}"#;
        let (r, d) = parse_runtime_records(&format!("{good}\nnot json\n{{\"version\":2,\"method\":\"GET\",\"path\":\"/\",\"route_uri\":null,\"action\":null,\"status\":200,\"started_ms\":1}}\n\n"));
        assert_eq!(r.len(), 1);
        assert_eq!(d.len(), 2, "{d:?}");
        assert!(d[0].contains("line 2") && d[1].contains("version 2"));
    }

    #[test]
    fn placeholders_normalize_across_router_and_index() {
        assert_eq!(
            normalize("/api/orders/{reference}/pay"),
            normalize("/api/orders/{id}/pay")
        );
        assert_ne!(
            normalize("/api/orders/{id}"),
            normalize("/api/orders/{id}/pay")
        );
    }
}
