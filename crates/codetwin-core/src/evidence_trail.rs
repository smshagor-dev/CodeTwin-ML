//! Browser -> route -> handler -> data-operation -> table evidence for a P2 finding, built
//! from the existing source index and database artifacts. Each link names its provenance
//! and confidence; static candidates are leads for review, not proof of data flow.
use crate::{
    database_analysis::DatabaseAnalysisService, web_security::AuthorizedWebSecurityStore, Database,
};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

const MAX_SOURCE_BYTES: u64 = 512 * 1024;
const MAX_SPAN_LINES: usize = 400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrailLink {
    /// browser_action | api_route | handler | data_operation | table_definition
    pub kind: String,
    pub label: String,
    pub location: Option<String>,
    pub provenance: String,
    pub confidence: f64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceTrail {
    pub method: String,
    pub url: String,
    pub links: Vec<TrailLink>,
    pub limitations: Vec<String>,
}

fn segments(p: &str) -> Vec<&str> {
    p.split('/').filter(|s| !s.is_empty()).collect()
}
fn is_param(s: &str) -> bool {
    s.starts_with(':')
        || (s.starts_with('{') && s.ends_with('}'))
        || (s.starts_with('<') && s.ends_with('>'))
}
pub(crate) fn template_matches(template: &str, path: &str) -> bool {
    let (t, p) = (segments(template), segments(path));
    t.len() == p.len() && t.iter().zip(&p).all(|(a, b)| is_param(a) || a == b)
}
fn within(root: &Path, rel: &str) -> Option<PathBuf> {
    let p = Path::new(rel);
    if p.is_absolute() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    let root = root.canonicalize().ok()?;
    let full = root.join(p).canonicalize().ok()?;
    (full.starts_with(&root) && full.metadata().ok()?.len() <= MAX_SOURCE_BYTES).then_some(full)
}
fn ident(s: &str) -> String {
    s.trim_matches(|c: char| c == '"' || c == '`' || c == '\'' || c == '[' || c == ']')
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect::<String>()
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// SQL statements give a table and high confidence; ORM/query calls give a lower-confidence
/// operation without a reliable table.
pub(crate) fn data_operations(line: &str) -> Vec<(String, Option<String>, f64, &'static str)> {
    let lower = line.to_ascii_lowercase();
    let words: Vec<&str> = line
        .split(|c: char| c.is_whitespace() || c == '(' || c == ',')
        .filter(|w| !w.is_empty())
        .collect();
    let lw: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    let mut out = Vec::new();
    for (i, w) in lw.iter().enumerate() {
        let table = |k: usize| words.get(k).map(|t| ident(t)).filter(|t| !t.is_empty());
        let w = w.trim_start_matches(['"', '`', '\'']);
        match w {
            "update" if lw.get(i + 2).is_some_and(|x| x == "set") => {
                if let Some(t) = table(i + 1) {
                    out.push((format!("UPDATE {t}"), Some(t), 0.8, "sql_statement"));
                }
            }
            // `INSERT [OR IGNORE|REPLACE] INTO t`
            "insert"
                if lw.get(i + 1).is_some_and(|x| x == "into")
                    || (lw.get(i + 1).is_some_and(|x| x == "or")
                        && lw.get(i + 3).is_some_and(|x| x == "into")) =>
            {
                let k = if lw[i + 1] == "into" { i + 2 } else { i + 4 };
                if let Some(t) = table(k) {
                    out.push((format!("INSERT INTO {t}"), Some(t), 0.8, "sql_statement"));
                }
            }
            "delete" if lw.get(i + 1).is_some_and(|x| x == "from") => {
                if let Some(t) = table(i + 2) {
                    out.push((format!("DELETE FROM {t}"), Some(t), 0.8, "sql_statement"));
                }
            }
            "select" => {
                if let Some(k) = lw.iter().skip(i + 1).position(|x| x == "from") {
                    if let Some(t) = table(i + 2 + k) {
                        out.push((format!("SELECT FROM {t}"), Some(t), 0.75, "sql_statement"));
                    }
                }
            }
            _ => {}
        }
    }
    if out.is_empty() {
        for call in [
            ".execute(",
            ".query(",
            ".raw(",
            ".save(",
            ".create(",
            ".update(",
            ".delete(",
            ".insert(",
            ".upsert(",
            ".findone(",
            ".findmany(",
            ".findunique(",
            ".objects.",
        ] {
            if lower.contains(call) {
                out.push((
                    format!("data call {}", call.trim_matches(['.', '('])),
                    None,
                    0.4,
                    "data_access_call",
                ));
                break;
            }
        }
    }
    out
}

pub(crate) fn table_definitions(line: &str) -> Option<String> {
    let lw: Vec<String> = line
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let words: Vec<&str> = line.split_whitespace().collect();
    if lw.len() >= 3 && lw[0] == "create" && lw[1] == "table" {
        let k = if lw.get(2).is_some_and(|x| x == "if") {
            5
        } else {
            2
        };
        return words.get(k).map(|t| ident(t)).filter(|t| !t.is_empty());
    }
    // Laravel migrations: `Schema::create('wallets', function (...) {`
    if let Some(rest) = line.trim_start().strip_prefix("Schema::create(") {
        return Some(ident(rest.split(',').next().unwrap_or_default())).filter(|t| !t.is_empty());
    }
    if lw.len() >= 2 && lw[0] == "model" {
        return Some(ident(words[1])).filter(|t| !t.is_empty());
    }
    None
}

pub fn evidence_trail(
    db: &Database,
    project_id: Option<&str>,
    method: &str,
    url: &str,
    browser_sources: &[String],
) -> Result<EvidenceTrail, String> {
    let method = method.trim().to_ascii_uppercase();
    let path = url::Url::parse(url)
        .map_err(|e| e.to_string())?
        .path()
        .to_string();
    let mut links = Vec::new();
    let mut limitations = Vec::new();
    let observed: Vec<&String> = browser_sources
        .iter()
        .filter(|s| s.contains("browser") || s.contains("navigation"))
        .collect();
    if observed.is_empty() {
        limitations.push(
            "No browser observation reached this route; the trail starts at the API route.".into(),
        );
    } else {
        links.push(TrailLink {
            kind: "browser_action".into(),
            label: format!("Chromium session requested {method} {path}"),
            location: None,
            provenance: observed
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            confidence: 1.0,
        });
    }
    links.push(TrailLink {
        kind: "api_route".into(),
        label: format!("{method} {path}"),
        location: None,
        provenance: "p2_execution".into(),
        confidence: 1.0,
    });
    let Some(project_id) = project_id else {
        limitations.push("No source project is linked to this session; handler and data evidence are unavailable.".into());
        return Ok(EvidenceTrail {
            method,
            url: url.into(),
            links,
            limitations,
        });
    };
    let root: Option<String> = db
        .connection()
        .query_row(
            "SELECT root_path FROM projects WHERE id=?1",
            [project_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some(root) = root.map(PathBuf::from) else {
        limitations.push("Linked project is not in the index.".into());
        return Ok(EvidenceTrail {
            method,
            url: url.into(),
            links,
            limitations,
        });
    };
    let store = AuthorizedWebSecurityStore::new(db);
    let correlation = store
        .correlate_source_for_request(Some(project_id), url, Some(&method), None)
        .map_err(|e| e.to_string())?;
    let Some(c) = correlation else {
        limitations.push(format!(
            "{method} {path} did not match any indexed source route."
        ));
        return Ok(EvidenceTrail {
            method,
            url: url.into(),
            links,
            limitations,
        });
    };
    // The handler span: the indexed handler symbol, else the matching route declaration.
    let span: Option<(usize, usize)> = match &c.symbol_id {
        Some(id) => db
            .connection()
            .query_row(
                "SELECT start_line,end_line FROM symbols WHERE id=?1",
                [id],
                |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, i64>(1)? as usize)),
            )
            .optional()
            .map_err(|e| e.to_string())?,
        None => None,
    }
    .or_else(|| {
        store
            .list_source_routes(project_id, 1_000)
            .ok()
            .and_then(|routes| {
                routes
                    .into_iter()
                    .find(|r| {
                        r.http_method == method
                            && template_matches(&r.path_template, &path)
                            && (r.relative_path == c.relative_path
                                || r.handler_relative_path.as_deref() == Some(&c.relative_path))
                    })
                    .map(|r| (r.start_line, r.end_line))
            })
    });
    links.push(TrailLink {
        kind: "handler".into(),
        label: c
            .symbol_name
            .clone()
            .unwrap_or_else(|| "inline route handler".into()),
        location: Some(match span {
            Some((a, b)) => format!("{}:{a}-{b}", c.relative_path),
            None => c.relative_path.clone(),
        }),
        provenance: "source_index:route_correlation".into(),
        confidence: c.confidence,
    });
    let Some((start, end)) = span else {
        limitations
            .push("Handler line span is not indexed; data operations were not scanned.".into());
        return Ok(EvidenceTrail {
            method,
            url: url.into(),
            links,
            limitations,
        });
    };
    let Some(file) = within(&root, &c.relative_path) else {
        limitations.push("Handler source is unavailable or outside the project root.".into());
        return Ok(EvidenceTrail {
            method,
            url: url.into(),
            links,
            limitations,
        });
    };
    let text = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
    let mut tables = Vec::new();
    for (n, line) in text
        .lines()
        .enumerate()
        .skip(start.saturating_sub(1))
        .take((end + 1).saturating_sub(start).min(MAX_SPAN_LINES))
    {
        for (label, table, confidence, rule) in data_operations(line) {
            if let Some(t) = &table {
                tables.push(t.clone());
            }
            links.push(TrailLink {
                kind: "data_operation".into(),
                label,
                location: Some(format!("{}:{}", c.relative_path, n + 1)),
                provenance: format!("static_pattern:{rule}"),
                // Never more certain than the handler correlation it hangs off.
                confidence: (confidence * c.confidence * 100.0).round() / 100.0,
            });
        }
    }
    if !links.iter().any(|l| l.kind == "data_operation") {
        limitations.push("No data operation was recognised in the handler span.".into());
    }
    tables.sort();
    tables.dedup();
    if !tables.is_empty() {
        let artifacts = DatabaseAnalysisService::new(db)
            .list_artifacts(project_id, true, 200)
            .map_err(|e| e.to_string())?;
        for table in &tables {
            let mut found = false;
            for a in &artifacts {
                let Some(path) = within(&root, &a.relative_path) else {
                    continue;
                };
                let Ok(text) = std::fs::read_to_string(path) else {
                    continue;
                };
                if let Some((n, _)) = text.lines().enumerate().find(|(_, l)| {
                    table_definitions(l).is_some_and(|t| t.eq_ignore_ascii_case(table))
                }) {
                    links.push(TrailLink {
                        kind: "table_definition".into(),
                        label: format!("table {table}"),
                        location: Some(format!("{}:{}", a.relative_path, n + 1)),
                        provenance: format!("database_artifact:{}", a.artifact_kind),
                        confidence: 0.9,
                    });
                    found = true;
                    break;
                }
            }
            if !found {
                limitations.push(format!(
                    "No indexed schema artifact defines table '{table}'."
                ));
            }
        }
    }
    Ok(EvidenceTrail {
        method,
        url: url.into(),
        links,
        limitations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProjectIndexService;

    #[test]
    fn trail_links_route_handler_sql_and_schema_with_provenance() {
        let project = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("src")).unwrap();
        std::fs::create_dir_all(project.path().join("migrations")).unwrap();
        std::fs::write(
            project.path().join("src/server.ts"),
            r#"
const app = express();
app.post("/api/cashback/:order", async (req, res) => {
    const order = req.params.order;
    await db.query("UPDATE wallets SET credits = credits + 1 WHERE order_id = $1", [order]);
    return res.json({ ok: true });
});
app.get("/api/health", (req, res) => res.json({ ok: true }));
"#,
        )
        .unwrap();
        std::fs::write(
            project.path().join("migrations/001_wallets.sql"),
            "CREATE TABLE wallets (\n  order_id TEXT PRIMARY KEY,\n  credits INTEGER NOT NULL\n);\n",
        )
        .unwrap();
        let db = Database::open_in_memory().unwrap();
        let summary = ProjectIndexService::new(&db)
            .index_project(project.path())
            .unwrap();
        DatabaseAnalysisService::new(&db)
            .analyze_project(&summary.project_id)
            .unwrap();

        let trail = evidence_trail(
            &db,
            Some(&summary.project_id),
            "POST",
            "http://127.0.0.1:9/api/cashback/ord-1",
            &["browser_observed".into()],
        )
        .unwrap();
        let kinds: Vec<&str> = trail.links.iter().map(|l| l.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "browser_action",
                "api_route",
                "handler",
                "data_operation",
                "table_definition"
            ],
            "{trail:#?}"
        );
        let handler = &trail.links[2];
        assert!(handler
            .location
            .as_deref()
            .unwrap()
            .starts_with("src/server.ts:"));
        assert!(handler.confidence > 0.9 && handler.confidence < 1.0);
        let op = &trail.links[3];
        assert_eq!(op.label, "UPDATE wallets");
        assert_eq!(op.location.as_deref(), Some("src/server.ts:5"));
        assert_eq!(op.provenance, "static_pattern:sql_statement");
        assert!(op.confidence <= handler.confidence);
        let table = &trail.links[4];
        assert_eq!(
            table.location.as_deref(),
            Some("migrations/001_wallets.sql:1")
        );
        assert!(table.provenance.starts_with("database_artifact:"));
        assert!(trail.limitations.is_empty(), "{:?}", trail.limitations);

        // A route with no data access reports that honestly; unknown routes stop at the API.
        let health = evidence_trail(
            &db,
            Some(&summary.project_id),
            "GET",
            "http://127.0.0.1:9/api/health",
            &[],
        )
        .unwrap();
        assert!(health.links.iter().all(|l| l.kind != "data_operation"));
        assert!(health
            .limitations
            .iter()
            .any(|l| l.contains("No data operation")));
        assert!(health
            .limitations
            .iter()
            .any(|l| l.contains("No browser observation")));
        let unknown = evidence_trail(
            &db,
            Some(&summary.project_id),
            "POST",
            "http://127.0.0.1:9/nowhere",
            &[],
        )
        .unwrap();
        assert_eq!(unknown.links.last().unwrap().kind, "api_route");
        assert!(unknown
            .limitations
            .iter()
            .any(|l| l.contains("did not match")));
        let unlinked =
            evidence_trail(&db, None, "POST", "http://127.0.0.1:9/api/cashback/1", &[]).unwrap();
        assert!(unlinked
            .limitations
            .iter()
            .any(|l| l.contains("No source project")));
    }

    #[test]
    fn pattern_recognition_is_conservative() {
        assert_eq!(
            data_operations("INSERT INTO ledger (id) VALUES (1)")[0]
                .1
                .as_deref(),
            Some("ledger")
        );
        assert_eq!(
            data_operations("delete from \"sessions\" where id = ?")[0]
                .1
                .as_deref(),
            Some("sessions")
        );
        assert_eq!(
            data_operations("SELECT id, credits FROM public.wallets")[0]
                .1
                .as_deref(),
            Some("wallets")
        );
        assert!(data_operations("const update = 1; // update the UI")
            .iter()
            .all(|(_, t, _, _)| t.is_none()));
        assert_eq!(
            data_operations("await prisma.order.update({ where })")[0].3,
            "data_access_call"
        );
        assert!(data_operations("return res.json({ ok: true })").is_empty());
        assert_eq!(
            table_definitions("CREATE TABLE IF NOT EXISTS `wallets` (").as_deref(),
            Some("wallets")
        );
        assert_eq!(table_definitions("model Order {").as_deref(), Some("Order"));
        assert_eq!(
            table_definitions("        Schema::create('wallets', function (Blueprint $table) {")
                .as_deref(),
            Some("wallets")
        );
        assert_eq!(
            data_operations("execute(\"INSERT OR IGNORE INTO wallets (id) VALUES (?)\")")[0]
                .1
                .as_deref(),
            Some("wallets")
        );
        assert_eq!(table_definitions("-- create table soon"), None);
    }
}
