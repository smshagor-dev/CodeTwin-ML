//! P2.4 interprocedural security tracing: route -> handler -> service -> repository ->
//! database operation, built from the existing source index plus per-file call-site facts
//! cached by content hash. Static results are leads (`candidate`/`potential`); runtime P2
//! evidence is what confirms behaviour.
mod analysis;
mod framework;
mod graph;
pub mod paths;
mod plan;
mod runtime;

pub use analysis::{
    authorization_matrix, recommendation, root_causes, AuthorizationRow, DataOperation, Middleware,
    ProposedRequirement, RootCause, RouteRef, RouteRuntime, RouteTrace, RuntimeFinding,
    SecurityCheck, SourceHypothesis, TraceNode, TraceOptions,
};
pub use graph::{CallEdge, CallGraph, FnNode, GraphStats};
pub use plan::{PlanFile, RegressionTest, RemediationPlan};
pub use runtime::{
    correlate, parse_runtime_records, EdgeEvidence, ObservedEdge, ObservedOperation,
    RuntimeCorrelation, RuntimeFrame, RuntimeQuery, RuntimeRecord, RuntimeSite,
};

/// Runtime requests joined to a project's route traces.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeReport {
    pub project_id: String,
    pub records: usize,
    /// Routes that served at least one recorded request.
    pub routes: Vec<RuntimeCorrelation>,
    /// `METHOD path` of recorded requests no traced route explains (at most 50).
    pub unmatched_requests: Vec<String>,
    pub diagnostics: Vec<String>,
}

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use reference_indexer::facts::{extract_facts, supports_facts, FileFacts, FACTS_VERSION};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::database_analysis::DatabaseAnalysisService;
use crate::evidence_trail::{table_definitions, template_matches};
use crate::{deterministic_id, Database};
use analysis::{trace_route, TableInfo, TraceContext};
use graph::{SourceFile, SymbolRow};

const MAX_SOURCE_BYTES: u64 = 1024 * 1024;
const MAX_TOTAL_SOURCE_BYTES: u64 = 96 * 1024 * 1024;
const MAX_ROUTES: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TraceRun {
    pub id: String,
    pub project_id: String,
    pub status: String,
    pub started_ms: u64,
    pub finished_ms: Option<u64>,
    pub stats: serde_json::Value,
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProjectTraces {
    pub project_id: String,
    pub run: Option<TraceRun>,
    pub graph: GraphStats,
    pub traces: Vec<RouteTrace>,
    pub limitations: Vec<String>,
}

/// Whether a concrete request path matches an indexed route template (`/a/{id}`, `/a/:id`).
pub fn route_matches(template: &str, path: &str) -> bool {
    template_matches(template, path)
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// A project file, confined to the root and bounded in size.
/// Source lines verified against the indexed content hash, read on first use so a trace
/// reads only the files it visits. The total-bytes budget covers everything read.
pub(crate) struct LazySources<'a> {
    root: &'a Path,
    hashes: HashMap<&'a str, &'a str>,
    loaded: std::cell::RefCell<HashMap<String, Option<std::rc::Rc<Vec<String>>>>>,
    total: std::cell::Cell<u64>,
}

impl<'a> LazySources<'a> {
    fn new(root: &'a Path, files: &'a [ActiveFile]) -> Self {
        Self {
            root,
            hashes: files
                .iter()
                .map(|f| (f.path.as_str(), f.hash.as_str()))
                .collect(),
            loaded: Default::default(),
            total: Default::default(),
        }
    }

    /// `None` when the file is not indexed, escapes the root, changed since indexing, is not
    /// UTF-8 or would exceed the budget.
    pub(crate) fn get(&self, path: &str) -> Option<std::rc::Rc<Vec<String>>> {
        if let Some(hit) = self.loaded.borrow().get(path) {
            return hit.clone();
        }
        let lines = self.hashes.get(path).and_then(|hash| {
            let bytes = std::fs::read(confined(self.root, path)?).ok()?;
            self.total.set(self.total.get() + bytes.len() as u64);
            if self.total.get() > MAX_TOTAL_SOURCE_BYTES || sha256_hex(&bytes) != *hash {
                return None;
            }
            let text = String::from_utf8(bytes).ok()?;
            Some(std::rc::Rc::new(text.lines().map(str::to_string).collect()))
        });
        self.loaded
            .borrow_mut()
            .insert(path.to_string(), lines.clone());
        lines
    }
}

type CachedGraph = std::sync::Arc<(CallGraph, Vec<String>)>;
const GRAPH_CACHE_PROJECTS: usize = 8;

/// Built graphs by (project, fingerprint); a few projects at most.
fn graph_cache() -> &'static std::sync::Mutex<Vec<(String, String, CachedGraph)>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Vec<(String, String, CachedGraph)>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

fn confined(root: &Path, rel: &str) -> Option<PathBuf> {
    let p = Path::new(rel);
    if p.is_absolute() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    let full = root.join(p).canonicalize().ok()?;
    (full.starts_with(root) && full.metadata().ok()?.len() <= MAX_SOURCE_BYTES).then_some(full)
}

struct ActiveFile {
    id: String,
    path: String,
    language: String,
    hash: String,
}

pub struct SecurityTraceService<'a> {
    db: &'a Database,
}

impl<'a> SecurityTraceService<'a> {
    pub const fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// The project root from the index record: the only trusted source for remediation.
    pub fn root(&self, project_id: &str) -> Result<PathBuf, String> {
        let root: Option<String> = self
            .db
            .connection()
            .query_row(
                "SELECT root_path FROM projects WHERE id=?1",
                [project_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let root = root.ok_or("project is not indexed")?;
        PathBuf::from(root)
            .canonicalize()
            .map_err(|_| "indexed project root no longer exists".to_string())
    }

    fn active_files(&self, project_id: &str) -> Result<Vec<ActiveFile>, String> {
        let c = self.db.connection();
        let mut s = c
            .prepare(
                "SELECT id, relative_path, COALESCE(language,''), content_hash FROM files \
                 WHERE project_id=?1 AND is_active=1 ORDER BY relative_path",
            )
            .map_err(|e| e.to_string())?;
        let rows = s
            .query_map([project_id], |r| {
                Ok(ActiveFile {
                    id: r.get(0)?,
                    path: r.get(1)?,
                    language: r.get(2)?,
                    hash: r.get(3)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Re-extracts call-site facts only for files whose content hash changed. A run left
    /// `running` by an interrupted process is marked `interrupted` first.
    pub fn refresh(&self, project_id: &str, cancel: &AtomicBool) -> Result<TraceRun, String> {
        let c = self.db.connection();
        c.execute(
            "UPDATE security_trace_runs SET status='interrupted', finished_ms=?2 WHERE project_id=?1 AND status='running'",
            params![project_id, now_ms() as i64],
        )
        .map_err(|e| e.to_string())?;
        let started = now_ms();
        let id = deterministic_id("p24-trace-run", &[project_id, &started.to_string()]);
        c.execute(
            "INSERT INTO security_trace_runs (id, project_id, status, started_ms) VALUES (?1, ?2, 'running', ?3)",
            params![id, project_id, started as i64],
        )
        .map_err(|e| e.to_string())?;
        let clock = Instant::now();
        let result = self.refresh_inner(project_id, cancel);
        let (status, stats, diagnostics) = match &result {
            Ok((stats, diagnostics)) if cancel.load(Ordering::Relaxed) => {
                ("cancelled", stats.clone(), diagnostics.clone())
            }
            Ok((stats, diagnostics)) => ("completed", stats.clone(), diagnostics.clone()),
            Err(e) => ("failed", serde_json::json!({}), vec![e.clone()]),
        };
        let mut stats = stats;
        stats["duration_ms"] = serde_json::json!(clock.elapsed().as_millis() as u64);
        let finished = now_ms();
        c.execute(
            "UPDATE security_trace_runs SET status=?2, finished_ms=?3, stats_json=?4, diagnostics_json=?5 WHERE id=?1",
            params![
                id,
                status,
                finished as i64,
                stats.to_string(),
                serde_json::to_string(&diagnostics).map_err(|e| e.to_string())?
            ],
        )
        .map_err(|e| e.to_string())?;
        result?;
        Ok(TraceRun {
            id,
            project_id: project_id.into(),
            status: status.into(),
            started_ms: started,
            finished_ms: Some(finished),
            stats,
            diagnostics,
        })
    }

    fn refresh_inner(
        &self,
        project_id: &str,
        cancel: &AtomicBool,
    ) -> Result<(serde_json::Value, Vec<String>), String> {
        let root = self.root(project_id)?;
        let files: Vec<ActiveFile> = self
            .active_files(project_id)?
            .into_iter()
            .filter(|f| supports_facts(&f.language))
            .collect();
        let cached: HashMap<String, (String, String)> = {
            let c = self.db.connection();
            let mut s = c
                .prepare("SELECT file_id, content_hash, analyzer_version FROM security_source_facts WHERE project_id=?1")
                .map_err(|e| e.to_string())?;
            let rows = s
                .query_map([project_id], |r| {
                    Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?)))
                })
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<_, _>>().map_err(|e| e.to_string())?
        };
        let stale: Vec<&ActiveFile> = files
            .iter()
            .filter(|f| {
                cached
                    .get(&f.id)
                    .is_none_or(|(h, v)| h != &f.hash || v != FACTS_VERSION)
            })
            .collect();
        // Parse changed files in parallel; each worker checks cancellation between files.
        let workers = std::thread::available_parallelism()
            .map_or(4, |n| n.get())
            .clamp(1, 8);
        let chunk = stale.len().div_ceil(workers).max(1);
        let results: Vec<(String, String, Result<FileFacts, String>)> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = stale
                    .chunks(chunk)
                    .map(|part| {
                        let root = &root;
                        scope.spawn(move || {
                            let mut out = Vec::new();
                            for f in part {
                                if cancel.load(Ordering::Relaxed) {
                                    break;
                                }
                                let parsed = match confined(root, &f.path) {
                                    None => {
                                        Err(format!("{}: unavailable or larger than 1 MiB", f.path))
                                    }
                                    Some(full) => match std::fs::read(&full) {
                                        Err(e) => Err(format!("{}: {e}", f.path)),
                                        Ok(bytes) if sha256_hex(&bytes) != f.hash => Err(format!(
                                            "{}: changed since indexing; re-index the project",
                                            f.path
                                        )),
                                        Ok(bytes) => match String::from_utf8(bytes) {
                                            Err(_) => Err(format!("{}: not UTF-8", f.path)),
                                            Ok(text) => extract_facts(&f.language, &text)
                                                .map_err(|e| format!("{}: {e}", f.path)),
                                        },
                                    },
                                };
                                out.push((f.id.clone(), f.hash.clone(), parsed));
                            }
                            out
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .flat_map(|h| h.join().unwrap_or_default())
                    .collect()
            });
        let mut diagnostics = Vec::new();
        let mut parsed = 0usize;
        let mut calls = 0usize;
        let tx = self
            .db
            .connection()
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        for (file_id, hash, facts) in results {
            match facts {
                Ok(facts) => {
                    parsed += 1;
                    calls += facts.calls.len();
                    if facts.truncated {
                        diagnostics.push(format!(
                            "{file_id}: facts truncated at the extraction budget"
                        ));
                    }
                    tx.execute(
                        "INSERT INTO security_source_facts (project_id, file_id, content_hash, analyzer_version, facts_json, updated_ms) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                         ON CONFLICT(project_id, file_id) DO UPDATE SET content_hash=excluded.content_hash, \
                         analyzer_version=excluded.analyzer_version, facts_json=excluded.facts_json, updated_ms=excluded.updated_ms",
                        params![project_id, file_id, hash, FACTS_VERSION, serde_json::to_string(&facts).map_err(|e| e.to_string())?, now_ms() as i64],
                    )
                    .map_err(|e| e.to_string())?;
                }
                Err(e) => {
                    // A stale cache row must not outlive a file that no longer parses.
                    tx.execute(
                        "DELETE FROM security_source_facts WHERE project_id=?1 AND file_id=?2",
                        params![project_id, file_id],
                    )
                    .map_err(|e| e.to_string())?;
                    diagnostics.push(e);
                }
            }
        }
        let active: Vec<&str> = files.iter().map(|f| f.id.as_str()).collect();
        let removed: Vec<&String> = cached
            .keys()
            .filter(|k| !active.contains(&k.as_str()))
            .collect();
        for id in &removed {
            tx.execute(
                "DELETE FROM security_source_facts WHERE project_id=?1 AND file_id=?2",
                params![project_id, id],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        if let Err(e) = DatabaseAnalysisService::new(self.db).analyze_project(project_id) {
            diagnostics.push(format!("schema analysis unavailable: {e}"));
        }
        Ok((
            serde_json::json!({
                "files_supported": files.len(),
                "files_parsed": parsed,
                "files_reused": files.len() - stale.len(),
                "files_removed": removed.len(),
                "calls_extracted": calls,
            }),
            diagnostics,
        ))
    }

    pub fn latest_run(&self, project_id: &str) -> Result<Option<TraceRun>, String> {
        self.db
            .connection()
            .query_row(
                "SELECT id, project_id, status, started_ms, finished_ms, stats_json, diagnostics_json FROM security_trace_runs \
                 WHERE project_id=?1 ORDER BY started_ms DESC, rowid DESC LIMIT 1",
                [project_id],
                |r| {
                    Ok(TraceRun {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        status: r.get(2)?,
                        started_ms: r.get::<_, i64>(3)? as u64,
                        finished_ms: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                        stats: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
                        diagnostics: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default(),
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    /// Builds the call graph from cached facts. Files whose facts are missing or stale are
    /// reported, never silently treated as call-free.
    /// The project's call graph. Building it parses every file's cached facts, so the result
    /// is memoised per project under a fingerprint of everything it is built from (active
    /// files and hashes, facts versions, symbols, routes and resolved imports); any change
    /// rebuilds it.
    pub fn graph(&self, project_id: &str) -> Result<(CallGraph, Vec<String>), String> {
        let key = self.graph_fingerprint(project_id)?;
        let hit = graph_cache().lock().ok().and_then(|c| {
            c.iter()
                .find(|(p, k, _)| p == project_id && *k == key)
                .map(|e| e.2.clone())
        });
        if let Some(hit) = hit {
            return Ok((hit.0.clone(), hit.1.clone()));
        }
        let (graph, limitations) = self.build_graph(project_id)?;
        if let Ok(mut c) = graph_cache().lock() {
            c.retain(|(p, _, _)| p != project_id);
            if c.len() >= GRAPH_CACHE_PROJECTS {
                c.remove(0);
            }
            c.push((
                project_id.to_string(),
                key,
                std::sync::Arc::new((graph.clone(), limitations.clone())),
            ));
        }
        Ok((graph, limitations))
    }

    fn graph_fingerprint(&self, project_id: &str) -> Result<String, String> {
        const INPUTS: [(&str, usize); 5] = [
            ("SELECT id, content_hash, language FROM files WHERE project_id=?1 AND is_active=1 ORDER BY id", 3),
            ("SELECT file_id, content_hash, analyzer_version FROM security_source_facts WHERE project_id=?1 ORDER BY file_id", 3),
            ("SELECT s.id, s.file_id, s.kind, s.name, s.start_line, s.end_line FROM symbols s JOIN files f ON f.id = s.file_id \
              WHERE f.project_id=?1 AND f.is_active=1 AND s.is_active=1 ORDER BY s.id", 6),
            ("SELECT id, file_id, http_method, path_template, start_line, end_line, coalesce(handler_symbol_id, ''), coalesce(handler_name, '') \
              FROM source_routes WHERE project_id=?1 AND is_active=1 ORDER BY id", 8),
            ("SELECT source_file_id, raw_specifier, resolved_target_file_id FROM import_references \
              WHERE project_id=?1 AND resolution_state='resolved_local' AND resolved_target_file_id IS NOT NULL \
              ORDER BY source_file_id, raw_specifier", 3),
        ];
        let c = self.db.connection();
        let mut h = Sha256::new();
        h.update(FACTS_VERSION.as_bytes());
        for (sql, columns) in INPUTS {
            let mut s = c.prepare(sql).map_err(|e| e.to_string())?;
            let mut rows = s.query([project_id]).map_err(|e| e.to_string())?;
            while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                for i in 0..columns {
                    let v: rusqlite::types::Value = r.get(i).map_err(|e| e.to_string())?;
                    h.update(format!("{v:?}\u{1f}").as_bytes());
                }
                h.update(b"\x1e");
            }
            h.update(b"\x1d");
        }
        Ok(format!("{:x}", h.finalize()))
    }

    fn build_graph(&self, project_id: &str) -> Result<(CallGraph, Vec<String>), String> {
        let files = self.active_files(project_id)?;
        let c = self.db.connection();
        let mut cache: HashMap<String, (String, String, String)> = {
            let mut s = c
                .prepare("SELECT file_id, content_hash, analyzer_version, facts_json FROM security_source_facts WHERE project_id=?1")
                .map_err(|e| e.to_string())?;
            let rows = s
                .query_map([project_id], |r| {
                    Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?, r.get(3)?)))
                })
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<_, _>>().map_err(|e| e.to_string())?
        };
        let mut limitations = Vec::new();
        let mut sources = Vec::new();
        let mut missing = 0usize;
        for f in &files {
            if !supports_facts(&f.language) {
                continue;
            }
            match cache.remove(&f.id) {
                Some((hash, version, json)) if hash == f.hash && version == FACTS_VERSION => {
                    match serde_json::from_str::<FileFacts>(&json) {
                        Ok(facts) => sources.push(SourceFile {
                            id: f.id.clone(),
                            path: f.path.clone(),
                            language: f.language.clone(),
                            facts,
                        }),
                        Err(_) => missing += 1,
                    }
                }
                _ => missing += 1,
            }
        }
        if missing > 0 {
            limitations.push(format!("{missing} source file(s) have no current call-site facts; run the trace refresh. Calls in them are absent from the graph."));
        }
        let symbols: Vec<SymbolRow> = {
            let mut s = c
                .prepare(
                    "SELECT s.id, s.file_id, s.kind, s.name, s.start_line, s.end_line FROM symbols s \
                     JOIN files f ON f.id = s.file_id \
                     WHERE f.project_id=?1 AND f.is_active=1 AND s.is_active=1 ORDER BY s.id",
                )
                .map_err(|e| e.to_string())?;
            let rows = s
                .query_map([project_id], |r| {
                    Ok(SymbolRow {
                        id: r.get(0)?,
                        file_id: r.get(1)?,
                        kind: r.get(2)?,
                        name: r.get(3)?,
                        start_line: r.get::<_, i64>(4)? as usize,
                        end_line: r.get::<_, i64>(5)? as usize,
                    })
                })
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<_, _>>().map_err(|e| e.to_string())?
        };
        let mut symbols = symbols;
        // Anonymous inline handlers (`app.post(path, async (req, res) => {...})`) are not
        // indexed symbols; the route span stands in for them so their calls have a caller.
        {
            let mut s = c
                .prepare(
                    "SELECT id, file_id, http_method, path_template, start_line, end_line FROM source_routes \
                     WHERE project_id=?1 AND is_active=1 AND handler_symbol_id IS NULL AND handler_name IS NULL",
                )
                .map_err(|e| e.to_string())?;
            let rows = s
                .query_map([project_id], |r| {
                    Ok(SymbolRow {
                        id: format!("inline-route:{}", r.get::<_, String>(0)?),
                        file_id: r.get(1)?,
                        kind: "function".into(),
                        name: format!(
                            "{} {} (inline handler)",
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?
                        ),
                        start_line: r.get::<_, i64>(4)? as usize,
                        end_line: r.get::<_, i64>(5)? as usize,
                    })
                })
                .map_err(|e| e.to_string())?;
            for row in rows {
                symbols.push(row.map_err(|e| e.to_string())?);
            }
        }
        let imports: HashMap<(String, String), String> = {
            let mut s = c
                .prepare(
                    "SELECT source_file_id, raw_specifier, resolved_target_file_id FROM import_references \
                     WHERE project_id=?1 AND resolution_state='resolved_local' AND resolved_target_file_id IS NOT NULL",
                )
                .map_err(|e| e.to_string())?;
            let rows = s
                .query_map([project_id], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<_, _>>().map_err(|e| e.to_string())?
        };
        Ok((graph::build(&sources, &symbols, &imports), limitations))
    }

    /// Source lines for the given files, verified against the indexed content hash.
    fn sources(&self, root: &Path, files: &[&ActiveFile]) -> BTreeMap<String, Option<Vec<String>>> {
        let mut total = 0u64;
        files
            .iter()
            .map(|f| {
                let lines = confined(root, &f.path).and_then(|full| {
                    let bytes = std::fs::read(full).ok()?;
                    total += bytes.len() as u64;
                    if total > MAX_TOTAL_SOURCE_BYTES || sha256_hex(&bytes) != f.hash {
                        return None;
                    }
                    String::from_utf8(bytes)
                        .ok()
                        .map(|t| t.lines().map(str::to_string).collect())
                });
                (f.path.clone(), lines)
            })
            .collect()
    }

    fn tables(
        &self,
        root: &Path,
        project_id: &str,
        files: &[ActiveFile],
    ) -> BTreeMap<String, TableInfo> {
        let mut paths: Vec<String> = DatabaseAnalysisService::new(self.db)
            .list_artifacts(project_id, true, 500)
            .map(|a| a.into_iter().map(|a| a.relative_path).collect())
            .unwrap_or_default();
        paths.extend(
            files
                .iter()
                .filter(|f| f.path.contains("migration") || f.path.ends_with("schema.prisma"))
                .map(|f| f.path.clone()),
        );
        paths.sort();
        paths.dedup();
        let mut tables = BTreeMap::new();
        for path in paths {
            let Some(text) = confined(root, &path).and_then(|p| std::fs::read_to_string(p).ok())
            else {
                continue;
            };
            let lines: Vec<&str> = text.lines().collect();
            for (n, l) in lines.iter().enumerate() {
                let Some(table) = table_definitions(l) else {
                    continue;
                };
                // The definition block: until its closing line.
                let block: Vec<&str> = lines
                    .iter()
                    .skip(n + 1)
                    .take(80)
                    .take_while(|x| {
                        let t = x.trim();
                        !(t.starts_with(");") || t.starts_with("});") || t == "}" || t.is_empty())
                    })
                    .copied()
                    .collect();
                tables
                    .entry(table.to_ascii_lowercase())
                    .or_insert(TableInfo {
                        location: format!("{path}:{}", n + 1),
                        tenant_column: block
                            .iter()
                            .any(|x| x.to_ascii_lowercase().contains("tenant")),
                    });
            }
        }
        tables
    }

    /// Traces every indexed route of a project (bounded), or only routes matching `filter`.
    pub fn traces(
        &self,
        project_id: &str,
        filter: Option<(&str, &str)>,
        options: TraceOptions,
        cancel: &AtomicBool,
    ) -> Result<ProjectTraces, String> {
        let root = self.root(project_id)?;
        let files = self.active_files(project_id)?;
        let (graph, mut limitations) = self.graph(project_id)?;
        // Framework configuration decides runtime paths and middleware outside route files.
        let config_files: Vec<&ActiveFile> = files
            .iter()
            .filter(|f| framework::CONFIG_FILES.contains(&f.path.as_str()))
            .collect();
        let config = framework::FrameworkConfig::read(&self.sources(&root, &config_files));
        let mut routes = self.routes(project_id)?;
        for r in &mut routes {
            r.path_template = config.path_for(&r.framework, &r.file, &r.path_template);
        }
        let routes: Vec<_> = routes
            .into_iter()
            .filter(|r| {
                filter.is_none_or(|(m, p)| {
                    r.method.eq_ignore_ascii_case(m) && template_matches(&r.path_template, p)
                })
            })
            .take(MAX_ROUTES)
            .collect();
        // Only the files a trace visits are read (and hash-verified).
        let sources = LazySources::new(&root, &files);
        let tables = self.tables(&root, project_id, &files);
        let ctx = TraceContext {
            graph: &graph,
            sources: &sources,
            tables: &tables,
            options,
            cancel,
        };
        let mut traces = Vec::new();
        for r in routes {
            if cancel.load(Ordering::Relaxed) {
                limitations.push("Tracing cancelled; remaining routes were not traced.".into());
                break;
            }
            let handler = self.handler_for(&graph, &r);
            let mut route_limits = Vec::new();
            let route_lines = sources.get(&r.file);
            let handler_lines = handler.and_then(|h| sources.get(&h.path));
            let mut middleware = match &route_lines {
                Some(lines) => analysis::route_middleware(
                    lines,
                    r.start_line,
                    r.end_line,
                    &r.file,
                    handler,
                    handler_lines.as_deref(),
                ),
                None => {
                    route_limits.push("Route source is unavailable or changed since indexing; middleware was not read.".into());
                    Vec::new()
                }
            };
            config.middleware_for(
                &r.framework,
                &r.file,
                &r.path_template,
                &mut middleware,
                analysis::middleware_kind,
            );
            traces.push(trace_route(
                &ctx,
                RouteRef {
                    id: r.id.clone(),
                    method: r.method.clone(),
                    path_template: r.path_template.clone(),
                    framework: r.framework.clone(),
                    location: format!("{}:{}", r.file, r.start_line),
                    handler: handler.map(|h| h.label.clone()).or(r.handler_name.clone()),
                },
                handler,
                middleware,
                route_limits,
            ));
        }
        traces.sort_by(|a, b| {
            (&a.route.path_template, &a.route.method)
                .cmp(&(&b.route.path_template, &b.route.method))
        });
        Ok(ProjectTraces {
            project_id: project_id.into(),
            run: self.latest_run(project_id)?,
            graph: graph.stats.clone(),
            traces,
            limitations,
        })
    }

    fn handler_for<'g>(&self, graph: &'g CallGraph, r: &RouteRow) -> Option<&'g FnNode> {
        if let Some(n) = r
            .handler_symbol_id
            .as_ref()
            .and_then(|id| graph.nodes.get(id))
        {
            return Some(n);
        }
        if let Some(name) = &r.handler_name {
            let by_label: Vec<&FnNode> =
                graph.nodes.values().filter(|n| &n.label == name).collect();
            if by_label.len() == 1 {
                return Some(by_label[0]);
            }
            let local: Vec<&FnNode> = graph
                .nodes
                .values()
                .filter(|n| n.path == r.file && (&n.name == name || &n.label == name))
                .collect();
            if local.len() == 1 {
                return Some(local[0]);
            }
        }
        // Decorated or inline handlers live inside the route declaration span.
        graph
            .nodes
            .values()
            .filter(|n| {
                n.path == r.file && n.start_line >= r.start_line && n.start_line <= r.end_line
            })
            .min_by_key(|n| n.start_line)
    }

    fn routes(&self, project_id: &str) -> Result<Vec<RouteRow>, String> {
        let c = self.db.connection();
        let mut s = c
            .prepare(
                "SELECT sr.id, sr.http_method, sr.path_template, sr.framework, f.relative_path, sr.start_line, sr.end_line, \
                        sr.handler_symbol_id, sr.handler_name \
                 FROM source_routes sr JOIN files f ON f.id = sr.file_id \
                 WHERE sr.project_id=?1 AND sr.is_active=1 AND f.is_active=1 \
                 ORDER BY sr.path_template, sr.http_method, f.relative_path, sr.start_line",
            )
            .map_err(|e| e.to_string())?;
        let rows = s
            .query_map([project_id], |r| {
                Ok(RouteRow {
                    id: r.get(0)?,
                    method: r.get(1)?,
                    path_template: r.get(2)?,
                    framework: r.get(3)?,
                    file: r.get(4)?,
                    start_line: r.get::<_, i64>(5)? as usize,
                    end_line: r.get::<_, i64>(6)? as usize,
                    handler_symbol_id: r.get(7)?,
                    handler_name: r.get(8)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Reads an owned application's runtime trace (adapter JSON lines) from inside the
    /// indexed project root. Absolute paths, `..`, links that leave the root, other file
    /// types and files over 32 MiB are refused.
    pub fn read_runtime_trace(
        &self,
        project_id: &str,
        relative_path: &str,
    ) -> Result<(Vec<RuntimeRecord>, Vec<String>), String> {
        let root = self.root(project_id)?;
        let p = Path::new(relative_path);
        if relative_path.is_empty()
            || relative_path.len() > 512
            || p.is_absolute()
            || p.components().any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err("the runtime trace must be a relative path inside the project".into());
        }
        if p.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            return Err("runtime traces are JSON lines (.jsonl)".into());
        }
        let full = root
            .join(p)
            .canonicalize()
            .map_err(|_| "runtime trace not found".to_string())?;
        if !full.starts_with(&root) || !full.is_file() {
            return Err("the runtime trace escapes the project root".into());
        }
        if full.metadata().map_err(|e| e.to_string())?.len() > 32 * 1024 * 1024 {
            return Err("the runtime trace exceeds 32 MiB".into());
        }
        let text = String::from_utf8(std::fs::read(&full).map_err(|e| e.to_string())?)
            .map_err(|_| "the runtime trace is not UTF-8".to_string())?;
        Ok(runtime::parse_runtime_records(&text))
    }

    /// Joins recorded runtime requests to the route traces. Each correlation carries the
    /// indexed hash of every source file on its trace, binding the evidence to that code.
    pub fn correlate_runtime(
        &self,
        project_id: &str,
        records: &[RuntimeRecord],
        cancel: &AtomicBool,
    ) -> Result<RuntimeReport, String> {
        let t = self.traces(project_id, None, TraceOptions::default(), cancel)?;
        let files = self.active_files(project_id)?;
        let mut routes = Vec::new();
        let mut matched = vec![false; records.len()];
        for trace in &t.traces {
            let mut hashes = BTreeMap::new();
            let paths = trace
                .nodes
                .iter()
                .map(|n| n.location.as_str())
                .chain([trace.route.location.as_str()]);
            for path in paths {
                let path = path.split(':').next().unwrap_or_default();
                if let Some(f) = files.iter().find(|f| f.path == path) {
                    hashes.insert(f.path.clone(), f.hash.clone());
                }
            }
            let c = runtime::correlate(trace, records, hashes);
            if c.requests == 0 {
                continue;
            }
            for (i, r) in records.iter().enumerate() {
                if r.method.eq_ignore_ascii_case(&trace.route.method)
                    && r.route_uri.as_deref().map_or_else(
                        || template_matches(&trace.route.path_template, &r.path),
                        |u| runtime_template_eq(u, &trace.route.path_template),
                    )
                {
                    matched[i] = true;
                }
            }
            routes.push(c);
        }
        Ok(RuntimeReport {
            project_id: project_id.into(),
            records: records.len(),
            routes,
            unmatched_requests: records
                .iter()
                .zip(&matched)
                .filter(|(_, m)| !**m)
                .map(|(r, _)| format!("{} {}", r.method, r.path))
                .take(50)
                .collect(),
            diagnostics: t.limitations,
        })
    }

    /// Traces the route that served one observed request (`url` may be absolute or a path).
    pub fn trace_request(
        &self,
        project_id: &str,
        method: &str,
        url: &str,
        cancel: &AtomicBool,
    ) -> Result<Option<RouteTrace>, String> {
        let path = url::Url::parse(url)
            .map(|u| u.path().to_string())
            .unwrap_or_else(|_| url.split('?').next().unwrap_or(url).to_string());
        let mut t = self.traces(
            project_id,
            Some((method, &path)),
            TraceOptions::default(),
            cancel,
        )?;
        Ok(if t.traces.is_empty() {
            None
        } else {
            Some(t.traces.remove(0))
        })
    }
}

fn runtime_template_eq(a: &str, b: &str) -> bool {
    let n = |t: &str| {
        t.split('/')
            .map(|s| if s.starts_with('{') { "{}" } else { s })
            .collect::<Vec<_>>()
            .join("/")
    };
    n(a) == n(b)
}

struct RouteRow {
    id: String,
    method: String,
    path_template: String,
    framework: String,
    file: String,
    start_line: usize,
    end_line: usize,
    handler_symbol_id: Option<String>,
    handler_name: Option<String>,
}

#[cfg(test)]
mod tests;
