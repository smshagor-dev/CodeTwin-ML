mod imports;
mod routes;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tree_sitter::{Language, Parser, Query, QueryCursor, StreamingIterator};
use walkdir::{DirEntry, WalkDir};

const MAX_SOURCE_BYTES: u64 = 5 * 1024 * 1024;
// Project-wide size and elapsed-time caps are not supported for regular imports.
// Explicit per-run IndexLimits remain available in tests; large single files
// retain a separate parser memory guard and are reported as skipped.
const TYPESCRIPT_DEFINITIONS_QUERY: &str = include_str!("../queries/typescript.scm");
pub const INDEXER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const QUERY_VERSION: &str = "definitions-v2-imports-v3-routes-v46-handlers-v35";

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("project root does not exist: {0}")]
    MissingRoot(String),
    #[error("project root is not a directory: {0}")]
    NotDirectory(String),
    #[error("source index resource limit exceeded: {0}")]
    ResourceLimit(String),
    #[error("source index cancelled")]
    Cancelled,
    #[error("directory traversal failed (index incomplete): {0}")]
    Traversal(String),
    #[error("durable index staging failed: {0}")]
    Staging(String),
}

/// Result of comparing a verified file hash with completed or interrupted state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDisposition {
    Parse,
    Unchanged,
    ReuseStaged,
}

/// A single file's index result; the consumer is responsible for durable
/// batches instead of holding every AST-derived observation in RAM.
#[derive(Debug)]
pub enum StreamEntry {
    Indexed(IndexedFile),
    Unchanged { relative_path: String, content_hash: String },
    ReuseStaged { relative_path: String, content_hash: String },
    Skipped(SkippedFile),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseState {
    Parsed,
    ParsedWithErrors,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedSymbol {
    pub kind: String,
    pub name: String,
    pub qualified_name: Option<String>,
    pub parent_scope: Option<String>,
    pub signature: Option<String>,
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedImportBinding {
    pub local_name: String,
    pub imported_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedImport {
    pub raw_specifier: String,
    pub bindings: Vec<IndexedImportBinding>,
    pub kind: String,
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedRouteParameter {
    pub name: String,
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedHandlerInput {
    pub handler_name: String,
    pub parameters: Vec<IndexedRouteParameter>,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedRouteMount {
    pub framework: String,
    pub parent_router: String,
    pub mounted_binding: String,
    pub prefix: String,
    #[serde(default = "default_route_prefix_mode")]
    pub prefix_mode: String,
    pub start_line: usize,
    pub end_line: usize,
}

fn default_route_prefix_mode() -> String {
    "prepend".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedRoute {
    pub framework: String,
    pub router_name: String,
    #[serde(default)]
    pub router_prefix: String,
    pub http_method: String,
    pub path_template: String,
    pub handler_name: Option<String>,
    pub parameters: Vec<IndexedRouteParameter>,
    pub request_content_type: Option<String>,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedFile {
    pub relative_path: String,
    pub language: String,
    pub content_hash: String,
    pub byte_size: u64,
    pub ast_root_kind: String,
    pub parse_state: ParseState,
    pub symbols: Vec<IndexedSymbol>,
    pub imports: Vec<IndexedImport>,
    pub routes: Vec<IndexedRoute>,
    pub route_mounts: Vec<IndexedRouteMount>,
    pub handler_inputs: Vec<IndexedHandlerInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedFile {
    pub relative_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexProgress {
    pub phase: String,
    pub files_discovered: usize,
    pub files_processed: usize,
    pub files_total: Option<usize>,
    pub percent: Option<u8>,
    pub current_file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IndexResult {
    pub indexed_files: Vec<IndexedFile>,
    pub unchanged_files: Vec<String>,
    pub skipped_files: Vec<SkippedFile>,
}

impl IndexResult {
    pub fn symbol_count(&self) -> usize {
        self.indexed_files
            .iter()
            .map(|file| file.symbols.len())
            .sum()
    }

    pub fn parse_error_count(&self) -> usize {
        self.indexed_files
            .iter()
            .filter(|file| file.parse_state == ParseState::ParsedWithErrors)
            .count()
    }

    pub fn import_count(&self) -> usize {
        self.indexed_files
            .iter()
            .map(|file| file.imports.len())
            .sum()
    }
}

struct LanguageSpec {
    name: &'static str,
    language: Language,
    definitions_query: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct IndexLimits {
    max_file_bytes: u64,
    max_source_files: usize,
    max_total_source_bytes: u64,
    max_elapsed: Duration,
}

impl Default for IndexLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_SOURCE_BYTES,
            max_source_files: usize::MAX,
            max_total_source_bytes: u64::MAX,
            max_elapsed: Duration::MAX,
        }
    }
}

pub fn index_project(
    root: impl AsRef<Path>,
    known_hashes: &BTreeMap<String, String>,
) -> Result<IndexResult, IndexError> {
    index_project_with_limits(root.as_ref(), known_hashes, IndexLimits::default())
}

pub fn index_project_with_cancel(
    root: impl AsRef<Path>,
    known_hashes: &BTreeMap<String, String>,
    cancelled: &AtomicBool,
) -> Result<IndexResult, IndexError> {
    index_project_with_limits_and_cancel(
        root.as_ref(),
        known_hashes,
        IndexLimits::default(),
        Some(cancelled),
        None,
    )
}

/// Discover every eligible source path first, then report real indexing counts.
/// The total is fixed after discovery and percent never reaches 100 before the
/// SQLite transaction is committed by ProjectIndexService.
pub fn index_project_with_cancel_and_progress(
    root: impl AsRef<Path>,
    known_hashes: &BTreeMap<String, String>,
    cancelled: &AtomicBool,
    progress: &dyn Fn(IndexProgress),
) -> Result<IndexResult, IndexError> {
    index_project_with_limits_and_cancel(
        root.as_ref(), known_hashes, IndexLimits::default(), Some(cancelled), Some(progress),
    )
}

fn index_project_with_limits(
    root: &Path,
    known_hashes: &BTreeMap<String, String>,
    limits: IndexLimits,
) -> Result<IndexResult, IndexError> {
    index_project_with_limits_and_cancel(root, known_hashes, limits, None, None)
}

fn index_project_with_limits_and_cancel(
    root: &Path,
    known_hashes: &BTreeMap<String, String>,
    limits: IndexLimits,
    cancelled: Option<&AtomicBool>,
    progress: Option<&dyn Fn(IndexProgress)>,
) -> Result<IndexResult, IndexError> {
    if !root.exists() {
        return Err(IndexError::MissingRoot(root.display().to_string()));
    }
    if !root.is_dir() {
        return Err(IndexError::NotDirectory(root.display().to_string()));
    }

    let mut result = IndexResult::default();
    let mut source_files_seen = 0usize;
    let mut source_bytes_seen = 0u64;
    let started = Instant::now();
    let mut source_total = 0usize;
    // A preflight pass establishes an honest denominator without loading a
    // project-sized list of pathnames into memory.
    if let Some(notify) = progress {
        notify(IndexProgress {
            phase: "discovering".into(), files_discovered: 0, files_processed: 0,
            files_total: None, percent: None, current_file: None,
        });
        let entries = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| !should_prune(entry));
        for entry in entries {
            if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Err(IndexError::Cancelled);
            }
            if started.elapsed() > limits.max_elapsed {
                return Err(IndexError::ResourceLimit("elapsed_time_ms exceeded".into()));
            }
            let entry = entry.map_err(|error| IndexError::Traversal(error.to_string()))?;
            if entry.file_type().is_file() && language_spec(entry.path()).is_some() {
                source_total = source_total.saturating_add(1);
                if source_total % 256 == 0 {
                    notify(IndexProgress {
                        phase: "discovering".into(), files_discovered: source_total,
                        files_processed: 0, files_total: None, percent: None,
                        current_file: None,
                    });
                }
            }
        }
        notify(IndexProgress {
            phase: "indexing".into(), files_discovered: source_total,
            files_processed: 0, files_total: Some(source_total), percent: Some(0),
            current_file: None,
        });
    }
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !should_prune(entry));

    for entry in walker {
        let entry = entry.map_err(|error| IndexError::Traversal(error.to_string()))?;
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(IndexError::Cancelled);
        }
        if started.elapsed() > limits.max_elapsed {
            return Err(IndexError::ResourceLimit(format!(
                "elapsed_time_ms>{}",
                limits.max_elapsed.as_millis()
            )));
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(spec) = language_spec(path) else {
            continue;
        };
        source_files_seen = source_files_seen.saturating_add(1);
        if let Some(notify) = progress {
            if source_files_seen == 1 || source_files_seen % 32 == 0 {
                let processed = source_files_seen - 1;
                let percent = (processed.saturating_mul(99) / source_total.max(1)).min(99) as u8;
                notify(IndexProgress {
                    phase: "indexing".into(), files_discovered: source_total,
                    files_processed: processed, files_total: Some(source_total),
                    percent: Some(percent),
                    current_file: Some(normalized_relative_path(root, path)),
                });
            }
        }
        if source_files_seen > limits.max_source_files {
            return Err(IndexError::ResourceLimit(format!(
                "source_file_count>{}; last_path={}",
                limits.max_source_files,
                normalized_relative_path(root, path)
            )));
        }
        let relative_path = normalized_relative_path(root, path);
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                result.skipped_files.push(SkippedFile {
                    relative_path,
                    reason: format!("metadata_error:{error}"),
                });
                continue;
            }
        };
        if metadata.len() > limits.max_file_bytes {
            result.skipped_files.push(SkippedFile {
                relative_path,
                reason: format!("source_too_large:{}", metadata.len()),
            });
            continue;
        }
        source_bytes_seen = source_bytes_seen
            .checked_add(metadata.len())
            .ok_or_else(|| IndexError::ResourceLimit("source_byte_counter_overflow".to_string()))?;
        if source_bytes_seen > limits.max_total_source_bytes {
            return Err(IndexError::ResourceLimit(format!(
                "total_source_bytes>{}; last_path={relative_path}",
                limits.max_total_source_bytes
            )));
        }
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                result.skipped_files.push(SkippedFile {
                    relative_path,
                    reason: format!("read_error:{error}"),
                });
                continue;
            }
        };
        let content_hash = sha256_hex(&bytes);
        if known_hashes
            .get(&relative_path)
            .is_some_and(|known| known == &content_hash)
        {
            result.unchanged_files.push(relative_path);
            continue;
        }
        let source = match String::from_utf8(bytes) {
            Ok(source) => source,
            Err(_) => {
                result.skipped_files.push(SkippedFile {
                    relative_path,
                    reason: "invalid_utf8".to_string(),
                });
                continue;
            }
        };
        match parse_source(
            relative_path.clone(),
            &source,
            spec,
            content_hash,
            metadata.len(),
        ) {
            Ok(indexed) => result.indexed_files.push(indexed),
            Err(reason) => result.skipped_files.push(SkippedFile {
                relative_path,
                reason,
            }),
        }
    }

    if let Some(notify) = progress {
        notify(IndexProgress {
            phase: "indexing".into(), files_discovered: source_total,
            files_processed: source_files_seen, files_total: Some(source_total),
            percent: Some(99), current_file: None,
        });
    }

    result
        .indexed_files
        .sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    result.unchanged_files.sort();
    result
        .skipped_files
        .sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    Ok(result)
}


const STREAM_PROGRESS_EVERY: usize = 32;

/// Stream source indexing into a durable consumer one file at a time.
/// The consumer must commit bounded batches and support idempotent overwrite.
/// Current-hash lookup determines whether a previously staged receipt can be
/// safely reused; stale content is always parsed again.
pub fn index_project_to_sink(
    root: impl AsRef<Path>,
    cancelled: &AtomicBool,
    progress: &dyn Fn(IndexProgress),
    disposition: &dyn Fn(&str, &str) -> Result<StreamDisposition, String>,
    sink: &mut dyn FnMut(StreamEntry) -> Result<(), String>,
) -> Result<usize, IndexError> {
    let root = root.as_ref();
    if !root.is_dir() {
        return if root.exists() {
            Err(IndexError::NotDirectory(root.display().to_string()))
        } else {
            Err(IndexError::MissingRoot(root.display().to_string()))
        };
    }
    let mut total = 0usize;
    progress(IndexProgress {
        phase: "discovering".into(), files_discovered: 0, files_processed: 0,
        files_total: None, percent: None, current_file: None,
    });
    for entry in WalkDir::new(root).follow_links(false)
        .into_iter().filter_entry(|entry| !should_prune(entry)) {
        if cancelled.load(Ordering::SeqCst) { return Err(IndexError::Cancelled); }
        let entry = entry.map_err(|e| IndexError::Traversal(e.to_string()))?;
        if entry.file_type().is_file() && language_spec(entry.path()).is_some() {
            total = total.saturating_add(1);
            if total % 256 == 0 {
                progress(IndexProgress {
                    phase: "discovering".into(), files_discovered: total,
                    files_processed: 0, files_total: None,
                    percent: None, current_file: None,
                });
            }
        }
    }
    progress(IndexProgress {
        phase: "indexing".into(), files_discovered: total, files_processed: 0,
        files_total: Some(total), percent: Some(0), current_file: None,
    });

    let mut processed = 0usize;
    for entry in WalkDir::new(root).follow_links(false)
        .into_iter().filter_entry(|entry| !should_prune(entry)) {
        if cancelled.load(Ordering::SeqCst) { return Err(IndexError::Cancelled); }
        let entry = entry.map_err(|e| IndexError::Traversal(e.to_string()))?;
        if !entry.file_type().is_file() { continue; }
        let path = entry.path();
        let Some(spec) = language_spec(path) else { continue };
        let relative_path = normalized_relative_path(root, path);
        let indexed = match entry.metadata() {
            Err(e) => StreamEntry::Skipped(SkippedFile {
                relative_path: relative_path.clone(), reason: format!("metadata_error:{e}"),
            }),
            Ok(metadata) if metadata.len() > MAX_SOURCE_BYTES => {
                StreamEntry::Skipped(SkippedFile {
                    relative_path: relative_path.clone(),
                    reason: format!("source_too_large:{}", metadata.len()),
                })
            }
            Ok(metadata) => match fs::read(path) {
                Err(e) => StreamEntry::Skipped(SkippedFile {
                    relative_path: relative_path.clone(), reason: format!("read_error:{e}"),
                }),
                Ok(bytes) => {
                    let content_hash = sha256_hex(&bytes);
                    match disposition(&relative_path, &content_hash)
                        .map_err(IndexError::Staging)? {
                        StreamDisposition::ReuseStaged => StreamEntry::ReuseStaged {
                            relative_path: relative_path.clone(), content_hash,
                        },
                        StreamDisposition::Unchanged => StreamEntry::Unchanged {
                            relative_path: relative_path.clone(), content_hash,
                        },
                        StreamDisposition::Parse => match String::from_utf8(bytes) {
                            Err(_) => StreamEntry::Skipped(SkippedFile {
                                relative_path: relative_path.clone(),
                                reason: "invalid_utf8".into(),
                            }),
                            Ok(source) => match parse_source(
                                relative_path.clone(), &source, spec, content_hash, metadata.len(),
                            ) {
                                Ok(file) => StreamEntry::Indexed(file),
                                Err(reason) => StreamEntry::Skipped(SkippedFile {
                                    relative_path: relative_path.clone(), reason,
                                }),
                            },
                        },
                    }
                }
            },
        };
        sink(indexed).map_err(IndexError::Staging)?;
        processed += 1;
        if processed % STREAM_PROGRESS_EVERY == 0 || processed == total {
            progress(IndexProgress {
                phase: "indexing".into(), files_discovered: total,
                files_processed: processed, files_total: Some(total),
                percent: Some((processed.saturating_mul(80) / total.max(1)).min(80) as u8),
                current_file: Some(relative_path),
            });
        }
    }
    if processed != total {
        return Err(IndexError::Traversal(format!(
            "source inventory changed during index: {processed}/{total}"
        )));
    }
    progress(IndexProgress {
        phase: "indexing".into(), files_discovered: total, files_processed: processed,
        files_total: Some(total), percent: Some(80), current_file: None,
    });
    Ok(processed)
}

fn parse_source(
    relative_path: String,
    source: &str,
    spec: LanguageSpec,
    content_hash: String,
    byte_size: u64,
) -> Result<IndexedFile, String> {
    let mut parser = Parser::new();
    parser
        .set_language(&spec.language)
        .map_err(|error| format!("parser_language_error:{error}"))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| "parser_cancelled".to_string())?;
    let parse_state = if tree.root_node().has_error() {
        ParseState::ParsedWithErrors
    } else {
        ParseState::Parsed
    };
    let query = definitions_query(&spec)?;
    let symbols = collect_symbols(source, &tree, &query);
    let imports = imports::extract_imports(spec.name, source, tree.root_node());
    let (routes, route_mounts, handler_inputs) =
        routes::extract_routes(spec.name, &relative_path, source, tree.root_node());

    Ok(IndexedFile {
        relative_path,
        language: spec.name.to_string(),
        content_hash,
        byte_size,
        ast_root_kind: tree.root_node().kind().to_string(),
        parse_state,
        symbols,
        imports,
        routes,
        route_mounts,
        handler_inputs,
    })
}

#[derive(Debug)]
struct CapturedSymbol {
    kind: String,
    name: String,
    signature: Option<String>,
    start_line: usize,
    start_column: usize,
    end_line: usize,
    end_column: usize,
    start_byte: usize,
    end_byte: usize,
}

/// Compiling a definitions query costs far more than parsing a typical file, so each
/// language's query is compiled once per process and shared.
fn definitions_query(spec: &LanguageSpec) -> Result<Arc<Query>, String> {
    static CACHE: OnceLock<Mutex<BTreeMap<&'static str, Arc<Query>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut cache = cache
        .lock()
        .map_err(|_| "definition_query_cache_poisoned".to_string())?;
    if let Some(query) = cache.get(spec.name) {
        return Ok(Arc::clone(query));
    }
    let query = Arc::new(
        Query::new(&spec.language, spec.definitions_query)
            .map_err(|error| format!("definition_query_error:{error}"))?,
    );
    cache.insert(spec.name, Arc::clone(&query));
    Ok(query)
}

fn collect_symbols(source: &str, tree: &tree_sitter::Tree, query: &Query) -> Vec<IndexedSymbol> {
    let capture_names = query.capture_names();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, tree.root_node(), source.as_bytes());
    let mut captured = Vec::new();
    let mut seen = BTreeSet::new();

    while let Some(query_match) = matches.next() {
        let mut name_node = None;
        let mut definition = None;
        for capture in query_match.captures {
            let capture_name = capture_names[capture.index as usize];
            if capture_name == "name" {
                name_node = Some(capture.node);
            } else if let Some(kind) = capture_name.strip_prefix("definition.") {
                definition = Some((kind, capture.node));
            }
        }
        let (Some(name_node), Some((kind, definition_node))) = (name_node, definition) else {
            continue;
        };
        let Ok(name) = name_node.utf8_text(source.as_bytes()) else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let identity = (
            kind.to_string(),
            name.to_string(),
            definition_node.start_byte(),
            definition_node.end_byte(),
        );
        if !seen.insert(identity) {
            continue;
        }
        let start = definition_node.start_position();
        let end = definition_node.end_position();
        captured.push(CapturedSymbol {
            kind: kind.to_string(),
            name: name.to_string(),
            signature: declaration_signature(source, definition_node),
            start_line: start.row + 1,
            start_column: start.column,
            end_line: end.row + 1,
            end_column: end.column,
            start_byte: definition_node.start_byte(),
            end_byte: definition_node.end_byte(),
        });
    }

    captured.sort_by(|left, right| {
        (left.start_byte, left.end_byte, &left.name).cmp(&(
            right.start_byte,
            right.end_byte,
            &right.name,
        ))
    });
    let parents: Vec<Option<usize>> = (0..captured.len())
        .map(|child_index| structural_parent(&captured, child_index))
        .collect();
    let mut qualified_names = Vec::with_capacity(captured.len());
    for (index, symbol) in captured.iter().enumerate() {
        let qualified = parents[index]
            .and_then(|parent| qualified_names.get(parent))
            .map_or_else(
                || symbol.name.clone(),
                |parent: &String| format!("{parent}.{}", symbol.name),
            );
        qualified_names.push(qualified);
    }

    captured
        .into_iter()
        .enumerate()
        .map(|(index, symbol)| IndexedSymbol {
            kind: symbol.kind,
            name: symbol.name,
            qualified_name: Some(qualified_names[index].clone()),
            parent_scope: parents[index].map(|parent| qualified_names[parent].clone()),
            signature: symbol.signature,
            start_line: symbol.start_line,
            start_column: symbol.start_column,
            end_line: symbol.end_line,
            end_column: symbol.end_column,
        })
        .collect()
}

fn structural_parent(symbols: &[CapturedSymbol], child_index: usize) -> Option<usize> {
    let child = &symbols[child_index];
    symbols
        .iter()
        .enumerate()
        .filter(|(index, candidate)| {
            *index != child_index
                && candidate.start_byte <= child.start_byte
                && candidate.end_byte >= child.end_byte
                && (candidate.start_byte != child.start_byte
                    || candidate.end_byte != child.end_byte)
        })
        .min_by_key(|(_, candidate)| candidate.end_byte.saturating_sub(candidate.start_byte))
        .map(|(index, _)| index)
}

fn declaration_signature(source: &str, node: tree_sitter::Node<'_>) -> Option<String> {
    let text = node.utf8_text(source.as_bytes()).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let first_line = text.lines().next().unwrap_or(text);
    let head = first_line
        .split_once('{')
        .map_or(first_line, |(head, _)| head)
        .split_once("=>")
        .map_or(first_line, |(head, _)| head)
        .trim()
        .trim_end_matches(';')
        .trim();
    if head.is_empty() {
        None
    } else {
        Some(head.split_whitespace().collect::<Vec<_>>().join(" "))
    }
}

fn language_spec(path: &Path) -> Option<LanguageSpec> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    match extension.as_str() {
        "ts" => Some(LanguageSpec {
            name: "TypeScript",
            language: tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            definitions_query: TYPESCRIPT_DEFINITIONS_QUERY,
        }),
        "tsx" => Some(LanguageSpec {
            name: "TypeScript TSX",
            language: tree_sitter_typescript::LANGUAGE_TSX.into(),
            definitions_query: TYPESCRIPT_DEFINITIONS_QUERY,
        }),
        "js" | "jsx" | "mjs" | "cjs" => Some(LanguageSpec {
            name: "JavaScript",
            language: tree_sitter_javascript::LANGUAGE.into(),
            definitions_query: tree_sitter_javascript::TAGS_QUERY,
        }),
        "py" => Some(LanguageSpec {
            name: "Python",
            language: tree_sitter_python::LANGUAGE.into(),
            definitions_query: tree_sitter_python::TAGS_QUERY,
        }),
        "rs" => Some(LanguageSpec {
            name: "Rust",
            language: tree_sitter_rust::LANGUAGE.into(),
            definitions_query: tree_sitter_rust::TAGS_QUERY,
        }),
        "go" => Some(LanguageSpec {
            name: "Go",
            language: tree_sitter_go::LANGUAGE.into(),
            definitions_query: tree_sitter_go::TAGS_QUERY,
        }),
        "c" | "h" => Some(LanguageSpec {
            name: "C",
            language: tree_sitter_c::LANGUAGE.into(),
            definitions_query: tree_sitter_c::TAGS_QUERY,
        }),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" => Some(LanguageSpec {
            name: "C++",
            language: tree_sitter_cpp::LANGUAGE.into(),
            definitions_query: tree_sitter_cpp::TAGS_QUERY,
        }),
        "java" => Some(LanguageSpec {
            name: "Java",
            language: tree_sitter_java::LANGUAGE.into(),
            definitions_query: tree_sitter_java::TAGS_QUERY,
        }),
        "php" => Some(LanguageSpec {
            name: "PHP",
            language: tree_sitter_php::LANGUAGE_PHP.into(),
            definitions_query: tree_sitter_php::TAGS_QUERY,
        }),
        _ => None,
    }
}

fn should_prune(entry: &DirEntry) -> bool {
    if entry.depth() == 0 {
        return false;
    }
    matches!(
        entry.file_name().to_str(),
        Some(
            ".git"
                | "node_modules"
                | "target"
                | ".venv"
                | "venv"
                | "dist"
                | "build"
                | "coverage"
                | ".next"
                | ".turbo"
                | ".cache"
        )
    )
}

fn normalized_relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    encoded
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, fs, path::Path, sync::atomic::AtomicBool, time::Duration};

    use tempfile::tempdir;

    use super::{
        index_project, index_project_with_cancel, index_project_with_cancel_and_progress,
        index_project_to_sink, index_project_with_limits, language_spec, parse_source,
        sha256_hex, IndexError, IndexLimits, IndexedFile, ParseState, StreamDisposition,
        StreamEntry,
    };

    #[test]
    fn streaming_indexer_processes_more_than_two_thousand_files_without_aggregate_result() {
        let dir = tempdir().expect("directory");
        for i in 0..2_017 {
            fs::write(dir.path().join(format!("file_{i:05}.js")),
                "export const item = 1;").expect("fixture");
        }
        let mut emitted = 0usize;
        let cancelled = AtomicBool::new(false);
        let processed = index_project_to_sink(
            dir.path(), &cancelled, &|_| {},
            &|_, _| Ok(StreamDisposition::Parse),
            &mut |entry| {
                assert!(matches!(entry, StreamEntry::Indexed(_)));
                emitted += 1;
                Ok(())
            },
        ).expect("stream");
        assert_eq!(processed, 2_017);
        assert_eq!(emitted, 2_017);
    }

    #[test]
    fn default_index_limits_do_not_reject_projects_by_total_file_count_or_elapsed_time() {
        let limits = IndexLimits::default();
        assert_eq!(limits.max_source_files, usize::MAX);
        assert_eq!(limits.max_total_source_bytes, u64::MAX);
        assert_eq!(limits.max_elapsed, Duration::MAX);
    }

    #[test]
    fn progress_counts_real_source_files_and_never_claims_persistence_complete() {
        let dir = tempdir().expect("tempdir");
        for i in 0..517 {
            fs::write(dir.path().join(format!("file_{i:04}.js")), "function ok() { return true; }")
                .expect("source");
        }
        let cancelled = AtomicBool::new(false);
        let events = std::sync::Mutex::new(Vec::new());
        let result = index_project_with_cancel_and_progress(
            dir.path(), &BTreeMap::new(), &cancelled,
            &|p| events.lock().expect("events").push(p),
        ).expect("source indexing");
        assert_eq!(result.indexed_files.len(), 517);
        let events = events.lock().expect("events");
        let first = events.first().expect("at least one event");
        assert_eq!(first.phase, "discovering");
        assert_eq!(first.files_total, None);
        let done = events.last().expect("last event");
        assert_eq!(done.phase, "indexing");
        assert_eq!(done.files_total, Some(517));
        assert_eq!(done.files_processed, 517);
        assert_eq!(done.percent, Some(99));
        assert!(events.iter().all(|event| event.percent.unwrap_or(0) < 100));
    }

    fn parse_fixture(path: &str, source: &str) -> IndexedFile {
        let spec = language_spec(Path::new(path)).expect("language spec");
        parse_source(
            path.to_string(),
            source,
            spec,
            sha256_hex(source.as_bytes()),
            source.len() as u64,
        )
        .expect("parse source")
    }

    fn assert_has_symbol(indexed: &IndexedFile, kind: &str, name: &str) {
        assert!(
            indexed
                .symbols
                .iter()
                .any(|symbol| symbol.kind == kind && symbol.name == name),
            "missing {kind} symbol {name} in {}: {:?}",
            indexed.relative_path,
            indexed.symbols
        );
    }

    #[test]
    fn extracts_definition_symbols_across_initial_languages() {
        let cases = [
            (
                "sample.ts",
                "export function add(a: number, b: number): number { return a + b; }",
                "add",
            ),
            ("sample.js", "function add(a, b) { return a + b; }", "add"),
            ("sample.py", "def add(a, b):\n    return a + b\n", "add"),
            (
                "sample.rs",
                "fn add(a: i32, b: i32) -> i32 { a + b }",
                "add",
            ),
            (
                "sample.go",
                "package sample\nfunc add(a int, b int) int { return a + b }",
                "add",
            ),
            ("sample.c", "int add(int a, int b) { return a + b; }", "add"),
            (
                "sample.cpp",
                "int add(int a, int b) { return a + b; }",
                "add",
            ),
            (
                "sample.php",
                "<?php function add($a, $b) { return $a + $b; }",
                "add",
            ),
            (
                "Sample.java",
                "class Sample { int add(int a, int b) { return a + b; } }",
                "add",
            ),
        ];
        for (path, source, expected_name) in cases {
            let indexed = parse_fixture(path, source);
            assert_eq!(indexed.parse_state, ParseState::Parsed, "{path}");
            assert!(indexed
                .symbols
                .iter()
                .any(|symbol| symbol.name == expected_name));
        }
    }

    #[test]
    fn extracts_common_typescript_and_tsx_definitions() {
        let typescript = r#"
export function exportedFunction(): number { return 1; }
async function asyncFunction(): Promise<number> { return 2; }
export class Service {
    run(): void {}
}
export interface Config { enabled: boolean; }
export type Result = { ok: boolean };
const localArrow = (value: number) => value + 1;
export const exportedArrow = async () => 3;
"#;
        let indexed = parse_fixture("sample.ts", typescript);
        assert_eq!(indexed.parse_state, ParseState::Parsed);
        assert_has_symbol(&indexed, "function", "exportedFunction");
        assert_has_symbol(&indexed, "function", "asyncFunction");
        assert_has_symbol(&indexed, "class", "Service");
        assert_has_symbol(&indexed, "method", "run");
        assert_has_symbol(&indexed, "interface", "Config");
        assert_has_symbol(&indexed, "type", "Result");
        assert_has_symbol(&indexed, "function", "localArrow");
        assert_has_symbol(&indexed, "function", "exportedArrow");
        let run = indexed
            .symbols
            .iter()
            .find(|symbol| symbol.name == "run")
            .expect("run");
        assert_eq!(run.parent_scope.as_deref(), Some("Service"));
        assert_eq!(run.qualified_name.as_deref(), Some("Service.run"));

        let tsx = r#"
export interface Props { label: string; }
export const Button = (props: Props) => <button>{props.label}</button>;
export class View {
    render(): JSX.Element { return <Button label="ok" />; }
}
"#;
        let indexed = parse_fixture("sample.tsx", tsx);
        assert_eq!(indexed.parse_state, ParseState::Parsed);
        assert_has_symbol(&indexed, "interface", "Props");
        assert_has_symbol(&indexed, "function", "Button");
        assert_has_symbol(&indexed, "class", "View");
        assert_has_symbol(&indexed, "method", "render");
    }

    #[test]
    fn javascript_common_definitions_remain_indexed() {
        let source = r#"
export function exportedFunction() { return 1; }
async function asyncFunction() { return 2; }
class Service { run() { return true; } }
const localArrow = (value) => value + 1;
export const exportedArrow = async () => 3;
"#;
        let indexed = parse_fixture("sample.js", source);
        assert_eq!(indexed.parse_state, ParseState::Parsed);
        assert_has_symbol(&indexed, "function", "exportedFunction");
        assert_has_symbol(&indexed, "function", "asyncFunction");
        assert_has_symbol(&indexed, "class", "Service");
        assert_has_symbol(&indexed, "method", "run");
        assert_has_symbol(&indexed, "function", "localArrow");
        assert_has_symbol(&indexed, "function", "exportedArrow");
    }

    #[test]
    fn extracts_import_references_from_supported_syntax() {
        let ts = parse_fixture(
            "sample.ts",
            "import { x } from './x'; export { y } from \"../y\"; const z = require('pkg');",
        );
        assert!(ts
            .imports
            .iter()
            .any(|item| item.kind == "import" && item.raw_specifier == "./x"));
        assert!(ts
            .imports
            .iter()
            .any(|item| item.kind == "export_from" && item.raw_specifier == "../y"));
        assert!(ts
            .imports
            .iter()
            .any(|item| item.kind == "require" && item.raw_specifier == "pkg"));

        let python = parse_fixture(
            "sample.py",
            "import os, pkg.mod as mod\nfrom .local import value\n",
        );
        assert!(python.imports.iter().any(|item| item.raw_specifier == "os"));
        assert!(python
            .imports
            .iter()
            .any(|item| item.raw_specifier == "pkg.mod"));
        assert!(python
            .imports
            .iter()
            .any(|item| item.raw_specifier == ".local"));

        let rust = parse_fixture("sample.rs", "use crate::module::Thing;\nfn main() {}\n");
        assert!(rust
            .imports
            .iter()
            .any(|item| item.raw_specifier == "crate::module::Thing"));
        let go = parse_fixture(
            "sample.go",
            "package sample\nimport \"fmt\"\nfunc main() {}\n",
        );
        assert!(go.imports.iter().any(|item| item.raw_specifier == "fmt"));
        let c = parse_fixture(
            "sample.c",
            "#include <stdio.h>\nint main(void) { return 0; }\n",
        );
        assert!(c.imports.iter().any(|item| item.raw_specifier == "stdio.h"));
        let java = parse_fixture(
            "App.java",
            "package app;\nimport java.util.List;\nimport java.io.*;\nimport static org.junit.Assert.assertTrue;\nclass App {}\n",
        );
        assert!(java
            .imports
            .iter()
            .any(|item| item.kind == "import" && item.raw_specifier == "java.util.List"));
        assert!(java
            .imports
            .iter()
            .any(|item| item.raw_specifier == "java.io.*"));
        assert!(java.imports.iter().any(|item| {
            item.kind == "static_import" && item.raw_specifier == "org.junit.Assert.assertTrue"
        }));
        let classes = parse_fixture(
            "Shop.java",
            "public class Shop { interface Cart {} enum Size { S } Shop() {} void checkout() {} }",
        );
        for name in ["Shop", "Cart", "checkout"] {
            assert!(
                classes.symbols.iter().any(|symbol| symbol.name == name),
                "{name}: {:?}",
                classes.symbols
            );
        }
    }

    #[test]
    fn skips_unchanged_files_by_content_hash() {
        let dir = tempdir().expect("tempdir");
        fs::write(
            dir.path().join("sample.ts"),
            "export function value() { return 1; }",
        )
        .expect("write fixture");
        let first = index_project(dir.path(), &BTreeMap::new()).expect("first index");
        assert_eq!(first.indexed_files.len(), 1);
        let indexed = &first.indexed_files[0];
        let known = BTreeMap::from([(indexed.relative_path.clone(), indexed.content_hash.clone())]);
        let second = index_project(dir.path(), &known).expect("second index");
        assert!(second.indexed_files.is_empty());
        assert_eq!(second.unchanged_files, vec!["sample.ts"]);
    }

    #[test]
    fn project_source_file_budget_fails_closed_without_partial_result() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("a.js"), "function a() { return 1; }").expect("a");
        fs::write(dir.path().join("b.js"), "function b() { return 2; }").expect("b");

        let error = index_project_with_limits(
            dir.path(),
            &BTreeMap::new(),
            IndexLimits {
                max_file_bytes: 1_024,
                max_source_files: 1,
                max_total_source_bytes: 4_096,
                max_elapsed: Duration::from_secs(5),
            },
        )
        .expect_err("file-count limit must fail the whole index");

        assert!(matches!(error, IndexError::ResourceLimit(_)));
        assert!(error.to_string().contains("source_file_count"));
    }

    #[test]
    fn project_source_byte_budget_fails_closed_without_partial_result() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("a.js"), "function a() { return 1; }").expect("a");
        fs::write(dir.path().join("b.js"), "function b() { return 2; }").expect("b");

        let error = index_project_with_limits(
            dir.path(),
            &BTreeMap::new(),
            IndexLimits {
                max_file_bytes: 1_024,
                max_source_files: 10,
                max_total_source_bytes: 30,
                max_elapsed: Duration::from_secs(5),
            },
        )
        .expect_err("byte limit must fail the whole index");

        assert!(matches!(error, IndexError::ResourceLimit(_)));
        assert!(error.to_string().contains("total_source_bytes"));
    }

    #[test]
    fn project_elapsed_budget_fails_closed_without_partial_result() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("a.js"), "function a() { return 1; }").expect("a");

        let error = index_project_with_limits(
            dir.path(),
            &BTreeMap::new(),
            IndexLimits {
                max_file_bytes: 1_024,
                max_source_files: 10,
                max_total_source_bytes: 4_096,
                max_elapsed: Duration::ZERO,
            },
        )
        .expect_err("elapsed-time limit must fail the whole index");

        assert!(matches!(error, IndexError::ResourceLimit(_)));
        assert!(error.to_string().contains("elapsed_time_ms"));
    }

    #[test]
    fn explicit_cancellation_fails_closed_before_partial_result() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("a.js"), "function a() { return 1; }").expect("a");
        let cancelled = AtomicBool::new(true);

        let error = index_project_with_cancel(dir.path(), &BTreeMap::new(), &cancelled)
            .expect_err("cancelled index must not return a partial result");
        assert!(matches!(error, IndexError::Cancelled));
    }

    #[test]
    fn prunes_dependency_and_build_directories() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).expect("src");
        fs::create_dir_all(dir.path().join("node_modules/pkg")).expect("node_modules");
        fs::write(
            dir.path().join("src/main.js"),
            "function local() { return true; }",
        )
        .expect("source");
        fs::write(
            dir.path().join("node_modules/pkg/index.js"),
            "function dependency() { return true; }",
        )
        .expect("dependency");
        let result = index_project(dir.path(), &BTreeMap::new()).expect("index");
        assert_eq!(result.indexed_files.len(), 1);
        assert_eq!(result.indexed_files[0].relative_path, "src/main.js");
    }
}
