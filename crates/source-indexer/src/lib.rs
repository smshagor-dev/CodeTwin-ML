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

// Per-file ceiling: a single source file is read fully into memory and handed to
// tree-sitter, so an absurdly large (usually generated/minified) blob can OOM or
// stall the parser. This is the one safety rail kept on the full scan; raised to
// 64 MiB so every realistic hand-written source file is parsed. A file over this
// is still *detected and reported* (inventoried as `source_too_large`), never
// silently dropped.
const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;
// Whole-project ceilings are intentionally unbounded: a project scan must detect
// and scan every file/line, however large the repo, and must not stop early or
// fake a fast finish. The user-facing control for a runaway scan is cancellation
// (checked every iteration of the walk), not a hidden count/byte/time cap.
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
    /// Existing regular file without a registered native parser. Record its
    /// presence and coverage gap instead of silently dropping it.
    Unparsed(SkippedFile),
    Unchanged {
        relative_path: String,
        content_hash: String,
    },
    ReuseStaged {
        relative_path: String,
        content_hash: String,
    },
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
    /// Files present in scope that have no native (tree-sitter) parser. These
    /// are **not** silently dropped: they are inventoried here so they remain
    /// visible to the coverage manifest and can be routed to the lexical or
    /// structural fallback. The `reason` records the detected extension; the
    /// richer language/tier classification is applied downstream by the
    /// language analyzer registry.
    pub inventoried_unparsed: Vec<SkippedFile>,
    /// Filesystem enumeration failures (e.g. a directory that could not be read)
    /// encountered during the walk. These were previously discarded silently by
    /// `filter_map(Result::ok)`; they are now surfaced explicitly so an
    /// unreadable path is a reported gap, not an invisible one. Bounded.
    pub enumeration_errors: Vec<ScanIoError>,
}

/// A filesystem enumeration failure during the directory walk — distinct from an
/// intentionally excluded path (those are pruned and never recorded here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanIoError {
    /// The path the walker failed on, when the error exposes one.
    pub path: Option<String>,
    pub error: String,
}

/// Maximum enumeration errors recorded/ emitted for one scan, so a pathological
/// tree cannot grow this unbounded.
const MAX_ENUMERATION_ERRORS: usize = 1000;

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

/// A phase of indexing, reported in progress events. Line/function-level phases
/// (ledger persistence, coverage validation) are emitted by the orchestrator in
/// `codetwin-core`, which owns that detail; the indexer reports what it actually
/// observes during the walk and parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanPhase {
    /// The walk has begun (project discovery / directory enumeration).
    Discovery,
    /// A file was natively parsed (symbols/imports/routes extracted).
    FileIndexed,
    /// A file was unchanged since the last scan (its analysis will be reused).
    FileUnchanged,
    /// A file has no native parser and was inventoried for the lexical fallback.
    FileUnparsed,
    /// A file was skipped (too large, unreadable, invalid UTF-8, parse failure).
    FileSkipped,
    /// A directory/path could not be enumerated.
    EnumerationError,
    /// The walk finished (final counts).
    Completed,
}

impl ScanPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::FileIndexed => "file_indexed",
            Self::FileUnchanged => "file_unchanged",
            Self::FileUnparsed => "file_unparsed",
            Self::FileSkipped => "file_skipped",
            Self::EnumerationError => "enumeration_error",
            Self::Completed => "completed",
        }
    }
}

/// A structured, real progress event emitted from an actual execution point in
/// the indexer. Every count is cumulative at emit time; a value that is not yet
/// known (e.g. the total file count mid-walk, or a line number the indexer does
/// not track) is `None` — never fabricated. The orchestrator adds run/project
/// identity, sequence and timestamp when it persists these.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: ScanPhase,
    /// The file this event concerns, relative to the project root (not absolute,
    /// so no host path leaks). `None` for whole-scan phases.
    pub relative_path: Option<String>,
    pub language: Option<String>,
    /// How the file was dispositioned: indexed | unchanged | unparsed | skipped.
    pub disposition: Option<String>,
    /// A skip reason or enumeration error, when applicable.
    pub detail: Option<String>,
    /// Symbols / routes found in this file (native parse only).
    pub symbols: Option<u64>,
    pub routes: Option<u64>,
    /// Cumulative counts observed so far. The total is unknown until Completed.
    pub files_processed: u64,
    pub bytes_processed: u64,
}

impl ScanProgress {
    fn whole(phase: ScanPhase, files_processed: u64, bytes_processed: u64) -> Self {
        Self {
            phase,
            relative_path: None,
            language: None,
            disposition: None,
            detail: None,
            symbols: None,
            routes: None,
            files_processed,
            bytes_processed,
        }
    }
}

/// Invoke the progress callback if one is installed. A reborrow per call keeps
/// the `&mut dyn FnMut` usable across the loop.
fn emit(progress: &mut Option<&mut dyn FnMut(ScanProgress)>, event: ScanProgress) {
    if let Some(callback) = progress.as_deref_mut() {
        callback(event);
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

/// Index with cancellation AND a structured progress callback, invoked from real
/// execution points during the walk/parse. Backward-compatible: the callback is
/// the only addition over [`index_project_with_cancel`]; existing callers are
/// unaffected. The callback must not block indefinitely (persist/throttle and
/// return quickly); the indexer does not buffer on its behalf.
pub fn index_project_with_cancel_and_progress(
    root: impl AsRef<Path>,
    known_hashes: &BTreeMap<String, String>,
    cancelled: &AtomicBool,
    progress: &mut dyn FnMut(ScanProgress),
) -> Result<IndexResult, IndexError> {
    index_project_with_limits_and_cancel(
        root.as_ref(),
        known_hashes,
        IndexLimits::default(),
        Some(cancelled),
        Some(progress),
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
    mut progress: Option<&mut dyn FnMut(ScanProgress)>,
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
    let mut files_processed = 0u64;
    let started = Instant::now();
    emit(
        &mut progress,
        ScanProgress::whole(ScanPhase::Discovery, 0, 0),
    );
    let walker = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !should_prune(entry));

    // Iterate Results explicitly: a filesystem enumeration failure (e.g. an
    // unreadable directory) is recorded and reported, not discarded by
    // `filter_map(Result::ok)`. Intentionally excluded paths are pruned by
    // `filter_entry` above and never surface here.
    for entry_result in walker {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err(IndexError::Cancelled);
        }
        if started.elapsed() > limits.max_elapsed {
            return Err(IndexError::ResourceLimit(format!(
                "elapsed_time_ms>{}",
                limits.max_elapsed.as_millis()
            )));
        }
        let entry = match entry_result {
            Ok(entry) => entry,
            Err(error) => {
                let path = error
                    .path()
                    .map(|failed| normalized_relative_path(root, failed));
                if result.enumeration_errors.len() < MAX_ENUMERATION_ERRORS {
                    result.enumeration_errors.push(ScanIoError {
                        path: path.clone(),
                        error: error.to_string(),
                    });
                    emit(
                        &mut progress,
                        ScanProgress {
                            phase: ScanPhase::EnumerationError,
                            relative_path: path,
                            detail: Some(error.to_string()),
                            ..ScanProgress::whole(
                                ScanPhase::EnumerationError,
                                files_processed,
                                source_bytes_seen,
                            )
                        },
                    );
                }
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let Some(spec) = language_spec(path) else {
            // No native parser for this file. Do NOT silently drop it: record
            // it in the inventory so it stays visible to the coverage manifest
            // and can be routed to the lexical/structural fallback downstream.
            let relative_path = normalized_relative_path(root, path);
            let ext = path
                .extension()
                .and_then(|value| value.to_str())
                .map(|value| value.to_ascii_lowercase())
                .unwrap_or_else(|| "none".to_string());
            files_processed += 1;
            emit(
                &mut progress,
                ScanProgress {
                    phase: ScanPhase::FileUnparsed,
                    relative_path: Some(relative_path.clone()),
                    disposition: Some("unparsed".to_string()),
                    detail: Some(format!("no_native_parser:ext={ext}")),
                    ..ScanProgress::whole(
                        ScanPhase::FileUnparsed,
                        files_processed,
                        source_bytes_seen,
                    )
                },
            );
            result.inventoried_unparsed.push(SkippedFile {
                relative_path,
                reason: format!("no_native_parser:ext={ext}"),
            });
            continue;
        };
        source_files_seen = source_files_seen.saturating_add(1);
        if source_files_seen > limits.max_source_files {
            return Err(IndexError::ResourceLimit(format!(
                "source_file_count>{}; last_path={}",
                limits.max_source_files,
                normalized_relative_path(root, path)
            )));
        }
        let relative_path = normalized_relative_path(root, path);
        let language = spec.name;
        // Emit a FileSkipped event and record the skip. Factored so every skip
        // reason is reported identically (no silent drop).
        macro_rules! skip {
            ($reason:expr) => {{
                let reason = $reason;
                files_processed += 1;
                emit(
                    &mut progress,
                    ScanProgress {
                        phase: ScanPhase::FileSkipped,
                        relative_path: Some(relative_path.clone()),
                        language: Some(language.to_string()),
                        disposition: Some("skipped".to_string()),
                        detail: Some(reason.clone()),
                        ..ScanProgress::whole(
                            ScanPhase::FileSkipped,
                            files_processed,
                            source_bytes_seen,
                        )
                    },
                );
                result.skipped_files.push(SkippedFile {
                    relative_path,
                    reason,
                });
                continue;
            }};
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => skip!(format!("metadata_error:{error}")),
        };
        if metadata.len() > limits.max_file_bytes {
            skip!(format!("source_too_large:{}", metadata.len()));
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
            Err(error) => skip!(format!("read_error:{error}")),
        };
        let content_hash = sha256_hex(&bytes);
        if known_hashes
            .get(&relative_path)
            .is_some_and(|known| known == &content_hash)
        {
            // Unchanged: its prior analysis will be REUSED, not re-executed. The
            // event says so explicitly so the UI never shows it as fresh work.
            files_processed += 1;
            emit(
                &mut progress,
                ScanProgress {
                    phase: ScanPhase::FileUnchanged,
                    relative_path: Some(relative_path.clone()),
                    language: Some(language.to_string()),
                    disposition: Some("unchanged".to_string()),
                    detail: Some("cached_analysis_reused".to_string()),
                    ..ScanProgress::whole(
                        ScanPhase::FileUnchanged,
                        files_processed,
                        source_bytes_seen,
                    )
                },
            );
            result.unchanged_files.push(relative_path);
            continue;
        }
        let source = match String::from_utf8(bytes) {
            Ok(source) => source,
            Err(_) => skip!("invalid_utf8".to_string()),
        };
        match parse_source(
            relative_path.clone(),
            &source,
            spec,
            content_hash,
            metadata.len(),
        ) {
            Ok(indexed) => {
                files_processed += 1;
                emit(
                    &mut progress,
                    ScanProgress {
                        phase: ScanPhase::FileIndexed,
                        relative_path: Some(relative_path),
                        language: Some(language.to_string()),
                        disposition: Some("indexed".to_string()),
                        symbols: Some(indexed.symbols.len() as u64),
                        routes: Some(indexed.routes.len() as u64),
                        ..ScanProgress::whole(
                            ScanPhase::FileIndexed,
                            files_processed,
                            source_bytes_seen,
                        )
                    },
                );
                result.indexed_files.push(indexed);
            }
            Err(reason) => skip!(reason),
        }
    }

    emit(
        &mut progress,
        ScanProgress::whole(ScanPhase::Completed, files_processed, source_bytes_seen),
    );

    result
        .indexed_files
        .sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    result.unchanged_files.sort();
    result
        .skipped_files
        .sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    result
        .inventoried_unparsed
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
        phase: "discovering".into(),
        files_discovered: 0,
        files_processed: 0,
        files_total: None,
        percent: None,
        current_file: None,
    });
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !should_prune(entry))
    {
        if cancelled.load(Ordering::SeqCst) {
            return Err(IndexError::Cancelled);
        }
        let entry = entry.map_err(|e| IndexError::Traversal(e.to_string()))?;
        if entry.file_type().is_file() {
            total = total.saturating_add(1);
            if total.is_multiple_of(256) {
                progress(IndexProgress {
                    phase: "discovering".into(),
                    files_discovered: total,
                    files_processed: 0,
                    files_total: None,
                    percent: None,
                    current_file: None,
                });
            }
        }
    }
    progress(IndexProgress {
        phase: "indexing".into(),
        files_discovered: total,
        files_processed: 0,
        files_total: Some(total),
        percent: Some(0),
        current_file: None,
    });

    let mut processed = 0usize;
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| !should_prune(entry))
    {
        if cancelled.load(Ordering::SeqCst) {
            return Err(IndexError::Cancelled);
        }
        let entry = entry.map_err(|e| IndexError::Traversal(e.to_string()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let relative_path = normalized_relative_path(root, path);
        let spec = language_spec(path);
        let indexed = if let Some(spec) = spec {
            match entry.metadata() {
                Err(e) => StreamEntry::Skipped(SkippedFile {
                    relative_path: relative_path.clone(),
                    reason: format!("metadata_error:{e}"),
                }),
                Ok(metadata) if metadata.len() > MAX_SOURCE_BYTES => {
                    StreamEntry::Skipped(SkippedFile {
                        relative_path: relative_path.clone(),
                        reason: format!("source_too_large:{}", metadata.len()),
                    })
                }
                Ok(metadata) => match fs::read(path) {
                    Err(e) => StreamEntry::Skipped(SkippedFile {
                        relative_path: relative_path.clone(),
                        reason: format!("read_error:{e}"),
                    }),
                    Ok(bytes) => {
                        let content_hash = sha256_hex(&bytes);
                        match disposition(&relative_path, &content_hash)
                            .map_err(IndexError::Staging)?
                        {
                            StreamDisposition::ReuseStaged => StreamEntry::ReuseStaged {
                                relative_path: relative_path.clone(),
                                content_hash,
                            },
                            StreamDisposition::Unchanged => StreamEntry::Unchanged {
                                relative_path: relative_path.clone(),
                                content_hash,
                            },
                            StreamDisposition::Parse => match String::from_utf8(bytes) {
                                Err(_) => StreamEntry::Skipped(SkippedFile {
                                    relative_path: relative_path.clone(),
                                    reason: "invalid_utf8".into(),
                                }),
                                Ok(source) => match parse_source(
                                    relative_path.clone(),
                                    &source,
                                    spec,
                                    content_hash,
                                    metadata.len(),
                                ) {
                                    Ok(file) => StreamEntry::Indexed(file),
                                    Err(reason) => StreamEntry::Skipped(SkippedFile {
                                        relative_path: relative_path.clone(),
                                        reason,
                                    }),
                                },
                            },
                        }
                    }
                },
            }
        } else {
            StreamEntry::Unparsed(SkippedFile {
                relative_path: relative_path.clone(),
                reason: "no_registered_native_parser".into(),
            })
        };
        sink(indexed).map_err(IndexError::Staging)?;
        processed += 1;
        if processed.is_multiple_of(STREAM_PROGRESS_EVERY) || processed == total {
            progress(IndexProgress {
                phase: "indexing".into(),
                files_discovered: total,
                files_processed: processed,
                files_total: Some(total),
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
        phase: "indexing".into(),
        files_discovered: total,
        files_processed: processed,
        files_total: Some(total),
        percent: Some(80),
        current_file: None,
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
        "cs" => Some(LanguageSpec {
            name: "C#",
            language: tree_sitter_c_sharp::LANGUAGE.into(),
            definitions_query: tree_sitter_c_sharp::TAGS_QUERY,
        }),
        "rb" => Some(LanguageSpec {
            name: "Ruby",
            language: tree_sitter_ruby::LANGUAGE.into(),
            definitions_query: tree_sitter_ruby::TAGS_QUERY,
        }),
        "swift" => Some(LanguageSpec {
            name: "Swift",
            language: tree_sitter_swift::LANGUAGE.into(),
            definitions_query: tree_sitter_swift::TAGS_QUERY,
        }),
        _ => None,
    }
}

/// Extra directory names the operator chose to skip at import time (e.g. a
/// Laravel `vendor` or any other heavy folder). Set once per index run by the
/// desktop before indexing, compared case-insensitively, and additive to the
/// built-in list below. Never affects which files are *recorded as covered*
/// beyond not walking into these directories, exactly like the built-ins.
fn extra_excluded_dirs() -> &'static Mutex<BTreeSet<String>> {
    static EXTRA: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    EXTRA.get_or_init(|| Mutex::new(BTreeSet::new()))
}

/// Replace the operator-chosen extra excluded directory names. Names are trimmed,
/// lowercased and de-duplicated; empty entries are dropped. Passing an empty list
/// clears any previous selection, so each import is deterministic.
pub fn set_extra_excluded_dirs(names: impl IntoIterator<Item = String>) {
    let set: BTreeSet<String> = names
        .into_iter()
        .map(|name| name.trim().trim_matches(['/', '\\']).to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();
    if let Ok(mut guard) = extra_excluded_dirs().lock() {
        *guard = set;
    }
}

fn should_prune(entry: &DirEntry) -> bool {
    if entry.depth() == 0 {
        return false;
    }
    let Some(name) = entry.file_name().to_str() else {
        return false;
    };
    // Built-in dependency / build / cache directories that are never source.
    if matches!(
        name,
        ".git"
            | "node_modules"
            | "vendor"
            | "target"
            | ".venv"
            | "venv"
            | "dist"
            | "build"
            | "coverage"
            | ".next"
            | ".turbo"
            | ".cache"
    ) {
        return true;
    }
    // Operator-chosen extra excludes (case-insensitive), set at import time.
    let lowered = name.to_ascii_lowercase();
    extra_excluded_dirs()
        .lock()
        .map(|set| set.contains(&lowered))
        .unwrap_or(false)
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
        index_project_with_limits, index_project_with_limits_and_cancel, language_spec,
        parse_source, sha256_hex, IndexError, IndexLimits, IndexedFile, ParseState, ScanPhase,
        ScanProgress,
    };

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
    fn parses_csharp_and_ruby_with_compilable_tags_queries() {
        // Confirms the newly wired grammars parse and their TAGS_QUERY compiles
        // (the query is compiled during indexing; a bad query would error here).
        let cs = parse_fixture(
            "Sample.cs",
            "public class Sample { public int Add(int a, int b) { return a + b; } }",
        );
        assert_eq!(cs.language, "C#");
        assert_eq!(cs.parse_state, ParseState::Parsed);

        let rb = parse_fixture("sample.rb", "def add(a, b)\n  a + b\nend\n");
        assert_eq!(rb.language, "Ruby");
        assert_eq!(rb.parse_state, ParseState::Parsed);
    }

    #[test]
    fn parses_swift_with_native_grammar_and_compilable_tags_query() {
        // Confirms the Swift grammar parses natively and its TAGS_QUERY compiles.
        let sw = parse_fixture(
            "Sample.swift",
            "func add(a: Int, b: Int) -> Int { return a + b }\nclass Sample {\n    func greet() {}\n}\n",
        );
        assert_eq!(sw.language, "Swift");
        assert_eq!(sw.parse_state, ParseState::Parsed);
        assert!(
            sw.symbols.iter().any(|s| s.name == "add"),
            "expected the top-level Swift function `add` among {:?}",
            sw.symbols
        );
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
    fn inventories_unsupported_language_files_instead_of_dropping() {
        let dir = tempdir().expect("tempdir");
        // One natively parsed file and three with no tree-sitter grammar.
        fs::write(dir.path().join("app.ts"), "export const x = 1;").expect("ts");
        fs::write(dir.path().join("data.lua"), "local x = 1").expect("lua");
        fs::write(dir.path().join("Token.sol"), "contract Token {}").expect("sol");
        fs::write(dir.path().join("notes.txt"), "plain text").expect("txt");

        let result = index_project(dir.path(), &BTreeMap::new()).expect("index");

        // The native file is parsed as before.
        assert_eq!(result.indexed_files.len(), 1);
        assert_eq!(result.indexed_files[0].relative_path, "app.ts");

        // The three unsupported files are inventoried, not silently dropped,
        // and are kept distinct from real skips (parse errors, too-large).
        let paths: Vec<&str> = result
            .inventoried_unparsed
            .iter()
            .map(|entry| entry.relative_path.as_str())
            .collect();
        assert_eq!(paths, vec!["Token.sol", "data.lua", "notes.txt"]);
        assert!(result
            .inventoried_unparsed
            .iter()
            .any(|entry| entry.reason == "no_native_parser:ext=sol"));
        assert!(result.skipped_files.is_empty());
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

    #[test]
    fn prunes_vendor_and_operator_chosen_directories() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).expect("src");
        fs::create_dir_all(dir.path().join("vendor/laravel")).expect("vendor");
        fs::create_dir_all(dir.path().join("storage/logs")).expect("storage");
        fs::write(dir.path().join("src/app.js"), "const a = 1;").expect("src file");
        fs::write(dir.path().join("vendor/laravel/x.js"), "const v = 1;").expect("vendor file");
        fs::write(dir.path().join("storage/logs/l.js"), "const s = 1;").expect("storage file");

        // `vendor` is pruned by default; `storage` only once the operator asks.
        super::set_extra_excluded_dirs(["Storage".to_string()]); // case-insensitive
        let result = index_project(dir.path(), &BTreeMap::new()).expect("index");
        super::set_extra_excluded_dirs(Vec::<String>::new()); // reset for other tests

        let paths: Vec<&str> = result
            .indexed_files
            .iter()
            .map(|f| f.relative_path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec!["src/app.js"],
            "vendor and storage must be skipped"
        );
    }

    fn collect_progress(
        root: &Path,
        known: &BTreeMap<String, String>,
    ) -> (super::IndexResult, Vec<ScanProgress>) {
        let flag = AtomicBool::new(false);
        let mut events = Vec::new();
        let result = index_project_with_cancel_and_progress(root, known, &flag, &mut |event| {
            events.push(event)
        })
        .expect("index with progress");
        (result, events)
    }

    #[test]
    fn progress_reports_each_disposition_with_monotonic_counts() {
        let dir = tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/app.ts"),
            "export function run() { return 1; }",
        )
        .unwrap();
        fs::write(dir.path().join("notes.txt"), "plain text, no parser").unwrap();
        // Oversized relative to an explicit small per-file cap, so the "too large"
        // skip path is exercised without allocating a 64 MiB fixture (the real
        // per-file cap). Production uses no file-count/byte/time cap at all.
        fs::write(dir.path().join("big.ts"), "a".repeat(2_048)).unwrap();

        let flag = AtomicBool::new(false);
        let mut events = Vec::new();
        index_project_with_limits_and_cancel(
            dir.path(),
            &BTreeMap::new(),
            IndexLimits {
                max_file_bytes: 1_024,
                ..IndexLimits::default()
            },
            Some(&flag),
            Some(&mut |event| events.push(event)),
        )
        .expect("index with progress");

        // First event is discovery, last is completion.
        assert_eq!(events.first().map(|e| e.phase), Some(ScanPhase::Discovery));
        assert_eq!(events.last().map(|e| e.phase), Some(ScanPhase::Completed));
        let phases: Vec<ScanPhase> = events.iter().map(|e| e.phase).collect();
        assert!(
            phases.contains(&ScanPhase::FileIndexed),
            "a parsed file is reported"
        );
        assert!(
            phases.contains(&ScanPhase::FileUnparsed),
            "an unparsed file is reported"
        );
        assert!(
            phases.contains(&ScanPhase::FileSkipped),
            "an oversized file is reported skipped"
        );

        // The indexed TS file reports its language and real symbol count; no
        // fabricated line numbers.
        let indexed = events
            .iter()
            .find(|e| e.phase == ScanPhase::FileIndexed)
            .unwrap();
        assert_eq!(indexed.language.as_deref(), Some("TypeScript"));
        assert_eq!(indexed.disposition.as_deref(), Some("indexed"));
        assert!(indexed.symbols.unwrap() >= 1);

        // files_processed is monotonically non-decreasing across file events.
        let mut last = 0;
        for event in &events {
            assert!(event.files_processed >= last, "counts never go backwards");
            last = event.files_processed;
        }
        // The total is only known at completion — mid-walk events never claim one.
        assert!(events.last().unwrap().files_processed >= 2);
    }

    #[test]
    fn unchanged_files_report_reused_not_freshly_executed() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("app.ts"), "export const x = 1;").unwrap();
        let first = index_project(dir.path(), &BTreeMap::new()).expect("first");
        let known: BTreeMap<String, String> = first
            .indexed_files
            .iter()
            .map(|f| (f.relative_path.clone(), f.content_hash.clone()))
            .collect();

        let (result, events) = collect_progress(dir.path(), &known);
        assert_eq!(result.unchanged_files.len(), 1);
        let unchanged = events
            .iter()
            .find(|e| e.phase == ScanPhase::FileUnchanged)
            .expect("an unchanged file event");
        assert_eq!(unchanged.disposition.as_deref(), Some("unchanged"));
        assert_eq!(unchanged.detail.as_deref(), Some("cached_analysis_reused"));
        // A reused file is never reported as a freshly indexed one.
        assert!(!events.iter().any(|e| e.phase == ScanPhase::FileIndexed));
    }

    #[test]
    fn clean_scan_has_no_enumeration_errors() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("app.ts"), "export const x = 1;").unwrap();
        let result = index_project(dir.path(), &BTreeMap::new()).expect("index");
        assert!(result.enumeration_errors.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_directory_is_reported_not_silently_dropped() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("app.ts"), "export const x = 1;").unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("secret.ts"), "export const s = 1;").unwrap();
        // Remove read/traverse permission on the subdirectory.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let (result, events) = collect_progress(dir.path(), &BTreeMap::new());
        // The unreadable directory surfaces as an explicit enumeration error.
        assert!(
            !result.enumeration_errors.is_empty(),
            "an unreadable directory must be reported, not dropped"
        );
        assert!(events
            .iter()
            .any(|e| e.phase == ScanPhase::EnumerationError));

        // Restore permissions so the tempdir can be cleaned up.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).ok();
    }
}
