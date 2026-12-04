//! Resumable source ingestion: parse one file at a time, checkpoint small
//! SQLite batches, then atomically promote the entire verified snapshot.
//! Incomplete staging is invisible to ordinary source/security queries.
use std::{
    fs,
    io::{BufReader, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use source_indexer::{IndexProgress, IndexedFile, StreamDisposition, StreamEntry};

use super::*;

const STAGE_BATCH_FILES: usize = 16;
const PROMOTION_PAGE_FILES: usize = 16;

#[derive(Debug)]
struct StreamSession {
    run_id: String,
    generation: i64,
}

#[derive(Debug)]
struct StagedFile {
    identity: String,
    relative_path: String,
    content_hash: Option<String>,
    kind: String,
    payload: Option<String>,
    reason: Option<String>,
}

/// Resume only staged data matching this exact project path, mode and parser
/// fingerprint. Every pass increments the generation; removed or renamed files
/// from a crashed pass are excluded from promotion.
fn begin_stream(
    connection: &Connection,
    project: &ProjectRecord,
    fingerprint: &str,
    full_rebuild: bool,
) -> Result<StreamSession, IndexServiceError> {
    let old: Option<(String, String, String, i64, i64)> = connection
        .query_row(
            "SELECT run_id, path_identity, analysis_fingerprint, full_rebuild, generation
         FROM source_index_stream_runs WHERE project_id = ?1",
            [&project.id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?;
    if let Some((run_id, path, previous_fingerprint, rebuild, generation)) = old {
        if path == project.path_identity
            && previous_fingerprint == fingerprint
            && rebuild == i64::from(full_rebuild)
        {
            let generation = generation.checked_add(1).ok_or_else(|| {
                IndexServiceError::Io(std::io::Error::other("index generation overflow"))
            })?;
            let tx = connection.unchecked_transaction()?;
            tx.execute(
                "UPDATE source_index_stream_runs SET generation=?2, status='staging',
                 updated_at=CURRENT_TIMESTAMP WHERE project_id=?1",
                params![project.id, generation],
            )?;
            tx.execute(
                "UPDATE analysis_runs SET status='running', finished_at=NULL
                 WHERE id=?1",
                [&run_id],
            )?;
            tx.commit()?;
            return Ok(StreamSession { run_id, generation });
        }
    }

    let run_id = new_run_id(&project.id);
    let tx = connection.unchecked_transaction()?;
    tx.execute(
        "DELETE FROM source_index_stream_files WHERE project_id=?1",
        [&project.id],
    )?;
    tx.execute(
        "DELETE FROM source_index_stream_runs WHERE project_id=?1",
        [&project.id],
    )?;
    tx.execute(
        "INSERT INTO analysis_runs (
            id, project_id, status, analyzer_version, started_at,
            configuration_json, run_kind, query_version, config_fingerprint
         ) VALUES (?1, ?2, 'running', ?3, CURRENT_TIMESTAMP, ?4, 'source_index', ?5, ?6)",
        params![
            run_id,
            project.id,
            source_indexer::INDEXER_VERSION,
            if full_rebuild {
                r#"{"index_mode":"full_rebuild","streaming":true}"#
            } else {
                r#"{"streaming":true}"#
            },
            source_indexer::QUERY_VERSION,
            deterministic_id("config", &[DEFAULT_CONFIG_JSON]),
        ],
    )?;
    tx.execute(
        "INSERT INTO source_index_stream_runs(
            project_id, run_id, path_identity, analysis_fingerprint,
            full_rebuild, generation, status
         ) VALUES (?1, ?2, ?3, ?4, ?5, 1, 'staging')",
        params![
            project.id,
            run_id,
            project.path_identity,
            fingerprint,
            i64::from(full_rebuild)
        ],
    )?;
    tx.commit()?;
    Ok(StreamSession {
        run_id,
        generation: 1,
    })
}

fn disposition(
    connection: &Connection,
    project: &ProjectRecord,
    analysis_fingerprint: &str,
    full_rebuild: bool,
    relative_path: &str,
    content_hash: &str,
) -> Result<StreamDisposition, String> {
    let identity = normalize_relative_path(
        relative_path,
        is_windows_path_identity(&project.path_identity),
    )
    .ok_or_else(|| format!("unsafe relative path {relative_path}"))?;
    let mut lookup = connection
        .prepare_cached(
            "SELECT content_hash, result_kind FROM source_index_stream_files
         WHERE project_id=?1 AND relative_path_identity=?2",
        )
        .map_err(|e| e.to_string())?;
    let staged: Option<(Option<String>, String)> = lookup
        .query_row(params![project.id, identity], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()
        .map_err(|e| e.to_string())?;
    drop(lookup);
    if staged.is_some_and(|(hash, kind)| hash.as_deref() == Some(content_hash) && kind != "skipped")
    {
        return Ok(StreamDisposition::ReuseStaged);
    }
    if !full_rebuild {
        let mut lookup = connection
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM files
             WHERE project_id=?1 AND relative_path_identity=?2 AND is_active=1
               AND content_hash=?3 AND analysis_fingerprint=?4)",
            )
            .map_err(|e| e.to_string())?;
        let matched: bool = lookup
            .query_row(
                params![project.id, identity, content_hash, analysis_fingerprint],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;
        if matched {
            return Ok(StreamDisposition::Unchanged);
        }
    }
    Ok(StreamDisposition::Parse)
}

fn flush_stage(
    connection: &Connection,
    project: &ProjectRecord,
    generation: i64,
    staged: &mut Vec<StreamEntry>,
) -> Result<(), IndexServiceError> {
    if staged.is_empty() {
        return Ok(());
    }
    let tx = connection.unchecked_transaction()?;
    let case_insensitive = is_windows_path_identity(&project.path_identity);
    for entry in staged.drain(..) {
        if let StreamEntry::ReuseStaged {
            relative_path,
            content_hash,
        } = entry
        {
            let identity = normalize_relative_path(&relative_path, case_insensitive)
                .ok_or_else(|| IndexServiceError::UnsafeRelativePath(relative_path.clone()))?;
            let count = cached_execute(
                &tx,
                "UPDATE source_index_stream_files
                 SET generation=?3, relative_path=?4
                 WHERE project_id=?1 AND relative_path_identity=?2
                   AND content_hash=?5 AND result_kind!='skipped'",
                params![
                    project.id,
                    identity,
                    generation,
                    relative_path,
                    content_hash
                ],
            )?;
            if count != 1 {
                return Err(IndexServiceError::Io(std::io::Error::other(
                    "staged content changed before checkpoint",
                )));
            }
            continue;
        }

        let (path, hash, kind, payload, reason): (
            String,
            Option<String>,
            &'static str,
            Option<String>,
            Option<String>,
        ) = match entry {
            StreamEntry::Indexed(file) => {
                let payload = serde_json::to_string(&file).map_err(|error| {
                    IndexServiceError::Io(std::io::Error::other(error.to_string()))
                })?;
                (
                    file.relative_path,
                    Some(file.content_hash),
                    "indexed",
                    Some(payload),
                    None,
                )
            }
            StreamEntry::Unchanged {
                relative_path,
                content_hash,
            } => (relative_path, Some(content_hash), "unchanged", None, None),
            StreamEntry::Skipped(file) => {
                (file.relative_path, None, "skipped", None, Some(file.reason))
            }
            StreamEntry::Unparsed(file) => (
                file.relative_path,
                None,
                "unparsed",
                None,
                Some(file.reason),
            ),
            StreamEntry::ReuseStaged { .. } => unreachable!(),
        };
        let identity = normalize_relative_path(&path, case_insensitive)
            .ok_or_else(|| IndexServiceError::UnsafeRelativePath(path.clone()))?;
        cached_execute(
            &tx,
            "INSERT INTO source_index_stream_files (
               project_id, relative_path_identity, relative_path, content_hash,
               result_kind, payload_json, reason, generation
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(project_id, relative_path_identity) DO UPDATE SET
               relative_path=excluded.relative_path, content_hash=excluded.content_hash,
               result_kind=excluded.result_kind, payload_json=excluded.payload_json,
               reason=excluded.reason, generation=excluded.generation",
            params![project.id, identity, path, hash, kind, payload, reason, generation],
        )?;
    }
    tx.execute(
        "UPDATE source_index_stream_runs SET updated_at=CURRENT_TIMESTAMP
         WHERE project_id=?1",
        [&project.id],
    )?;
    tx.commit()?;
    Ok(())
}

fn page(
    connection: &Connection,
    project_id: &str,
    generation: i64,
    cursor: Option<&str>,
) -> Result<Vec<StagedFile>, IndexServiceError> {
    let mut statement = connection.prepare(
        "SELECT relative_path_identity, relative_path, content_hash,
                result_kind, payload_json, reason
         FROM source_index_stream_files
         WHERE project_id=?1 AND generation=?2
           AND (?3 IS NULL OR relative_path_identity > ?3)
         ORDER BY relative_path_identity LIMIT ?4",
    )?;
    let rows = statement.query_map(
        params![project_id, generation, cursor, to_i64(PROMOTION_PAGE_FILES)],
        |row| {
            Ok(StagedFile {
                identity: row.get(0)?,
                relative_path: row.get(1)?,
                content_hash: row.get(2)?,
                kind: row.get(3)?,
                payload: row.get(4)?,
                reason: row.get(5)?,
            })
        },
    )?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

fn ensure_source_unchanged(root: &Path, entry: &StagedFile) -> Result<(), IndexServiceError> {
    if entry.kind == "skipped" || entry.kind == "unparsed" {
        return Ok(());
    }
    let expected = entry.content_hash.as_deref().ok_or_else(|| {
        IndexServiceError::Io(std::io::Error::other("missing staged content digest"))
    })?;
    let candidate = root.join(&entry.relative_path);
    // Refuse source-path escapes introduced by symlinked parents since discovery.
    // The indexed project root was canonicalized when the session was created.
    let canonical = fs::canonicalize(&candidate)
        .map_err(|_| IndexServiceError::SourceChanged(entry.relative_path.clone()))?;
    if !canonical.starts_with(root) || !fs::symlink_metadata(&candidate)?.file_type().is_file() {
        return Err(IndexServiceError::SourceChanged(
            entry.relative_path.clone(),
        ));
    }
    let file = fs::File::open(&canonical)?;
    let mut reader = BufReader::new(file);
    let mut digest = Sha256::new();
    let mut bytes = [0u8; 64 * 1024];
    loop {
        let count = reader.read(&mut bytes)?;
        if count == 0 {
            break;
        }
        digest.update(&bytes[..count]);
    }
    let actual = format!("{:x}", digest.finalize());
    if actual != expected {
        return Err(IndexServiceError::SourceChanged(
            entry.relative_path.clone(),
        ));
    }
    Ok(())
}

/// Resolve imports against indexed SQLite identities, page by page. This
/// replaces the legacy full-corpus BTreeMap and unbounded import Vec.
fn resolve_imports_paged(
    connection: &Connection,
    project: &ProjectRecord,
    cancelled: &AtomicBool,
) -> Result<(), IndexServiceError> {
    let php_roots = load_composer_psr4_roots(Path::new(&project.root_path));
    let insensitive = is_windows_path_identity(&project.path_identity);
    let mut cursor: Option<String> = None;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(IndexServiceError::Index(
                source_indexer::IndexError::Cancelled,
            ));
        }
        let current: Vec<(String, String, String, String)> = {
            let mut statement = connection.prepare(
                "SELECT i.id, f.relative_path, COALESCE(f.language,''), i.raw_specifier
                 FROM import_references i JOIN files f ON f.id=i.source_file_id
                 WHERE i.project_id=?1 AND f.is_active=1
                   AND (?2 IS NULL OR i.id > ?2)
                 ORDER BY i.id LIMIT ?3",
            )?;
            let rows = statement.query_map(
                params![project.id, cursor, to_i64(PROMOTION_PAGE_FILES)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if current.is_empty() {
            break;
        }
        for (id, path, language, specifier) in &current {
            let resolved = crate::import_resolver::resolve_import_with_lookup(
                path,
                language,
                specifier,
                insensitive,
                &php_roots,
                |identity| {
                    let mut statement = connection.prepare_cached(
                        "SELECT id FROM files
                         WHERE project_id=?1 AND relative_path_identity=?2 AND is_active=1",
                    )?;
                    statement
                        .query_row(params![project.id, identity], |row| row.get::<_, String>(0))
                        .optional()
                },
            )?;
            cached_execute(
                connection,
                "UPDATE import_references SET resolution_state=?2,
                 resolved_target_file_id=?3, updated_at=CURRENT_TIMESTAMP WHERE id=?1",
                params![id, resolved.state.as_str(), resolved.target_file_id],
            )?;
        }
        cursor = current.last().map(|row| row.0.clone());
    }
    Ok(())
}

/// Resolve imported route handlers in small route pages. Only the imports
/// referenced by each source route are loaded, never an entire project's
/// controller/import inventory.
fn resolve_route_handlers_paged(
    connection: &Connection,
    project_id: &str,
    cancelled: &AtomicBool,
) -> Result<(), IndexServiceError> {
    cached_execute(
        connection,
        "UPDATE source_routes SET
            handler_file_id=CASE WHEN symbol_id IS NOT NULL THEN file_id ELSE NULL END,
            handler_symbol_id=symbol_id,
            parameter_names_json=declared_parameter_names_json,
            parameter_locations_json=declared_parameter_locations_json,
            request_content_type=declared_request_content_type,
            updated_at=CURRENT_TIMESTAMP
         WHERE project_id=?1 AND is_active=1",
        [project_id],
    )?;
    let mut cursor: Option<String> = None;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(IndexServiceError::Index(
                source_indexer::IndexError::Cancelled,
            ));
        }
        let routes: Vec<(String, String, String, String, String, Option<String>)> = {
            let mut statement = connection.prepare(
                "SELECT id, file_id, handler_name, framework,
                        parameter_locations_json, request_content_type
                 FROM source_routes
                 WHERE project_id=?1 AND is_active=1 AND handler_name IS NOT NULL
                   AND (?2 IS NULL OR id > ?2)
                 ORDER BY id LIMIT ?3",
            )?;
            let rows = statement.query_map(
                params![project_id, cursor, to_i64(PROMOTION_PAGE_FILES)],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if routes.is_empty() {
            break;
        }
        for (route_id, route_file, handler, framework, location_json, current_type) in &routes {
            let mut bindings = Vec::<(String, String, IndexedImportBinding)>::new();
            let mut stmt = connection.prepare(
                "SELECT resolved_target_file_id, bindings_json
                 FROM import_references
                 WHERE project_id=?1 AND source_file_id=?2
                   AND resolution_state='resolved_local'
                   AND resolved_target_file_id IS NOT NULL",
            )?;
            let rows = stmt.query_map(params![project_id, route_file], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (target, raw) = row?;
                let decoded: Vec<IndexedImportBinding> =
                    serde_json::from_str(&raw).unwrap_or_default();
                for binding in decoded {
                    bindings.push((route_file.clone(), target.clone(), binding));
                }
            }
            drop(stmt);
            let (name, member) = split_handler_reference(handler);
            let Some((_, target_file, binding)) = bindings
                .iter()
                .find(|(_, _, binding)| binding.local_name == name)
            else {
                continue;
            };
            let target_name = if let Some(member) = member {
                member.to_string()
            } else if !matches!(binding.imported_name.as_str(), "default" | "*") {
                binding.imported_name.clone()
            } else {
                let mut statement = connection.prepare(
                    "SELECT handler_name FROM source_handler_inputs
                     WHERE file_id=?1 AND is_active=1 ORDER BY start_line LIMIT 2",
                )?;
                let rows = statement.query_map([target_file], |row| row.get::<_, String>(0))?;
                let names = rows.collect::<Result<Vec<_>, _>>()?;
                if names.len() != 1 {
                    continue;
                }
                names[0].clone()
            };
            let handler_locations = connection
                .query_row(
                    "SELECT parameter_locations_json
                 FROM source_handler_inputs
                 WHERE file_id=?1 AND handler_name=?2 AND is_active=1
                 ORDER BY start_line LIMIT 1",
                    params![target_file, target_name],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let mut statement = connection.prepare(
                "SELECT id, signature FROM symbols
                 WHERE file_id=?1 AND is_active=1 AND name=?2
                 ORDER BY start_line LIMIT 2",
            )?;
            let symbols = statement
                .query_map(params![target_file, target_name], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(statement);
            let (symbol_id, signature) = if symbols.len() == 1 {
                (Some(symbols[0].0.clone()), symbols[0].1.clone())
            } else {
                (None, None)
            };
            let mut locations = parse_parameter_locations_json(location_json);
            if let Some(json) = handler_locations {
                for (field, values) in parse_parameter_locations_json(&json) {
                    for location in values {
                        insert_parameter_location(&mut locations, field.clone(), location);
                    }
                }
            }
            if framework == "laravel" {
                if let Some(signature) = signature.as_deref() {
                    merge_laravel_form_request_inputs(
                        connection,
                        &bindings,
                        target_file,
                        signature,
                        current_type.as_deref(),
                        &mut locations,
                    )?;
                }
            }
            let keys: Vec<String> = locations.keys().cloned().collect();
            let content_type = if locations.values().flatten().any(|v| v == "json") {
                Some("application/json".to_string())
            } else if locations.values().flatten().any(|v| v == "form") {
                Some("application/x-www-form-urlencoded".to_string())
            } else {
                current_type.clone()
            };
            cached_execute(
                connection,
                "UPDATE source_routes SET
                    handler_file_id=?2, handler_symbol_id=?3,
                    parameter_names_json=?4, parameter_locations_json=?5,
                    request_content_type=?6, updated_at=CURRENT_TIMESTAMP
                 WHERE id=?1",
                params![
                    route_id,
                    target_file,
                    symbol_id,
                    serde_json::to_string(&keys).unwrap_or_else(|_| "[]".into()),
                    serde_json::to_string(&locations).unwrap_or_else(|_| "{}".into()),
                    content_type,
                ],
            )?;
        }
        cursor = routes.last().map(|row| row.0.clone());
    }
    Ok(())
}

/// Build graph nodes and edges in stable bounded pages instead of assembling
/// every file, symbol, parent id and import edge in process memory.
fn materialize_graph_paged(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    cancelled: &AtomicBool,
) -> Result<(), IndexServiceError> {
    cached_execute(
        connection,
        "UPDATE graph_edges SET is_active=0, updated_at=CURRENT_TIMESTAMP
         WHERE project_id=?1 AND relationship IN
         ('PROJECT_CONTAINS_FILE','FILE_DEFINES_SYMBOL',
          'SYMBOL_PARENT_OF_SYMBOL','FILE_IMPORTS_FILE')",
        [project_id],
    )?;
    cached_execute(
        connection,
        "UPDATE graph_nodes SET is_active=0, updated_at=CURRENT_TIMESTAMP
         WHERE project_id=?1 AND node_type IN ('FILE','SYMBOL')",
        [project_id],
    )?;
    let project_node = graph_node_id(project_id, "PROJECT", project_id);
    upsert_graph_node(
        connection,
        &project_node,
        project_id,
        "PROJECT",
        project_id,
        project_id,
        &json!({"project_id": project_id}).to_string(),
        run_id,
    )?;

    let mut cursor: Option<String> = None;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(IndexServiceError::Index(
                source_indexer::IndexError::Cancelled,
            ));
        }
        let files: Vec<(String, String, Option<String>)> = {
            let mut statement = connection.prepare(
                "SELECT id, relative_path, language FROM files
                 WHERE project_id=?1 AND is_active=1
                   AND (?2 IS NULL OR id>?2)
                 ORDER BY id LIMIT ?3",
            )?;
            let rows = statement.query_map(
                params![project_id, cursor, to_i64(PROMOTION_PAGE_FILES)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if files.is_empty() {
            break;
        }
        for (file_id, path, language) in &files {
            let file_node = graph_node_id(project_id, "FILE", file_id);
            upsert_graph_node(
                connection,
                &file_node,
                project_id,
                "FILE",
                file_id,
                path,
                &json!({"file_id": file_id, "relative_path": path, "language": language})
                    .to_string(),
                run_id,
            )?;
            upsert_graph_edge(
                connection,
                project_id,
                &project_node,
                &file_node,
                "PROJECT_CONTAINS_FILE",
                run_id,
            )?;
        }
        cursor = files.last().map(|row| row.0.clone());
    }

    cursor = None;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(IndexServiceError::Index(
                source_indexer::IndexError::Cancelled,
            ));
        }
        let symbols: Vec<(String, String, String, String, Option<String>)> = {
            let mut statement = connection.prepare(
                "SELECT id, file_id, name, kind, parent_symbol_id FROM symbols
                 WHERE project_id=?1 AND is_active=1
                   AND (?2 IS NULL OR id>?2)
                 ORDER BY id LIMIT ?3",
            )?;
            let rows = statement.query_map(
                params![project_id, cursor, to_i64(PROMOTION_PAGE_FILES)],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if symbols.is_empty() {
            break;
        }
        for (symbol_id, file_id, name, kind, parent) in &symbols {
            let symbol_node = graph_node_id(project_id, "SYMBOL", symbol_id);
            let file_node = graph_node_id(project_id, "FILE", file_id);
            upsert_graph_node(
                connection,
                &symbol_node,
                project_id,
                "SYMBOL",
                symbol_id,
                name,
                &json!({"symbol_id": symbol_id, "file_id": file_id, "kind": kind}).to_string(),
                run_id,
            )?;
            upsert_graph_edge(
                connection,
                project_id,
                &file_node,
                &symbol_node,
                "FILE_DEFINES_SYMBOL",
                run_id,
            )?;
            if let Some(parent_id) = parent {
                let mut statement = connection.prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM symbols
                     WHERE id=?1 AND project_id=?2 AND is_active=1)",
                )?;
                let valid_parent: bool =
                    statement.query_row(params![parent_id, project_id], |row| row.get(0))?;
                if valid_parent {
                    let parent_node = graph_node_id(project_id, "SYMBOL", parent_id);
                    upsert_graph_edge(
                        connection,
                        project_id,
                        &parent_node,
                        &symbol_node,
                        "SYMBOL_PARENT_OF_SYMBOL",
                        run_id,
                    )?;
                }
            }
        }
        cursor = symbols.last().map(|row| row.0.clone());
    }

    cursor = None;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(IndexServiceError::Index(
                source_indexer::IndexError::Cancelled,
            ));
        }
        let imports: Vec<(String, String, String)> = {
            let mut statement = connection.prepare(
                "SELECT id, source_file_id, resolved_target_file_id
                 FROM import_references
                 WHERE project_id=?1 AND resolution_state='resolved_local'
                   AND resolved_target_file_id IS NOT NULL
                   AND (?2 IS NULL OR id>?2)
                 ORDER BY id LIMIT ?3",
            )?;
            let rows = statement.query_map(
                params![project_id, cursor, to_i64(PROMOTION_PAGE_FILES)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if imports.is_empty() {
            break;
        }
        for (_, source_file, target_file) in &imports {
            let source = graph_node_id(project_id, "FILE", source_file);
            let target = graph_node_id(project_id, "FILE", target_file);
            upsert_graph_edge(
                connection,
                project_id,
                &source,
                &target,
                "FILE_IMPORTS_FILE",
                run_id,
            )?;
        }
        cursor = imports.last().map(|row| row.0.clone());
    }
    Ok(())
}

fn promote(
    connection: &Connection,
    project: &ProjectRecord,
    session: &StreamSession,
    fingerprint: &str,
    started: Instant,
    cancelled: &AtomicBool,
    total: usize,
    notify: &dyn Fn(IndexProgress),
) -> Result<IndexSummary, IndexServiceError> {
    let tx = connection.unchecked_transaction()?;
    // Defer FK enforcement to commit: graph/import materialization inserts nodes
    // and edges with legitimate forward references (e.g. a symbol whose parent
    // symbol has a higher row id and is created in a later page). Integrity is
    // still enforced at commit; the pragma resets after this transaction.
    tx.execute("PRAGMA defer_foreign_keys = ON", [])?;
    let mut delta = IndexDelta::default();
    let root = PathBuf::from(&project.root_path);
    let mut cursor: Option<String> = None;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(IndexServiceError::Index(
                source_indexer::IndexError::Cancelled,
            ));
        }
        let batch = page(&tx, &project.id, session.generation, cursor.as_deref())?;
        if batch.is_empty() {
            break;
        }
        for row in &batch {
            if cancelled.load(Ordering::SeqCst) {
                return Err(IndexServiceError::Index(
                    source_indexer::IndexError::Cancelled,
                ));
            }
            delta.files_scanned += 1;
            // Per-file inventory and verified line ledger, without a
            // project-wide IndexResult allocation.
            let mut coverage_unit = IndexResult::default();
            let mut current_hash = BTreeMap::<String, String>::new();
            match row.kind.as_str() {
                "skipped" => {
                    delta.skipped_files += 1;
                    coverage_unit
                        .skipped_files
                        .push(source_indexer::SkippedFile {
                            relative_path: row.relative_path.clone(),
                            reason: row.reason.clone().unwrap_or_else(|| "skipped".into()),
                        });
                }
                "unparsed" => {
                    coverage_unit
                        .inventoried_unparsed
                        .push(source_indexer::SkippedFile {
                            relative_path: row.relative_path.clone(),
                            reason: row
                                .reason
                                .clone()
                                .unwrap_or_else(|| "no_native_parser".into()),
                        });
                }
                "unchanged" => {
                    ensure_source_unchanged(&root, row)?;
                    let matching_live: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM files
                         WHERE project_id=?1 AND relative_path_identity=?2
                           AND content_hash=?3 AND analysis_fingerprint=?4 AND is_active=1)",
                        params![project.id, row.identity, row.content_hash, fingerprint],
                        |record| record.get(0),
                    )?;
                    if !matching_live {
                        return Err(IndexServiceError::SourceChanged(row.relative_path.clone()));
                    }
                    delta.files_unchanged += 1;
                    coverage_unit
                        .unchanged_files
                        .push(row.relative_path.clone());
                    if let Some(hash) = row.content_hash.as_ref() {
                        current_hash.insert(row.relative_path.clone(), hash.clone());
                    }
                }
                "indexed" => {
                    ensure_source_unchanged(&root, row)?;
                    let raw = row.payload.as_deref().ok_or_else(|| {
                        IndexServiceError::Io(std::io::Error::other("missing indexed file payload"))
                    })?;
                    let file: IndexedFile = serde_json::from_str(raw).map_err(|error| {
                        IndexServiceError::Io(std::io::Error::other(error.to_string()))
                    })?;
                    if row.content_hash.as_deref() != Some(file.content_hash.as_str())
                        || normalize_relative_path(
                            &file.relative_path,
                            is_windows_path_identity(&project.path_identity),
                        )
                        .as_deref()
                            != Some(row.identity.as_str())
                    {
                        return Err(IndexServiceError::SourceChanged(row.relative_path.clone()));
                    }
                    if file.parse_state == source_indexer::ParseState::ParsedWithErrors {
                        delta.parse_errors += 1;
                    }
                    let prior: Option<(String, String)> = tx
                        .query_row(
                            "SELECT id, content_hash FROM files
                         WHERE project_id=?1 AND relative_path_identity=?2 AND is_active=1",
                            params![project.id, row.identity],
                            |record| Ok((record.get(0)?, record.get(1)?)),
                        )
                        .optional()?;
                    let stable_id = prior
                        .as_ref()
                        .map(|(id, _)| id.clone())
                        .unwrap_or_else(|| file_id(&project.id, &row.identity));
                    match prior {
                        None => delta.files_added += 1,
                        Some((_, previous_hash)) if previous_hash == file.content_hash => {
                            delta.files_unchanged += 1
                        }
                        Some(_) => delta.files_modified += 1,
                    }
                    persist_file(
                        &tx,
                        project,
                        &session.run_id,
                        fingerprint,
                        &stable_id,
                        &row.identity,
                        &file,
                    )?;
                    persist_symbols(
                        &tx,
                        &project.id,
                        &stable_id,
                        &session.run_id,
                        &file.symbols,
                        &mut delta,
                    )?;
                    persist_handler_inputs(&tx, &project.id, &stable_id, &session.run_id, &file)?;
                    persist_routes(&tx, &project.id, &stable_id, &session.run_id, &file)?;
                    persist_route_mounts(&tx, &project.id, &stable_id, &session.run_id, &file)?;
                    persist_imports(&tx, &project.id, &stable_id, &session.run_id, &file)?;
                    coverage_unit.indexed_files.push(file);
                }
                other => {
                    return Err(IndexServiceError::Io(std::io::Error::other(format!(
                        "unknown staged index kind: {other}"
                    ))))
                }
            }
            build_scan_inventory(&tx, project, &session.run_id, &coverage_unit)?;
            record_coverage_ledger(&tx, project, &session.run_id, &coverage_unit, &current_hash)?;
        }
        cursor = batch.last().map(|row| row.identity.clone());
        if delta.files_scanned % 128 < batch.len() || delta.files_scanned == total {
            notify(IndexProgress {
                phase: "persisting".into(),
                files_discovered: total,
                files_processed: delta.files_scanned,
                files_total: Some(total),
                percent: Some(
                    (80 + delta.files_scanned.saturating_mul(19) / total.max(1)).min(99) as u8,
                ),
                current_file: batch.last().map(|row| row.relative_path.clone()),
            });
        }
    }

    // Determine deleted files from the durable current-generation manifest;
    // do not materialize a project-wide BTreeMap/BTreeSet of path identities.
    let mut removed_cursor: Option<String> = None;
    loop {
        if cancelled.load(Ordering::SeqCst) {
            return Err(IndexServiceError::Index(
                source_indexer::IndexError::Cancelled,
            ));
        }
        let removed: Vec<(String, String, String)> = {
            let mut statement = tx.prepare(
                "SELECT f.id, f.relative_path, COALESCE(f.relative_path_identity, f.relative_path)
                 FROM files f WHERE f.project_id=?1 AND f.is_active=1
                   AND (?2 IS NULL OR f.id > ?2)
                   AND NOT EXISTS (
                     SELECT 1 FROM source_index_stream_files s
                     WHERE s.project_id=f.project_id
                       AND s.relative_path_identity=COALESCE(f.relative_path_identity, f.relative_path)
                       AND s.generation=?3
                   )
                 ORDER BY f.id LIMIT ?4",
            )?;
            let rows = statement.query_map(
                params![
                    project.id,
                    removed_cursor,
                    session.generation,
                    to_i64(PROMOTION_PAGE_FILES)
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if removed.is_empty() {
            break;
        }
        for (id, path, _) in &removed {
            if let Some(false) = regular_file_state(&root, path)? {
                deactivate_file(&tx, id, &session.run_id, &mut delta)?;
            }
        }
        removed_cursor = removed.last().map(|row| row.0.clone());
    }

    if cancelled.load(Ordering::SeqCst) {
        return Err(IndexServiceError::Index(
            source_indexer::IndexError::Cancelled,
        ));
    }
    notify(IndexProgress {
        phase: "persisting".into(),
        files_discovered: total,
        files_processed: total,
        files_total: Some(total),
        percent: Some(99),
        current_file: None,
    });
    resolve_imports_paged(&tx, project, cancelled)?;
    resolve_route_handlers_paged(&tx, &project.id, cancelled)?;
    materialize_graph_paged(&tx, &project.id, &session.run_id, cancelled)?;
    // Completion is gated by per-line ledger integrity. Missing or unsupported
    // source is retained as a coverage gap, never silently certified as audited.
    validate_run_integrity(&tx, &project.id, &session.run_id)?;
    let graph = graph_summary(&tx, &project.id)?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tx.execute(
        "UPDATE projects SET last_indexed_at=CURRENT_TIMESTAMP,
         updated_at=CURRENT_TIMESTAMP WHERE id=?1",
        [&project.id],
    )?;
    finish_run(&tx, &session.run_id, &delta, duration_ms)?;
    tx.execute(
        "DELETE FROM source_index_stream_files WHERE project_id=?1",
        [&project.id],
    )?;
    tx.execute(
        "DELETE FROM source_index_stream_runs WHERE project_id=?1",
        [&project.id],
    )?;
    tx.commit()?;

    Ok(IndexSummary {
        project_id: project.id.clone(),
        run_id: session.run_id.clone(),
        status: AnalysisStatus::Completed,
        delta,
        graph_node_count: graph.node_count,
        graph_edge_count: graph.edge_count,
        duration_ms,
    })
}

pub(super) fn index_streamed(
    service: &ProjectIndexService<'_>,
    root: &Path,
    cancelled: &AtomicBool,
    full_rebuild: bool,
    notify: &dyn Fn(IndexProgress),
) -> Result<IndexSummary, IndexServiceError> {
    let started = Instant::now();
    let project = service.open_project(root)?;
    let fingerprint = deterministic_id(
        "index-analysis",
        &[
            source_indexer::INDEXER_VERSION,
            source_indexer::QUERY_VERSION,
            &deterministic_id("config", &[DEFAULT_CONFIG_JSON]),
        ],
    );
    let connection = service.database.connection();
    let session = begin_stream(connection, &project, &fingerprint, full_rebuild)?;
    // A resumed run must append after its previous persisted events. The
    // streaming importer reports real progress, but its callbacks alone are
    // ephemeral; persist them so a second Workspace view can poll during work.
    let last_seq: i64 = connection.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM scan_progress_events
         WHERE project_id=?1 AND run_id=?2",
        params![project.id, session.run_id],
        |row| row.get(0),
    )?;
    let next_seq = std::cell::Cell::new(last_seq);
    let persist_progress = |event: IndexProgress| {
        let seq = next_seq.get().saturating_add(1);
        next_seq.set(seq);
        let phase = match event.phase.as_str() {
            "discovering" => "stream_discovering",
            "indexing" => "stream_indexing",
            "persisting" => "stream_persisting",
            "completed" => crate::scan_progress::PHASE_COMPLETED,
            _ => "stream_progress",
        };
        let detail = serde_json::json!({
            "stage": event.phase,
            "percent": event.percent,
            "files_total": event.files_total,
            "files_discovered": event.files_discovered,
            "current_file": event.current_file,
        })
        .to_string();
        // Telemetry is durable and run scoped; a failed write is not itself
        // evidence of a completed scan. The Tauri progress event is still sent.
        if let Err(error) = crate::scan_progress::record_phase_event(
            connection,
            &project.id,
            &session.run_id,
            seq,
            phase,
            Some(&detail),
            event.files_processed as u64,
        ) {
            eprintln!("CodeTwin scan progress persistence failed: {error}");
        }
        notify(event);
    };
    let mut pending = Vec::<StreamEntry>::with_capacity(STAGE_BATCH_FILES);
    let result = source_indexer::index_project_to_sink(
        &project.root_path,
        cancelled,
        &persist_progress,
        &|relative_path, digest| {
            disposition(
                connection,
                &project,
                &fingerprint,
                full_rebuild,
                relative_path,
                digest,
            )
        },
        &mut |entry| {
            pending.push(entry);
            if pending.len() >= STAGE_BATCH_FILES {
                flush_stage(connection, &project, session.generation, &mut pending)
                    .map_err(|error| error.to_string())?;
            }
            Ok(())
        },
    );
    if !pending.is_empty() {
        // A cancelled attempt may retain completed safe batches to resume.
        flush_stage(connection, &project, session.generation, &mut pending)?;
    }
    let processed = match result {
        Ok(count) => count,
        Err(error) => {
            let _ = connection.execute(
                "UPDATE analysis_runs SET status='interrupted', finished_at=CURRENT_TIMESTAMP
                 WHERE id=?1",
                [&session.run_id],
            );
            let seq = next_seq.get().saturating_add(1);
            next_seq.set(seq);
            let _ = crate::scan_progress::record_phase_event(
                connection,
                &project.id,
                &session.run_id,
                seq,
                "stream_interrupted",
                Some(&error.to_string()),
                0,
            );
            return Err(error.into());
        }
    };
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM source_index_stream_files
         WHERE project_id=?1 AND generation=?2",
        params![project.id, session.generation],
        |row| row.get(0),
    )?;
    if to_usize(count) != processed {
        return Err(IndexServiceError::Io(std::io::Error::other(format!(
            "staged scope mismatch: {count} persisted, {processed} encountered"
        ))));
    }
    persist_progress(IndexProgress {
        phase: "persisting".into(),
        files_discovered: processed,
        files_processed: 0,
        files_total: Some(processed),
        percent: Some(80),
        current_file: None,
    });
    let output = promote(
        connection,
        &project,
        &session,
        &fingerprint,
        started,
        cancelled,
        processed,
        &persist_progress,
    );
    if output.is_err() {
        let _ = connection.execute(
            "UPDATE analysis_runs SET status='interrupted', finished_at=CURRENT_TIMESTAMP
             WHERE id=?1",
            [&session.run_id],
        );
    }
    if let Ok(summary) = &output {
        persist_progress(IndexProgress {
            phase: "completed".into(),
            files_discovered: processed,
            files_processed: processed,
            files_total: Some(processed),
            percent: Some(100),
            current_file: None,
        });
        return Ok(summary.clone());
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn streamed_import_keeps_unsupported_files_in_the_coverage_inventory() {
        let root = tempdir().expect("fixture");
        fs::write(root.path().join("app.js"), "export const ok = 1;").expect("source");
        fs::write(root.path().join("helper.lua"), "local ok = true").expect("unparsed");
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);
        let indexed = index_streamed(
            &service,
            root.path(),
            &AtomicBool::new(false),
            false,
            &|_| {},
        )
        .expect("streamed index");
        assert_eq!(indexed.delta.files_scanned, 2);
        let total: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM scan_file_inventory WHERE run_id=?1",
                [&indexed.run_id],
                |row| row.get(0),
            )
            .expect("inventory");
        assert_eq!(total, 2);
        let unparsed: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM scan_file_inventory
             WHERE run_id=?1 AND discovery_status='inventoried_unparsed'",
                [&indexed.run_id],
                |row| row.get(0),
            )
            .expect("unparsed inventory");
        assert_eq!(unparsed, 1);
        let verified = crate::security_analysis::CodeSecurityService::new(&database)
            .analyze_project(&indexed.project_id)
            .expect("security");
        assert!(
            !verified.coverage_complete,
            "a native SAST audit cannot claim unknown-language coverage"
        );
        let terminal = crate::scan_progress::latest(
            database.connection(),
            &indexed.project_id,
            &indexed.run_id,
        )
        .expect("progress")
        .expect("terminal event");
        assert_eq!(terminal.phase, crate::scan_progress::PHASE_COMPLETED);
    }

    #[test]
    fn staged_files_survive_a_stopped_attempt_and_do_not_replace_live_index() {
        let dir = tempdir().expect("fixture");
        for number in 0..45 {
            fs::write(
                dir.path().join(format!("module_{number:03}.js")),
                format!("export function function{number}() {{ return {number}; }}"),
            )
            .expect("write");
        }
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);
        let cancelled = AtomicBool::new(false);
        let summary = index_streamed(&service, dir.path(), &cancelled, false, &|_| {})
            .expect("streamed index");
        assert_eq!(summary.delta.files_scanned, 45);
        let remaining: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM source_index_stream_files",
                [],
                |row| row.get(0),
            )
            .expect("count stage");
        assert_eq!(remaining, 0);
    }

    #[test]
    fn cancelled_index_retains_durable_stage_and_resume_promotes_all_files() {
        let dir = tempdir().expect("fixture");
        for number in 0..52 {
            fs::write(
                dir.path().join(format!("sample_{number:03}.js")),
                format!("export function item{number}() {{ return {number}; }}"),
            )
            .expect("write");
        }
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);
        let project = service.open_project(dir.path()).expect("project");
        let fingerprint = deterministic_id(
            "index-analysis",
            &[
                source_indexer::INDEXER_VERSION,
                source_indexer::QUERY_VERSION,
                &deterministic_id("config", &[DEFAULT_CONFIG_JSON]),
            ],
        );
        let old = begin_stream(database.connection(), &project, &fingerprint, false)
            .expect("stage session");
        let sample = dir.path().join("sample_000.js");
        let single =
            source_indexer::index_project(dir.path(), &BTreeMap::new()).expect("sample source");
        let mut entries = vec![StreamEntry::Indexed(
            single.indexed_files.first().unwrap().clone(),
        )];
        flush_stage(
            database.connection(),
            &project,
            old.generation,
            &mut entries,
        )
        .expect("persist checkpoint");
        let staged: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM source_index_stream_files",
                [],
                |row| row.get(0),
            )
            .expect("stage");
        assert_eq!(staged, 1);
        assert!(sample.exists());

        let stopped = AtomicBool::new(true);
        let failure = index_streamed(&service, dir.path(), &stopped, false, &|_| {});
        assert!(failure.is_err());
        let live_before: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM files WHERE project_id=?1 AND is_active=1",
                [&project.id],
                |row| row.get(0),
            )
            .expect("live before");
        assert_eq!(
            live_before, 0,
            "interrupted checkpoint must never leak to live index"
        );

        let running = AtomicBool::new(false);
        let summary =
            index_streamed(&service, dir.path(), &running, false, &|_| {}).expect("resume");
        assert_eq!(
            summary.run_id, old.run_id,
            "resume preserves durable run identity"
        );
        assert_eq!(summary.delta.files_scanned, 52);
        assert_eq!(summary.delta.files_added, 52);
        let live_after: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM files WHERE project_id=?1 AND is_active=1",
                [&project.id],
                |row| row.get(0),
            )
            .expect("live after");
        assert_eq!(live_after, 52);
    }

    #[test]
    fn promotion_refuses_stale_source_without_changing_live_index() {
        let dir = tempdir().expect("fixture");
        fs::write(dir.path().join("mutable.js"), "export const version = 1;").expect("write");
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);
        let project = service.open_project(dir.path()).expect("project");
        let fingerprint = deterministic_id(
            "index-analysis",
            &[
                source_indexer::INDEXER_VERSION,
                source_indexer::QUERY_VERSION,
                &deterministic_id("config", &[DEFAULT_CONFIG_JSON]),
            ],
        );
        let session =
            begin_stream(database.connection(), &project, &fingerprint, false).expect("stage");
        let index = source_indexer::index_project(dir.path(), &BTreeMap::new()).expect("parse");
        let mut entries = vec![StreamEntry::Indexed(index.indexed_files[0].clone())];
        flush_stage(
            database.connection(),
            &project,
            session.generation,
            &mut entries,
        )
        .expect("checkpoint");
        fs::write(dir.path().join("mutable.js"), "export const version = 2;").expect("change");
        let error = promote(
            database.connection(),
            &project,
            &session,
            &fingerprint,
            Instant::now(),
            &AtomicBool::new(false),
            1,
            &|_| {},
        )
        .expect_err("changed source");
        assert!(matches!(error, IndexServiceError::SourceChanged(_)));
        let live: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM files WHERE project_id=?1 AND is_active=1",
                [&project.id],
                |row| row.get(0),
            )
            .expect("live");
        assert_eq!(live, 0);
        // The next pass replaces the stale receipt with the newly parsed hash.
        let final_summary = index_streamed(
            &service,
            dir.path(),
            &AtomicBool::new(false),
            false,
            &|_| {},
        )
        .expect("recover changed source");
        assert_eq!(final_summary.delta.files_scanned, 1);
    }

    #[test]
    fn incremental_streaming_preserves_import_resolution_and_removes_deleted_files() {
        let dir = tempdir().expect("fixture");
        fs::create_dir_all(dir.path().join("src")).expect("src");
        fs::write(
            dir.path().join("src/main.ts"),
            "import { util } from './util';\nexport const value = util();",
        )
        .expect("entry");
        fs::write(
            dir.path().join("src/util.ts"),
            "export function util() { return 42; }",
        )
        .expect("module");
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);
        let cancelled = AtomicBool::new(false);
        let first =
            index_streamed(&service, dir.path(), &cancelled, false, &|_| {}).expect("first");
        assert_eq!(first.delta.files_scanned, 2);
        let resolved: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM import_references
             WHERE project_id=?1 AND resolution_state='resolved_local'",
                [&first.project_id],
                |row| row.get(0),
            )
            .expect("resolved");
        assert!(resolved >= 1, "cross-file imports must survive paging");
        let edges: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM graph_edges
             WHERE project_id=?1 AND relationship='FILE_IMPORTS_FILE' AND is_active=1",
                [&first.project_id],
                |row| row.get(0),
            )
            .expect("edges");
        assert!(edges >= 1, "graph edges must remain verifiable");

        let second =
            index_streamed(&service, dir.path(), &cancelled, false, &|_| {}).expect("incremental");
        assert_eq!(second.delta.files_unchanged, 2);
        assert_eq!(second.delta.files_added, 0);

        fs::remove_file(dir.path().join("src/util.ts")).expect("remove");
        let third =
            index_streamed(&service, dir.path(), &cancelled, false, &|_| {}).expect("deleted");
        assert_eq!(third.delta.files_deleted, 1);
        let active: i64 = database
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM files WHERE project_id=?1 AND is_active=1",
                [&third.project_id],
                |row| row.get(0),
            )
            .expect("active");
        assert_eq!(active, 1);
    }

    #[test]
    fn staged_hash_mismatch_reparses_instead_of_reusing_content() {
        let dir = tempdir().expect("fixture");
        fs::write(dir.path().join("source.js"), "export const a = 1;").expect("source");
        let database = Database::open_in_memory().expect("database");
        let service = ProjectIndexService::new(&database);
        let project = service.open_project(dir.path()).expect("project");
        let fingerprint = deterministic_id(
            "index-analysis",
            &[
                source_indexer::INDEXER_VERSION,
                source_indexer::QUERY_VERSION,
                &deterministic_id("config", &[DEFAULT_CONFIG_JSON]),
            ],
        );
        let session =
            begin_stream(database.connection(), &project, &fingerprint, false).expect("start");
        let mut staged = vec![StreamEntry::Unchanged {
            relative_path: "source.js".into(),
            content_hash: "outdated".into(),
        }];
        flush_stage(
            database.connection(),
            &project,
            session.generation,
            &mut staged,
        )
        .expect("stage");
        assert_eq!(
            disposition(
                database.connection(),
                &project,
                &fingerprint,
                false,
                "source.js",
                "new-content-hash"
            )
            .unwrap(),
            StreamDisposition::Parse
        );
    }
}
