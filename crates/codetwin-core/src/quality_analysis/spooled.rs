//! SQLite-spooled quality analysis for graphs exceeding the legacy in-memory
//! symbol/import limits. Only one bounded page of symbols and at most 100
//! evidence edges are loaded at a time. Cross-file SCCs are computed using
//! temp SQLite tables and an on-disk DFS stack, not a truncated adjacency map.
use super::*;
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};

const SYMBOL_PAGE: i64 = 256;

fn symbol_page(
    conn: &Connection,
    project_id: &str,
    after: &str,
) -> Result<Vec<ActiveSymbol>, QualityAnalysisError> {
    let mut stmt = conn.prepare(
        "SELECT s.id,s.file_id,s.kind,s.name,s.qualified_name,s.parent_symbol_id,
                s.start_line,s.end_line,f.relative_path
         FROM symbols s JOIN files f ON f.id=s.file_id
         WHERE s.project_id=?1 AND s.is_active=1 AND f.is_active=1 AND s.id>?2
         ORDER BY s.id LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![project_id, after, SYMBOL_PAGE], |r| {
        Ok(ActiveSymbol {
            id: r.get(0)?,
            file_id: r.get(1)?,
            kind: r.get(2)?,
            name: r.get(3)?,
            qualified_name: r.get(4)?,
            parent_symbol_id: r.get(5)?,
            start_line: to_usize(r.get(6)?),
            end_line: to_usize(r.get(7)?),
            relative_path: r.get(8)?,
        })
    })?;
    rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
}

/// We need only distinguish <5, 5..7 and >=8 levels for existing quality
/// rule thresholds. No project-wide parent graph is loaded into process RAM.
fn capped_decl_depth(
    conn: &Connection,
    project_id: &str,
    symbol: &ActiveSymbol,
) -> Result<usize, QualityAnalysisError> {
    let mut depth = 0usize;
    let mut parent = symbol.parent_symbol_id.clone();
    let mut seen = BTreeSet::new();
    seen.insert(symbol.id.clone());
    while let Some(id) = parent {
        if !seen.insert(id.clone()) {
            break;
        }
        let next: Option<Option<String>> = conn
            .query_row(
                "SELECT s.parent_symbol_id FROM symbols s
             JOIN files f ON f.id=s.file_id
             WHERE s.id=?1 AND s.project_id=?2 AND s.is_active=1
               AND f.is_active=1",
                params![id, project_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(next) = next else { break };
        depth += 1;
        if depth >= VERY_DEEP_DECLARATION_DEPTH {
            break;
        }
        parent = next;
    }
    Ok(depth)
}

fn deep_observation(project_id: &str, symbol: &ActiveSymbol, depth: usize) -> QualityObservation {
    let display = symbol.qualified_name.as_deref().unwrap_or(&symbol.name);
    QualityObservation {
        fingerprint:deterministic_id("quality-finding",
            &[project_id,RULE_DEEP_DECLARATION,&symbol.id]),
        rule_id:RULE_DEEP_DECLARATION,
        severity:if depth>=VERY_DEEP_DECLARATION_DEPTH {"medium"} else {"low"},
        title:format!("Deeply nested declaration: {display}"),
        description:format!(
            "The persisted declaration-parent chain has depth at least {depth}; the deterministic quality threshold is {DEEP_DECLARATION_DEPTH}."
        ),
        file_id:Some(symbol.file_id.clone()),
        symbol_id:Some(symbol.id.clone()),
        source_start_line:Some(symbol.start_line),
        source_end_line:Some(symbol.end_line),
        evidence:vec![QualityEvidence {
            key:symbol.id.clone(),evidence_type:"source".into(),
            uri:Some(symbol.relative_path.clone()),line_start:Some(symbol.start_line),
            line_end:Some(symbol.end_line),
            summary:format!("Persisted declaration nesting depth is at least {depth}."),
            metadata_json:json!({
                "rule":RULE_DEEP_DECLARATION,
                "measured_depth_lower_bound":depth,
                "threshold_depth":DEEP_DECLARATION_DEPTH,
                "parent_symbol_id":symbol.parent_symbol_id,
            }).to_string(),
        }],
    }
}

#[derive(Default)]
struct Totals {
    observations: usize,
    opened: usize,
    refreshed: usize,
    counts: RuleCounts,
}

/// Persist one complete observation and redacted/source evidence without an
/// unbounded vector of findings, preserving existing finding fingerprints.
fn persist_one(
    tx: &Connection,
    project_id: &str,
    run_id: &str,
    obs: &QualityObservation,
) -> Result<Option<bool>, QualityAnalysisError> {
    let prior: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT id,last_run_id FROM findings
         WHERE project_id=?1 AND fingerprint=?2 AND analyzer_key=?3",
            params![project_id, obs.fingerprint, ANALYZER_KEY],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    if prior
        .as_ref()
        .is_some_and(|(_, last)| last.as_deref() == Some(run_id))
    {
        return Ok(None);
    }
    let id = prior.as_ref().map(|(id, _)| id.clone()).unwrap_or_else(|| {
        deterministic_id("finding", &[project_id, ANALYZER_KEY, &obs.fingerprint])
    });
    tx.execute(
        "INSERT INTO findings(
            id,project_id,run_id,category,sub_category,severity,confidence,
            title,description,file_id,symbol_id,source_start_line,source_end_line,
            status,fingerprint,rule_version,model_version,first_seen,last_seen,
            analyzer_key,last_run_id,resolved_at
         ) VALUES (
            ?1,?2,?3,'quality',?4,?5,1.0,?6,?7,?8,?9,?10,?11,
            'open',?12,?13,NULL,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,?14,?3,NULL
         ) ON CONFLICT(project_id,fingerprint) DO UPDATE SET
            run_id=excluded.run_id,category=excluded.category,
            sub_category=excluded.sub_category,severity=excluded.severity,
            confidence=excluded.confidence,title=excluded.title,
            description=excluded.description,file_id=excluded.file_id,
            symbol_id=excluded.symbol_id,
            source_start_line=excluded.source_start_line,
            source_end_line=excluded.source_end_line,
            status='open',rule_version=excluded.rule_version,
            model_version=NULL,last_seen=CURRENT_TIMESTAMP,
            analyzer_key=excluded.analyzer_key,last_run_id=excluded.last_run_id,
            resolved_at=NULL",
        params![
            id,
            project_id,
            run_id,
            obs.rule_id,
            obs.severity,
            obs.title,
            obs.description,
            obs.file_id,
            obs.symbol_id,
            optional_i64(obs.source_start_line),
            optional_i64(obs.source_end_line),
            obs.fingerprint,
            RULE_VERSION,
            ANALYZER_KEY
        ],
    )?;
    tx.execute("DELETE FROM finding_evidence WHERE finding_id=?1", [&id])?;
    for e in &obs.evidence {
        let evid = deterministic_id("finding-evidence", &[&id, obs.rule_id, &e.key]);
        tx.execute(
            "INSERT INTO finding_evidence(
               id,finding_id,evidence_type,uri,line_start,line_end,summary,metadata_json
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                evid,
                id,
                e.evidence_type,
                e.uri,
                optional_i64(e.line_start),
                optional_i64(e.line_end),
                e.summary,
                e.metadata_json
            ],
        )?;
    }
    Ok(Some(prior.is_none()))
}

fn emit(
    tx: &Connection,
    project_id: &str,
    run_id: &str,
    obs: QualityObservation,
    totals: &mut Totals,
) -> Result<(), QualityAnalysisError> {
    if let Some(new) = persist_one(tx, project_id, run_id, &obs)? {
        totals.observations = totals.observations.saturating_add(1);
        if new {
            totals.opened = totals.opened.saturating_add(1);
        } else {
            totals.refreshed = totals.refreshed.saturating_add(1);
        }
    }
    Ok(())
}

fn scan_symbols(
    tx: &Connection,
    project_id: &str,
    run_id: &str,
    totals: &mut Totals,
) -> Result<(), QualityAnalysisError> {
    let mut cursor = String::new();
    loop {
        let page = symbol_page(tx, project_id, &cursor)?;
        if page.is_empty() {
            break;
        }
        let mut oversized = Vec::new();
        let mut counted = RuleCounts::default();
        collect_oversized_definitions(project_id, &page, &mut oversized, &mut counted);
        totals.counts.oversized_definitions += counted.oversized_definitions;
        for obs in oversized {
            emit(tx, project_id, run_id, obs, totals)?;
        }
        for symbol in &page {
            let depth = capped_decl_depth(tx, project_id, symbol)?;
            if depth >= DEEP_DECLARATION_DEPTH {
                totals.counts.deep_declarations += 1;
                emit(
                    tx,
                    project_id,
                    run_id,
                    deep_observation(project_id, symbol, depth),
                    totals,
                )?;
            }
        }
        cursor = page.last().expect("non-empty page").id.clone();
    }
    Ok(())
}

fn scan_fanout(
    tx: &Connection,
    project_id: &str,
    run_id: &str,
    totals: &mut Totals,
) -> Result<(), QualityAnalysisError> {
    let mut cursor = String::new();
    loop {
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT i.source_file_id,COUNT(DISTINCT i.resolved_target_file_id)
             FROM import_references i JOIN files f ON f.id=i.source_file_id
             JOIN files target ON target.id=i.resolved_target_file_id
             WHERE i.project_id=?1 AND i.resolution_state='resolved_local'
               AND f.is_active=1 AND target.is_active=1
               AND i.source_file_id>?2
             GROUP BY i.source_file_id ORDER BY i.source_file_id LIMIT 1",
                params![project_id, cursor],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((file_id, count)) = row else {
            break;
        };
        cursor = file_id.clone();
        if to_usize(count) < HIGH_FAN_OUT {
            continue;
        }
        // Cap evidence *per finding* but never drop a source-file or a count.
        let edges: Vec<ImportEdge> = {
            let mut stmt = tx.prepare(
                "SELECT i.id,i.source_file_id,i.resolved_target_file_id,
                    source.relative_path,target.relative_path,i.raw_specifier,
                    i.start_line,i.end_line
                 FROM import_references i
                 JOIN files source ON source.id=i.source_file_id
                 JOIN files target ON target.id=i.resolved_target_file_id
                 WHERE i.project_id=?1 AND i.source_file_id=?2
                   AND i.resolution_state='resolved_local'
                   AND source.is_active=1 AND target.is_active=1
                   AND i.id IN (
                       SELECT MIN(ii.id) FROM import_references ii
                       WHERE ii.project_id=?1 AND ii.source_file_id=?2
                         AND ii.resolution_state='resolved_local'
                       GROUP BY ii.resolved_target_file_id
                   ) ORDER BY i.id LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![project_id, file_id, MAX_CYCLE_EVIDENCE as i64],
                |r| {
                    Ok(ImportEdge {
                        id: r.get(0)?,
                        source_file_id: r.get(1)?,
                        target_file_id: r.get(2)?,
                        source_path: r.get(3)?,
                        target_path: r.get(4)?,
                        raw_specifier: r.get(5)?,
                        start_line: to_usize(r.get(6)?),
                        end_line: to_usize(r.get(7)?),
                    })
                },
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if edges.is_empty() {
            continue;
        }
        totals.counts.high_fan_out_files += 1;
        let evidence = edges
            .iter()
            .map(|e| QualityEvidence {
                key: e.id.clone(),
                evidence_type: "dependency".into(),
                uri: Some(e.source_path.clone()),
                line_start: Some(e.start_line),
                line_end: Some(e.end_line),
                summary: format!(
                    "Resolved local import {} targets {}.",
                    e.raw_specifier, e.target_path
                ),
                metadata_json: json!({
                    "rule":RULE_HIGH_FAN_OUT,
                    "import_id":e.id,"target_file_id":e.target_file_id,
                    "target_path":e.target_path,
                    "evidence_truncated":count>MAX_CYCLE_EVIDENCE as i64
                })
                .to_string(),
            })
            .collect();
        let severity = if to_usize(count) >= VERY_HIGH_FAN_OUT {
            "medium"
        } else {
            "low"
        };
        emit(tx,project_id,run_id,QualityObservation{
            fingerprint:deterministic_id("quality-finding",&[project_id,RULE_HIGH_FAN_OUT,&file_id]),
            rule_id:RULE_HIGH_FAN_OUT,severity,
            title:format!("High local dependency fan-out: {}",edges[0].source_path),
            description:format!(
                "This file has {} distinct resolved local dependency targets (threshold {}, at most {} evidence samples retained).",
                count,HIGH_FAN_OUT,MAX_CYCLE_EVIDENCE,
            ),
            file_id:Some(file_id),symbol_id:None,
            source_start_line:None,source_end_line:None,evidence,
        },totals)?;
    }
    Ok(())
}

/// Populate SQLite-backed graph edges once. No LIMIT/short-circuit is applied
/// to the whole import graph; an index supports neighbor-at-a-time traversal.
fn prepare_graph(tx: &Connection, project_id: &str) -> Result<(), QualityAnalysisError> {
    tx.execute_batch(
        "CREATE TEMP TABLE q_quality_edges(src TEXT NOT NULL,dst TEXT NOT NULL);
         CREATE INDEX q_quality_edges_src_dst ON q_quality_edges(src,dst);
         CREATE INDEX q_quality_edges_dst_src ON q_quality_edges(dst,src);
         CREATE TEMP TABLE q_quality_nodes(
            node TEXT PRIMARY KEY,seen INTEGER NOT NULL DEFAULT 0,
            finish INTEGER,component INTEGER
         );
         CREATE INDEX q_quality_nodes_seen ON q_quality_nodes(seen,node);
         CREATE INDEX q_quality_nodes_finish ON q_quality_nodes(component,finish DESC);
         CREATE INDEX q_quality_nodes_component ON q_quality_nodes(component,node);
         CREATE TEMP TABLE q_quality_stack(
            depth INTEGER PRIMARY KEY,node TEXT NOT NULL,last_neighbor TEXT
         );
         CREATE TEMP TABLE q_quality_work(node TEXT PRIMARY KEY);",
    )?;
    tx.execute(
        "INSERT INTO q_quality_edges(src,dst)
         SELECT i.source_file_id,i.resolved_target_file_id
         FROM import_references i
         JOIN files f ON f.id=i.source_file_id
         JOIN files target ON target.id=i.resolved_target_file_id
         WHERE i.project_id=?1 AND i.resolution_state='resolved_local'
           AND f.is_active=1 AND target.is_active=1",
        [project_id],
    )?;
    tx.execute_batch(
        "INSERT OR IGNORE INTO q_quality_nodes(node) SELECT src FROM q_quality_edges;
         INSERT OR IGNORE INTO q_quality_nodes(node) SELECT dst FROM q_quality_edges;",
    )?;
    Ok(())
}

/// Two-pass Kosaraju over SQLite temp stack and queue, holding no whole-graph
/// adjacency map or DFS recursion stack in Rust process memory.
fn assign_components(tx: &Connection) -> Result<i64, QualityAnalysisError> {
    let mut finish = 0i64;
    loop {
        let first: Option<String> = tx
            .query_row(
                "SELECT node FROM q_quality_nodes WHERE seen=0 ORDER BY node LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(first) = first else {
            break;
        };
        tx.execute("UPDATE q_quality_nodes SET seen=1 WHERE node=?1", [&first])?;
        tx.execute(
            "INSERT INTO q_quality_stack(depth,node) VALUES (1,?1)",
            [&first],
        )?;
        loop {
            let head: Option<(i64, String, Option<String>)> = tx
                .query_row(
                    "SELECT depth,node,last_neighbor FROM q_quality_stack
                 ORDER BY depth DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((depth, node, last_neighbor)) = head else {
                break;
            };
            let next: Option<String> = tx
                .query_row(
                    "SELECT dst FROM q_quality_edges
                 WHERE src=?1 AND (?2 IS NULL OR dst>?2)
                 ORDER BY dst LIMIT 1",
                    params![node, last_neighbor],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(dst) = next {
                tx.execute(
                    "UPDATE q_quality_stack SET last_neighbor=?2 WHERE depth=?1",
                    params![depth, dst],
                )?;
                let unseen = tx.execute(
                    "UPDATE q_quality_nodes SET seen=1 WHERE node=?1 AND seen=0",
                    [&dst],
                )?;
                if unseen == 1 {
                    tx.execute(
                        "INSERT INTO q_quality_stack(depth,node) VALUES (?1,?2)",
                        params![depth + 1, dst],
                    )?;
                }
            } else {
                finish += 1;
                tx.execute(
                    "UPDATE q_quality_nodes SET finish=?2 WHERE node=?1",
                    params![node, finish],
                )?;
                tx.execute("DELETE FROM q_quality_stack WHERE depth=?1", [depth])?;
            }
        }
    }
    let mut comp = 0i64;
    loop {
        let first: Option<String> = tx
            .query_row(
                "SELECT node FROM q_quality_nodes WHERE component IS NULL
             ORDER BY finish DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(first) = first else {
            break;
        };
        comp += 1;
        tx.execute(
            "UPDATE q_quality_nodes SET component=?2 WHERE node=?1",
            params![first, comp],
        )?;
        tx.execute("INSERT INTO q_quality_work(node) VALUES(?1)", [&first])?;
        loop {
            let next: Option<String> = tx
                .query_row(
                    "SELECT node FROM q_quality_work ORDER BY node LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(node) = next else {
                break;
            };
            tx.execute("DELETE FROM q_quality_work WHERE node=?1", [&node])?;
            tx.execute(
                "INSERT OR IGNORE INTO q_quality_work(node)
                 SELECT DISTINCT e.src FROM q_quality_edges e
                 JOIN q_quality_nodes n ON n.node=e.src
                 WHERE e.dst=?1 AND n.component IS NULL",
                [&node],
            )?;
            tx.execute(
                "UPDATE q_quality_nodes SET component=?1
                 WHERE node IN (SELECT node FROM q_quality_work)
                   AND component IS NULL",
                [comp],
            )?;
        }
    }
    Ok(comp)
}

fn emit_cycles(
    tx: &Connection,
    project_id: &str,
    run_id: &str,
    total_components: i64,
    totals: &mut Totals,
) -> Result<(), QualityAnalysisError> {
    for component in 1..=total_components {
        let size: i64 = tx.query_row(
            "SELECT COUNT(*) FROM q_quality_nodes WHERE component=?1",
            [component],
            |r| r.get(0),
        )?;
        let first: String = tx.query_row(
            "SELECT node FROM q_quality_nodes WHERE component=?1
             ORDER BY node LIMIT 1",
            [component],
            |r| r.get(0),
        )?;
        if size == 1 {
            let looped: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM q_quality_edges WHERE src=?1 AND dst=?1)",
                [&first],
                |r| r.get(0),
            )?;
            if !looped {
                continue;
            }
        }
        totals.counts.dependency_cycles += 1;
        let mut hash = Sha256::new();
        {
            let mut stmt =
                tx.prepare("SELECT node FROM q_quality_nodes WHERE component=?1 ORDER BY node")?;
            let rows = stmt.query_map([component], |r| r.get::<_, String>(0))?;
            for node in rows {
                hash.update(node?.as_bytes());
                hash.update(b"\0");
            }
        }
        let members_hash = format!("{:x}", hash.finalize());
        let paths: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT f.relative_path FROM files f
                 JOIN q_quality_nodes n ON n.node=f.id
                 WHERE n.component=?1 ORDER BY f.relative_path LIMIT 7",
            )?;
            let rows = stmt.query_map([component], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let edges: Vec<ImportEdge> = {
            let mut stmt = tx.prepare(
                "SELECT i.id,i.source_file_id,i.resolved_target_file_id,
                        source.relative_path,target.relative_path,i.raw_specifier,
                        i.start_line,i.end_line
                 FROM import_references i
                 JOIN q_quality_nodes src ON src.node=i.source_file_id
                 JOIN q_quality_nodes dst ON dst.node=i.resolved_target_file_id
                 JOIN files source ON source.id=i.source_file_id
                 JOIN files target ON target.id=i.resolved_target_file_id
                 WHERE i.project_id=?1 AND i.resolution_state='resolved_local'
                   AND src.component=?2 AND dst.component=?2
                 ORDER BY i.id LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![project_id, component, MAX_CYCLE_EVIDENCE as i64],
                |r| {
                    Ok(ImportEdge {
                        id: r.get(0)?,
                        source_file_id: r.get(1)?,
                        target_file_id: r.get(2)?,
                        source_path: r.get(3)?,
                        target_path: r.get(4)?,
                        raw_specifier: r.get(5)?,
                        start_line: to_usize(r.get(6)?),
                        end_line: to_usize(r.get(7)?),
                    })
                },
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let evidence = edges
            .into_iter()
            .map(|edge| QualityEvidence {
                key: edge.id.clone(),
                evidence_type: "dependency".into(),
                uri: Some(edge.source_path.clone()),
                line_start: Some(edge.start_line),
                line_end: Some(edge.end_line),
                summary: format!(
                    "Resolved local import {} -> {} via {}.",
                    edge.source_path, edge.target_path, edge.raw_specifier,
                ),
                metadata_json: json!({
                    "rule":RULE_DEPENDENCY_CYCLE,
                    "import_id":edge.id,"source_file_id":edge.source_file_id,
                    "target_file_id":edge.target_file_id,
                })
                .to_string(),
            })
            .collect();
        let preview = paths.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
        emit(tx,project_id,run_id,QualityObservation{
            fingerprint:deterministic_id("quality-finding",
                &[project_id,RULE_DEPENDENCY_CYCLE,&members_hash]),
            rule_id:RULE_DEPENDENCY_CYCLE,
            severity:if size>=6 {"high"} else {"medium"},
            title:format!("Resolved local dependency cycle ({size} file{})",
                if size==1 {""} else {"s"}),
            description:format!(
                "The resolved-local import graph contains a strongly connected component with {size} file(s): {preview}{}",
                if paths.len()>6 {", …"} else {""},
            ),
            file_id:None,symbol_id:None,
            source_start_line:None,source_end_line:None,evidence,
        },totals)?;
    }
    Ok(())
}

pub(super) fn analyze_large(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    started: Instant,
) -> Result<QualityRunSummary, QualityAnalysisError> {
    let tx = connection.unchecked_transaction()?;
    let mut totals = Totals::default();
    scan_symbols(&tx, project_id, run_id, &mut totals)?;
    scan_fanout(&tx, project_id, run_id, &mut totals)?;
    prepare_graph(&tx, project_id)?;
    let components = assign_components(&tx)?;
    emit_cycles(&tx, project_id, run_id, components, &mut totals)?;

    // Close previously open findings only after every symbol, edge and SCC
    // observation succeeded; any error rolls back the transaction and retains
    // all earlier findings.
    let findings_resolved = tx.execute(
        "UPDATE findings SET status='resolved',resolved_at=CURRENT_TIMESTAMP,
                last_run_id=?3
         WHERE project_id=?1 AND analyzer_key=?2 AND status='open'
           AND (last_run_id IS NULL OR last_run_id<>?3)",
        params![project_id, ANALYZER_KEY, run_id],
    )?;
    let rules_evaluated = quality_rules().len();
    tx.execute(
        "INSERT INTO quality_run_metrics(
           run_id,rules_evaluated,observations,findings_opened,findings_refreshed,
           findings_resolved,oversized_definitions,deep_declarations,
           high_fan_out_files,dependency_cycles
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            run_id,
            to_i64(rules_evaluated),
            to_i64(totals.observations),
            to_i64(totals.opened),
            to_i64(totals.refreshed),
            to_i64(findings_resolved),
            to_i64(totals.counts.oversized_definitions),
            to_i64(totals.counts.deep_declarations),
            to_i64(totals.counts.high_fan_out_files),
            to_i64(totals.counts.dependency_cycles),
        ],
    )?;
    let duration_ms = elapsed_ms(started);
    finish_run(&tx, run_id, AnalysisStatus::Completed, duration_ms)?;
    tx.execute_batch(
        "DROP TABLE q_quality_work;
         DROP TABLE q_quality_stack;
         DROP TABLE q_quality_nodes;
         DROP TABLE q_quality_edges;",
    )?;
    tx.commit()?;
    Ok(QualityRunSummary {
        project_id: project_id.to_owned(),
        run_id: run_id.to_owned(),
        status: AnalysisStatus::Completed,
        rules_evaluated,
        observations: totals.observations,
        findings_opened: totals.opened,
        findings_refreshed: totals.refreshed,
        findings_resolved,
        oversized_definitions: totals.counts.oversized_definitions,
        deep_declarations: totals.counts.deep_declarations,
        high_fan_out_files: totals.counts.high_fan_out_files,
        dependency_cycles: totals.counts.dependency_cycles,
        duration_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_parent_chain_crosses_symbol_page_without_loading_all_symbols() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE files(id TEXT PRIMARY KEY,is_active INTEGER NOT NULL);
             CREATE TABLE symbols(
               id TEXT PRIMARY KEY,project_id TEXT NOT NULL,file_id TEXT NOT NULL,
               is_active INTEGER NOT NULL,parent_symbol_id TEXT
             );
             INSERT INTO files(id,is_active) VALUES('file',1);",
        )
        .unwrap();
        for i in 0..9usize {
            let id = format!("s{i}");
            let parent = if i == 0 {
                None
            } else {
                Some(format!("s{}", i - 1))
            };
            db.execute(
                "INSERT INTO symbols(id,project_id,file_id,is_active,parent_symbol_id)
                 VALUES(?1,'p','file',1,?2)",
                params![id, parent],
            )
            .unwrap();
        }
        let leaf = ActiveSymbol {
            id: "s8".into(),
            file_id: "file".into(),
            kind: "function".into(),
            name: "deep".into(),
            qualified_name: None,
            parent_symbol_id: Some("s7".into()),
            start_line: 1,
            end_line: 500,
            relative_path: "deep.rs".into(),
        };
        assert_eq!(capped_decl_depth(&db, "p", &leaf).unwrap(), 8);
        let observed = deep_observation("p", &leaf, 8);
        assert_eq!(observed.rule_id, RULE_DEEP_DECLARATION);
        assert_eq!(observed.severity, "medium");
        db.execute("UPDATE files SET is_active=0 WHERE id='file'", [])
            .unwrap();
        assert_eq!(capped_decl_depth(&db, "p", &leaf).unwrap(), 0);
    }

    #[test]
    fn external_scc_stack_finds_cross_batch_cycles() {
        let conn = Connection::open_in_memory().unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute_batch(
            "CREATE TEMP TABLE q_quality_edges(src TEXT NOT NULL,dst TEXT NOT NULL);
             CREATE INDEX q_quality_edges_src_dst ON q_quality_edges(src,dst);
             CREATE INDEX q_quality_edges_dst_src ON q_quality_edges(dst,src);
             CREATE TEMP TABLE q_quality_nodes(
                node TEXT PRIMARY KEY,seen INTEGER NOT NULL DEFAULT 0,
                finish INTEGER,component INTEGER);
             CREATE INDEX q_quality_nodes_seen ON q_quality_nodes(seen,node);
             CREATE INDEX q_quality_nodes_finish ON q_quality_nodes(component,finish DESC);
             CREATE TEMP TABLE q_quality_stack(depth INTEGER PRIMARY KEY,node TEXT,last_neighbor TEXT);
             CREATE TEMP TABLE q_quality_work(node TEXT PRIMARY KEY);"
        ).unwrap();
        for n in 0..300usize {
            tx.execute(
                "INSERT INTO q_quality_nodes(node) VALUES(?1)",
                [format!("node-{n:04}")],
            )
            .unwrap();
        }
        for n in 0..299usize {
            tx.execute(
                "INSERT INTO q_quality_edges(src,dst) VALUES(?1,?2)",
                params![format!("node-{n:04}"), format!("node-{:04}", n + 1)],
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO q_quality_edges(src,dst) VALUES('node-0299','node-0000')",
            [],
        )
        .unwrap();
        let count = assign_components(&tx).unwrap();
        assert_eq!(count, 1);
        let all: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM q_quality_nodes WHERE component=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(all, 300);
        tx.commit().unwrap();
    }
}
