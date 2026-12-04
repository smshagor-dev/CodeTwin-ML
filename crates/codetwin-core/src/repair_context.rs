//! Bounded, metadata-only repository context ranking. No source bytes are read
//! or sent to inference here. Relationships are structural hints, not proof.
use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{params, OptionalExtension};
use serde::Serialize;

use crate::Database;

const MAX_TERMS: usize = 12;
const MAX_MATCHES: i64 = 32;
const MAX_ANCHORS: usize = 8;
const MAX_RESULTS: usize = 24;
const MAX_CANDIDATES: usize = 512;

#[derive(Debug, Clone, Serialize)]
pub struct RepairContextCandidate {
    pub file_id: String,
    pub relative_path: String,
    pub language: Option<String>,
    pub content_hash: String,
    pub byte_size: i64,
    pub score: u32,
    pub reasons: Vec<String>,
}

fn terms(objective: &str) -> Vec<String> {
    let stop = [
        "the", "and", "for", "with", "fix", "error", "this", "from", "that", "into", "when",
        "code", "file", "failed", "test", "build",
    ];
    let mut seen = BTreeSet::new();
    objective
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|s| s.len() >= 3 && s.len() <= 80)
        .map(str::to_lowercase)
        .filter(|s| !stop.contains(&s.as_str()) && seen.insert(s.clone()))
        .take(MAX_TERMS)
        .collect()
}

fn add(
    scores: &mut BTreeMap<String, (u32, BTreeSet<String>)>,
    id: String,
    weight: u32,
    reason: &str,
) {
    if scores.len() >= MAX_CANDIDATES && !scores.contains_key(&id) {
        return;
    }
    let entry = scores.entry(id).or_default();
    if entry.1.insert(reason.to_string()) {
        entry.0 = entry.0.saturating_add(weight);
    }
}

pub fn discover_repair_context(
    db: &Database,
    project_id: &str,
    objective: &str,
    finding_id: Option<&str>,
    seeds: &[String],
) -> Result<Vec<RepairContextCandidate>, String> {
    if objective.len() > 2_000
        || seeds.len() > MAX_ANCHORS
        || (objective.trim().is_empty() && finding_id.is_none() && seeds.is_empty())
    {
        return Err("Supply a bounded repair objective, finding or selected file.".into());
    }
    let conn = db.connection();
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM projects WHERE id=?1)",
            [project_id],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    if !exists {
        return Err("Unknown project.".into());
    }
    let mut scores = BTreeMap::new();
    for seed in seeds {
        let active: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM files WHERE id=?1 AND project_id=?2 AND is_active=1)",
                params![seed, project_id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !active {
            return Err("Seed is not an active file in the selected project.".into());
        }
        add(&mut scores, seed.clone(), 100, "User-selected anchor");
    }
    if let Some(finding_id) = finding_id {
        let file: Option<String> = conn
            .query_row(
                "SELECT file_id FROM findings WHERE id=?1 AND project_id=?2",
                params![finding_id, project_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .ok_or("Finding is outside this project.")?;
        if let Some(id) = file {
            add(&mut scores, id, 120, "Finding source file");
        }
    }
    for term in terms(objective) {
        let mut stmt = conn
            .prepare(
                "SELECT id FROM files WHERE project_id=?1 AND is_active=1
             AND instr(lower(relative_path),?2)>0 ORDER BY relative_path LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![project_id, term, MAX_MATCHES], |r| {
                r.get::<_, String>(0)
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            add(
                &mut scores,
                row.map_err(|e| e.to_string())?,
                18,
                &format!("Path matches {term}"),
            );
        }

        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT f.id FROM symbols s JOIN files f ON f.id=s.file_id
             WHERE f.project_id=?1 AND f.is_active=1 AND s.is_active=1
             AND (lower(s.name)=?2 OR lower(s.qualified_name)=?2)
             ORDER BY f.id LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![project_id, term, MAX_MATCHES], |r| {
                r.get::<_, String>(0)
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            add(
                &mut scores,
                row.map_err(|e| e.to_string())?,
                35,
                &format!("Indexed symbol matches {term}"),
            );
        }
    }
    let mut anchors: Vec<_> = scores
        .iter()
        .map(|(id, (score, _))| (id.clone(), *score))
        .collect();
    anchors.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    anchors.truncate(MAX_ANCHORS);
    // One hop in either direction. Hash-bound semantic edges are admitted
    // only when both endpoint hashes equal the current indexed files.
    for (anchor, _) in anchors {
        for (sql, reason, weight) in [
            ("SELECT DISTINCT CASE WHEN i.source_file_id=?2 THEN t.id ELSE s.id END
              FROM import_references i JOIN files s ON s.id=i.source_file_id
              JOIN files t ON t.id=i.resolved_target_file_id
              WHERE i.project_id=?1 AND i.resolution_state='resolved_local'
                AND s.project_id=?1 AND t.project_id=?1 AND s.is_active=1 AND t.is_active=1
                AND (s.id=?2 OR t.id=?2) AND s.id!=t.id
                AND i.last_index_run_id=s.last_index_run_id ORDER BY 1 LIMIT ?3",
             "Indexed local import", 28),
            ("SELECT DISTINCT CASE WHEN i.source_file_id=?2 THEN t.id ELSE s.id END
              FROM semantic_import_resolutions i JOIN files s ON s.id=i.source_file_id
              JOIN files t ON t.id=i.target_file_id
              WHERE i.project_id=?1 AND i.is_active=1
                AND s.project_id=?1 AND t.project_id=?1 AND s.is_active=1 AND t.is_active=1
                AND s.content_hash=i.source_content_hash AND t.content_hash=i.target_content_hash
                AND (s.id=?2 OR t.id=?2) AND s.id!=t.id ORDER BY 1 LIMIT ?3",
             "Hash-matched semantic import", 45),
            ("SELECT DISTINCT CASE WHEN i.occurrence_file_id=?2 THEN t.id ELSE s.id END
              FROM semantic_relations i JOIN files s ON s.id=i.occurrence_file_id
              JOIN files t ON t.id=i.target_file_id
              WHERE i.project_id=?1 AND i.is_active=1
                AND s.project_id=?1 AND t.project_id=?1 AND s.is_active=1 AND t.is_active=1
                AND s.content_hash=i.occurrence_content_hash AND t.content_hash=i.target_content_hash
                AND (s.id=?2 OR t.id=?2) AND s.id!=t.id ORDER BY 1 LIMIT ?3",
             "Hash-matched symbol reference", 50),
            ("SELECT DISTINCT CASE WHEN e.source_file_id=?2 THEN t.id ELSE s.id END
              FROM cross_language_edges e JOIN files s ON s.id=e.source_file_id
              JOIN files t ON t.id=e.target_file_id
              JOIN analysis_runs a ON a.id=e.run_id
              WHERE e.project_id=?1 AND a.project_id=?1 AND a.status='completed'
                AND e.resolution_state='resolved' AND s.project_id=?1 AND t.project_id=?1
                AND s.is_active=1 AND t.is_active=1 AND s.content_hash=e.source_content_hash
                AND (s.id=?2 OR t.id=?2) AND s.id!=t.id
                AND e.run_id=s.last_index_run_id AND e.run_id=t.last_index_run_id ORDER BY 1 LIMIT ?3",
             "Indexed cross-language boundary (structural hint)", 25),
            ("SELECT DISTINCT CASE WHEN e.source_file_id=?2 THEN t.id ELSE s.id END
              FROM service_boundary_edges e JOIN files s ON s.id=e.source_file_id
              JOIN files t ON t.id=e.target_file_id JOIN analysis_runs a ON a.id=e.run_id
              WHERE e.project_id=?1 AND a.project_id=?1 AND a.status='completed'
                AND e.resolution_state='resolved' AND s.project_id=?1 AND t.project_id=?1
                AND s.is_active=1 AND t.is_active=1 AND s.content_hash=e.source_content_hash
                AND (s.id=?2 OR t.id=?2) AND s.id!=t.id
                AND e.run_id=s.last_index_run_id AND e.run_id=t.last_index_run_id ORDER BY 1 LIMIT ?3",
             "Indexed service boundary (structural hint)", 25),
        ] {
            let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
            let rows = stmt.query_map(params![project_id, anchor, MAX_MATCHES], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
            for row in rows { add(&mut scores, row.map_err(|e| e.to_string())?, weight, reason); }
        }
    }
    let mut ranked: Vec<_> = scores.into_iter().collect();
    ranked.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(&b.0)));
    let mut result = Vec::new();
    for (file_id, (score, reasons)) in ranked {
        let candidate = conn
            .query_row(
                "SELECT relative_path,language,content_hash,byte_size FROM files
             WHERE id=?1 AND project_id=?2 AND is_active=1 AND byte_size BETWEEN 1 AND 1048576",
                params![file_id, project_id],
                |r| {
                    Ok(RepairContextCandidate {
                        file_id: file_id.clone(),
                        relative_path: r.get(0)?,
                        language: r.get(1)?,
                        content_hash: r.get(2)?,
                        byte_size: r.get(3)?,
                        score,
                        reasons: reasons.iter().cloned().collect(),
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(candidate) = candidate {
            result.push(candidate);
        }
        if result.len() >= MAX_RESULTS {
            break;
        }
    }
    Ok(result)
}
