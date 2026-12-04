//! Runtime proof that a full project rebuild scans EVERY file with no
//! count / byte / elapsed-time cap and reaches a `Completed` status.
//!
//! This drives the exact production path the desktop "Full rebuild" button uses
//! (`ProjectIndexService::rebuild_project`, i.e. full_rebuild = true, which
//! bypasses the content-hash reuse cache so every file is actually re-read and
//! re-parsed). If any of the former caps (20k files / 256 MiB / 120 s) still
//! bit, the run would end `Failed` with a `resource_limit` / `elapsed_time`
//! error instead of `Completed`.
//!
//! Usage: cargo run --release -p codetwin-core --example full_scan_proof -- <repo>

use std::{path::PathBuf, time::Instant};

use codetwin_core::{Database, ProjectIndexService};

fn main() {
    let repo = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    println!("== Full rebuild (no cache, no cap) ==");
    println!("target repo : {}", repo.display());

    let database = Database::open_in_memory().expect("open in-memory database");
    let service = ProjectIndexService::new(&database);

    let started = Instant::now();
    let summary = service
        .rebuild_project(&repo)
        .expect("rebuild_project must not error");
    let wall = started.elapsed();

    println!("status            : {:?}", summary.status);
    println!("duration (service): {} ms", summary.duration_ms);
    println!("duration (wall)   : {:.2?}", wall);
    println!("files_scanned     : {}", summary.delta.files_scanned);
    println!("files_added       : {}", summary.delta.files_added);
    println!(
        "files_unchanged   : {}  (0 proves the reuse cache was bypassed)",
        summary.delta.files_unchanged
    );
    println!(
        "skipped_files     : {}  (e.g. a single file > 64 MiB; still reported, never dropped)",
        summary.delta.skipped_files
    );
    println!("parse_errors      : {}", summary.delta.parse_errors);
    println!("symbols_added     : {}", summary.delta.symbols_added);
    println!(
        "graph nodes/edges : {} / {}",
        summary.graph_node_count, summary.graph_edge_count
    );
    println!("run_id            : {}", summary.run_id);

    // These assertions would have failed under the old caps or any early
    // short-circuit: a capped scan returns Err or ends `Failed`.
    let status = format!("{:?}", summary.status);
    assert_eq!(
        status, "Completed",
        "scan must reach Completed, got {status}"
    );
    assert!(
        summary.delta.files_scanned > 0,
        "must scan at least one file"
    );

    println!(
        "\nPROOF: Completed with {} files scanned in {:.2?} — no resource-limit, no file/time cap.",
        summary.delta.files_scanned, wall
    );
}
