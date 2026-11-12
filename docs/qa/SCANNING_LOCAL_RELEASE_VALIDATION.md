# CodeTwin ML — Local scanning release validation

This checklist is for the combined **native SAST + working-tree secret scanning + indexed code-quality** pipeline. It is **not** proof of dynamic runtime security, all optional specialists, online advisory feeds, or unlimited hardware.

## Pull the integration branch on Windows

```powershell
git fetch origin verified-scanning-integration
git switch -c verified-scanning-integration --track origin/verified-scanning-integration
git status --short
```

If you already have the branch:

```powershell
git switch verified-scanning-integration
git pull --ff-only origin verified-scanning-integration
```

The branch is separate from `main` until the build gates pass.

## Automated validation

Run from the repository root using a current Rust toolchain, Node.js, npm and Python 3:

```powershell
cargo fmt --all --check
cargo test -p secret-scanner
cargo test -p codetwin-core
cargo check -p codetwin-desktop
python -m unittest discover -s tests -p "test_deep_scan_schema.py"
npm ci
npm run typecheck
npm test
npm run build
```

The real 20,017-file / 2,001,700-line smoke test is deliberately not run by default:

```powershell
cargo test -p codetwin-core real_two_million_line_workspace_smoke -- --ignored --nocapture
```

To reduce the generated source count during an initial debugging run:

```powershell
$env:CODETWIN_BENCH_FILES="500"
cargo test -p codetwin-core real_two_million_line_workspace_smoke -- --ignored --nocapture
Remove-Item Env:CODETWIN_BENCH_FILES
```

The benchmark only reports timings it actually measured. Hardware-dependent CPU, memory, disk and parser limits remain real.

## Manual desktop validation

1. Import a nontrivial source repository. Verify that source index progress reaches 100% only after persistent promotion, not after enumeration.
2. Open the full-project scan panel. Start the scan and confirm durable worker assignments, chunk-completion history and monotonically increasing processed-file counters. Refresh the UI while scanning; counts must not reset.
3. Pause during native SAST, restart the desktop process, then resume. Completed file receipts must persist and neither be double-counted nor silently discarded.
4. Insert a deliberately unsupported language file and reindex. Native SAST coverage must be `partial` rather than `verified` even when the source import completed successfully.
5. Include an oversized secret-scan file, a long source line, or an explicitly suppressed line. The secret scanner must report partial eligible-tree coverage and must not resolve existing secret findings based on incomplete scanning.
6. Create cross-file import cycles beyond a single batch and verify that quality analysis detects all components, retaining bounded evidence samples and accurate full-graph member counts.
7. Modify or remove a source file after indexing. The scan must not certify the previous source snapshot as complete.
8. Cancel and restart scans. No background run should produce a false terminal `verified` state after interruption.
9. Inspect SARIF/HTML exports and compare each reported finding with its evidence and analyzer-specific coverage source. An index-completed flag must never substitute for a completed analysis flag.
10. Compare actual Windows RAM, disk usage and throughput on a 20,000+ file / multi-million-line real repository. Record machine specification and repeat runs; do not claim performance or coverage without these observations.

## Release gates

Do not merge the combined PR into `main` or call the scanning stack end-to-end verified until Rust compiler checks, frontend typecheck/build, SQLite migrations, Windows Tauri execution, live pause/recovery and the large real-workspace benchmark pass. A failed/absent CI runner is a blocker, not a pass.

**Coverage semantics:** `verified` is scoped only to the native SAST, eligible-tree secret scan and indexed quality graph stages implemented here. It does not include arbitrary agents, dependency vulnerability feeds, application runtime instrumentation, browser testing or deleted/VCS history.
