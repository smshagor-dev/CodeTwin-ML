//! Regression guard for the `main` build breakage found during local Windows
//! E2E validation (commit 20cb4193).
//!
//! The #398/#399 integration merges dropped three `pub mod` declarations from
//! `codetwin-core/src/lib.rs` — `security_trace`, `evidence_trail`, and
//! `startup_recovery` — while the module files and their consumers (including
//! the desktop binary) kept referencing them. The crate therefore failed to
//! compile (`E0432`/`E0433`), and `quality_analysis/spooled.rs` additionally
//! failed on a missing `rusqlite::OptionalExtension` import (`E0599`).
//!
//! If any of those `pub mod` declarations is removed again, THIS TEST FILE
//! FAILS TO COMPILE, surfacing the regression before a release build. The
//! `spooled.rs` import fix is covered implicitly: compiling the crate's test
//! binary compiles that module.

use codetwin_core::evidence_trail::TrailLink;
use codetwin_core::security_trace::{route_matches, SecurityTraceService, TraceRun};
use codetwin_core::startup_recovery::StartupRecovery;

#[test]
fn restored_modules_are_publicly_reachable() {
    // security_trace exposes its pure route matcher.
    assert!(
        route_matches("/health", "/health"),
        "identical routes match"
    );
    assert!(
        !route_matches("/health", "/metrics"),
        "different routes do not match"
    );

    // startup_recovery exposes the reconciliation summary type; an empty summary
    // reconciles zero rows.
    assert_eq!(StartupRecovery::default().total(), 0);

    // evidence_trail + security_trace service/run types stay publicly nameable.
    // This function is never called; it exists only as a compile-time guard that
    // these public types remain reachable from outside the crate.
    fn _names_stay_public(_a: &TrailLink, _b: &SecurityTraceService<'_>, _c: &TraceRun) {}
}
