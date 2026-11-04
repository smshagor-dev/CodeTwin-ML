//! P2.5 Chromium acceptance against the real Next.js frontend backed by the Laravel lab:
//! per-identity exploration through CodeTwin's scoped proxy, Next.js middleware redirects,
//! route-handler proxied API calls, hidden back-office functionality, out-of-scope
//! blocking and redaction. Executed by the P2.5 framework-lab CI matrix.
mod p25;
use codetwin_core::{autonomous_store::AutonomousStore, Database};
use p25::*;
use std::{path::PathBuf, sync::atomic::AtomicBool, sync::Arc};
use web_security_testing::{
    adversarial,
    browser::{self, BrowserConfig, BrowserRuntime},
};

fn runtime() -> BrowserRuntime {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    BrowserRuntime {
        node: std::env::var_os("CODETWIN_BROWSER_NODE")
            .map(PathBuf::from)
            .unwrap_or("node".into()),
        engine: std::env::var_os("CODETWIN_BROWSER_ENGINE")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("scripts/browser-agent/engine.cjs")),
        chromium: std::env::var_os("CHROMIUM_EXECUTABLE").map(PathBuf::from),
        unsandboxed_loopback_lab: true,
    }
}

fn seen(report: &browser::BrowserReport, who: &str, path: &str) -> Option<u64> {
    report
        .observations
        .iter()
        .find(|o| {
            o["auth_context_id"] == who
                && o["url"]
                    .as_str()
                    .and_then(|u| url::Url::parse(u).ok())
                    .is_some_and(|u| u.path() == path)
        })
        .and_then(|o| o["status"].as_u64())
}

#[test]
#[ignore = "requires the prepared P2.5 lab and Chromium"]
fn chromium_explores_the_nextjs_frontend_per_identity() {
    let api = Lab::start("browser", Variant::Vulnerable);
    let web = Frontend::start(&api);
    let mut a = contract_for(&web.origin());
    a.scope.target_url = format!("{}/", web.origin());
    a.scope.allowed_paths = vec!["/".into()];
    a.scope.excluded_paths = vec!["/api/session".into()];
    a.scope.max_requests = 900;
    // Production Next.js chunks exceed the API contract's 64 KiB limit; the browser caps at 2 MiB.
    a.scope.response_limit_bytes = 2_097_152;
    a.identities
        .retain(|i| ["anonymous", "regular", "admin"].contains(&i.id.as_str()));
    let config = BrowserConfig {
        scope: a.scope.clone(),
        identity_id: "regular".into(),
        max_pages: 20,
        max_states: 60,
        duration_ms: 240_000,
        headless: true,
    };
    let db = Database::open_in_memory().unwrap();
    let store = AutonomousStore(&db);
    store
        .create("p22-p25-browser", &a.sandbox_origin, adversarial::now_ms())
        .unwrap();
    let report = browser::explore_identities(
        &config,
        &runtime(),
        &a.identities,
        "p22-p25-browser",
        Arc::new(AtomicBool::new(false)),
        &mut |e| {
            store
                .append("p22-p25-browser", &e.kind, &e.data, e.timestamp_ms)
                .map(|_| ())
        },
    )
    .unwrap();
    assert_eq!(
        report.status, "completed",
        "{:?} {:#?}",
        report.status_reason, report.contexts
    );
    assert!(report.cleaned_up);

    // Client pages call Laravel through the Next.js route handler with each identity.
    assert_eq!(seen(&report, "regular", "/api/me"), Some(200));
    assert_eq!(seen(&report, "regular", "/api/orders"), Some(200));
    assert_eq!(
        seen(&report, "admin", "/api/admin/reports/revenue"),
        Some(200)
    );
    assert_eq!(seen(&report, "admin", "/api/legacy/admin/users"), Some(200));
    // The back office is not linked for regular users: the browser alone never reaches it,
    // which is why the owner contract and source index must cover hidden routes.
    assert_eq!(seen(&report, "regular", "/api/admin/reports/revenue"), None);
    // Next.js middleware answers anonymous visits to protected pages with a redirect to the
    // login page; the scoped transport never lets Chromium follow redirects and records them.
    for page in ["/orders", "/workspaces"] {
        let visits: Vec<_> = report
            .observations
            .iter()
            .filter(|o| o["auth_context_id"] == "anonymous" && o["route_template"] == page)
            .collect();
        assert!(!visits.is_empty(), "{page}");
        assert!(
            visits.iter().all(|o| o["status"].is_null()
                && o["reason"] == "browser redirect blocked by scoped transport"),
            "{visits:?}"
        );
    }
    assert_eq!(seen(&report, "anonymous", "/api/me"), Some(401));
    assert_eq!(seen(&report, "anonymous", "/api/orders"), None);

    let mut events = Vec::new();
    let mut cursor = 0;
    loop {
        let page = store.events("p22-p25-browser", cursor).unwrap();
        let Some(last) = page.last() else { break };
        cursor = last.seq;
        events.extend(page);
    }
    assert!(events.iter().any(|e| e.kind == "blocked"
        && e.data["url"]
            .as_str()
            .unwrap_or_default()
            .contains("127.0.0.2")));
    let serialized =
        serde_json::to_string(&serde_json::json!({"report": report, "events": events})).unwrap();
    for s in ["synthetic-user-secret", "synthetic-admin-secret"] {
        assert!(!serialized.contains(s), "{s} leaked");
    }

    // Browser observations feed authorization coverage as observations, never as findings.
    let plan = adversarial::prepare(&a, Arc::new(AtomicBool::new(false))).unwrap();
    let cov = adversarial::coverage(&a, &plan, None, None, &report.observations, &[]);
    let revenue = cov
        .routes
        .iter()
        .find(|r| r.method == "GET" && r.path == "/api/admin/reports/revenue")
        .expect("revenue route in coverage");
    assert!(revenue.sources.iter().any(|s| s == "browser_observed"));
    let admin = revenue
        .cells
        .iter()
        .find(|c| c.identity_id == "admin")
        .unwrap();
    assert_eq!(admin.observed_status, Some(200));
}
