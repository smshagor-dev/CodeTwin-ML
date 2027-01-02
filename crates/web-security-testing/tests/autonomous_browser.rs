//! Mandatory Chromium acceptance suite in the browser CI matrix. Opt-in for
//! local cargo users because it requires Node, Python and an installed browser.
use codetwin_core::{autonomous_store::AutonomousStore, Database};
use std::{
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use web_security_testing::{
    adversarial::{self, Approval, Assessment},
    browser::{self, BrowserConfig, BrowserRuntime},
    AuthContext,
};
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
struct Lab(Child, u16);
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn lab(fixed: bool, admin_open: bool) -> Lab {
    let mut c = Command::new(if cfg!(windows) { "python" } else { "python3" });
    c.arg(root().join("fixtures/p2-commerce-lab/server.py"))
        .args(["--port", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if fixed {
        c.arg("--fixed");
    }
    if admin_open {
        c.arg("--admin-vulnerable");
    }
    let mut child = c.spawn().expect("Python lab must be available");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port = line
        .split("127.0.0.1:")
        .nth(1)
        .and_then(|v| v.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap();
    let mut lab = Lab(child, port);
    wait_for_lab(&mut lab);
    lab
}

// The printed port means bind/listen succeeded, not that the fixture has
// actually served an HTTP request. Probe only the local, read-only lab root
// before launching Chromium. A broken fixture still fails the test.
fn wait_for_lab(lab: &mut Lab) {
    let addr = SocketAddr::from(([127, 0, 0, 1], lab.1));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = lab.0.try_wait().expect("check lab process") {
            panic!("Python lab exited before readiness: {status}");
        }
        let ready = (|| -> std::io::Result<bool> {
            let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(1))?;
            stream.set_read_timeout(Some(Duration::from_secs(1)))?;
            stream.set_write_timeout(Some(Duration::from_secs(1)))?;
            stream.write_all(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
            let mut status = String::new();
            BufReader::new(stream).read_line(&mut status)?;
            Ok(status.split_whitespace().nth(1) == Some("200"))
        })()
        .unwrap_or(false);
        if ready {
            return;
        }
        assert!(Instant::now() < deadline, "Python lab did not become ready");
        std::thread::sleep(Duration::from_millis(100));
    }
}
fn contract(port: u16) -> Assessment {
    let mut a: Assessment = serde_json::from_str(include_str!(
        "../../../fixtures/p2-commerce-lab/browser-contract.json"
    ))
    .unwrap();
    a.scope.target_url = format!("http://127.0.0.1:{port}/");
    a.sandbox_origin = format!("http://127.0.0.1:{port}");
    a.scope.max_requests = 900;
    a
}
fn runtime() -> BrowserRuntime {
    BrowserRuntime {
        node: std::env::var_os("CODETWIN_BROWSER_NODE")
            .map(PathBuf::from)
            .unwrap_or("node".into()),
        engine: std::env::var_os("CODETWIN_BROWSER_ENGINE")
            .map(PathBuf::from)
            .unwrap_or_else(|| root().join("scripts/browser-agent/engine.cjs")),
        chromium: std::env::var_os("CHROMIUM_EXECUTABLE").map(PathBuf::from),
        unsandboxed_loopback_lab: true,
    }
}
fn config(a: &Assessment) -> BrowserConfig {
    BrowserConfig {
        scope: a.scope.clone(),
        identity_id: "regular".into(),
        max_pages: 30,
        max_states: 100,
        duration_ms: 180000,
        headless: true,
    }
}

#[test]
#[ignore = "Executed explicitly by the mandatory Linux/Windows Chromium CI matrix"]
fn autonomous_chromium_discovers_spa_routes_and_persists_redacted_events() {
    let server = lab(false, false);
    let a = contract(server.1);
    assert!(a.browser_seeds.is_empty() && a.source_seeds.is_empty());
    let db = Database::open_in_memory().unwrap();
    let store = AutonomousStore(&db);
    store
        .create("p22-browser-test", &a.sandbox_origin, adversarial::now_ms())
        .unwrap();
    let report = browser::explore_identities(
        &config(&a),
        &runtime(),
        &a.identities,
        "p22-browser-test",
        Arc::new(AtomicBool::new(false)),
        &mut |e| {
            store
                .append("p22-browser-test", &e.kind, &e.data, e.timestamp_ms)
                .map(|_| ())
        },
    )
    .unwrap();
    assert_eq!(
        report.status,
        "completed",
        "reason: {:?}\ncontexts: {:#?}\nfirst observations: {:#?}",
        report.status_reason,
        report.contexts,
        report.observations.iter().take(8).collect::<Vec<_>>()
    );
    assert!(report.status_reason.is_none());
    assert!(report.cleaned_up);
    assert!(report.pages_visited >= 2);
    for (identity, status) in [
        ("regular", 403),
        ("admin", 200),
        ("anonymous", 401),
        ("logged-out", 401),
    ] {
        assert!(report.observations.iter().any(|o| o["url"]
            .as_str()
            .unwrap_or_default()
            .contains("/api/v2/admin/audit")
            && o["auth_context_id"] == identity
            && o["status"] == status));
    }
    for path in [
        "/api/v2/catalog",
        "/api/v1/catalog",
        "/api/graphql",
        "/api/v2/admin/audit",
        "/api/v2/rewards/status",
    ] {
        assert!(
            report
                .observations
                .iter()
                .any(|o| o["url"].as_str().unwrap_or_default().contains(path)),
            "missing own-session observation {path}: {:?}",
            report.observations
        );
    }
    assert!(
        report
            .states
            .iter()
            .any(|s| s["url"].as_str().unwrap_or_default().ends_with("/cart")),
        "SPA click was not observed"
    );
    assert!(report.states.iter().any(|s| s["spa_route"]
        .as_str()
        .is_some_and(|r| r.contains("checkout"))));
    let mut events = Vec::new();
    let mut cursor = 0;
    loop {
        let page = store.events("p22-browser-test", cursor).unwrap();
        let Some(last) = page.last() else { break };
        cursor = last.seq;
        events.extend(page);
    }
    assert!(events.iter().any(|e| e.kind == "blocked"
        && e.data["url"]
            .as_str()
            .unwrap_or_default()
            .contains("127.0.0.2")));
    assert!(!report.observations.iter().any(
        |o| o["status"].is_u64() && o["url"].as_str().unwrap_or_default().contains("127.0.0.2")
    ));
    let serialized =
        serde_json::to_string(&serde_json::json!({"report":report,"events":events})).unwrap();
    for secret in [
        "synthetic-user-secret",
        "synthetic-admin-secret",
        "synthetic-other-secret",
    ] {
        assert!(!serialized.contains(secret));
    }
    assert!(events.iter().any(|e| e.kind == "state"));
}

#[test]
#[ignore = "Executed explicitly by the mandatory Linux/Windows Chromium CI matrix"]
fn browser_role_differences_become_verified_authorization_coverage() {
    // The owner has not yet declared a policy for the audit API the frontend calls.
    let secure = lab(true, false);
    let mut a = contract(secure.1);
    a.authorization.retain(|p| p.path != "/api/v2/admin/audit");
    let observed = browser::explore_identities(
        &config(&a),
        &runtime(),
        &a.identities,
        "p22-coverage",
        Arc::new(AtomicBool::new(false)),
        &mut |_| Ok(()),
    )
    .unwrap();
    let plan = adversarial::prepare(&a, Arc::new(AtomicBool::new(false))).unwrap();
    let cov = adversarial::coverage(&a, &plan, None, None, &observed.observations, &[]);
    let audit = cov
        .routes
        .iter()
        .find(|r| r.path == "/api/v2/admin/audit" && r.method == "GET")
        .expect("browser-observed audit API in coverage");
    assert!(!audit.in_contract);
    assert!(audit.sources.iter().any(|s| s == "browser_observed"));
    for (who, status) in [
        ("regular", 403),
        ("admin", 200),
        ("anonymous", 401),
        ("logged-out", 401),
    ] {
        let cell = audit.cells.iter().find(|c| c.identity_id == who).unwrap();
        assert_eq!(
            cell.observed_status,
            Some(status),
            "{who}; reason: {:?}; contexts: {:#?}; first observations: {:#?}",
            observed.status_reason,
            observed.contexts,
            observed.observations.iter().take(8).collect::<Vec<_>>()
        );
        assert_eq!(cell.state, "observed_only");
    }
    let proposal = cov
        .proposals
        .iter()
        .find(|p| p.policy.path == "/api/v2/admin/audit")
        .expect("observed role difference proposed");
    assert_eq!(proposal.policy.allowed_roles, vec!["admin".to_string()]);
    assert_eq!(proposal.status, "requires_owner_confirmation");

    // Owner confirms; the adopted policy is verified against vulnerable and fixed backends.
    let adopted = adversarial::adopt_proposals(&a, std::slice::from_ref(&proposal.policy));
    for (admin_open, expect) in [(true, "failing"), (false, "passing")] {
        let server = lab(true, admin_open);
        let mut c = contract(server.1);
        c.authorization = adopted.authorization.clone();
        let plan = adversarial::prepare(&c, Arc::new(AtomicBool::new(false))).unwrap();
        let approval = Approval {
            digest: plan.digest.clone(),
            expires_ms: adversarial::now_ms() + 300_000,
            state_changes_approved: false,
        };
        let report = adversarial::execute(
            &c,
            &plan,
            &approval,
            &format!("p22-coverage-{admin_open}"),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let cov =
            adversarial::coverage(&c, &plan, Some(&report), None, &observed.observations, &[]);
        let audit = cov
            .routes
            .iter()
            .find(|r| r.path == "/api/v2/admin/audit" && r.method == "GET")
            .unwrap();
        let regular = audit
            .cells
            .iter()
            .find(|c| c.identity_id == "regular")
            .unwrap();
        assert_eq!(regular.state, expect, "admin_open={admin_open}: {audit:#?}");
        assert_eq!(regular.expected.as_deref(), Some("deny"));
    }
}

#[test]
#[ignore = "Executed explicitly by the mandatory Linux/Windows Chromium CI matrix"]
fn dom_shift_during_click_never_activates_an_unapproved_element() {
    let server = lab(false, false);
    let mut a = contract(server.1);
    a.scope.target_url = format!("http://127.0.0.1:{}/shift", server.1);
    let mut events = Vec::new();
    let report = browser::explore(
        &config(&a),
        &runtime(),
        AuthContext::default(),
        "p22-dom-shift",
        Arc::new(AtomicBool::new(false)),
        &mut |e| {
            events.push((e.kind.clone(), e.data.clone()));
            Ok(())
        },
    )
    .unwrap();
    // "Delete account" is inserted under the pointer and excluded by policy; clicking the
    // re-resolved index would activate it and consume page budget with an unplanned state.
    assert!(
        !events
            .iter()
            .any(|(_, d)| d.to_string().contains("/shift-deleted")),
        "{events:#?}"
    );
    assert!(events
        .iter()
        .any(|(k, d)| k == "navigation"
            && d["url"].as_str().is_some_and(|u| u.contains("/shift?menu"))));
    assert_eq!(report.status, "completed", "{events:#?}");
    assert!(report.cleaned_up);
}

#[test]
#[ignore = "Executed explicitly by the mandatory Linux/Windows Chromium CI matrix"]
fn browser_discovery_feeds_verified_cashback_and_admin_retests() {
    let mut exported = None;
    for (fixed, admin_open) in [(false, false), (true, false), (true, true)] {
        let server = lab(fixed, admin_open);
        let mut a = contract(server.1);
        let db = Database::open_in_memory().unwrap();
        let store = AutonomousStore(&db);
        let id = format!(
            "p22-integration-{}-{}",
            u8::from(fixed),
            u8::from(admin_open)
        );
        store
            .create(&id, &a.sandbox_origin, adversarial::now_ms())
            .unwrap();
        let observed = browser::explore(
            &config(&a),
            &runtime(),
            a.identities
                .iter()
                .find(|i| i.role == "user")
                .unwrap()
                .auth
                .clone(),
            &id,
            Arc::new(AtomicBool::new(false)),
            &mut |e| {
                store
                    .append(&id, &e.kind, &e.data, e.timestamp_ms)
                    .map(|_| ())
            },
        )
        .unwrap();
        assert_eq!(
            observed.status,
            "completed",
            "reason: {:?}; first observations: {:#?}",
            observed.status_reason,
            observed.observations.iter().take(8).collect::<Vec<_>>()
        );
        assert!(observed.cleaned_up);
        a.browser_seeds = observed.seeds.clone();
        let plan = adversarial::prepare(&a, Arc::new(AtomicBool::new(false))).unwrap();
        assert!(plan
            .routes
            .iter()
            .any(|r| r.url.contains("/api/v2/admin/audit")
                && r.sources.iter().any(|s| s == "browser_observed")));
        let approval = Approval {
            digest: plan.digest.clone(),
            expires_ms: adversarial::now_ms() + 300000,
            state_changes_approved: true,
        };
        let tested=adversarial::execute_with_progress(&a,&plan,&approval,&id,Arc::new(AtomicBool::new(false)),&mut |r,f,used|store.append(&id,"test",&serde_json::json!({"test_id":r.test_id,"status":r.status,"findings":f.len(),"requests_used":used}),adversarial::now_ms()).map(|_|())).unwrap();
        if !fixed {
            assert!(tested
                .findings
                .iter()
                .any(|f| f.rule == "payment_before_cashback"));
            assert!(tested.findings.iter().any(|f| f.rule == "reward_once"));
        } else if admin_open {
            assert!(
                tested
                    .findings
                    .iter()
                    .any(|f| f.rule.contains("authorization")),
                "unprotected admin was missed: {:?}",
                tested.findings
            );
        } else {
            assert!(
                tested.findings.is_empty(),
                "fixed workflow findings: {:?}",
                tested.findings
            );
            assert!(tested.results.iter().all(|r| r.status == "passed"));
        }
        let report = serde_json::json!({"browser":observed,"tests":tested});
        let mut safe_plan = serde_json::to_value(&plan).unwrap();
        browser::sanitize_evidence(
            &mut safe_plan,
            &a.identities
                .iter()
                .map(|i| i.auth.clone())
                .collect::<Vec<_>>(),
        );
        for w in safe_plan["workflows"].as_array_mut().unwrap() {
            for t in w["transitions"].as_array_mut().unwrap() {
                t["body"] = serde_json::Value::Null;
            }
        }
        store
            .transition(
                &id,
                "running",
                "completed",
                Some(&safe_plan),
                Some(&report),
                None,
                adversarial::now_ms(),
            )
            .unwrap();
        let mut events = Vec::new();
        let mut cursor = 0;
        loop {
            let page = store.events(&id, cursor).unwrap();
            if page.is_empty() {
                break;
            }
            cursor = page.last().unwrap().seq;
            events.extend(page);
        }
        let evidence =
            serde_json::json!({"session":store.get(&id).unwrap().unwrap(),"events":events});
        let serialized = evidence.to_string();
        for secret in [
            "synthetic-user-secret",
            "synthetic-admin-secret",
            "synthetic-other-secret",
        ] {
            assert!(!serialized.contains(secret));
        }
        eprintln!(
            "P22 evidence: fixed={fixed} admin_open={admin_open} routes={} cases={} findings={}",
            plan.routes.len(),
            report["tests"]["results"].as_array().unwrap().len(),
            report["tests"]["findings"].as_array().unwrap().len()
        );
        if !fixed {
            exported = Some(evidence);
        }
    }
    if let Some(path) = std::env::var_os("CODETWIN_P22_EVIDENCE") {
        std::fs::write(path, serde_json::to_vec_pretty(&exported.unwrap()).unwrap()).unwrap();
    }
}

#[test]
#[ignore = "Executed explicitly by the mandatory Linux/Windows Chromium CI matrix"]
fn real_browser_state_budget_reports_partial_coverage() {
    let server = lab(true, false);
    let a = contract(server.1);
    let mut c = config(&a);
    c.max_states = 1;
    let report = browser::explore(
        &c,
        &runtime(),
        AuthContext::default(),
        "p22-bounded-test",
        Arc::new(AtomicBool::new(false)),
        &mut |_| Ok(()),
    )
    .unwrap();
    assert_eq!(report.status, "partial");
    assert!(report.cleaned_up);
    assert_eq!(report.states.len(), 1);
    let reason = report.status_reason.as_deref().unwrap_or_default();
    assert!(reason.contains("state budget 1/1 reached"), "{reason}");
    assert!(report
        .uncertainty
        .iter()
        .any(|u| u.starts_with("Status partial:")));
}

#[test]
#[ignore = "Executed explicitly by the mandatory Linux/Windows Chromium CI matrix"]
fn browser_cancellation_and_real_browser_disconnect_are_truthful() {
    let server = lab(true, false);
    let mut a = contract(server.1);
    a.scope.target_url = format!("http://127.0.0.1:{}/slow", server.1);
    let flag = Arc::new(AtomicBool::new(false));
    let cancel = flag.clone();
    let mut running_since = None;
    let report = browser::explore(
        &config(&a),
        &runtime(),
        AuthContext::default(),
        "p22-cancel-test",
        flag,
        &mut |event| {
            if event.kind == "health" && event.data["status"] == "running" {
                running_since = Some(Instant::now());
                cancel.store(true, Ordering::SeqCst);
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(report.status, "cancelled");
    assert!(running_since.unwrap().elapsed() < Duration::from_secs(12));
    assert!(report.cleaned_up, "browser cleanup was not acknowledged");
    let temp = tempfile::tempdir().unwrap();
    let wrapper = temp.path().join("crash.cjs");
    let original = runtime();
    let engine = original.engine;
    let bundled = engine
        .parent()
        .unwrap()
        .join("node_modules/playwright-core");
    let package = if bundled.is_dir() {
        bundled
    } else {
        root().join("node_modules/playwright-core")
    };
    let engine_source = std::fs::read_to_string(engine).unwrap();
    let package_path = serde_json::to_string(&package.to_string_lossy()).unwrap();
    let running = r#"emit("health", { status: "running", cleaned_up: false });"#;
    assert!(engine_source.contains(running));
    let instrumented = engine_source
        .replacen(
            r#"require("playwright-core")"#,
            &format!("require({package_path})"),
            1,
        )
        .replacen(
            running,
            &format!("{running}\n  await browser.close();\n  return;"),
            1,
        );
    std::fs::write(&wrapper, instrumented).unwrap();
    let mut rt = runtime();
    rt.engine = wrapper;
    let mut health = Vec::new();
    let crashed = browser::explore(
        &config(&a),
        &rt,
        AuthContext::default(),
        "p22-crash-test",
        Arc::new(AtomicBool::new(false)),
        &mut |event| {
            if event.kind == "health" {
                health.push(event.data.clone());
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(crashed.status, "interrupted", "browser health: {health:?}");
    assert!(crashed.cleaned_up);
    // Verify restart against the normal commerce page, not the cancellation fixture.
    let restarted = browser::explore(
        &config(&contract(server.1)),
        &runtime(),
        AuthContext::default(),
        "p22-manual-restart",
        Arc::new(AtomicBool::new(false)),
        &mut |_| Ok(()),
    )
    .unwrap();
    assert_eq!(restarted.status, "completed");
    assert!(restarted.cleaned_up);
}
