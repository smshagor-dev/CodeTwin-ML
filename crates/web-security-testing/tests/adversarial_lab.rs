use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
use web_security_testing::adversarial::*;

struct Lab {
    origin: String,
    stop: Arc<AtomicBool>,
    fixed: Arc<AtomicBool>,
    admin_open: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Lab {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let fixed = Arc::new(AtomicBool::new(false));
        let admin_open = Arc::new(AtomicBool::new(false));
        let admin_flag = admin_open.clone();
        let s = stop.clone();
        let f = fixed.clone();
        let state = Arc::new(Mutex::new(BTreeMap::<String, Value>::new()));
        let thread = thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(3)))
                            .unwrap();
                        handle(
                            &mut stream,
                            &state,
                            f.load(Ordering::SeqCst),
                            admin_flag.load(Ordering::SeqCst),
                        );
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            origin,
            stop,
            fixed,
            admin_open,
            thread: Some(thread),
        }
    }
    fn assessment(&self) -> Assessment {
        let mut a: Assessment = serde_json::from_str(include_str!(
            "../../../fixtures/p2-commerce-lab/contract.json"
        ))
        .unwrap();
        let old = a.sandbox_origin.clone();
        a.sandbox_origin = self.origin.clone();
        a.scope.target_url = self.origin.clone();
        for seed in a.source_seeds.iter_mut().chain(a.browser_seeds.iter_mut()) {
            seed.url = seed.url.replace(&old, &self.origin);
            seed.discovery_url = seed
                .discovery_url
                .as_ref()
                .map(|u| u.replace(&old, &self.origin));
        }
        a
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

fn handle(
    stream: &mut TcpStream,
    states: &Mutex<BTreeMap<String, Value>>,
    fixed: bool,
    admin_open: bool,
) {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            Err(_) => return,
        };
        if n == 0 {
            return;
        }
        bytes.extend_from_slice(&buf[..n]);
        if bytes.len() > 32768 {
            return;
        }
        if let Some(i) = bytes.windows(4).position(|x| x == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let header = String::from_utf8_lossy(&bytes[..split]).to_string();
    let length = header
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .and_then(|s| s.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    while bytes.len() < split + length {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            return;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    let mut first = header.lines().next().unwrap().split_whitespace();
    let method = first.next().unwrap();
    let path = first.next().unwrap();
    let token = header
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.trim())
        })
        .unwrap_or("");
    let (role, tenant) = match token {
        "Bearer synthetic-user-secret" => ("user", "tenant-a"),
        "Bearer synthetic-admin-secret" => ("admin", "tenant-a"),
        "Bearer synthetic-other-secret" => ("user", "tenant-b"),
        _ => ("anonymous", ""),
    };
    let body: Value = serde_json::from_slice(&bytes[split..split + length]).unwrap_or(json!({}));
    let mut code = 200;
    let mut content = "application/json";
    let response = if method == "GET" && path == "/" {
        content = "text/html";
        "<a href='/shop'>Shop</a><script src='/app.js'></script><a href='/openapi.json'>API</a>"
            .into()
    } else if path == "/app.js" {
        content = "application/javascript";
        "fetch('/legacy/cashback', {method:'POST'}); fetch('/admin/orders');".into()
    } else if path == "/openapi.json" {
        json!({"openapi":"3.0.0","info":{"title":"Synthetic lab","version":"1"},"paths":{"/admin/orders":{"get":{"responses":{"200":{"description":"Admin only"}}}}}}).to_string()
    } else if path == "/shop" {
        content = "text/html";
        "Synthetic shop".into()
    } else if path == "/admin/orders" {
        if role != "admin" && !admin_open {
            code = if role == "anonymous" { 401 } else { 403 };
        }
        json!({"allowed":role=="admin"||admin_open}).to_string()
    } else if path == "/tenant-a/orders" {
        code = if role == "anonymous" {
            401
        } else if tenant != "tenant-a" {
            403
        } else {
            200
        };
        json!({"tenant":"tenant-a","synthetic":true}).to_string()
    } else {
        let id = if path.starts_with("/state?case=") {
            path.trim_start_matches("/state?case=").to_string()
        } else {
            body["transaction_id"]
                .as_str()
                .unwrap_or("missing")
                .to_string()
        };
        let mut all = states.lock().unwrap();
        let state = all.entry(id).or_insert(
            json!({"phase":"created","paid":false,"credits":0,"refunded":false,"admin_count":0,"admin_role":"none"}),
        );
        if role == "anonymous" {
            code = 401;
        } else if path.starts_with("/state?case=") {
        } else if tenant != "tenant-a" || body["tenant"] != "tenant-a" {
            code = 403;
        } else if method != "POST" {
            code = 405;
        } else if path == "/pay" {
            if fixed && state["phase"] != "created" {
                code = 409;
            } else {
                state["paid"] = json!(true);
                state["phase"] = json!("settled");
            }
        } else if path == "/legacy/cashback" {
            if fixed
                && (!state["paid"].as_bool().unwrap()
                    || state["credits"].as_u64().unwrap() > 0
                    || state["phase"] != "settled")
            {
                code = 409;
            } else {
                state["credits"] = json!(state["credits"].as_u64().unwrap() + 1);
                state["phase"] = json!("rewarded");
            }
        } else if path == "/refund" {
            if !state["paid"].as_bool().unwrap()
                || state["refunded"] == true
                || state["phase"] != "settled"
            {
                code = 409;
            } else {
                state["refunded"] = json!(true);
                state["phase"] = json!("refunded");
            }
        } else if path == "/admin/reward" {
            if role != "admin" {
                code = 403;
            } else if state["phase"] != "created" {
                code = 409;
            } else {
                state["admin_count"] = json!(1);
                state["phase"] = json!("admin_rewarded");
                state["admin_role"] = json!(role);
            }
        } else {
            code = 404;
        }
        state.to_string()
    };
    let _=write!(stream,"HTTP/1.1 {code} Result\r\nContent-Type: {content}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",response.len());
}
fn cancellation() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

#[test]
fn discovers_hidden_route_and_verifies_cashback_exploit_then_fix() {
    let lab = Lab::new();
    let a = lab.assessment();
    if let Ok(path) = std::env::var("CODETWIN_P2_EXPORT") {
        std::fs::write(path, serde_json::to_string_pretty(&a).unwrap()).unwrap();
    }
    let plan = prepare(&a, cancellation()).unwrap();
    assert!(plan
        .routes
        .iter()
        .any(|r| r.url.ends_with("/legacy/cashback")
            && r.classifications.contains(&"legacy_candidate".into())));
    assert!(plan.coverage.contains_key("browser_observed_request"));
    assert!(plan
        .tests
        .iter()
        .any(|t| t.kind == "authorization_matrix" && t.identity_id == "anonymous"));
    let approval = Approval {
        digest: plan.digest.clone(),
        expires_ms: now_ms() + 120_000,
        state_changes_approved: true,
    };
    let vulnerable = execute(&a, &plan, &approval, "lab-vulnerable", cancellation()).unwrap();
    assert!(
        vulnerable.findings.iter().any(
            |f| f.rule == "payment_before_cashback" && f.confidence == "verified_backend_state"
        ),
        "{vulnerable:#?}"
    );
    assert!(vulnerable.findings.iter().any(|f| f.rule == "reward_once"));
    assert!(!vulnerable
        .findings
        .iter()
        .any(|f| f.rule == "backend_authorization" || f.rule == "admin_required"));
    let json = serde_json::to_string(&vulnerable).unwrap();
    assert!(!json.contains("synthetic-user-secret"));
    lab.fixed.store(true, Ordering::SeqCst);
    let fixed = execute(&a, &plan, &approval, "lab-fixed", cancellation()).unwrap();
    assert!(fixed.findings.is_empty(), "{fixed:#?}");
    assert!(
        fixed.results.iter().all(|r| r.status == "passed"),
        "{fixed:#?}"
    );
    let db = codetwin_core::Database::open_in_memory().unwrap();
    let store = codetwin_core::adversarial_store::AdversarialStore::new(&db);
    let session = codetwin_core::adversarial_store::AdversarialSession {
        id: "persisted-lab".into(),
        project_id: None,
        target_origin: lab.origin.clone(),
        plan_digest: plan.digest.clone(),
        status: "prepared".into(),
        created_ms: 1,
        updated_ms: 1,
        plan: serde_json::to_value(&plan).unwrap(),
        report: None,
        error: None,
    };
    store.create(&session).unwrap();
    store.start(&session.id, &plan.digest, 2).unwrap();
    store
        .finish(
            &session.id,
            "completed",
            Some(&serde_json::to_value(&vulnerable).unwrap()),
            None,
            3,
        )
        .unwrap();
    assert!(
        !store.get(&session.id).unwrap().unwrap().report.unwrap()["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn approval_tampering_missing_sandbox_and_scope_fail_closed() {
    let lab = Lab::new();
    let mut a = lab.assessment();
    let mut plan = prepare(&a, cancellation()).unwrap();
    let approval = Approval {
        digest: plan.digest.clone(),
        expires_ms: now_ms() + 120_000,
        state_changes_approved: true,
    };
    plan.tests[0].path = "/pay".into();
    assert!(execute(&a, &plan, &approval, "tampered", cancellation()).is_err());
    a.scope.authorization_confirmed = false;
    assert!(prepare(&a, cancellation()).is_err());
    a.scope.authorization_confirmed = true;
    a.synthetic_data_confirmed = false;
    let plan = prepare(&a, cancellation()).unwrap();
    let approval = Approval {
        digest: plan.digest.clone(),
        ..approval
    };
    let r = execute(&a, &plan, &approval, "no-sandbox", cancellation()).unwrap();
    assert!(r
        .results
        .iter()
        .filter(|r| r.method == "POST")
        .all(|r| r.status == "skipped"));
    assert!(r.findings.is_empty());
    let expired = Approval {
        expires_ms: 1,
        ..approval
    };
    assert!(execute(&a, &plan, &expired, "expired", cancellation()).is_err());
    a.workflows[0].transitions[0].prerequisites = vec!["cashback".into()];
    assert!(prepare(&a, cancellation()).is_err());
}

#[test]
fn authorization_matrix_detects_backend_role_bypass_then_passes_after_fix() {
    let lab = Lab::new();
    lab.admin_open.store(true, Ordering::SeqCst);
    let mut a = lab.assessment();
    a.workflows.clear();
    let plan = prepare(&a, cancellation()).unwrap();
    let approval = Approval {
        digest: plan.digest.clone(),
        expires_ms: now_ms() + 120000,
        state_changes_approved: false,
    };
    let broken = execute(&a, &plan, &approval, "lab-admin-open", cancellation()).unwrap();
    assert_eq!(
        broken
            .findings
            .iter()
            .filter(|f| f.rule == "backend_authorization")
            .count(),
        3
    );
    lab.admin_open.store(false, Ordering::SeqCst);
    let fixed = execute(&a, &plan, &approval, "lab-admin-fixed", cancellation()).unwrap();
    assert!(fixed.findings.is_empty());
    assert!(fixed.results.iter().all(|r| r.status == "passed"));
    let cancelled = Arc::new(AtomicBool::new(true));
    let stopped = execute(&a, &plan, &approval, "lab-cancelled", cancelled).unwrap();
    assert_eq!(stopped.status, "cancelled");
    assert_eq!(stopped.requests_used, 0);
    a.scope.allowed_subdomains.push("outside.invalid".into());
    assert!(prepare(&a, cancellation()).is_err());
}
