//! P2.7 relationship policies end to end against an in-process document service that
//! enforces the documented sharing rules correctly: co-owners, organization roles,
//! inherited folder shares, an explicit deny, an expired share, delegation capped by the
//! delegator, revocation, ownership transfer and membership removal. The expected outcomes
//! are written from those rules, not from CodeTwin output.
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

type Share = (
    &'static str,
    &'static str,
    &'static str,
    Vec<&'static str>,
    bool,
);

#[derive(Clone)]
struct Docs {
    owners: BTreeMap<&'static str, Vec<&'static str>>,
    /// (id, subject, doc, actions, inherit)
    shares: Vec<Share>,
    members: BTreeMap<&'static str, &'static str>,
    titles: BTreeMap<&'static str, String>,
}
impl Docs {
    fn seeded() -> Self {
        Self {
            owners: BTreeMap::from([
                ("f1", vec!["alice"]),
                ("d1", vec!["alice", "bob"]),
                ("d2", vec!["alice"]),
                ("d3", vec!["alice"]),
            ]),
            shares: vec![
                ("g-folder", "eve", "f1", vec!["read"], true),
                ("g-org", "org:acme", "d1", vec!["read", "update"], false),
                ("g-del", "fay", "d1", vec!["read", "update"], false),
            ],
            members: BTreeMap::from([("cora", "editor"), ("dan", "viewer")]),
            titles: BTreeMap::new(),
        }
    }
    fn parent(doc: &str) -> Option<&'static str> {
        ["d1", "d2"].contains(&doc).then_some("f1")
    }
    /// The service's own implementation of its documented sharing rules.
    fn allows(&self, user: &str, doc: &str, action: &str) -> bool {
        if self.owners.get(doc).is_some_and(|o| o.contains(&user)) {
            return true;
        }
        if user == "eve" && doc == "d2" {
            return false; // explicit deny on the secret
        }
        let role_ok = |role: &str| match role {
            "editor" => ["read", "update"].contains(&action),
            "viewer" => action == "read",
            _ => false,
        };
        for (_, subject, on, actions, inherit) in &self.shares {
            let applies = *on == doc || (*inherit && Self::parent(doc) == Some(*on));
            if !applies || !actions.contains(&action) {
                continue;
            }
            match subject.strip_prefix("org:") {
                Some(_) if self.members.get(user).is_some_and(|r| role_ok(r)) => return true,
                None if *subject == user => return true,
                _ => {}
            }
        }
        doc == "d3" && self.members.get(user).is_some_and(|r| role_ok(r))
    }
}

#[derive(Default)]
struct Knobs {
    reset_fails: AtomicBool,
    oracle_down: AtomicBool,
    server_error: AtomicBool,
}
struct Service {
    origin: String,
    knobs: Arc<Knobs>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Drop for Service {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
impl Service {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let knobs = Arc::new(Knobs::default());
        let state = Arc::new(Mutex::new(Docs::seeded()));
        let (s, k) = (stop.clone(), knobs.clone());
        let thread = thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(3)))
                            .unwrap();
                        handle(&mut stream, &state, &k);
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
            knobs,
            stop,
            thread: Some(thread),
        }
    }
}

fn handle(stream: &mut TcpStream, state: &Mutex<Docs>, knobs: &Knobs) {
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let split = loop {
        let Ok(n) = stream.read(&mut buf) else { return };
        if n == 0 {
            return;
        }
        bytes.extend_from_slice(&buf[..n]);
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
        let Ok(n) = stream.read(&mut buf) else { return };
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    let body: Value = serde_json::from_slice(&bytes[split..]).unwrap_or(Value::Null);
    let mut line = header.lines().next().unwrap_or_default().split_whitespace();
    let (method, path) = (
        line.next().unwrap_or_default(),
        line.next().unwrap_or_default(),
    );
    let user = header.lines().find_map(|l| {
        let (name, value) = l.split_once(':')?;
        name.eq_ignore_ascii_case("authorization")
            .then(|| value.trim().strip_prefix("Bearer t-"))
            .flatten()
    });
    let (status, out) = route(method, path, user, &body, state, knobs);
    let text = out.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
}

fn known(user: &str) -> Option<&'static str> {
    ["alice", "bob", "cora", "dan", "eve", "fay", "foreign"]
        .into_iter()
        .find(|u| *u == user)
}

fn route(
    method: &str,
    path: &str,
    user: Option<&str>,
    body: &Value,
    state: &Mutex<Docs>,
    knobs: &Knobs,
) -> (u16, Value) {
    let Some(user) = user.and_then(known) else {
        return (401, json!({"error":"unauthenticated"}));
    };
    let mut docs = state.lock().unwrap();
    if knobs.server_error.load(Ordering::SeqCst) && path.starts_with("/api/docs/") {
        return (500, json!({"error":"unavailable"}));
    }
    let segments: Vec<&str> = path.trim_start_matches("/api/").split('/').collect();
    let doc_key = |docs: &Docs, d: &str| docs.owners.keys().find(|k| **k == d).copied();
    match (method, segments.as_slice()) {
        ("POST", ["lab", "reset"]) => {
            if knobs.reset_fails.load(Ordering::SeqCst) {
                return (503, json!({}));
            }
            *docs = Docs::seeded();
            (204, json!({}))
        }
        ("GET", ["lab", "docs", doc]) => {
            if knobs.oracle_down.load(Ordering::SeqCst) {
                return (503, json!({}));
            }
            match docs.owners.get(*doc) {
                Some(owners) => (
                    200,
                    json!({"exists":true,"owners":owners,"title":docs.titles.get(doc),
                    "shares":docs.shares.iter().filter(|s| s.2 == *doc).map(|s| s.0).collect::<Vec<_>>()}),
                ),
                None => (200, json!({"exists":false})),
            }
        }
        ("GET" | "PATCH", ["docs", doc]) => {
            let Some(doc) = doc_key(&docs, doc) else {
                return (404, json!({}));
            };
            let action = if method == "GET" { "read" } else { "update" };
            if !docs.allows(user, doc, action) {
                return (403, json!({"error":"forbidden"}));
            }
            if method == "PATCH" {
                let title = body["title"].as_str().unwrap_or_default().to_string();
                docs.titles.insert(doc, title);
            }
            (200, json!({"doc":doc}))
        }
        ("DELETE", ["shares", id]) => {
            let Some(pos) = docs.shares.iter().position(|s| s.0 == *id) else {
                return (404, json!({}));
            };
            if !docs.owners[docs.shares[pos].2].contains(&user) {
                return (403, json!({}));
            }
            docs.shares.remove(pos);
            (204, json!({}))
        }
        ("POST", ["docs", doc, "transfer"]) => {
            let to = body["to"].as_str().and_then(known);
            match (docs.owners.get_mut(*doc), to) {
                (Some(o), Some(to)) if o.contains(&user) => {
                    *o = vec![to];
                    (200, json!({}))
                }
                (Some(_), _) => (403, json!({})),
                _ => (404, json!({})),
            }
        }
        ("DELETE", ["orgs", "acme", "members", member]) if user == "alice" => {
            docs.members.retain(|m, _| m != member);
            (204, json!({}))
        }
        _ => (404, json!({"error":"not found"})),
    }
}

fn assessment(origin: &str) -> Assessment {
    let mut a: Assessment = serde_json::from_str(include_str!(
        "../../../fixtures/p25-laravel-lab/contract.json"
    ))
    .unwrap();
    a.authorization.clear();
    a.workflows.clear();
    a.scope.target_url = format!("{origin}/api/");
    a.sandbox_origin = origin.into();
    a.scope.excluded_paths.clear();
    let ident = |id: &str, role: &str, tenant: &str| {
        json!({"id":id,"role":role,"tenant":tenant,"synthetic":true,
            "auth":{"cookie_header":null,"bearer_token":(role != "anonymous").then(|| format!("t-{id}")),"custom_headers":[]}})
    };
    a.identities = serde_json::from_value(json!([
        ident("alice", "user", "t1"),
        ident("bob", "user", "t1"),
        ident("cora", "user", "t1"),
        ident("dan", "user", "t1"),
        ident("eve", "user", "t1"),
        ident("fay", "user", "t1"),
        ident("foreign", "user", "t2"),
        ident("anon", "anonymous", "t1")
    ]))
    .unwrap();
    let oracle = "/api/lab/docs/{{resource}}";
    a.access = Some(serde_json::from_value(json!({
        "organizations":[{"id":"acme","tenant":"t1"}],
        "memberships":[
            {"identity":"cora","organization":"acme","role":"editor"},
            {"identity":"dan","organization":"acme","role":"viewer"}
        ],
        "role_actions":{"editor":["read","update"],"viewer":["read"]},
        "resources":[
            {"id":"folder","kind":"doc","reference":"f1","tenant":"t1","organization":"acme","owners":["alice"],"oracle":oracle,"exists_pointer":"/exists"},
            {"id":"shared","kind":"doc","reference":"d1","tenant":"t1","organization":"acme","owners":["alice","bob"],"parent":"folder","oracle":oracle,"exists_pointer":"/exists",
             "attest":[{"pointer":"/owners","equals":["alice","bob"]}]},
            {"id":"secret","kind":"doc","reference":"d2","tenant":"t1","organization":"acme","owners":["alice"],"parent":"folder","oracle":oracle,"exists_pointer":"/exists"},
            {"id":"team","kind":"doc","reference":"d3","tenant":"t1","organization":"acme","owners":["alice"],"visibility":"organization","oracle":oracle,"exists_pointer":"/exists"}
        ],
        "grants":[
            {"id":"g-folder","subject":"identity:eve","resource":"folder","actions":["read"],"inherit":true},
            {"id":"g-org","subject":"organization:acme","resource":"shared","actions":["read","update"]},
            {"id":"g-old","subject":"identity:dan","resource":"secret","actions":["read"],"expires_ms":1000},
            {"id":"g-del","subject":"identity:fay","resource":"shared","actions":["read","update"],"delegated_by":"bob"},
            {"id":"g-over","subject":"identity:fay","resource":"secret","actions":["read"],"delegated_by":"eve"}
        ],
        "denies":[{"id":"no-secret","subject":"identity:eve","resource":"secret","actions":["read"]}],
        "operations":[
            {"id":"read","method":"GET","path":"/api/docs/{{resource}}","kind":"doc","action":"read"},
            {"id":"update","method":"PATCH","path":"/api/docs/{{resource}}","kind":"doc","action":"update","body":{"title":"synthetic"}}
        ],
        "changes":[
            {"id":"revoke-eve","step":{"actor":"alice","method":"DELETE","path":"/api/shares/g-folder"},"effect":{"type":"revoke","grant":"g-folder"}},
            {"id":"give-team","step":{"actor":"alice","method":"POST","path":"/api/docs/d3/transfer","body":{"to":"bob"}},
             "effect":{"type":"transfer","resource":"team","to":"bob"},"attest_after":[{"pointer":"/owners","equals":["bob"]}]},
            {"id":"remove-dan","step":{"actor":"alice","method":"DELETE","path":"/api/orgs/acme/members/dan"},"effect":{"type":"remove_membership","identity":"dan","organization":"acme"}}
        ],
        "reset":{"actor":"alice","method":"POST","path":"/api/lab/reset"}
    })).unwrap());
    a
}

fn approve(plan: &AccessPlan) -> Approval {
    Approval {
        digest: plan.digest.clone(),
        expires_ms: now_ms() + 600_000,
        state_changes_approved: true,
    }
}
fn run(a: &Assessment, cancel: Arc<AtomicBool>) -> (AccessPlan, Result<AccessReport, String>) {
    let plan = access_plan(a, now_ms()).unwrap();
    let report = execute_access(
        a,
        &plan,
        &approve(&plan),
        "p27-access",
        cancel,
        &mut |_, _| Ok(()),
    );
    (plan, report)
}
/// Reduces the contract to read checks on the named resources, without changes.
fn reads_only(a: &mut Assessment, keep: &[&str]) {
    let p = a.access.as_mut().unwrap();
    p.changes.clear();
    p.operations.truncate(1);
    p.resources.retain(|r| keep.contains(&r.id.as_str()));
    p.grants.retain(|g| keep.contains(&g.resource.as_str()));
    p.denies.retain(|d| keep.contains(&d.resource.as_str()));
    for r in &mut p.resources {
        if r.parent.as_deref().is_some_and(|x| !keep.contains(&x)) {
            r.parent = None;
        }
    }
}

/// Mandatory scenarios 1–6 on a service that enforces the documented rules: co-owners,
/// same-tenant non-owner, delegation scope, inherited share versus explicit deny, expiry,
/// revocation, transfer, membership removal and anonymous access. Every decidable case
/// must pass, and every one must have been decided over HTTP.
#[test]
fn shared_resources_follow_the_declared_policy_end_to_end() {
    let svc = Service::start();
    let a = assessment(&svc.origin);
    let (plan, report) = run(&a, Arc::new(AtomicBool::new(false)));
    let report = report.unwrap();
    assert!(
        report.attestations.iter().all(|x| x.status == "attested"),
        "{:?}",
        report.attestations
    );
    let bad: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.status != "passed")
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    let expect = |i: &str, r: &str, act: &str, d: Decision| {
        let p = plan
            .permissions
            .iter()
            .find(|p| p.identity == i && p.resource == r && p.action == act)
            .unwrap();
        assert_eq!(p.decision, d, "{i} {act} {r}: {:?}", p.basis);
        // The (relation, role, tenant side) class this permission belongs to was executed.
        assert!(
            report.results.iter().any(|x| x.kind == "policy_matrix"
                && x.resource == r
                && x.action == act
                && x.relation == p.relation
                && x.status == "passed"),
            "{i} {act} {r} ({}) untested",
            p.relation
        );
    };
    expect("bob", "shared", "update", Decision::Allow); // co-owner
    expect("bob", "secret", "read", Decision::Deny); // same tenant, not owner
    expect("fay", "shared", "update", Decision::Allow); // delegated by a co-owner
    expect("fay", "secret", "read", Decision::Deny); // delegator lacks it
    expect("eve", "shared", "read", Decision::Allow); // inherited folder share
    expect("eve", "secret", "read", Decision::Deny); // explicit deny beats inheritance
    expect("dan", "secret", "read", Decision::Deny); // expired share
    expect("dan", "shared", "update", Decision::Deny); // viewer role scope
    expect("cora", "team", "update", Decision::Allow); // organization visibility, editor
    expect("foreign", "shared", "read", Decision::Deny);
    expect("anon", "shared", "read", Decision::Deny);
    for change in ["revoke-eve", "give-team", "remove-dan"] {
        let after: Vec<_> = report
            .results
            .iter()
            .filter(|r| r.change.as_deref() == Some(change) && r.phase.as_deref() == Some("after"))
            .collect();
        assert!(
            !after.is_empty() && after.iter().all(|r| r.status == "passed"),
            "{change}: {after:#?}"
        );
    }
    let eve = report
        .results
        .iter()
        .find(|r| {
            r.change.as_deref() == Some("revoke-eve")
                && r.identity_id == "eve"
                && r.phase.as_deref() == Some("after")
        })
        .unwrap();
    assert_eq!(
        (eve.expected, eve.response_status),
        (Decision::Deny, Some(403))
    );
    let cov = access_coverage(&a, &plan, Some(&report));
    assert_eq!(cov.dimensions["lifecycle"].len(), 3);
    // `CODETWIN_P27_FIXTURE_OUT=<file>` saves this run in the desktop's persisted shape.
    if let Ok(out) = std::env::var("CODETWIN_P27_FIXTURE_OUT") {
        let mut value = serde_json::to_value(&report).unwrap();
        value["coverage"] = serde_json::to_value(&cov).unwrap();
        let run = json!({"id":"ac-fixture","created_ms":report.finished_ms,"status":report.status,
            "findings":report.findings.len(),"plan":plan,"report":value,"error":null});
        std::fs::write(out, serde_json::to_string_pretty(&run).unwrap()).unwrap();
    }
    assert!(cov.dimensions["relation"]["delegate"].passed >= 1);
    assert!(cov.dimensions["relation"]["explicit_deny"].passed >= 1);
    assert!(cov.reasons.is_empty(), "{:?}", cov.reasons);
}

/// When the owner's contract is stricter than the service, the disagreement is reported as
/// an observed finding carrying the contract's basis for the expected denial.
#[test]
fn access_beyond_the_declared_policy_is_reported() {
    let svc = Service::start();
    let mut a = assessment(&svc.origin);
    reads_only(&mut a, &["folder", "shared"]);
    let p = a.access.as_mut().unwrap();
    // The contract omits the folder share the service still holds for Eve.
    p.grants.retain(|g| g.id != "g-folder");
    let (_, report) = run(&a, Arc::new(AtomicBool::new(false)));
    let report = report.unwrap();
    let failed: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.status == "failed")
        .map(|r| (r.identity_id.as_str(), r.resource.as_str()))
        .collect();
    assert!(failed.contains(&("eve", "shared")), "{failed:?}");
    assert!(report
        .findings
        .iter()
        .all(|f| f.rule == "object_authorization" && f.expected.starts_with("deny (")));
}

#[test]
fn unattested_or_unavailable_state_is_inconclusive_never_passed() {
    let svc = Service::start();
    let mut a = assessment(&svc.origin);
    reads_only(&mut a, &["folder", "shared"]);
    let p = a.access.as_mut().unwrap();
    // The contract claims Alice alone owns the shared document; the oracle disagrees.
    p.resources[1].attest =
        vec![serde_json::from_value(json!({"pointer":"/owners","equals":["alice"]})).unwrap()];
    p.resources[1].owners = vec!["alice".into()];
    p.grants.retain(|g| g.id != "g-del");
    let (_, report) = run(&a, Arc::new(AtomicBool::new(false)));
    let report = report.unwrap();
    let shared: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.resource == "shared")
        .collect();
    assert!(
        !shared.is_empty()
            && shared.iter().all(|r| r.status == "inconclusive"
                && r.reason.as_deref().unwrap().contains("not attested")),
        "{shared:#?}"
    );
    assert!(report.findings.is_empty());
    svc.knobs.oracle_down.store(true, Ordering::SeqCst);
    let (_, report) = run(&a, Arc::new(AtomicBool::new(false)));
    let report = report.unwrap();
    assert!(
        report.results.iter().all(|r| r.status == "inconclusive"),
        "{:#?}",
        report.results
    );
    assert!(report
        .attestations
        .iter()
        .all(|x| x.status == "unavailable"));
}

#[test]
fn server_errors_are_not_authorization_evidence() {
    let svc = Service::start();
    let mut a = assessment(&svc.origin);
    reads_only(&mut a, &["folder"]);
    svc.knobs.server_error.store(true, Ordering::SeqCst);
    let (_, report) = run(&a, Arc::new(AtomicBool::new(false)));
    let report = report.unwrap();
    // Anonymous callers are refused (401) before the failing handler; everyone else got 500.
    for r in &report.results {
        if r.identity_id == "anon" {
            assert_eq!(
                (r.status.as_str(), r.response_status),
                ("passed", Some(401))
            );
        } else {
            assert_eq!(r.status, "inconclusive", "{r:?}");
            assert_eq!(r.response_status, Some(500));
        }
    }
    assert!(report.findings.is_empty());
}

#[test]
fn a_failed_reset_stops_before_any_case_runs_on_altered_state() {
    let svc = Service::start();
    let mut a = assessment(&svc.origin);
    reads_only(&mut a, &["folder"]);
    svc.knobs.reset_fails.store(true, Ordering::SeqCst);
    let (_, report) = run(&a, Arc::new(AtomicBool::new(false)));
    assert!(report.unwrap_err().contains("reset"));
}

#[test]
fn cancellation_stale_approvals_and_edited_contracts_are_refused() {
    let svc = Service::start();
    let mut a = assessment(&svc.origin);
    reads_only(&mut a, &["folder"]);
    let (_, report) = run(&a, Arc::new(AtomicBool::new(true)));
    let report = report.unwrap();
    assert_eq!(report.status, "cancelled");
    assert!(report.results.iter().all(|r| r.status == "skipped"));
    let plan = access_plan(&a, now_ms()).unwrap();
    let mut stale = approve(&plan);
    stale.expires_ms = now_ms() - 1;
    let go = || Arc::new(AtomicBool::new(false));
    assert!(execute_access(&a, &plan, &stale, "p27-x", go(), &mut |_, _| Ok(())).is_err());
    let mut edited = a.clone();
    edited.access.as_mut().unwrap().resources[0]
        .owners
        .push("bob".into());
    assert!(execute_access(
        &edited,
        &plan,
        &approve(&plan),
        "p27-x",
        go(),
        &mut |_, _| Ok(())
    )
    .is_err());
}

#[test]
fn malformed_policies_are_rejected() {
    let base = assessment("http://127.0.0.1:9095");
    let cases: [(&str, fn(&mut RelationshipPolicy)); 6] = [
        ("unknown member", |p| {
            p.memberships[0].identity = "ghost".into()
        }),
        ("grant subject", |p| {
            p.grants[0].subject = "team:acme".into()
        }),
        ("unknown delegator", |p| {
            p.grants[3].delegated_by = Some("ghost".into())
        }),
        ("revoke unknown grant", |p| {
            p.changes[0].effect =
                serde_json::from_value(json!({"type":"revoke","grant":"nope"})).unwrap()
        }),
        ("reset is a read", |p| {
            p.reset.as_mut().unwrap().method = "GET".into()
        }),
        ("bad reference", |p| {
            p.resources[0].reference = "../x".into()
        }),
    ];
    for (name, mutate) in cases {
        let mut a = base.clone();
        mutate(a.access.as_mut().unwrap());
        assert!(assessment_digest(&a).is_err(), "{name} was accepted");
    }
    assert!(assessment_digest(&base).is_ok());
}

#[test]
fn contracts_without_an_access_policy_keep_their_digest() {
    let raw = include_str!("../../../fixtures/p25-laravel-lab/contract.json");
    let a: Assessment = serde_json::from_str(raw).unwrap();
    assert!(a.access.is_none());
    assert!(!serde_json::to_string(&a).unwrap().contains("\"access\""));
    assert!(access_plan(&a, now_ms())
        .unwrap_err()
        .contains("no access policy"));
}
