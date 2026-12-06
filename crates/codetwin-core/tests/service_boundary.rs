//! Service-boundary (REST) relationships produced by the real `ProjectIndexService` scan.

use codetwin_core::{service_boundary, Database, ProjectIndexService};
use std::fs;

fn rest_edges(
    db: &Database,
    project_id: &str,
    run_id: &str,
) -> Vec<(String, Option<String>, Option<String>)> {
    service_boundary::list_edges(db.connection(), project_id, run_id)
        .unwrap()
        .into_iter()
        .filter(|e| e.category == "rest")
        .map(|e| (e.resolution_state, e.target_relative_path, e.route_template))
        .collect()
}

#[test]
fn real_scan_resolves_ts_client_to_python_fastapi_route_with_rescan_and_isolation() {
    let dir = tempfile::tempdir().unwrap();
    // A Python FastAPI server exposing a parameterized route.
    fs::write(
        dir.path().join("server.py"),
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get(\"/users/{id}\")\ndef get_user(id: int):\n    return {\"id\": id}\n",
    )
    .unwrap();
    // A TypeScript client calling it, plus an external call (negative control).
    fs::write(
        dir.path().join("client.ts"),
        "export async function loadUser(id: string) {\n  const r = await fetch(`/users/${id}`);\n  const ext = await fetch('https://api.github.com/repos');\n  return r;\n}\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let edges_a = rest_edges(&db, &a.project_id, &a.run_id);
    // The relative /users/${id} call resolves to the FastAPI route.
    let resolved = edges_a
        .iter()
        .find(|(_, target, _)| target.as_deref() == Some("server.py"))
        .expect("TS client resolves to the Python server route");
    assert_eq!(resolved.0, "resolved");
    assert_eq!(resolved.2.as_deref(), Some("/users/{id}"));
    // The external github call is unresolved with no invented target.
    assert!(
        edges_a
            .iter()
            .any(|(state, target, _)| state == "unresolved" && target.is_none()),
        "the external API call is unresolved with no invented target"
    );

    // The service-analysis execution record is a real completed outcome.
    let run = service_boundary::load_run(db.connection(), &a.project_id, &a.run_id, "rest")
        .unwrap()
        .expect("rest execution record");
    assert_eq!(run.state, "completed");

    // Rescan B: change the SERVER route; the TS client is UNCHANGED. The
    // full-snapshot rescan re-resolves the unchanged client → unresolved.
    fs::write(
        dir.path().join("server.py"),
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get(\"/accounts/{id}\")\ndef get_account(id: int):\n    return {\"id\": id}\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    assert_ne!(a.run_id, b.run_id);
    // The /users/${id} client no longer matches any route, so no edge in B
    // resolves to the old template.
    let b_resolves_old_route =
        service_boundary::list_edges(db.connection(), &b.project_id, &b.run_id)
            .unwrap()
            .into_iter()
            .any(|e| e.category == "rest" && e.route_template.as_deref() == Some("/users/{id}"));
    assert!(
        !b_resolves_old_route,
        "the removed route no longer resolves the unchanged client"
    );

    // Historical run A is immutable.
    let edges_a_again = rest_edges(&db, &a.project_id, &a.run_id);
    assert!(
        edges_a_again
            .iter()
            .any(|(state, target, tpl)| state == "resolved"
                && target.as_deref() == Some("server.py")
                && tpl.as_deref() == Some("/users/{id}")),
        "A's history is unchanged by the rescan"
    );
}

#[test]
fn real_scan_resolves_go_grpc_client_to_proto_service() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("greeter.proto"),
        "syntax = \"proto3\";\npackage demo;\nservice Greeter {\n  rpc SayHello (HelloReq) returns (HelloResp);\n}\nmessage HelloReq { string name = 1; }\nmessage HelloResp { string msg = 1; }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("client.go"),
        "package main\nimport \"context\"\nfunc run(conn interface{}, ctx context.Context){\n  c := demo.NewGreeterClient(conn)\n  _, _ = c.SayHello(ctx, &demo.HelloReq{})\n}\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let grpc: Vec<_> = service_boundary::list_edges(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .into_iter()
        .filter(|e| e.category == "grpc")
        .collect();
    assert_eq!(grpc.len(), 1, "one gRPC call edge");
    assert_eq!(grpc[0].resolution_state, "resolved");
    assert_eq!(
        grpc[0].target_relative_path.as_deref(),
        Some("greeter.proto")
    );
    assert_eq!(
        grpc[0].route_template.as_deref(),
        Some("demo.Greeter/SayHello")
    );
    assert!(grpc[0].confidence < 1.0, "structural, not a confirmed vuln");

    // The gRPC category has its own completed execution record.
    let run = service_boundary::load_run(db.connection(), &a.project_id, &a.run_id, "grpc")
        .unwrap()
        .expect("grpc execution record");
    assert_eq!(run.state, "completed");

    // Rescan B: remove the RPC from the .proto; the Go client is UNCHANGED.
    fs::write(
        dir.path().join("greeter.proto"),
        "syntax = \"proto3\";\npackage demo;\nservice Greeter {\n  rpc Other (HelloReq) returns (HelloResp);\n}\nmessage HelloReq { string name = 1; }\nmessage HelloResp { string msg = 1; }\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let grpc_b: Vec<_> = service_boundary::list_edges(db.connection(), &b.project_id, &b.run_id)
        .unwrap()
        .into_iter()
        .filter(|e| e.category == "grpc")
        .collect();
    assert_eq!(
        grpc_b[0].resolution_state, "unresolved",
        "removed RPC → unchanged client unresolved"
    );

    // Historical A immutable.
    let grpc_a_again: Vec<_> =
        service_boundary::list_edges(db.connection(), &a.project_id, &a.run_id)
            .unwrap()
            .into_iter()
            .filter(|e| e.category == "grpc")
            .collect();
    assert_eq!(
        grpc_a_again[0].resolution_state, "resolved",
        "A's history is immutable"
    );
}

#[test]
fn real_scan_resolves_node_ipc_fork_to_worker() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("main.js"),
        "const cp = require('child_process');\nconst child = cp.fork('./worker.js');\nchild.send({ task: 'run' });\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("worker.js"),
        "process.on('message', (m) => {\n  console.log(m.task);\n});\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let ipc: Vec<_> = service_boundary::list_edges(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .into_iter()
        .filter(|e| e.category == "ipc")
        .collect();
    assert_eq!(ipc.len(), 1, "one IPC fork edge");
    assert_eq!(ipc[0].resolution_state, "resolved");
    assert_eq!(ipc[0].target_relative_path.as_deref(), Some("worker.js"));
    assert_eq!(ipc[0].trust_boundary, "same_host_ipc");
    assert!(ipc[0].confidence < 1.0, "structural, not a confirmed vuln");

    let run = service_boundary::load_run(db.connection(), &a.project_id, &a.run_id, "ipc")
        .unwrap()
        .expect("ipc execution record");
    assert_eq!(run.state, "completed");

    // Rescan B: remove the worker's message handler; the sender is unchanged.
    fs::write(dir.path().join("worker.js"), "function noop(){}\n").unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let ipc_b: Vec<_> = service_boundary::list_edges(db.connection(), &b.project_id, &b.run_id)
        .unwrap()
        .into_iter()
        .filter(|e| e.category == "ipc")
        .collect();
    assert_eq!(
        ipc_b[0].resolution_state, "unresolved",
        "removed receiver → unchanged sender unresolved"
    );

    // Historical A immutable.
    let ipc_a_again: Vec<_> =
        service_boundary::list_edges(db.connection(), &a.project_id, &a.run_id)
            .unwrap()
            .into_iter()
            .filter(|e| e.category == "ipc")
            .collect();
    assert_eq!(
        ipc_a_again[0].resolution_state, "resolved",
        "A's history is immutable"
    );
}

/// Every (category, state, target, route_template) for a run, as a sortable set.
fn snapshot(
    db: &Database,
    pid: &str,
    rid: &str,
) -> Vec<(String, String, Option<String>, Option<String>)> {
    let mut v: Vec<_> = service_boundary::list_edges(db.connection(), pid, rid)
        .unwrap()
        .into_iter()
        .map(|e| {
            (
                e.category,
                e.resolution_state,
                e.target_relative_path,
                e.route_template,
            )
        })
        .collect();
    v.sort();
    v
}

fn cat_state(snap: &[(String, String, Option<String>, Option<String>)], cat: &str) -> Vec<String> {
    snap.iter()
        .filter(|e| e.0 == cat)
        .map(|e| e.1.clone())
        .collect()
}

fn run_state(db: &Database, pid: &str, rid: &str, cat: &str) -> String {
    service_boundary::load_run(db.connection(), pid, rid, cat)
        .unwrap()
        .map(|r| r.state)
        .unwrap_or_else(|| "<none>".to_string())
}

#[test]
fn full_abc_acceptance_rest_grpc_ipc_across_three_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let w = |name: &str, body: &str| fs::write(dir.path().join(name), body).unwrap();

    // ---- Scan A: everything resolves ----
    w(
        "client.ts",
        "export async function load(id: string){\n  const r = await fetch(`/users/${id}`);\n  const ext = await fetch('https://api.github.com/x');\n  return r;\n}\n",
    );
    w(
        "server.py",
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get(\"/users/{id}\")\ndef get_user(id: int):\n    return {}\n",
    );
    w(
        "greeter.proto",
        "syntax=\"proto3\";\npackage demo;\nservice Greeter { rpc SayHello (Req) returns (Resp); }\nmessage Req{}\nmessage Resp{}\n",
    );
    w(
        "grpc_client.go",
        "package main\nfunc run(conn interface{}, ctx interface{}){\n  c := demo.NewGreeterClient(conn)\n  _, _ = c.SayHello(ctx, &demo.Req{})\n}\n",
    );
    w("main.js", "const cp = require('child_process');\nconst child = cp.fork('./worker.js');\nchild.send({});\n");
    w("worker.js", "process.on('message', (m) => { use(m); });\n");

    let db = Database::open_in_memory().unwrap();
    let svc = ProjectIndexService::new(&db);
    let a = svc.index_project(dir.path()).unwrap();
    let snap_a = snapshot(&db, &a.project_id, &a.run_id);

    // REST: /users resolved to server.py + an external unresolved edge.
    assert!(snap_a
        .iter()
        .any(|e| e.0 == "rest" && e.1 == "resolved" && e.2.as_deref() == Some("server.py")));
    assert!(
        snap_a
            .iter()
            .any(|e| e.0 == "rest" && e.1 == "unresolved" && e.2.is_none()),
        "external call unresolved"
    );
    // gRPC resolved to the proto.
    assert!(snap_a.iter().any(|e| e.0 == "grpc"
        && e.1 == "resolved"
        && e.3.as_deref() == Some("demo.Greeter/SayHello")));
    // IPC resolved to the worker.
    assert!(snap_a
        .iter()
        .any(|e| e.0 == "ipc" && e.1 == "resolved" && e.2.as_deref() == Some("worker.js")));
    // Each category has its own completed execution record.
    for cat in ["rest", "grpc", "ipc"] {
        assert_eq!(
            run_state(&db, &a.project_id, &a.run_id, cat),
            "completed",
            "cat {cat} completed in A"
        );
    }

    // ---- Scan B: servers change, clients unchanged → re-resolve, no stale edges ----
    w("server.py", "from fastapi import FastAPI\napp = FastAPI()\n@app.get(\"/accounts/{id}\")\ndef get_acct(id: int):\n    return {}\n");
    w("greeter.proto", "syntax=\"proto3\";\npackage demo;\nservice Greeter { rpc Other (Req) returns (Resp); }\nmessage Req{}\nmessage Resp{}\n");
    w("worker.js", "function noop(){}\n"); // receiver removed
    let b = svc.index_project(dir.path()).unwrap();
    let snap_b = snapshot(&db, &b.project_id, &b.run_id);
    // The unchanged clients now resolve to nothing (routes/RPC/receiver gone).
    assert!(
        cat_state(&snap_b, "rest").iter().any(|s| s == "unresolved"),
        "REST unresolved in B"
    );
    assert!(
        !snap_b
            .iter()
            .any(|e| e.0 == "rest" && e.3.as_deref() == Some("/users/{id}")),
        "no stale /users route edge in B"
    );
    assert_eq!(
        cat_state(&snap_b, "grpc"),
        vec!["unresolved".to_string()],
        "gRPC unresolved in B"
    );
    assert_eq!(
        cat_state(&snap_b, "ipc"),
        vec!["unresolved".to_string()],
        "IPC unresolved in B"
    );

    // ---- Scan C: restore RPC, add an AMBIGUOUS duplicate route, change IPC endpoint ----
    w("server.py", "from fastapi import FastAPI\napp = FastAPI()\n@app.get(\"/users/{id}\")\ndef get_user(id: int):\n    return {}\n");
    w("server2.py", "from fastapi import FastAPI\napp = FastAPI()\n@app.get(\"/users/{id}\")\ndef get_user2(id: int):\n    return {}\n");
    w("greeter.proto", "syntax=\"proto3\";\npackage demo;\nservice Greeter { rpc SayHello (Req) returns (Resp); }\nmessage Req{}\nmessage Resp{}\n");
    w("main.js", "const cp = require('child_process');\nconst child = cp.fork('./worker2.js');\nchild.send({});\n");
    w("worker2.js", "process.on('message', (m) => { use(m); });\n");
    let c = svc.index_project(dir.path()).unwrap();
    let snap_c = snapshot(&db, &c.project_id, &c.run_id);
    // Two identical in-project routes → the client is ambiguous.
    assert!(
        cat_state(&snap_c, "rest").iter().any(|s| s == "ambiguous"),
        "duplicate routes → ambiguous in C"
    );
    assert!(
        snap_c.iter().any(|e| e.0 == "grpc" && e.1 == "resolved"),
        "gRPC resolved again in C"
    );
    assert!(
        snap_c
            .iter()
            .any(|e| e.0 == "ipc" && e.1 == "resolved" && e.2.as_deref() == Some("worker2.js")),
        "IPC points at new endpoint"
    );

    // ---- Historical immutability: A unchanged after B and C ----
    assert_eq!(
        snapshot(&db, &a.project_id, &a.run_id),
        snap_a,
        "run A's graph is immutable"
    );

    // ---- Rescan idempotency: re-index C's state with no changes ----
    let d = svc.index_project(dir.path()).unwrap();
    assert_ne!(c.run_id, d.run_id);
    let snap_d = snapshot(&db, &d.project_id, &d.run_id);
    let states = |s: &[(String, String, Option<String>, Option<String>)]| {
        let mut v: Vec<(String, String)> = s.iter().map(|e| (e.0.clone(), e.1.clone())).collect();
        v.sort();
        v
    };
    assert_eq!(
        states(&snap_d),
        states(&snap_c),
        "unchanged rescan reproduces the same relationship states"
    );
    // No duplicate call-site edges: counts stable across the idempotent rescan.
    assert_eq!(
        snap_d.len(),
        snap_c.len(),
        "no duplicate/extra edges on rescan"
    );
}

#[test]
fn project_without_http_clients_records_unavailable_rest() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("README.md"), "# docs\n").unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let rest = service_boundary::load_run(db.connection(), &run.project_id, &run.run_id, "rest")
        .unwrap()
        .expect("rest record even when no client files");
    assert_eq!(rest.state, "unavailable");
}
