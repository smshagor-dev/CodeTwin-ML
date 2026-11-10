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
    let b_resolves_old_route = service_boundary::list_edges(db.connection(), &b.project_id, &b.run_id)
        .unwrap()
        .into_iter()
        .any(|e| e.category == "rest" && e.route_template.as_deref() == Some("/users/{id}"));
    assert!(!b_resolves_old_route, "the removed route no longer resolves the unchanged client");

    // Historical run A is immutable.
    let edges_a_again = rest_edges(&db, &a.project_id, &a.run_id);
    assert!(
        edges_a_again.iter().any(|(state, target, tpl)| state == "resolved"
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
    assert_eq!(grpc[0].target_relative_path.as_deref(), Some("greeter.proto"));
    assert_eq!(grpc[0].route_template.as_deref(), Some("demo.Greeter/SayHello"));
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
    assert_eq!(grpc_b[0].resolution_state, "unresolved", "removed RPC → unchanged client unresolved");

    // Historical A immutable.
    let grpc_a_again: Vec<_> = service_boundary::list_edges(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .into_iter()
        .filter(|e| e.category == "grpc")
        .collect();
    assert_eq!(grpc_a_again[0].resolution_state, "resolved", "A's history is immutable");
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
    assert_eq!(ipc_b[0].resolution_state, "unresolved", "removed receiver → unchanged sender unresolved");

    // Historical A immutable.
    let ipc_a_again: Vec<_> = service_boundary::list_edges(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .into_iter()
        .filter(|e| e.category == "ipc")
        .collect();
    assert_eq!(ipc_a_again[0].resolution_state, "resolved", "A's history is immutable");
}

#[test]
fn project_without_http_clients_records_unavailable_rest() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("README.md"), "# docs\n").unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db).index_project(dir.path()).unwrap();
    let rest = service_boundary::load_run(db.connection(), &run.project_id, &run.run_id, "rest")
        .unwrap()
        .expect("rest record even when no client files");
    assert_eq!(rest.state, "unavailable");
}
