//! Security source→sink flows produced by the real `ProjectIndexService` scan.

use codetwin_core::{security_flow, Database, ProjectIndexService};
use std::fs;

#[test]
fn real_scan_detects_python_request_to_os_system_flow() {
    let dir = tempfile::tempdir().unwrap();
    // A vulnerable handler and a secure (sanitized) one in the same project.
    fs::write(
        dir.path().join("vuln.py"),
        "import os\ndef handler():\n    name = request.args.get('name')\n    cmd = 'echo ' + name\n    os.system(cmd)\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("safe.py"),
        "import os, shlex\ndef handler():\n    name = request.args.get('name')\n    os.system(shlex.quote(name))\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let flows = security_flow::list_flows(db.connection(), &a.project_id, &a.run_id).unwrap();
    // One unsanitized rung-4 flow in vuln.py, one sanitized flow in safe.py.
    let vuln: Vec<_> = flows
        .iter()
        .filter(|f| f.source_relative_path == "vuln.py")
        .collect();
    assert_eq!(vuln.len(), 1);
    assert_eq!(vuln[0].confidence_rung, 4, "verified data-flow rung");
    assert!(!vuln[0].sanitized);
    assert_eq!(vuln[0].cwe.as_deref(), Some("CWE-78"));
    assert_eq!(vuln[0].sink_symbol.as_deref(), Some("os.system"));

    let safe: Vec<_> = flows
        .iter()
        .filter(|f| f.source_relative_path == "safe.py")
        .collect();
    assert_eq!(safe.len(), 1);
    assert!(
        safe[0].sanitized,
        "the sanitized control is not a confirmed vulnerability"
    );

    // The security-flow stage has its own completed execution record.
    let run = security_flow::load_run(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .expect("security-flow execution record");
    assert_eq!(run.state, "completed");

    // Rescan B: fix the vulnerability (wrap in shlex.quote); unchanged safe.py.
    fs::write(
        dir.path().join("vuln.py"),
        "import os, shlex\ndef handler():\n    name = request.args.get('name')\n    os.system(shlex.quote(name))\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let flows_b = security_flow::list_flows(db.connection(), &b.project_id, &b.run_id).unwrap();
    assert!(
        flows_b
            .iter()
            .filter(|f| f.source_relative_path == "vuln.py")
            .all(|f| f.sanitized),
        "the fixed file no longer has an unsanitized flow"
    );

    // Historical A immutable.
    let flows_a_again =
        security_flow::list_flows(db.connection(), &a.project_id, &a.run_id).unwrap();
    assert!(flows_a_again
        .iter()
        .any(|f| f.source_relative_path == "vuln.py" && !f.sanitized));
}

#[test]
fn real_scan_detects_js_request_to_exec_flow() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("app.js"),
        "const cp = require('child_process');\nfunction handler(req, res) {\n  const name = req.query.name;\n  cp.exec('ping ' + name);\n}\nmodule.exports = handler;\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let flows = security_flow::list_flows(db.connection(), &run.project_id, &run.run_id).unwrap();
    let js: Vec<_> = flows
        .iter()
        .filter(|f| f.language == "JavaScript")
        .collect();
    assert_eq!(js.len(), 1, "one JS command-injection flow");
    assert_eq!(js[0].cwe.as_deref(), Some("CWE-78"));
    assert!(!js[0].sanitized);
    assert_eq!(js[0].source_symbol.as_deref(), Some("req.query"));
    let rec = security_flow::load_run(db.connection(), &run.project_id, &run.run_id)
        .unwrap()
        .expect("security-flow record");
    assert_eq!(rec.state, "completed");
}

#[test]
fn real_scan_detects_go_formvalue_to_exec_flow() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("main.go"),
        "package main\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tname := r.FormValue(\"name\")\n\texec.Command(\"sh\", \"-c\", name)\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let go: Vec<_> = security_flow::list_flows(db.connection(), &run.project_id, &run.run_id)
        .unwrap()
        .into_iter()
        .filter(|f| f.language == "Go")
        .collect();
    assert_eq!(go.len(), 1, "one Go command-injection flow");
    assert_eq!(go[0].cwe.as_deref(), Some("CWE-78"));
    assert!(!go[0].sanitized);
}

#[test]
fn real_scan_detects_java_get_parameter_to_exec_flow() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("Handler.java"),
        "public class Handler {\n  public void handle(javax.servlet.http.HttpServletRequest request) {\n    String cmd = request.getParameter(\"cmd\");\n    Runtime.getRuntime().exec(cmd);\n  }\n}\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let java: Vec<_> = security_flow::list_flows(db.connection(), &run.project_id, &run.run_id)
        .unwrap()
        .into_iter()
        .filter(|f| f.language == "Java")
        .collect();
    assert_eq!(java.len(), 1, "one Java command-injection flow");
    assert_eq!(java[0].cwe.as_deref(), Some("CWE-78"));
    assert!(!java[0].sanitized);
}

#[test]
fn real_scan_detects_interprocedural_cross_file_flow_and_fix() {
    let dir = tempfile::tempdir().unwrap();
    // The untrusted value is read in app.py and passed to a sink in lib.py.
    fs::write(
        dir.path().join("app.py"),
        "import lib\ndef handler():\n    name = request.args.get('name')\n    lib.run_cmd(name)\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("lib.py"),
        "import os\ndef run_cmd(cmd):\n    os.system(cmd)\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);

    // Scan A: the interprocedural flow is detected — source in app.py, sink in lib.py.
    let a = service.index_project(dir.path()).unwrap();
    let flows_a = security_flow::list_flows(db.connection(), &a.project_id, &a.run_id).unwrap();
    let inter: Vec<_> = flows_a
        .iter()
        .filter(|f| f.source_relative_path == "app.py" && f.sink_relative_path == "lib.py")
        .collect();
    assert_eq!(inter.len(), 1, "one cross-file interprocedural flow");
    assert_eq!(inter[0].confidence_rung, 4);
    assert!(!inter[0].sanitized);
    assert_eq!(inter[0].cwe.as_deref(), Some("CWE-78"));
    assert_eq!(inter[0].sink_symbol.as_deref(), Some("os.system"));
    assert!(inter[0].path_json.as_deref().unwrap().contains("run_cmd"));

    // Scan B: sanitize the sink in the callee — the cross-file flow is mitigated.
    fs::write(
        dir.path().join("lib.py"),
        "import os, shlex\ndef run_cmd(cmd):\n    os.system(shlex.quote(cmd))\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let flows_b = security_flow::list_flows(db.connection(), &b.project_id, &b.run_id).unwrap();
    assert!(
        !flows_b
            .iter()
            .any(|f| f.sink_relative_path == "lib.py" && !f.sanitized),
        "after the callee sanitizes, there is no unsanitized interprocedural flow"
    );

    // Historical scan A remains immutable.
    let flows_a_again =
        security_flow::list_flows(db.connection(), &a.project_id, &a.run_id).unwrap();
    assert!(flows_a_again
        .iter()
        .any(|f| f.sink_relative_path == "lib.py" && !f.sanitized));
}

#[test]
fn real_scan_interprocedural_ambiguous_or_missing_callee_produces_no_flow() {
    // Ambiguous: two definitions of run_cmd — the call cannot be resolved, so the
    // analyzer never fabricates a flow. Missing: ext_run is defined nowhere.
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("app.py"),
        "def handler():\n    name = request.args.get('name')\n    run_cmd(name)\n    ext_run(name)\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("a.py"),
        "import os\ndef run_cmd(cmd):\n    os.system(cmd)\n",
    )
    .unwrap();
    fs::write(dir.path().join("b.py"), "def run_cmd(other):\n    pass\n").unwrap();

    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let flows = security_flow::list_flows(db.connection(), &run.project_id, &run.run_id).unwrap();
    assert!(
        !flows
            .iter()
            .any(|f| f.source_relative_path == "app.py" && f.sink_relative_path != "app.py"),
        "an ambiguous or missing callee yields no interprocedural flow"
    );
    let rec = security_flow::load_run(db.connection(), &run.project_id, &run.run_id)
        .unwrap()
        .expect("record");
    assert_eq!(rec.state, "completed");
}

#[test]
fn real_scan_cross_boundary_rest_egress_is_rung3_and_requires_resolution() {
    // Stage 5.4 item 5: an untrusted value that reaches a RESOLVED REST boundary
    // crosses a trust boundary and is reported at rung-3 (potential) — never
    // rung-4, because the far-side argument→parameter identity is not verifiable
    // across HTTP. A value into an UNRESOLVED boundary is not a crossing.
    let dir = tempfile::tempdir().unwrap();
    // A Python FastAPI server exposing a parameterized route the client resolves.
    fs::write(
        dir.path().join("server.py"),
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get(\"/users/{id}\")\ndef get_user(id: int):\n    return {\"id\": id}\n",
    )
    .unwrap();
    // A TS gateway that forwards an untrusted request value across the resolved
    // boundary (line 4), plus an external call with a dynamic host that does NOT
    // resolve (line 5, negative control).
    fs::write(
        dir.path().join("gateway.ts"),
        "export function proxy(req, res) {\n  const id = req.query.id;\n  const host = req.query.host;\n  fetch(`/users/${id}`);\n  fetch(`https://${host}.example.com/x`);\n  return res;\n}\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let egress_a: Vec<_> = security_flow::list_flows(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .into_iter()
        .filter(|f| f.sink_kind == "rest_boundary_egress")
        .collect();
    assert_eq!(egress_a.len(), 1, "exactly one resolved REST crossing; the dynamic external call is unresolved and not a crossing");
    let f = &egress_a[0];
    assert_eq!(
        f.confidence_rung, 3,
        "a boundary crossing is rung-3, never rung-4"
    );
    assert_eq!(f.source_relative_path, "gateway.ts");
    assert_eq!(f.source_symbol.as_deref(), Some("req.query"));
    assert_eq!(f.sink_relative_path, "server.py");
    assert_eq!(f.sink_symbol.as_deref(), Some("/users/{id}"));
    assert!(!f.sanitized);
    assert_eq!(f.cwe, None);

    // No boundary-crossing flow is ever emitted at rung-4/5.
    let all_a = security_flow::list_flows(db.connection(), &a.project_id, &a.run_id).unwrap();
    assert!(
        all_a
            .iter()
            .filter(|f| f.sink_kind.ends_with("_boundary_egress"))
            .all(|f| f.confidence_rung == 3),
        "boundary egress never promotes past rung-3"
    );

    // Rescan B: change the SERVER route; the client is unchanged. The full-snapshot
    // rescan re-resolves the unchanged client → unresolved → the crossing is gone.
    fs::write(
        dir.path().join("server.py"),
        "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get(\"/accounts/{id}\")\ndef get_account(id: int):\n    return {\"id\": id}\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    let egress_b = security_flow::list_flows(db.connection(), &b.project_id, &b.run_id)
        .unwrap()
        .into_iter()
        .filter(|f| f.sink_kind == "rest_boundary_egress")
        .count();
    assert_eq!(
        egress_b, 0,
        "an unresolved boundary carries no taint across"
    );

    // Historical A is immutable.
    let egress_a_again = security_flow::list_flows(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .into_iter()
        .filter(|f| f.sink_kind == "rest_boundary_egress")
        .count();
    assert_eq!(
        egress_a_again, 1,
        "A's cross-boundary history is unchanged by the rescan"
    );
}

#[test]
fn real_scan_rung4_flow_is_written_to_the_findings_store() {
    // Stage 5.5: a rung-4 unsanitized flow surfaces in the shared findings store
    // with source+sink evidence; a sanitized control does NOT.
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("vuln.py"),
        "import os\ndef handler():\n    name = request.args.get('name')\n    os.system('echo ' + name)\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("safe.py"),
        "import os, shlex\ndef handler():\n    name = request.args.get('name')\n    os.system(shlex.quote(name))\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();

    let (count, cwe, severity, akey): (i64, Option<String>, String, String) = db
        .connection()
        .query_row(
            "SELECT COUNT(*), MIN(cwe), MIN(severity), MIN(analyzer_key) FROM findings \
             WHERE project_id = ?1 AND analyzer_key = 'security_flow'",
            [&run.project_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        count, 1,
        "exactly the one unsanitized flow becomes a finding (safe.py does not)"
    );
    assert_eq!(cwe.as_deref(), Some("CWE-78"));
    assert_eq!(severity, "critical");
    assert_eq!(akey, "security_flow");

    // The finding anchors at the sink file and carries source + sink evidence.
    let (fid, sink_file): (String, Option<String>) = db
        .connection()
        .query_row(
            "SELECT f.id, files.relative_path FROM findings f \
             LEFT JOIN files ON files.id = f.file_id \
             WHERE f.project_id = ?1 AND f.analyzer_key = 'security_flow'",
            [&run.project_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        sink_file.as_deref(),
        Some("vuln.py"),
        "finding anchored at the sink file"
    );
    let evidence: i64 = db
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM finding_evidence WHERE finding_id = ?1",
            [&fid],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(evidence, 2, "source and sink evidence rows");
}

#[test]
fn project_without_python_records_unavailable_security_flow() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("README.md"), "# docs\n").unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let rec = security_flow::load_run(db.connection(), &run.project_id, &run.run_id)
        .unwrap()
        .expect("record even when no python");
    assert_eq!(rec.state, "unavailable");
}
