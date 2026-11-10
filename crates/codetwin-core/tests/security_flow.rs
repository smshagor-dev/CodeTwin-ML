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
    let vuln: Vec<_> = flows.iter().filter(|f| f.source_relative_path == "vuln.py").collect();
    assert_eq!(vuln.len(), 1);
    assert_eq!(vuln[0].confidence_rung, 4, "verified data-flow rung");
    assert!(!vuln[0].sanitized);
    assert_eq!(vuln[0].cwe.as_deref(), Some("CWE-78"));
    assert_eq!(vuln[0].sink_symbol.as_deref(), Some("os.system"));

    let safe: Vec<_> = flows.iter().filter(|f| f.source_relative_path == "safe.py").collect();
    assert_eq!(safe.len(), 1);
    assert!(safe[0].sanitized, "the sanitized control is not a confirmed vulnerability");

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
        flows_b.iter().filter(|f| f.source_relative_path == "vuln.py").all(|f| f.sanitized),
        "the fixed file no longer has an unsanitized flow"
    );

    // Historical A immutable.
    let flows_a_again = security_flow::list_flows(db.connection(), &a.project_id, &a.run_id).unwrap();
    assert!(flows_a_again.iter().any(|f| f.source_relative_path == "vuln.py" && !f.sanitized));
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
    let run = ProjectIndexService::new(&db).index_project(dir.path()).unwrap();
    let flows = security_flow::list_flows(db.connection(), &run.project_id, &run.run_id).unwrap();
    let js: Vec<_> = flows.iter().filter(|f| f.language == "JavaScript").collect();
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
    let run = ProjectIndexService::new(&db).index_project(dir.path()).unwrap();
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
    let run = ProjectIndexService::new(&db).index_project(dir.path()).unwrap();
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
fn project_without_python_records_unavailable_security_flow() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("README.md"), "# docs\n").unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db).index_project(dir.path()).unwrap();
    let rec = security_flow::load_run(db.connection(), &run.project_id, &run.run_id)
        .unwrap()
        .expect("record even when no python");
    assert_eq!(rec.state, "unavailable");
}
