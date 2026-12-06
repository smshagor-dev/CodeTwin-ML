//! Cross-language / FFI edges produced by the real `ProjectIndexService` scan.

use codetwin_core::{cross_language, Database, ProjectIndexService};
use std::fs;

#[test]
fn real_scan_persists_rust_c_ffi_edges_snapshot_scoped() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("native")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        r#"
#[link(name = "crypto")]
extern "C" {
    fn encrypt(x: i32) -> i32;
    fn missing_symbol(x: i32) -> i32;
}

#[no_mangle]
pub extern "C" fn rust_entry(x: i32) -> i32 { x + 1 }
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("native/crypto.c"),
        "int encrypt(int x) {\n  return x ^ 7;\n}\n",
    )
    .unwrap();
    // A Python → native boundary in the same project.
    fs::write(
        dir.path().join("loader.py"),
        "import ctypes\nlib = ctypes.CDLL(\"./native/crypto.so\")\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let run = service.index_project(dir.path()).unwrap();

    let edges = cross_language::list_edges(db.connection(), &run.project_id, &run.run_id).unwrap();
    assert!(!edges.is_empty(), "the scan produced cross-language edges");

    // The Rust import of a defined C symbol resolves to the C file.
    let resolved = edges
        .iter()
        .find(|e| {
            e.boundary_type == "rust_c_import" && e.source_symbol.as_deref() == Some("encrypt")
        })
        .expect("resolved import edge");
    assert_eq!(resolved.resolution_state, "resolved");
    assert_eq!(
        resolved.target_relative_path.as_deref(),
        Some("native/crypto.c")
    );
    assert_eq!(resolved.target_symbol.as_deref(), Some("encrypt"));
    assert!(
        resolved.source_start_line.unwrap() >= 1,
        "real source line evidence"
    );

    // An import with no in-project definition stays unresolved (no invented target).
    let unresolved = edges
        .iter()
        .find(|e| e.source_symbol.as_deref() == Some("missing_symbol"))
        .expect("unresolved import edge");
    assert_eq!(unresolved.resolution_state, "unresolved");
    assert!(unresolved.target_symbol.is_none());

    // The Rust export is a resolved native entrypoint.
    assert!(edges.iter().any(|e| e.boundary_type == "rust_c_export"
        && e.source_symbol.as_deref() == Some("rust_entry")
        && e.resolution_state == "resolved"));

    // The Python → native boundary is detected as a candidate (runtime-bound).
    let py = edges
        .iter()
        .find(|e| e.boundary_type == "python_native_load")
        .expect("python native load edge");
    assert_eq!(py.resolution_state, "candidate");
    assert!(py.target_symbol.is_none());
    assert_eq!(py.source_language, "Python");

    // The FFI analyzer execution record reports a real, completed outcome.
    let ffi_run = cross_language::load_run(db.connection(), &run.project_id, &run.run_id)
        .unwrap()
        .expect("FFI analysis execution record");
    assert_eq!(ffi_run.state, "completed");
    assert!(
        ffi_run.files_analyzed >= 2,
        "Rust + C + Python files analyzed"
    );
    assert!(ffi_run.edges_found >= 3);

    // Snapshot isolation: another run has no edges.
    assert!(
        cross_language::list_edges(db.connection(), &run.project_id, "other-run")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn project_with_no_ffi_files_records_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    // A file with no FFI-relevant language (JS/TS are now FFI-relevant for Node,
    // so use a plain documentation file instead).
    fs::write(
        dir.path().join("README.md"),
        "# docs\n\nnothing to analyze\n",
    )
    .unwrap();
    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let ffi_run = cross_language::load_run(db.connection(), &run.project_id, &run.run_id)
        .unwrap()
        .expect("record even when no FFI files");
    assert_eq!(ffi_run.state, "unavailable");
    assert_eq!(ffi_run.edges_found, 0);
}

#[test]
fn incremental_rescan_reresolves_unchanged_caller_against_changed_target() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("native")).unwrap();
    // The Rust caller is UNCHANGED across both scans.
    fs::write(
        dir.path().join("src/lib.rs"),
        "extern \"C\" {\n    fn encrypt(x: i32) -> i32;\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("native/crypto.c"),
        "int encrypt(int x) { return x; }\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let import_state = |edges: &[cross_language::CrossLanguageEdge]| {
        edges
            .iter()
            .filter(|e| {
                e.boundary_type == "rust_c_import" && e.source_symbol.as_deref() == Some("encrypt")
            })
            .map(|e| e.resolution_state.clone())
            .collect::<Vec<_>>()
    };
    let edges_a = cross_language::list_edges(db.connection(), &a.project_id, &a.run_id).unwrap();
    assert_eq!(
        import_state(&edges_a),
        vec!["resolved".to_string()],
        "A resolves encrypt"
    );

    // Change ONLY the C file: `encrypt` disappears. The Rust file is unchanged.
    fs::write(
        dir.path().join("native/crypto.c"),
        "int other(int x) { return x; }\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    assert_ne!(a.run_id, b.run_id);

    let edges_b = cross_language::list_edges(db.connection(), &b.project_id, &b.run_id).unwrap();
    // The unchanged Rust caller is re-analyzed against the new snapshot and its
    // now-removed target makes the import UNRESOLVED — exactly once (no dup/stale).
    assert_eq!(
        import_state(&edges_b),
        vec!["unresolved".to_string()],
        "B re-resolves the unchanged caller against the changed C file"
    );

    // Historical A is unchanged.
    let edges_a_again =
        cross_language::list_edges(db.connection(), &a.project_id, &a.run_id).unwrap();
    assert_eq!(
        import_state(&edges_a_again),
        vec!["resolved".to_string()],
        "A's history is immutable"
    );
}

#[test]
fn real_scan_persists_java_jni_edges_positive_and_negative() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("java/com/example")).unwrap();
    fs::create_dir_all(dir.path().join("native")).unwrap();
    fs::write(
        dir.path().join("java/com/example/Crypto.java"),
        r#"
package com.example;

class Crypto {
    static { System.loadLibrary("crypto"); }
    // Implemented in native/crypto.c via the JNI naming convention.
    public static native int crc32(byte[] data);
    // Declared native but NOT implemented in-project.
    public static native long missing(long handle);
}
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("native/crypto.c"),
        "#include <jni.h>\nJNIEXPORT jint JNICALL Java_com_example_Crypto_crc32(JNIEnv* env, jclass cls, jbyteArray data) {\n  return 0;\n}\n",
    )
    .unwrap();

    let db = Database::open_in_memory().unwrap();
    let run = ProjectIndexService::new(&db)
        .index_project(dir.path())
        .unwrap();
    let edges = cross_language::list_edges(db.connection(), &run.project_id, &run.run_id).unwrap();

    let jni: Vec<_> = edges
        .iter()
        .filter(|e| e.boundary_type == "jni_native_method")
        .collect();
    assert_eq!(jni.len(), 2, "one JNI edge per native method");

    // Positive: the native method whose JNI symbol is defined in C resolves to it.
    let resolved = jni
        .iter()
        .find(|e| e.source_symbol.as_deref() == Some("crc32"))
        .expect("crc32 jni edge");
    assert_eq!(resolved.resolution_state, "resolved");
    assert_eq!(
        resolved.target_relative_path.as_deref(),
        Some("native/crypto.c")
    );
    assert_eq!(
        resolved.target_symbol.as_deref(),
        Some("Java_com_example_Crypto_crc32")
    );
    assert_eq!(resolved.source_language, "Java");
    assert_eq!(resolved.trust_boundary, "managed_to_native");
    assert!(
        resolved.source_start_line.unwrap() >= 1,
        "real source line evidence"
    );

    // Negative: the native method with no in-project JNI implementation stays
    // unresolved and never invents a target.
    let unresolved = jni
        .iter()
        .find(|e| e.source_symbol.as_deref() == Some("missing"))
        .expect("missing jni edge");
    assert_eq!(unresolved.resolution_state, "unresolved");
    assert!(unresolved.target_symbol.is_none());
    assert!(unresolved.target_relative_path.is_none());
}

#[test]
fn real_scan_node_native_resolves_rescans_and_isolates() {
    let dir = tempfile::tempdir().unwrap();
    // JS caller (unchanged across both scans).
    fs::write(
        dir.path().join("index.js"),
        "'use strict';\n// loads the native addon\nconst addon = require('./build/Release/secure.node');\nmodule.exports = addon;\n",
    )
    .unwrap();
    // A native addon with a SECURE control and a realistic VULNERABLE function.
    // The adapter establishes the structural boundary only — it must NOT declare
    // the vulnerability confirmed.
    let addon_with_registration = "#include <node_api.h>\n#include <stdlib.h>\n\
        napi_value SafeAdd(napi_env e, napi_callback_info i){ return 0; }\n\
        napi_value RunCmd(napi_env e, napi_callback_info i){ system(\"echo hi\"); return 0; }\n\
        napi_value Init(napi_env e, napi_value ex){ return ex; }\n\
        NODE_API_MODULE(secure, Init)\n";
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/secure.c"), addon_with_registration).unwrap();

    let db = Database::open_in_memory().unwrap();
    let service = ProjectIndexService::new(&db);
    let a = service.index_project(dir.path()).unwrap();

    let node_state = |pid: &str, rid: &str| -> Vec<(String, Option<String>)> {
        cross_language::list_edges(db.connection(), pid, rid)
            .unwrap()
            .into_iter()
            .filter(|e| e.boundary_type == "node_native")
            .map(|e| (e.resolution_state, e.target_relative_path))
            .collect()
    };
    let edges_a = node_state(&a.project_id, &a.run_id);
    assert_eq!(edges_a.len(), 1, "one native-addon load edge");
    assert_eq!(edges_a[0].0, "resolved");
    assert_eq!(edges_a[0].1.as_deref(), Some("src/secure.c"));
    // Structural boundary only — never a confirmed vulnerability.
    let resolved_edge = cross_language::list_edges(db.connection(), &a.project_id, &a.run_id)
        .unwrap()
        .into_iter()
        .find(|e| e.boundary_type == "node_native")
        .unwrap();
    assert!(
        resolved_edge.confidence < 1.0,
        "a resolved boundary is not a confirmed vulnerability"
    );
    assert_eq!(resolved_edge.trust_boundary, "managed_to_native");

    // Scenario 8/9: the native export is removed; the JS caller is UNCHANGED.
    // A full-snapshot rescan re-resolves the unchanged caller → unresolved.
    fs::write(
        dir.path().join("src/secure.c"),
        "#include <node_api.h>\nnapi_value Other(napi_env e, napi_value ex){ return ex; }\n",
    )
    .unwrap();
    let b = service.index_project(dir.path()).unwrap();
    assert_ne!(a.run_id, b.run_id);
    let edges_b = node_state(&b.project_id, &b.run_id);
    assert_eq!(edges_b.len(), 1);
    assert_eq!(
        edges_b[0].0, "unresolved",
        "removed native export → unchanged caller re-resolves to unresolved"
    );
    assert!(edges_b[0].1.is_none());

    // Scenario 12: historical run A is immutable.
    let edges_a_again = node_state(&a.project_id, &a.run_id);
    assert_eq!(
        edges_a_again[0].0, "resolved",
        "A's history is unchanged by the rescan"
    );
}
