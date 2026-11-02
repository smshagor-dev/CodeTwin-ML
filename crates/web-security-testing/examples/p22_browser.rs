//! Explicitly authorized loopback demonstration; no model or manual seeds.
use std::{
    path::PathBuf,
    sync::{atomic::AtomicBool, Arc},
};
use web_security_testing::{
    browser::{self, BrowserConfig, BrowserRuntime},
    AuthContext,
};
fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    if !args.iter().any(|a| a == "--approved") {
        return Err("pass --approved for the owned loopback lab".into());
    }
    let port = args
        .iter()
        .find_map(|a| a.strip_prefix("--port="))
        .unwrap_or("9087")
        .parse::<u16>()
        .map_err(|_| "invalid port")?;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut assessment: web_security_testing::adversarial::Assessment = serde_json::from_str(
        include_str!("../../../fixtures/p2-commerce-lab/contract.json"),
    )
    .map_err(|e| e.to_string())?;
    assessment.scope.target_url = format!("http://127.0.0.1:{port}/");
    assessment.scope.max_requests = 100;
    let config = BrowserConfig {
        scope: assessment.scope,
        identity_id: "anonymous".into(),
        max_pages: 12,
        max_states: 30,
        duration_ms: 60000,
        headless: true,
    };
    let runtime = BrowserRuntime {
        node: std::env::var_os("CODETWIN_BROWSER_NODE")
            .map(PathBuf::from)
            .unwrap_or_else(|| "node".into()),
        engine: root.join("scripts/browser-agent/engine.cjs"),
        chromium: std::env::var_os("CHROMIUM_EXECUTABLE").map(PathBuf::from),
        unsandboxed_loopback_lab: std::env::var("CODETWIN_BROWSER_LAB_UNSANDBOXED").as_deref()
            == Ok("1"),
    };
    let report = browser::explore(
        &config,
        &runtime,
        AuthContext::default(),
        "p22-cli-lab",
        Arc::new(AtomicBool::new(false)),
        &mut |event| {
            eprintln!("{}", serde_json::to_string(event).unwrap());
            Ok(())
        },
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}
