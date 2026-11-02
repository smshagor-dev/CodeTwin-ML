//! Runs only the bundled loopback synthetic lab with explicit operator approval.
use std::sync::{atomic::AtomicBool, Arc};
use web_security_testing::adversarial::{self, Approval, Assessment};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    if !std::env::args().any(|arg| arg == "--approved") {
        return Err("Start fixtures/p2-commerce-lab/server.py, then pass --approved to authorize synthetic lab mutations".into());
    }
    let mut a: Assessment = serde_json::from_str(include_str!(
        "../../../fixtures/p2-commerce-lab/contract.json"
    ))?;
    if let Some(arg) = std::env::args().find(|a| a.starts_with("--port=")) {
        let port = arg.trim_start_matches("--port=").parse::<u16>()?;
        if port == 0 {
            return Err("a concrete loopback port is required".into());
        }
        let old = a.sandbox_origin.clone();
        let origin = format!("http://127.0.0.1:{port}");
        a.scope.target_url = origin.clone();
        a.sandbox_origin = origin.clone();
        for seed in a.source_seeds.iter_mut().chain(a.browser_seeds.iter_mut()) {
            seed.url = seed.url.replace(&old, &origin);
            seed.discovery_url = seed
                .discovery_url
                .as_ref()
                .map(|u| u.replace(&old, &origin));
        }
    }
    let plan = adversarial::prepare(&a, Arc::new(AtomicBool::new(false)))?;
    let approval = Approval {
        digest: plan.digest.clone(),
        expires_ms: adversarial::now_ms() + 300_000,
        state_changes_approved: true,
    };
    let report = adversarial::execute(
        &a,
        &plan,
        &approval,
        &format!("p2-demo-{}", adversarial::now_ms()),
        Arc::new(AtomicBool::new(false)),
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
