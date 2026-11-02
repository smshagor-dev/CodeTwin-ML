//! The evidence-bound analyst against a real OpenAI-compatible HTTP model
//! endpoint on loopback, through CodeTwin's existing model client.
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use codetwin_core::native_agent_reasoning::{loopback_completion, loopback_model_status};
use codetwin_core::Database;
use endpoint_security::analyst::{self, AnalystModel};
use endpoint_security::schema::{RawEvent, SourceKind};
use endpoint_security::util::now_ms;
use endpoint_security::Soc;
use serde_json::{json, Value};

const ASSET: &str = "asset-analyst-host";

struct Loopback;

impl AnalystModel for Loopback {
    fn name(&self) -> String {
        "local:test-model".into()
    }
    fn complete(&self, system: &str, user: &str) -> Result<String, String> {
        loopback_completion(system, user, 800).map(|(_, t)| t)
    }
}

/// Chat-completions server: cites the first real alert id it sees in the
/// case file, plus one fabricated id, and records what it was sent.
fn model_server() -> (u16, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        let alert = regex::Regex::new(r"alt_[0-9a-f]{6,}").unwrap();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut headers = HashMap::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    headers.insert(k.trim().to_lowercase(), v.trim().to_string());
                }
            }
            let len: usize = headers["content-length"].parse().unwrap();
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let case = request["messages"][1]["content"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            log.lock().unwrap().push(request);
            let real = alert
                .find(&case)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            let answer = json!({"hypotheses": [
                {"text": "Encoded PowerShell suggests a scripted execution attempt.", "evidence": [real]},
                {"text": "The attacker exfiltrated the database.", "evidence": ["evt_fabricated000000"]},
            ]})
            .to_string();
            let reply = json!({"choices": [{"message": {"role": "assistant", "content": answer}}]})
                .to_string();
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
        }
    });
    (port, seen)
}

#[test]
fn loopback_model_hypotheses_are_validated_against_evidence() {
    let (port, seen) = model_server();
    std::env::set_var(
        "CODETWIN_MODEL_ENDPOINT",
        format!("http://127.0.0.1:{port}/v1/chat/completions"),
    );
    std::env::set_var("CODETWIN_MODEL_ID", "test-model");
    std::env::remove_var("CODETWIN_MODEL_TOKEN");
    assert!(loopback_model_status().configured);

    let db = Database::open_in_memory().unwrap();
    let soc = Soc::new(db.connection());
    soc.bootstrap().unwrap();
    soc.enroll_local_asset("analyst-host", "test", "test", "tester")
        .unwrap();
    let ev = RawEvent::new(
        ASSET,
        SourceKind::Host,
        "processes",
        "process",
        "observed",
        now_ms(),
        "Process observed",
    )
    .field("process_name", "powershell.exe")
    .field(
        "command_line",
        "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA password=Hunter2Secret",
    );
    soc.ingest(vec![ev]).unwrap();
    let incident = soc.incidents(Some("active"), None, 10).unwrap().remove(0);

    let record = analyst::investigate(&soc, &incident.id, "tester", Some(&Loopback)).unwrap();
    let report = &record.report;
    assert_eq!(
        report["hypotheses"].as_array().unwrap().len(),
        1,
        "only the evidence-backed hypothesis survives: {report}"
    );
    assert_eq!(report["rejected_claims"].as_array().unwrap().len(), 1);
    assert_eq!(record.rejected_claims, 1);
    assert!(
        record.generator.contains("local:test-model"),
        "{}",
        record.generator
    );

    // The case file sent to the model was fenced and already redacted.
    let sent = seen.lock().unwrap()[0].clone();
    assert!(sent["tools"].is_null(), "no tools are offered to the model");
    let case = sent["messages"][1]["content"].as_str().unwrap();
    assert!(
        !case.contains("Hunter2Secret"),
        "secrets are redacted before reaching the model"
    );

    // A configured non-loopback endpoint is never used for security evidence.
    std::env::set_var(
        "CODETWIN_MODEL_ENDPOINT",
        "https://models.example.com/v1/chat/completions",
    );
    std::env::set_var("CODETWIN_MODEL_TOKEN", "t");
    assert!(!loopback_model_status().configured);
    assert!(loopback_completion("s", "u", 10)
        .unwrap_err()
        .contains("only sent to a model on this machine"));
}
