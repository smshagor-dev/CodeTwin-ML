//! Multi-machine collection over real TLS on loopback: a collector with a
//! migrated database and a remote agent with its own local database.
use std::net::TcpListener;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use codetwin_core::Database;
use endpoint_security::fleet::{
    self, DeviceCredentials, EnrollmentToken, FleetClient, ServerIdentity,
};
use endpoint_security::schema::{RawEvent, SourceKind};
use endpoint_security::store::AlertFilter;
use endpoint_security::util::now_ms;
use endpoint_security::Soc;
use serde_json::json;

struct Collector {
    _dir: tempfile::TempDir,
    db: Database,
    identity: ServerIdentity,
    address: String,
    stop: Arc<AtomicBool>,
}

impl Collector {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("collector.sqlite3");
        let db = Database::open(&db_path).unwrap();
        Soc::new(db.connection()).bootstrap().unwrap();
        let identity = ServerIdentity::load_or_create(&dir.path().join("tls")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let (id2, stop2) = (identity.clone(), stop.clone());
        std::thread::spawn(move || fleet::serve(listener, db_path, &id2, stop2).unwrap());
        Self {
            _dir: dir,
            db,
            identity,
            address,
            stop,
        }
    }
    fn soc(&self) -> Soc<'_> {
        Soc::new(self.db.connection())
    }
    fn token(&self, ttl: i64) -> EnrollmentToken {
        fleet::create_token(
            &self.soc(),
            &self.identity,
            &self.address,
            "lab-host",
            ttl,
            "admin",
        )
        .unwrap()
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

fn encoded_powershell(asset: &str, n: i64) -> RawEvent {
    RawEvent::new(
        asset,
        SourceKind::Host,
        "processes",
        "process",
        "observed",
        now_ms() - n,
        "Process observed",
    )
    .field("process_name", "powershell.exe")
    .field(
        "command_line",
        "powershell.exe -NoProfile -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
    )
    .dedup(format!("ps-{n}"))
}

fn call(
    creds: &DeviceCredentials,
    request: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    FleetClient::connect(&creds.address, &creds.fingerprint)
        .unwrap()
        .call(request)
        .map_err(|e| e.to_string())
}

/// Sign `request` with the device's key and send it.
fn send(
    creds: &mut DeviceCredentials,
    request: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let signed = creds.sign(request).unwrap();
    call(creds, &signed)
}

#[test]
fn enrollment_tokens_are_single_use_expiring_and_pinned() {
    let c = Collector::start();
    let token = c.token(10);
    assert_eq!(EnrollmentToken::parse(&token.encode()).unwrap(), token);

    // Wrong secret, then a valid join, then reuse.
    let mut wrong = token.clone();
    wrong.secret = "0".repeat(64);
    assert!(fleet::join(&wrong, "lab-host", "linux", "test")
        .unwrap_err()
        .to_string()
        .contains("wrong secret"));
    let creds = fleet::join(&token, "lab-host", "linux", "test").unwrap();
    assert!(creds.asset_id.starts_with("asset-r-lab-host-"));
    assert!(fleet::join(&token, "lab-host", "linux", "test")
        .unwrap_err()
        .to_string()
        .contains("already used"));

    // Expired token.
    let expired = c.token(1);
    c.db.connection()
        .execute(
            "UPDATE soc_fleet_tokens SET expires_ms = 1 WHERE id = ?1",
            [&expired.token_id],
        )
        .unwrap();
    assert!(fleet::join(&expired, "other", "linux", "test")
        .unwrap_err()
        .to_string()
        .contains("expired"));

    // A client pinned to a different certificate refuses the server.
    let mut mitm = c.token(10);
    mitm.fingerprint = "ab".repeat(32);
    let err = fleet::join(&mitm, "x", "linux", "t")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("fingerprint") || err.contains("collector connection"),
        "{err}"
    );

    let devices = fleet::devices(&c.soc()).unwrap();
    assert_eq!(devices.len(), 1);
    let asset = c.soc().asset(&creds.asset_id).unwrap();
    assert_eq!(asset.enrollment, "remote");
    let actions: Vec<String> = fleet::audit_log(&c.soc(), 50)
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap().to_string())
        .collect();
    assert!(
        actions.contains(&"device_enrolled".to_string())
            && actions.iter().filter(|a| *a == "enroll_refused").count() >= 3,
        "{actions:?}"
    );
    assert!(
        c.db.connection()
            .execute("DELETE FROM soc_fleet_audit", [])
            .is_err(),
        "audit is append-only"
    );
}

#[test]
fn forwarded_events_are_detected_deduplicated_and_scoped_to_the_device() {
    let c = Collector::start();
    let mut creds = fleet::join(&c.token(10), "lab-host", "linux", "test").unwrap();

    // The remote agent's own local database.
    let local_db = Database::open_in_memory().unwrap();
    let local = Soc::new(local_db.connection());
    local.bootstrap().unwrap();
    local
        .enroll_local_asset("lab-host", "linux", "test", "agent")
        .unwrap();
    local
        .ingest(
            (0..3)
                .map(|n| encoded_powershell("asset-lab-host", n))
                .collect(),
        )
        .unwrap();

    let report = fleet::forward(&local, "asset-lab-host", &mut creds, 10).unwrap();
    assert_eq!((report.sent, report.accepted), (3, 3), "{report:?}");
    let alerts = c.soc().alerts(&AlertFilter::default()).unwrap();
    assert!(
        alerts
            .iter()
            .any(|a| a.asset_id == creds.asset_id && a.rule_id == "ct.process.encoded_powershell"),
        "{alerts:?}"
    );

    // Nothing new: the cursor only moves forward.
    assert_eq!(
        fleet::forward(&local, "asset-lab-host", &mut creds, 10)
            .unwrap()
            .sent,
        0
    );
    // A resend after a lost acknowledgement is recognised as duplicates.
    local_db
        .connection()
        .execute(
            "DELETE FROM soc_settings WHERE key = 'fleet_forward_cursor'",
            [],
        )
        .unwrap();
    let resend = fleet::forward(&local, "asset-lab-host", &mut creds, 10).unwrap();
    assert_eq!((resend.accepted, resend.duplicates), (0, 3), "{resend:?}");

    // A device cannot report for another machine.
    let other = encoded_powershell("asset-someone-else", 99);
    let reply = send(&mut creds, json!({"type": "events", "events": [other]})).unwrap();
    assert_eq!(
        (reply["accepted"].as_i64(), reply["rejected"].as_i64()),
        (Some(0), Some(1))
    );

    // Oversized batches are refused.
    let many: Vec<RawEvent> = (0..fleet::MAX_BATCH_EVENTS as i64 + 1)
        .map(|n| encoded_powershell(&creds.asset_id, 1000 + n))
        .collect();
    let err = send(&mut creds, json!({"type": "events", "events": many})).unwrap_err();
    assert!(err.contains("at most"), "{err}");
}

#[test]
fn replayed_tampered_and_revoked_requests_are_refused() {
    let c = Collector::start();
    let mut creds = fleet::join(&c.token(10), "lab-host", "linux", "test").unwrap();

    let hb = creds.sign(json!({"type": "heartbeat"})).unwrap();
    call(&creds, &hb).unwrap();
    assert!(
        call(&creds, &hb).unwrap_err().contains("replayed"),
        "the same signed request cannot be used twice"
    );

    let mut tampered = creds.sign(json!({"type": "events", "events": []})).unwrap();
    tampered["events"] = json!([encoded_powershell(&creds.asset_id, 1)]);
    assert!(call(&creds, &tampered).unwrap_err().contains("signature"));

    let mut old = creds.sign(json!({"type": "heartbeat"})).unwrap();
    old["ts_ms"] = json!(now_ms() - fleet::CLOCK_SKEW_MS - 60_000);
    assert!(
        call(&creds, &old).unwrap_err().contains("signature"),
        "changing the timestamp breaks the signature"
    );

    // Key rotation: the old key stops working, the new one works.
    let mut old_key = creds.clone();
    fleet::rotate_key(&mut creds).unwrap();
    old_key.last_seq = creds.last_seq + 5;
    assert!(call(
        &old_key,
        &old_key.clone().sign(json!({"type": "heartbeat"})).unwrap()
    )
    .unwrap_err()
    .contains("signature"));
    send(&mut creds, json!({"type": "heartbeat"})).unwrap();

    // Revocation applies on the next request and retires the asset.
    fleet::revoke_device(&c.soc(), &creds.device_id, "admin").unwrap();
    assert!(send(&mut creds, json!({"type": "heartbeat"}))
        .unwrap_err()
        .contains("revoked"));
    assert!(!c.soc().is_enrolled(&creds.asset_id).unwrap());
    let actions: Vec<String> = fleet::audit_log(&c.soc(), 50)
        .unwrap()
        .iter()
        .map(|a| a["action"].as_str().unwrap().to_string())
        .collect();
    for a in [
        "replay_rejected",
        "signature_rejected",
        "key_rotated",
        "device_revoked",
    ] {
        assert!(actions.contains(&a.to_string()), "{a} audited: {actions:?}");
    }
}

#[test]
fn plain_tcp_without_tls_gets_nothing() {
    use std::io::{Read, Write};
    let c = Collector::start();
    let mut tcp = std::net::TcpStream::connect(&c.address).unwrap();
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let body = br#"{"type":"enroll"}"#;
    let _ = tcp.write_all(&(body.len() as u32).to_be_bytes());
    let _ = tcp.write_all(body);
    let mut buf = Vec::new();
    let _ = tcp.read_to_end(&mut buf);
    assert!(
        !String::from_utf8_lossy(&buf).contains("\"ok\""),
        "no application data without TLS"
    );
    assert!(fleet::devices(&c.soc()).unwrap().is_empty());
}
