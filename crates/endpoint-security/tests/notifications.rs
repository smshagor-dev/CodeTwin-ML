//! Notification delivery through real HTTP and SMTP adapters to local
//! loopback servers, against a migrated CodeTwin database.
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use codetwin_core::Database;
use endpoint_security::alerting::{self, ChannelConfig, ChannelSecret, SecretStore};
use endpoint_security::schema::{RawEvent, Severity, SourceKind};
use endpoint_security::util::now_ms;
use endpoint_security::Soc;

const ASSET: &str = "asset-notify-host";

#[derive(Default)]
struct MemorySecrets(RefCell<HashMap<String, String>>);

impl SecretStore for MemorySecrets {
    fn get(&self, r: &str) -> Result<Option<String>, String> {
        if let Some(var) = r.strip_prefix("env:") {
            return Ok(std::env::var(var).ok());
        }
        Ok(self.0.borrow().get(r).cloned())
    }
    fn set(&self, r: &str, v: &str) -> Result<(), String> {
        self.0.borrow_mut().insert(r.into(), v.into());
        Ok(())
    }
    fn delete(&self, r: &str) -> Result<(), String> {
        self.0.borrow_mut().remove(r);
        Ok(())
    }
}

fn setup(db: &Database) -> Soc<'_> {
    let soc = Soc::new(db.connection());
    soc.bootstrap().unwrap();
    soc.enroll_local_asset("notify-host", "test", "test", "tester")
        .unwrap();
    soc
}

/// One high-severity incident (encoded PowerShell detection).
fn raise_incident(soc: &Soc) {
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
        "powershell.exe -NoProfile -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
    );
    let r = soc.ingest(vec![ev]).unwrap();
    assert_eq!(r.notifications.len(), 1, "{r:?}");
}

#[derive(Clone, Default)]
struct Received {
    requests: Arc<Mutex<Vec<(HashMap<String, String>, Vec<u8>)>>>,
}

/// Minimal HTTP/1.1 server answering with the given statuses in order
/// (the last one repeats).
fn webhook_server(statuses: Vec<u16>) -> (String, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Received::default();
    let log = received.clone();
    std::thread::spawn(move || {
        let mut i = 0;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut headers = HashMap::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                let h = h.trim_end();
                if h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    headers.insert(k.trim().to_lowercase(), v.trim().to_string());
                }
            }
            let len: usize = headers
                .get("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            headers.insert(
                ":path".into(),
                line.split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string(),
            );
            log.requests.lock().unwrap().push((headers, body));
            let status = statuses[i.min(statuses.len() - 1)];
            i += 1;
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    (format!("http://127.0.0.1:{port}"), received)
}

/// Minimal SMTP server that accepts one message per connection.
fn smtp_server() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let messages = Arc::new(Mutex::new(Vec::new()));
    let log = messages.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let _ = stream.write_all(b"220 localhost ESMTP test\r\n");
            let mut data = String::new();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        log.lock().unwrap().push(std::mem::take(&mut data));
                        let _ = stream.write_all(b"250 queued\r\n");
                    } else {
                        data.push_str(&line);
                    }
                    continue;
                }
                let cmd = line.to_uppercase();
                let reply: &[u8] = if cmd.starts_with("EHLO") || cmd.starts_with("HELO") {
                    b"250-localhost\r\n250 8BITMIME\r\n"
                } else if cmd.starts_with("DATA") {
                    in_data = true;
                    b"354 go ahead\r\n"
                } else if cmd.starts_with("QUIT") {
                    let _ = stream.write_all(b"221 bye\r\n");
                    break;
                } else {
                    b"250 OK\r\n"
                };
                let _ = stream.write_all(reply);
            }
        }
    });
    (port, messages)
}

fn deliveries(db: &Database, channel: &str) -> Vec<(String, Option<String>)> {
    let mut stmt = db
        .connection()
        .prepare(
            "SELECT state, error FROM soc_notification_deliveries WHERE channel = ?1 ORDER BY id",
        )
        .unwrap();
    stmt.query_map([channel], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn age_failures(db: &Database) {
    db.connection()
        .execute(
            "UPDATE soc_notification_deliveries SET at_ms = at_ms - 600000 WHERE state = 'failed'",
            [],
        )
        .unwrap();
}

#[test]
fn webhook_retries_signs_routes_and_never_stores_the_url() {
    let db = Database::open_in_memory().unwrap();
    let soc = setup(&db);
    let secrets = MemorySecrets::default();
    let (base, received) = webhook_server(vec![500, 200]);
    let url = format!("{base}/hook?token=SECRET-TOKEN-123");
    let key = "signing-key-0123456789";
    let hook = alerting::add_channel(
        &soc,
        &secrets,
        "SOC webhook",
        Severity::Medium,
        ChannelConfig::Webhook {
            display: String::new(),
            signed: false,
        },
        ChannelSecret {
            value: Some(url.clone()),
            signing_key: Some(key.into()),
            env: None,
        },
        "tester",
    )
    .unwrap();
    let critical_only = alerting::add_channel(
        &soc,
        &secrets,
        "Pager",
        Severity::Critical,
        ChannelConfig::Webhook {
            display: String::new(),
            signed: false,
        },
        ChannelSecret {
            value: Some(format!("{base}/pager")),
            signing_key: None,
            env: None,
        },
        "tester",
    )
    .unwrap();
    assert_eq!(
        hook.config,
        ChannelConfig::Webhook {
            display: "http://127.0.0.1".into(),
            signed: true
        }
    );

    // The URL and key live only in the secret store.
    let stored: String = db
        .connection()
        .query_row("SELECT config_json || coalesce(secret_ref, '') FROM soc_notification_channels WHERE id = ?1", [&hook.id], |r| r.get(0))
        .unwrap();
    assert!(
        !stored.contains("SECRET-TOKEN") && !stored.contains(key),
        "{stored}"
    );
    assert!(secrets
        .0
        .borrow()
        .values()
        .any(|v| v.contains("SECRET-TOKEN-123")));

    raise_incident(&soc);

    // Attempt 1: HTTP 500 → failed, error has no URL.
    let r = alerting::deliver_pending(&soc, &secrets).unwrap();
    assert_eq!((r.attempted, r.delivered, r.failed), (1, 0, 1), "{r:?}");
    let d = deliveries(&db, &hook.id);
    assert_eq!(d[0].0, "failed");
    let err = d[0].1.clone().unwrap();
    assert!(
        err.contains("HTTP 500") && !err.contains("SECRET") && !err.contains("127.0.0.1"),
        "{err}"
    );

    // Immediately again: backoff defers it.
    let r = alerting::deliver_pending(&soc, &secrets).unwrap();
    assert_eq!((r.attempted, r.deferred), (0, 1));

    // After the backoff: delivered, signed.
    age_failures(&db);
    let r = alerting::deliver_pending(&soc, &secrets).unwrap();
    assert_eq!((r.attempted, r.delivered), (1, 1), "{r:?}");
    let (headers, body) = received.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(headers[":path"], "/hook?token=SECRET-TOKEN-123");
    let mut signed = headers["x-codetwin-timestamp"].clone().into_bytes();
    signed.push(b'.');
    signed.extend_from_slice(&body);
    assert_eq!(
        headers["x-codetwin-signature"],
        format!("sha256={}", alerting::hmac_sha256(key.as_bytes(), &signed))
    );
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["severity"], "high");

    // Delivered once: nothing more is sent (dedup), and the critical-only
    // channel never received the high-severity notification (routing).
    let r = alerting::deliver_pending(&soc, &secrets).unwrap();
    assert_eq!(r.attempted, 0);
    assert!(deliveries(&db, &critical_only.id).is_empty());
    assert_eq!(received.requests.lock().unwrap().len(), 2);

    // History is visible on the notification record.
    let n = &soc.notifications(true, 10).unwrap()[0];
    let states: Vec<_> = n
        .deliveries
        .iter()
        .filter(|d| d["channel"] == hook.id)
        .map(|d| d["state"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(states, ["failed", "delivered"]);

    // Removing the channel removes its secret.
    alerting::remove_channel(&soc, &secrets, &hook.id).unwrap();
    assert!(!secrets
        .0
        .borrow()
        .values()
        .any(|v| v.contains("SECRET-TOKEN-123")));
}

#[test]
fn unreachable_webhook_gives_up_after_three_attempts() {
    let db = Database::open_in_memory().unwrap();
    let soc = setup(&db);
    let secrets = MemorySecrets::default();
    // A port that was just closed.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let ch = alerting::add_channel(
        &soc,
        &secrets,
        "Dead",
        Severity::Info,
        ChannelConfig::Webhook {
            display: String::new(),
            signed: false,
        },
        ChannelSecret {
            value: Some(format!("http://127.0.0.1:{port}/x?k=PRIVATE")),
            ..Default::default()
        },
        "tester",
    )
    .unwrap();
    raise_incident(&soc);
    for _ in 0..5 {
        alerting::deliver_pending(&soc, &secrets).unwrap();
        age_failures(&db);
    }
    let d = deliveries(&db, &ch.id);
    assert_eq!(d.len(), 3, "exactly three attempts: {d:?}");
    assert!(d
        .iter()
        .all(|(s, e)| s == "failed" && e.as_deref() == Some("could not connect to webhook host")));
}

#[test]
fn rejects_insecure_or_credentialed_webhooks_and_bad_env_refs() {
    let db = Database::open_in_memory().unwrap();
    let soc = setup(&db);
    let secrets = MemorySecrets::default();
    let add = |url: &str| {
        alerting::add_channel(
            &soc,
            &secrets,
            "x",
            Severity::High,
            ChannelConfig::Webhook {
                display: String::new(),
                signed: false,
            },
            ChannelSecret {
                value: Some(url.into()),
                ..Default::default()
            },
            "tester",
        )
    };
    assert!(
        add("http://hooks.example.com/x").is_err(),
        "plain HTTP off-host"
    );
    assert!(
        add("https://user:pw@hooks.example.com/x").is_err(),
        "embedded credentials"
    );
    assert!(add("https://hooks.example.com/x").is_ok());
    let env = alerting::add_channel(
        &soc,
        &secrets,
        "y",
        Severity::High,
        ChannelConfig::Webhook {
            display: String::new(),
            signed: false,
        },
        ChannelSecret {
            env: Some("PATH".into()),
            ..Default::default()
        },
        "tester",
    );
    assert!(env.is_err(), "only CODETWIN_SOC_* variables");
    let smtp = alerting::add_channel(
        &soc,
        &secrets,
        "z",
        Severity::High,
        ChannelConfig::Email {
            host: "smtp.example.com".into(),
            port: 25,
            security: "none".into(),
            from: "soc@example.com".into(),
            to: vec!["a@example.com".into()],
            username: None,
        },
        ChannelSecret::default(),
        "tester",
    );
    assert!(smtp.is_err(), "unencrypted SMTP off-host");
}

#[test]
fn email_and_environment_secret_channels_deliver() {
    let db = Database::open_in_memory().unwrap();
    let soc = setup(&db);
    let secrets = MemorySecrets::default();
    let (port, messages) = smtp_server();
    let email = alerting::add_channel(
        &soc,
        &secrets,
        "SOC mail",
        Severity::High,
        ChannelConfig::Email {
            host: "127.0.0.1".into(),
            port,
            security: "none".into(),
            from: "codetwin@localhost".into(),
            to: vec!["analyst@localhost".into()],
            username: None,
        },
        ChannelSecret::default(),
        "tester",
    )
    .unwrap();
    let (base, received) = webhook_server(vec![204]);
    std::env::set_var(
        "CODETWIN_SOC_TEST_HOOK",
        format!("{{\"url\":\"{base}/env\"}}"),
    );
    let env_hook = alerting::add_channel(
        &soc,
        &secrets,
        "Env hook",
        Severity::High,
        ChannelConfig::Webhook {
            display: String::new(),
            signed: false,
        },
        ChannelSecret {
            env: Some("CODETWIN_SOC_TEST_HOOK".into()),
            ..Default::default()
        },
        "tester",
    )
    .unwrap();
    assert_eq!(
        env_hook.secret_source.as_deref(),
        Some("env:CODETWIN_SOC_TEST_HOOK")
    );
    assert!(
        secrets.0.borrow().is_empty(),
        "environment secrets are not copied into the store"
    );

    raise_incident(&soc);
    let r = alerting::deliver_pending(&soc, &secrets).unwrap();
    assert_eq!((r.attempted, r.delivered), (2, 2), "{r:?}");
    let mail = messages.lock().unwrap().join("\n");
    assert!(
        mail.contains("Subject: [CodeTwin HIGH] New high incident"),
        "{mail}"
    );
    assert!(mail.contains("analyst@localhost"));
    assert_eq!(received.requests.lock().unwrap()[0].0[":path"], "/env");
    assert_eq!(
        deliveries(&db, &email.id),
        vec![("delivered".to_string(), None)]
    );

    // A test send is recorded and acknowledged, not left open.
    let t = alerting::test_channel(&soc, &secrets, &email.id, "tester").unwrap();
    assert_eq!(t["delivered"], true, "{t}");
    assert_eq!(
        soc.notifications(false, 10).unwrap().len(),
        1,
        "only the real incident stays open"
    );
}

/// The production store against the real Windows Credential Manager.
#[cfg(windows)]
#[test]
fn system_secrets_round_trip_through_windows_credential_manager() {
    let secrets = alerting::SystemSecrets;
    let r = format!("keyring:codetwin-test-{}", now_ms());
    assert_eq!(secrets.get(&r).unwrap(), None);
    secrets
        .set(&r, "https://hooks.example.com/x?token=t")
        .unwrap();
    assert_eq!(
        secrets.get(&r).unwrap().as_deref(),
        Some("https://hooks.example.com/x?token=t")
    );
    secrets.delete(&r).unwrap();
    assert_eq!(secrets.get(&r).unwrap(), None);
    assert!(
        secrets.set("env:CODETWIN_SOC_X", "v").is_err(),
        "env references are read-only"
    );
}
