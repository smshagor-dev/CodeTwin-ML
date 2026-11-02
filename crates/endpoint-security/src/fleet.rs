//! Secure multi-machine collection.
//!
//! A collector (the "server") accepts events from remote CodeTwin agents
//! over TLS 1.3 only. Nothing listens unless an administrator runs the
//! server explicitly, and every request is authenticated:
//!
//! * Enrollment uses a single-use, expiring token created by an
//!   administrator. The token carries the server address, the SHA-256
//!   fingerprint of the server certificate (the client pins it, so no CA is
//!   involved) and a random secret; only the secret's hash is stored.
//! * Each device generates its own Ed25519 key. Every later request is
//!   signed over its canonical JSON, carries a strictly increasing sequence
//!   number and a timestamp within five minutes of the server clock, so a
//!   captured request cannot be replayed or altered.
//! * Events are always attributed to the device's own asset; a device
//!   cannot write events for another machine. Batches, frames and
//!   concurrent connections are bounded.
//! * Revocation takes effect on the next request. Devices can rotate their
//!   key with a request signed by the current key. Every administrative and
//!   enrollment action is written to the append-only `soc_fleet_audit`.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use rusqlite::{params, Connection, OptionalExtension};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::schema::{EventSource, RawEvent, SecurityEvent, Timestamp};
use crate::store::Soc;
use crate::util::{canonical_json, new_id, now_ms, sha256_hex, truncate};
use crate::{Result, SocError};

pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BATCH_EVENTS: usize = 500;
pub const MAX_CONNECTIONS: usize = 32;
pub const CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;
const SERVER_NAME: &str = "codetwin-fleet";
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FRAMES_PER_CONNECTION: usize = 1000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.len() > 4096 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn random_hex(n: usize) -> Result<String> {
    let mut buf = vec![0u8; n];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| SocError::Unsupported("system random number generator unavailable".into()))?;
    Ok(hex(&buf))
}

fn audit(
    conn: &Connection,
    actor: &str,
    action: &str,
    device: Option<&str>,
    detail: &str,
) -> Result<()> {
    conn.execute(
        "INSERT INTO soc_fleet_audit (at_ms, actor, action, device_id, detail) VALUES (?1,?2,?3,?4,?5)",
        params![now_ms(), actor, action, device, truncate(detail, 1000)],
    )?;
    Ok(())
}

// ------------------------------------------------------------- server identity

/// The collector's TLS certificate and key (PKCS#8 DER).
#[derive(Clone)]
pub struct ServerIdentity {
    pub cert_der: Vec<u8>,
    key_der: Vec<u8>,
}

impl ServerIdentity {
    /// SHA-256 of the certificate; clients pin this value.
    pub fn fingerprint(&self) -> String {
        sha256_hex(&self.cert_der)
    }

    /// Load `fleet-server.crt`/`.key` from `dir`, creating them on first use.
    /// The private key file is created owner-only on Unix; on Windows it
    /// inherits the (per-user or ProgramData) folder's ACL.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let (crt, key) = (
            dir.join("fleet-server.crt.der"),
            dir.join("fleet-server.key.der"),
        );
        if crt.exists() && key.exists() {
            return Ok(Self {
                cert_der: std::fs::read(&crt)?,
                key_der: std::fs::read(&key)?,
            });
        }
        std::fs::create_dir_all(dir)?;
        let generated = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()])
            .map_err(|e| SocError::Unsupported(format!("certificate generation: {e}")))?;
        let identity = Self {
            cert_der: generated.cert.der().to_vec(),
            key_der: generated.signing_key.serialize_der(),
        };
        write_private(&key, &identity.key_der)?;
        std::fs::write(&crt, &identity.cert_der)?;
        Ok(identity)
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, bytes)?;
    Ok(())
}

// ---------------------------------------------------------------- enrollment

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnrollmentToken {
    pub address: String,
    pub fingerprint: String,
    pub token_id: String,
    pub secret: String,
}

impl EnrollmentToken {
    pub fn encode(&self) -> String {
        format!(
            "ctw1#{}#{}#{}#{}",
            self.address, self.fingerprint, self.token_id, self.secret
        )
    }

    pub fn parse(text: &str) -> Result<Self> {
        let parts: Vec<&str> = text.trim().split('#').collect();
        let bad = || SocError::Invalid("not a CodeTwin enrollment token".into());
        if parts.len() != 5 || parts[0] != "ctw1" || !parts[1].contains(':') {
            return Err(bad());
        }
        let (fp, secret) = (parts[2], parts[4]);
        if fp.len() != 64 || unhex(fp).is_none() || secret.len() != 64 || unhex(secret).is_none() {
            return Err(bad());
        }
        Ok(Self {
            address: parts[1].into(),
            fingerprint: fp.into(),
            token_id: parts[3].into(),
            secret: secret.into(),
        })
    }
}

/// Create a single-use enrollment token valid for `ttl_minutes`.
pub fn create_token(
    soc: &Soc,
    identity: &ServerIdentity,
    address: &str,
    label: &str,
    ttl_minutes: i64,
    actor: &str,
) -> Result<EnrollmentToken> {
    if !(1..=7 * 24 * 60).contains(&ttl_minutes) {
        return Err(SocError::Invalid(
            "token lifetime must be 1 minute to 7 days".into(),
        ));
    }
    if label.trim().is_empty() || label.len() > 80 || actor.trim().is_empty() {
        return Err(SocError::Invalid(
            "label (1-80 characters) and actor are required".into(),
        ));
    }
    if !address.contains(':') || address.len() > 255 || address.contains('#') {
        return Err(SocError::Invalid("address must be host:port".into()));
    }
    let secret = random_hex(32)?;
    let token_id = new_id("tok", label);
    let now = now_ms();
    soc.conn.execute(
        "INSERT INTO soc_fleet_tokens (id, secret_sha256, label, created_by, created_ms, expires_ms) VALUES (?1,?2,?3,?4,?5,?6)",
        params![token_id, sha256_hex(secret.as_bytes()), label.trim(), actor, now, now + ttl_minutes * 60_000],
    )?;
    audit(
        soc.conn,
        actor,
        "token_created",
        None,
        &format!("token {token_id} ({label}) valid {ttl_minutes} min"),
    )?;
    Ok(EnrollmentToken {
        address: address.into(),
        fingerprint: identity.fingerprint(),
        token_id,
        secret,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceRecord {
    pub id: String,
    pub asset_id: String,
    pub hostname: String,
    pub os: String,
    pub status: String,
    pub enrolled_ms: i64,
    pub last_seen_ms: Option<i64>,
    pub events_received: i64,
    pub key_rotated_ms: Option<i64>,
    pub revoked_ms: Option<i64>,
    pub revoked_by: Option<String>,
}

pub fn devices(soc: &Soc) -> Result<Vec<DeviceRecord>> {
    let mut stmt = soc.conn.prepare(
        "SELECT id, asset_id, hostname, os, status, enrolled_ms, last_seen_ms, events_received, key_rotated_ms, revoked_ms, revoked_by
         FROM soc_fleet_devices ORDER BY enrolled_ms",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(DeviceRecord {
            id: r.get(0)?,
            asset_id: r.get(1)?,
            hostname: r.get(2)?,
            os: r.get(3)?,
            status: r.get(4)?,
            enrolled_ms: r.get(5)?,
            last_seen_ms: r.get(6)?,
            events_received: r.get(7)?,
            key_rotated_ms: r.get(8)?,
            revoked_ms: r.get(9)?,
            revoked_by: r.get(10)?,
        })
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Revoke a device: its next request is refused and its asset is retired.
pub fn revoke_device(soc: &Soc, device_id: &str, actor: &str) -> Result<()> {
    let asset: Option<String> = soc
        .conn
        .query_row(
            "SELECT asset_id FROM soc_fleet_devices WHERE id = ?1 AND status = 'active'",
            [device_id],
            |r| r.get(0),
        )
        .optional()?;
    let asset = asset.ok_or_else(|| SocError::NotFound(format!("active device {device_id}")))?;
    let tx = soc.conn.unchecked_transaction()?;
    tx.execute(
        "UPDATE soc_fleet_devices SET status = 'revoked', revoked_ms = ?2, revoked_by = ?3 WHERE id = ?1",
        params![device_id, now_ms(), actor],
    )?;
    tx.execute(
        "UPDATE soc_assets SET revoked_ms = ?2 WHERE id = ?1 AND revoked_ms IS NULL",
        params![asset, now_ms()],
    )?;
    audit(
        &tx,
        actor,
        "device_revoked",
        Some(device_id),
        &format!("asset {asset} retired"),
    )?;
    tx.commit()?;
    Ok(())
}

pub fn audit_log(soc: &Soc, limit: i64) -> Result<Vec<Value>> {
    let mut stmt = soc.conn.prepare(
        "SELECT at_ms, actor, action, device_id, detail FROM soc_fleet_audit ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit.clamp(1, 1000)], |r| {
        Ok(json!({"at_ms": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?, "action": r.get::<_, String>(2)?,
            "device_id": r.get::<_, Option<String>>(3)?, "detail": r.get::<_, String>(4)?}))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

// ------------------------------------------------------------------ protocol

fn read_frame(stream: &mut impl Read) -> std::io::Result<Option<Value>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame size out of bounds",
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map(Some)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "frame is not JSON"))
}

fn write_frame(stream: &mut impl Write, value: &Value) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()
}

/// The bytes a device signs: the request without its `sig` field.
fn signing_payload(request: &Value) -> Vec<u8> {
    let mut unsigned = request.clone();
    if let Some(map) = unsigned.as_object_mut() {
        map.remove("sig");
    }
    canonical_json(&unsigned).into_bytes()
}

// -------------------------------------------------------------------- server

/// Handle one decoded request against the collector database.
pub fn handle_request(soc: &Soc, request: &Value, peer: &str) -> Value {
    match process(soc, request, peer) {
        Ok(v) => v,
        Err(e) => json!({"ok": false, "error": e.to_string()}),
    }
}

fn process(soc: &Soc, request: &Value, peer: &str) -> Result<Value> {
    match request["type"].as_str() {
        Some("enroll") => enroll(soc, request, peer),
        Some("events" | "heartbeat" | "rotate_key") => signed(soc, request),
        _ => Err(SocError::Invalid("unknown request type".into())),
    }
}

fn enroll(soc: &Soc, req: &Value, peer: &str) -> Result<Value> {
    let text = |k: &str, max: usize| -> Result<String> {
        req[k]
            .as_str()
            .filter(|s| !s.trim().is_empty() && s.len() <= max)
            .map(|s| s.trim().to_string())
            .ok_or_else(|| SocError::Invalid(format!("{k} is required")))
    };
    let (token_id, secret, public_key) = (
        text("token_id", 100)?,
        text("secret", 64)?,
        text("public_key", 64)?,
    );
    let (hostname, os) = (text("hostname", 255)?, text("os", 64)?);
    let os_version = req["os_version"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect::<String>();
    if unhex(&public_key).map(|k| k.len()) != Some(32) {
        return Err(SocError::Invalid(
            "public_key must be a 32-byte Ed25519 key".into(),
        ));
    }
    let now = now_ms();
    let row: Option<(String, i64, Option<i64>)> = soc
        .conn
        .query_row(
            "SELECT secret_sha256, expires_ms, used_ms FROM soc_fleet_tokens WHERE id = ?1",
            [&token_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let why = match &row {
        None => Some("unknown token"),
        Some((hash, _, _)) if *hash != sha256_hex(secret.as_bytes()) => Some("wrong secret"),
        Some((_, _, Some(_))) => Some("token already used"),
        Some((_, expires, _)) if now > *expires => Some("token expired"),
        _ => None,
    };
    if let Some(why) = why {
        audit(
            soc.conn,
            &format!("peer:{peer}"),
            "enroll_refused",
            None,
            &format!("token {token_id}: {why}"),
        )?;
        return Err(SocError::Refused(format!("enrollment refused: {why}")));
    }
    let device_id = new_id("dev", &hostname);
    let slug: String = hostname
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(60)
        .collect();
    let asset_id = format!("asset-r-{slug}-{}", &device_id[device_id.len() - 6..]);
    let tx = soc.conn.unchecked_transaction()?;
    // Single use even under concurrent enrollment attempts.
    if tx.execute("UPDATE soc_fleet_tokens SET used_ms = ?2, device_id = ?3 WHERE id = ?1 AND used_ms IS NULL", params![token_id, now, device_id])? != 1 {
        return Err(SocError::Refused("enrollment refused: token already used".into()));
    }
    tx.execute(
        "INSERT INTO soc_assets (id, hostname, os, os_version, enrollment, enrolled_by, enrolled_ms) VALUES (?1,?2,?3,?4,'remote',?5,?6)",
        params![asset_id, hostname, os, os_version, format!("token:{token_id}"), now],
    )?;
    tx.execute(
        "INSERT INTO soc_fleet_devices (id, asset_id, public_key, hostname, os, status, enrolled_ms, last_seen_ms) VALUES (?1,?2,?3,?4,?5,'active',?6,?6)",
        params![device_id, asset_id, public_key, hostname, os, now],
    )?;
    audit(
        &tx,
        &format!("peer:{peer}"),
        "device_enrolled",
        Some(&device_id),
        &format!("{hostname} ({os}) with token {token_id} as {asset_id}"),
    )?;
    tx.commit()?;
    Ok(json!({"ok": true, "device_id": device_id, "asset_id": asset_id}))
}

fn signed(soc: &Soc, req: &Value) -> Result<Value> {
    let device_id = req["device_id"]
        .as_str()
        .ok_or_else(|| SocError::Invalid("device_id is required".into()))?;
    let seq = req["seq"]
        .as_i64()
        .filter(|s| *s > 0)
        .ok_or_else(|| SocError::Invalid("seq must be a positive integer".into()))?;
    let ts = req["ts_ms"]
        .as_i64()
        .ok_or_else(|| SocError::Invalid("ts_ms is required".into()))?;
    let sig = req["sig"]
        .as_str()
        .and_then(unhex)
        .ok_or_else(|| SocError::Invalid("sig is required".into()))?;
    let device: Option<(String, String, String, i64)> = soc
        .conn
        .query_row(
            "SELECT asset_id, public_key, status, last_seq FROM soc_fleet_devices WHERE id = ?1",
            [device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((asset_id, public_key, status, last_seq)) = device else {
        return Err(SocError::Refused("unknown device".into()));
    };
    let key = unhex(&public_key).unwrap_or_default();
    if UnparsedPublicKey::new(&ED25519, &key)
        .verify(&signing_payload(req), &sig)
        .is_err()
    {
        audit(
            soc.conn,
            &format!("device:{device_id}"),
            "signature_rejected",
            Some(device_id),
            &format!("seq {seq}"),
        )?;
        return Err(SocError::Refused("signature does not verify".into()));
    }
    if status != "active" {
        return Err(SocError::Refused("device is revoked".into()));
    }
    let now = now_ms();
    if (now - ts).abs() > CLOCK_SKEW_MS {
        return Err(SocError::Refused(
            "request timestamp outside the allowed clock window".into(),
        ));
    }
    // Claim the sequence number atomically before acting on the request.
    if seq <= last_seq
        || soc.conn.execute(
            "UPDATE soc_fleet_devices SET last_seq = ?2, last_seen_ms = ?3 WHERE id = ?1 AND last_seq < ?2 AND status = 'active'",
            params![device_id, seq, now],
        )? != 1
    {
        audit(soc.conn, &format!("device:{device_id}"), "replay_rejected", Some(device_id), &format!("seq {seq} <= {last_seq}"))?;
        return Err(SocError::Refused("replayed or out-of-order request".into()));
    }
    soc.conn.execute(
        "UPDATE soc_assets SET last_seen_ms = ?2 WHERE id = ?1",
        params![asset_id, now],
    )?;
    match req["type"].as_str() {
        Some("heartbeat") => Ok(json!({"ok": true})),
        Some("rotate_key") => {
            let new_key = req["new_public_key"]
                .as_str()
                .filter(|k| unhex(k).map(|b| b.len()) == Some(32))
                .ok_or_else(|| {
                    SocError::Invalid("new_public_key must be a 32-byte Ed25519 key".into())
                })?;
            soc.conn.execute(
                "UPDATE soc_fleet_devices SET public_key = ?2, key_rotated_ms = ?3 WHERE id = ?1",
                params![device_id, new_key, now],
            )?;
            audit(
                soc.conn,
                &format!("device:{device_id}"),
                "key_rotated",
                Some(device_id),
                "device rotated its signing key",
            )?;
            Ok(json!({"ok": true}))
        }
        _ => {
            let events = req["events"]
                .as_array()
                .ok_or_else(|| SocError::Invalid("events must be an array".into()))?;
            if events.len() > MAX_BATCH_EVENTS {
                return Err(SocError::Invalid(format!(
                    "at most {MAX_BATCH_EVENTS} events per batch"
                )));
            }
            let mut batch = Vec::with_capacity(events.len());
            let mut rejected = 0;
            for e in events {
                match serde_json::from_value::<RawEvent>(e.clone()) {
                    // A device only ever reports for its own asset.
                    Ok(ev) if ev.asset_id == asset_id => {
                        batch.push(ev.field("fleet_device", device_id))
                    }
                    _ => rejected += 1,
                }
            }
            let report = soc.ingest(batch)?;
            soc.conn.execute(
                "UPDATE soc_fleet_devices SET events_received = events_received + ?2 WHERE id = ?1",
                params![device_id, report.accepted as i64],
            )?;
            Ok(
                json!({"ok": true, "accepted": report.accepted, "duplicates": report.duplicates,
                "rejected": report.rejected.len() + rejected, "alerts_created": report.alerts_created.len()}),
            )
        }
    }
}

fn server_config(identity: &ServerIdentity) -> Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| SocError::Unsupported(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(identity.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone())),
        )
        .map_err(|e| SocError::Unsupported(format!("server certificate: {e}")))?;
    Ok(Arc::new(config))
}

/// Serve TLS connections on `listener` until `stop` is set. Each
/// connection gets its own database connection to `db_path` (already
/// migrated); connections beyond `MAX_CONNECTIONS` are closed.
pub fn serve(
    listener: TcpListener,
    db_path: PathBuf,
    identity: &ServerIdentity,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let config = server_config(identity)?;
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::Relaxed) {
        let (tcp, peer) = match listener.accept() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            drop(tcp);
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (config, db_path, active) = (config.clone(), db_path.clone(), active.clone());
        std::thread::spawn(move || {
            let _ = connection(tcp, peer, config, &db_path);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn connection(
    tcp: TcpStream,
    peer: SocketAddr,
    config: Arc<rustls::ServerConfig>,
    db_path: &Path,
) -> Result<()> {
    tcp.set_nonblocking(false)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;
    let conn =
        rustls::ServerConnection::new(config).map_err(|e| SocError::Unsupported(e.to_string()))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let db = Connection::open(db_path)?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.pragma_update(None, "foreign_keys", "ON")?;
    let soc = Soc::new(&db);
    for _ in 0..MAX_FRAMES_PER_CONNECTION {
        let request = match read_frame(&mut tls) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(e) => {
                let _ = write_frame(&mut tls, &json!({"ok": false, "error": e.to_string()}));
                break;
            }
        };
        let reply = handle_request(&soc, &request, &peer.ip().to_string());
        write_frame(&mut tls, &reply)?;
    }
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

// -------------------------------------------------------------------- client

/// Accepts exactly the enrolled server certificate (SHA-256 pin).
#[derive(Debug)]
struct PinnedServer {
    fingerprint: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if sha256_hex(end_entity.as_ref()) == self.fingerprint {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match the enrolled fingerprint".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct FleetClient {
    tls: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
}

impl FleetClient {
    pub fn connect(address: &str, fingerprint: &str) -> Result<Self> {
        let addr: SocketAddr = std::net::ToSocketAddrs::to_socket_addrs(address)
            .map_err(|e| SocError::Invalid(format!("server address: {e}")))?
            .next()
            .ok_or_else(|| SocError::Invalid("server address did not resolve".into()))?;
        let tcp = TcpStream::connect_timeout(&addr, IO_TIMEOUT)?;
        tcp.set_read_timeout(Some(IO_TIMEOUT))?;
        tcp.set_write_timeout(Some(IO_TIMEOUT))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| SocError::Unsupported(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedServer {
                fingerprint: fingerprint.to_string(),
                provider,
            }))
            .with_no_client_auth();
        let conn = rustls::ClientConnection::new(
            Arc::new(config),
            ServerName::try_from(SERVER_NAME)
                .expect("static name")
                .to_owned(),
        )
        .map_err(|e| SocError::Unsupported(e.to_string()))?;
        Ok(Self {
            tls: rustls::StreamOwned::new(conn, tcp),
        })
    }

    pub fn call(&mut self, request: &Value) -> Result<Value> {
        write_frame(&mut self.tls, request)
            .map_err(|e| SocError::Unsupported(format!("collector connection: {e}")))?;
        let reply = read_frame(&mut self.tls)
            .map_err(|e| SocError::Unsupported(format!("collector connection: {e}")))?
            .ok_or_else(|| SocError::Unsupported("collector closed the connection".into()))?;
        if reply["ok"] == true {
            Ok(reply)
        } else {
            let message = reply["error"].as_str().unwrap_or("request refused");
            Err(SocError::Refused(format!(
                "collector: {}",
                message.strip_prefix("refused: ").unwrap_or(message)
            )))
        }
    }
}

/// A remote agent's enrollment: where to send, which certificate to
/// accept, its device id and its private signing key (PKCS#8).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCredentials {
    pub address: String,
    pub fingerprint: String,
    pub device_id: String,
    pub asset_id: String,
    pkcs8_hex: String,
    pub last_seq: i64,
}

impl DeviceCredentials {
    fn key(&self) -> Result<Ed25519KeyPair> {
        let der = unhex(&self.pkcs8_hex)
            .ok_or_else(|| SocError::Invalid("stored device key is unreadable".into()))?;
        Ed25519KeyPair::from_pkcs8(&der)
            .map_err(|_| SocError::Invalid("stored device key is invalid".into()))
    }

    pub fn load(path: &Path) -> Result<Self> {
        Ok(serde_json::from_slice(&std::fs::read(path)?)?)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_private(path, &serde_json::to_vec_pretty(self)?)
    }

    /// Next sequence number: strictly increasing even if state was lost,
    /// because it never goes below the current time in milliseconds.
    fn next_seq(&mut self) -> i64 {
        self.last_seq = (self.last_seq + 1).max(now_ms());
        self.last_seq
    }

    /// Sign a request, adding device id, sequence and timestamp.
    pub fn sign(&mut self, mut request: Value) -> Result<Value> {
        let key = self.key()?;
        let seq = self.next_seq();
        let map = request
            .as_object_mut()
            .ok_or_else(|| SocError::Invalid("request must be an object".into()))?;
        map.insert("device_id".into(), json!(self.device_id));
        map.insert("seq".into(), json!(seq));
        map.insert("ts_ms".into(), json!(now_ms()));
        let sig = key.sign(&signing_payload(&request));
        request["sig"] = json!(hex(sig.as_ref()));
        Ok(request)
    }
}

fn new_keypair() -> Result<(String, String)> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| SocError::Unsupported("key generation failed".into()))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| SocError::Unsupported("key generation failed".into()))?;
    Ok((hex(pkcs8.as_ref()), hex(pair.public_key().as_ref())))
}

/// Enroll this machine with a collector using a token.
pub fn join(
    token: &EnrollmentToken,
    hostname: &str,
    os: &str,
    os_version: &str,
) -> Result<DeviceCredentials> {
    let (pkcs8_hex, public_key) = new_keypair()?;
    let mut client = FleetClient::connect(&token.address, &token.fingerprint)?;
    let reply = client.call(
        &json!({"type": "enroll", "token_id": token.token_id, "secret": token.secret,
        "public_key": public_key, "hostname": hostname, "os": os, "os_version": os_version}),
    )?;
    Ok(DeviceCredentials {
        address: token.address.clone(),
        fingerprint: token.fingerprint.clone(),
        device_id: reply["device_id"].as_str().unwrap_or_default().to_string(),
        asset_id: reply["asset_id"].as_str().unwrap_or_default().to_string(),
        pkcs8_hex,
        last_seq: 0,
    })
}

/// Replace the device key; the request is signed with the current key.
pub fn rotate_key(creds: &mut DeviceCredentials) -> Result<()> {
    let (pkcs8_hex, public_key) = new_keypair()?;
    let request = creds.sign(json!({"type": "rotate_key", "new_public_key": public_key}))?;
    FleetClient::connect(&creds.address, &creds.fingerprint)?.call(&request)?;
    creds.pkcs8_hex = pkcs8_hex;
    Ok(())
}

fn to_raw(e: &SecurityEvent, asset_id: &str) -> RawEvent {
    RawEvent {
        schema_version: Some(e.schema_version),
        asset_id: asset_id.to_string(),
        source: EventSource {
            kind: e.source_kind,
            collector: e.collector.clone(),
            host: None,
        },
        category: e.category.clone(),
        action: e.action.clone(),
        severity: Some(e.severity),
        timestamp: Timestamp::Millis(e.event_ms),
        summary: e.summary.clone(),
        fields: e.fields.clone(),
        // The original event id: a resend after a lost ack is a duplicate.
        dedup_key: Some(format!("fleet:{}", e.id)),
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ForwardReport {
    pub batches: usize,
    pub sent: usize,
    pub accepted: i64,
    pub duplicates: i64,
    pub rejected: i64,
    pub cursor: i64,
}

const CURSOR_KEY: &str = "fleet_forward_cursor";

/// Send this machine's locally stored events newer than the forwarding
/// cursor to the collector, in bounded batches. The cursor (SQLite rowid)
/// only advances after the collector acknowledged a batch.
pub fn forward(
    local: &Soc,
    local_asset: &str,
    creds: &mut DeviceCredentials,
    max_batches: usize,
) -> Result<ForwardReport> {
    let mut cursor: i64 = local
        .conn
        .query_row(
            "SELECT value FROM soc_settings WHERE key = ?1",
            [CURSOR_KEY],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut report = ForwardReport {
        cursor,
        ..Default::default()
    };
    // A signed heartbeat first: liveness for the collector, and a revoked or
    // unknown device learns it even when there is nothing to send.
    let heartbeat = creds.sign(json!({"type": "heartbeat"}))?;
    let mut client = FleetClient::connect(&creds.address, &creds.fingerprint)?;
    client.call(&heartbeat)?;
    let mut client = Some(client);
    for _ in 0..max_batches {
        let rows: Vec<(i64, String)> = {
            let mut stmt = local.conn.prepare(
                "SELECT rowid, id FROM soc_events WHERE rowid > ?1 AND asset_id = ?2 ORDER BY rowid LIMIT ?3",
            )?;
            let mapped = stmt
                .query_map(params![cursor, local_asset, MAX_BATCH_EVENTS as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            mapped.collect::<std::result::Result<_, _>>()?
        };
        if rows.is_empty() {
            break;
        }
        let ids: Vec<String> = rows.iter().map(|(_, id)| id.clone()).collect();
        let events = local.events_by_ids(&ids)?;
        let batch: Vec<RawEvent> = events.iter().map(|e| to_raw(e, &creds.asset_id)).collect();
        let request = creds.sign(json!({"type": "events", "events": batch}))?;
        if client.is_none() {
            client = Some(FleetClient::connect(&creds.address, &creds.fingerprint)?);
        }
        let reply = client.as_mut().expect("connected").call(&request)?;
        cursor = rows.last().map(|(r, _)| *r).unwrap_or(cursor);
        local.conn.execute(
            "INSERT INTO soc_settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![CURSOR_KEY, cursor.to_string()],
        )?;
        report.batches += 1;
        report.sent += batch.len();
        report.accepted += reply["accepted"].as_i64().unwrap_or(0);
        report.duplicates += reply["duplicates"].as_i64().unwrap_or(0);
        report.rejected += reply["rejected"].as_i64().unwrap_or(0);
        report.cursor = cursor;
    }
    Ok(report)
}
