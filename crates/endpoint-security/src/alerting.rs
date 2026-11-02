//! Delivery of SOC notifications to webhook, email and OS channels.
//!
//! Notifications are created (and de-duplicated) by detection; this module
//! routes each one to every enabled channel whose minimum severity it
//! meets, retries failures with backoff (three attempts per channel) and
//! records every attempt in `soc_notification_deliveries`.
//!
//! Secrets never touch SQLite, events or logs: a channel stores only a
//! reference to the OS credential store (`keyring:<id>`) or to an
//! environment variable (`env:CODETWIN_SOC_*`, for headless services).
//! Delivery errors are reported by category, never with the URL or
//! credentials that produced them.
use std::io::Read;
use std::time::Duration;

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::schema::Severity;
use crate::store::{NotificationRecord, Soc};
use crate::util::{new_id, now_ms, truncate};
use crate::{Result, SocError};

pub const MAX_ATTEMPTS: i64 = 3;
/// Backoff after the n-th failed attempt: 1 min, then 5 min.
const BACKOFF_MS: [i64; 2] = [60_000, 300_000];
/// Only notifications this recent are sent to a channel.
const MAX_AGE_MS: i64 = 24 * 3600 * 1000;
const KEYRING_SERVICE: &str = "dev.smshagor.codetwinml.soc";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

// ------------------------------------------------------------------ secrets

/// Where channel secrets live. Production uses the OS credential store and
/// environment; tests use an in-memory store.
pub trait SecretStore {
    fn get(&self, reference: &str) -> std::result::Result<Option<String>, String>;
    fn set(&self, reference: &str, value: &str) -> std::result::Result<(), String>;
    fn delete(&self, reference: &str) -> std::result::Result<(), String>;
}

/// Windows Credential Manager / Linux Secret Service via `keyring`, plus
/// read-only `env:` references. Fails closed when no store is available.
pub struct SystemSecrets;

fn env_name(reference: &str) -> Option<&str> {
    reference.strip_prefix("env:").filter(|v| {
        v.starts_with("CODETWIN_SOC_")
            && v.len() <= 80
            && v.chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    })
}

impl SecretStore for SystemSecrets {
    fn get(&self, reference: &str) -> std::result::Result<Option<String>, String> {
        if let Some(var) = env_name(reference) {
            return Ok(std::env::var(var).ok().filter(|v| !v.is_empty()));
        }
        let account = reference
            .strip_prefix("keyring:")
            .ok_or("unknown secret reference")?;
        let entry = keyring::Entry::new(KEYRING_SERVICE, account)
            .map_err(|e| format!("credential store: {e}"))?;
        match entry.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("credential store: {e}")),
        }
    }
    fn set(&self, reference: &str, value: &str) -> std::result::Result<(), String> {
        let account = reference
            .strip_prefix("keyring:")
            .ok_or("only keyring references can be written")?;
        keyring::Entry::new(KEYRING_SERVICE, account)
            .and_then(|e| e.set_password(value))
            .map_err(|e| format!("credential store unavailable, secret not saved: {e}"))
    }
    fn delete(&self, reference: &str) -> std::result::Result<(), String> {
        let Some(account) = reference.strip_prefix("keyring:") else {
            return Ok(());
        };
        match keyring::Entry::new(KEYRING_SERVICE, account).and_then(|e| e.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(format!("credential store: {e}")),
        }
    }
}

// ----------------------------------------------------------------- channels

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChannelConfig {
    /// The URL (and optional HMAC signing key) is the secret.
    Webhook {
        /// Scheme and host shown in the UI; derived, never the full URL.
        #[serde(default)]
        display: String,
        #[serde(default)]
        signed: bool,
    },
    Email {
        host: String,
        port: u16,
        /// "starttls", "tls", or "none" (loopback relays only).
        security: String,
        from: String,
        to: Vec<String>,
        #[serde(default)]
        username: Option<String>,
    },
    /// Native OS notification, shown by the desktop app while it runs.
    Os {},
}

#[derive(Debug, Clone, Serialize)]
pub struct Channel {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub min_severity: String,
    pub config: ChannelConfig,
    /// Whether a secret reference is configured (never the value).
    pub has_secret: bool,
    pub secret_source: Option<String>,
    pub created_by: String,
    pub created_ms: i64,
    pub updated_ms: i64,
}

/// Secret material supplied when creating a channel.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelSecret {
    /// Webhook URL or SMTP password, saved to the OS credential store.
    #[serde(default)]
    pub value: Option<String>,
    /// Optional webhook HMAC signing key (stored with the URL).
    #[serde(default)]
    pub signing_key: Option<String>,
    /// Instead of storing: read from this environment variable at send time.
    #[serde(default)]
    pub env: Option<String>,
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn valid_email(a: &str) -> bool {
    let a = a.trim();
    a.len() <= 254
        && !a.contains(['\r', '\n', ' ', '<', '>', ','])
        && a.split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && d.contains('.') || d == "localhost")
}

/// Validate a webhook URL: HTTPS, or HTTP only to loopback; no userinfo.
pub fn check_webhook_url(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|_| SocError::Invalid("webhook URL is not valid".into()))?;
    let host = url.host_str().unwrap_or_default().to_string();
    if host.is_empty() || !url.username().is_empty() || url.password().is_some() {
        return Err(SocError::Invalid(
            "webhook URL needs a host and must not embed credentials".into(),
        ));
    }
    if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback(&host)) {
        return Err(SocError::Invalid(
            "webhooks must use HTTPS (plain HTTP only to this machine)".into(),
        ));
    }
    Ok(url)
}

#[derive(Serialize, Deserialize)]
struct WebhookSecret {
    url: String,
    #[serde(default)]
    signing_key: Option<String>,
}

pub fn add_channel(
    soc: &Soc,
    secrets: &dyn SecretStore,
    name: &str,
    min_severity: Severity,
    mut config: ChannelConfig,
    secret: ChannelSecret,
    actor: &str,
) -> Result<Channel> {
    let name = name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(SocError::Invalid(
            "channel name must be 1-80 characters".into(),
        ));
    }
    if actor.trim().is_empty() {
        return Err(SocError::Invalid("actor is required".into()));
    }
    let id = new_id("nch", name);
    let env_ref = match &secret.env {
        Some(v) => {
            let r = format!("env:{v}");
            env_name(&r).ok_or_else(|| {
                SocError::Invalid(
                    "environment variable must be CODETWIN_SOC_ followed by A-Z, 0-9 or _".into(),
                )
            })?;
            Some(r)
        }
        None => None,
    };
    let stored_value: Option<String> = match &mut config {
        ChannelConfig::Webhook { display, signed } => {
            if env_ref.is_none() {
                let raw = secret
                    .value
                    .as_deref()
                    .ok_or_else(|| SocError::Invalid("webhook URL is required".into()))?;
                let url = check_webhook_url(raw)?;
                *display = format!("{}://{}", url.scheme(), url.host_str().unwrap_or_default());
                *signed = secret.signing_key.as_deref().is_some_and(|k| !k.is_empty());
                if secret.signing_key.as_deref().is_some_and(|k| k.len() < 16) {
                    return Err(SocError::Invalid(
                        "signing key must be at least 16 characters".into(),
                    ));
                }
                Some(serde_json::to_string(&WebhookSecret {
                    url: url.to_string(),
                    signing_key: secret.signing_key.clone().filter(|k| !k.is_empty()),
                })?)
            } else {
                *display = "from environment".into();
                None
            }
        }
        ChannelConfig::Email {
            host,
            port,
            security,
            from,
            to,
            username,
        } => {
            if host.trim().is_empty() || host.len() > 253 || *port == 0 {
                return Err(SocError::Invalid("SMTP host and port are required".into()));
            }
            if !["starttls", "tls", "none"].contains(&security.as_str()) {
                return Err(SocError::Invalid(
                    "security must be starttls, tls or none".into(),
                ));
            }
            if security == "none" && !is_loopback(host) {
                return Err(SocError::Invalid(
                    "unencrypted SMTP is only allowed to a relay on this machine".into(),
                ));
            }
            if !valid_email(from)
                || to.is_empty()
                || to.len() > 20
                || !to.iter().all(|t| valid_email(t))
            {
                return Err(SocError::Invalid(
                    "from and 1-20 recipient addresses must be valid".into(),
                ));
            }
            if username.as_deref().is_some_and(|u| u.len() > 254) {
                return Err(SocError::Invalid("username is too long".into()));
            }
            if username.is_some()
                && env_ref.is_none()
                && secret.value.as_deref().unwrap_or_default().is_empty()
            {
                return Err(SocError::Invalid(
                    "an SMTP password is required with a username".into(),
                ));
            }
            secret.value.clone().filter(|v| !v.is_empty())
        }
        ChannelConfig::Os {} => None,
    };
    let secret_ref = match (env_ref, stored_value) {
        (Some(r), _) => Some(r),
        (None, Some(v)) => {
            let r = format!("keyring:{id}");
            secrets.set(&r, &v).map_err(SocError::Refused)?;
            Some(r)
        }
        (None, None) => None,
    };
    let now = now_ms();
    let kind = match config {
        ChannelConfig::Webhook { .. } => "webhook",
        ChannelConfig::Email { .. } => "email",
        ChannelConfig::Os {} => "os",
    };
    soc.conn.execute(
        "INSERT INTO soc_notification_channels (id, kind, name, enabled, min_severity, config_json, secret_ref, created_by, created_ms, updated_ms)
         VALUES (?1,?2,?3,1,?4,?5,?6,?7,?8,?8)",
        params![id, kind, name, min_severity.as_str(), serde_json::to_string(&config)?, secret_ref, actor, now],
    )?;
    get_channel(soc, &id)
}

fn row_to_channel(r: &rusqlite::Row) -> rusqlite::Result<Channel> {
    let cfg: String = r.get(4)?;
    let secret_ref: Option<String> = r.get(5)?;
    Ok(Channel {
        id: r.get(0)?,
        name: r.get(1)?,
        enabled: r.get::<_, i64>(2)? == 1,
        min_severity: r.get(3)?,
        config: serde_json::from_str(&cfg).unwrap_or(ChannelConfig::Os {}),
        has_secret: secret_ref.is_some(),
        secret_source: secret_ref.map(|s| {
            if s.starts_with("env:") {
                s
            } else {
                "os_credential_store".into()
            }
        }),
        created_by: r.get(6)?,
        created_ms: r.get(7)?,
        updated_ms: r.get(8)?,
    })
}

const CHANNEL_COLS: &str =
    "id, name, enabled, min_severity, config_json, secret_ref, created_by, created_ms, updated_ms";

pub fn get_channel(soc: &Soc, id: &str) -> Result<Channel> {
    soc.conn
        .query_row(
            &format!("SELECT {CHANNEL_COLS} FROM soc_notification_channels WHERE id = ?1"),
            [id],
            row_to_channel,
        )
        .optional()?
        .ok_or_else(|| SocError::NotFound(format!("channel {id}")))
}

pub fn channels(soc: &Soc) -> Result<Vec<Channel>> {
    let mut stmt = soc.conn.prepare(&format!(
        "SELECT {CHANNEL_COLS} FROM soc_notification_channels ORDER BY created_ms"
    ))?;
    let rows = stmt.query_map([], row_to_channel)?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

pub fn set_channel(soc: &Soc, id: &str, enabled: bool, min_severity: Severity) -> Result<Channel> {
    if soc.conn.execute(
        "UPDATE soc_notification_channels SET enabled = ?2, min_severity = ?3, updated_ms = ?4 WHERE id = ?1",
        params![id, enabled as i64, min_severity.as_str(), now_ms()],
    )? == 0
    {
        return Err(SocError::NotFound(format!("channel {id}")));
    }
    get_channel(soc, id)
}

/// Remove a channel and its stored secret. Delivery history is kept.
pub fn remove_channel(soc: &Soc, secrets: &dyn SecretStore, id: &str) -> Result<()> {
    let secret_ref: Option<String> = soc
        .conn
        .query_row(
            "SELECT secret_ref FROM soc_notification_channels WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| SocError::NotFound(format!("channel {id}")))?;
    if let Some(r) = secret_ref {
        secrets.delete(&r).map_err(SocError::Refused)?;
    }
    soc.conn
        .execute("DELETE FROM soc_notification_channels WHERE id = ?1", [id])?;
    Ok(())
}

// ---------------------------------------------------------------- delivery

/// HMAC-SHA256 (RFC 2104) over `msg`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut k = if key.len() > BLOCK {
        Sha256::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(BLOCK, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = Sha256::new()
        .chain_update(&ipad)
        .chain_update(msg)
        .finalize();
    let outer = Sha256::new()
        .chain_update(&opad)
        .chain_update(inner)
        .finalize();
    outer.iter().map(|b| format!("{b:02x}")).collect()
}

fn payload(n: &NotificationRecord) -> Value {
    json!({
        "source": "codetwin-endpoint-security",
        "notification_id": n.id, "severity": n.severity, "title": n.title, "body": n.body,
        "incident_id": n.incident_id, "alert_id": n.alert_id, "created_ms": n.created_ms,
    })
}

fn http_error(e: &reqwest::Error) -> String {
    // reqwest errors embed the URL, which is the secret; report a category.
    if e.is_timeout() {
        "webhook timed out".into()
    } else if e.is_connect() {
        "could not connect to webhook host".into()
    } else if e.is_request() {
        "webhook request failed".into()
    } else {
        "webhook delivery failed".into()
    }
}

fn send_webhook(secret: &str, n: &NotificationRecord) -> std::result::Result<(), String> {
    let s: WebhookSecret = serde_json::from_str(secret)
        .map_err(|_| "stored webhook secret is unreadable".to_string())?;
    let url = check_webhook_url(&s.url).map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(&payload(n)).map_err(|e| e.to_string())?;
    let ts = now_ms().to_string();
    let client = reqwest::blocking::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "HTTP client unavailable".to_string())?;
    let mut req = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("User-Agent", "CodeTwin-Endpoint-Security")
        .header("X-CodeTwin-Timestamp", &ts);
    if let Some(key) = &s.signing_key {
        let mut signed = ts.clone().into_bytes();
        signed.push(b'.');
        signed.extend_from_slice(&body);
        req = req.header(
            "X-CodeTwin-Signature",
            format!("sha256={}", hmac_sha256(key.as_bytes(), &signed)),
        );
    }
    let resp = req.body(body).send().map_err(|e| http_error(&e))?;
    let status = resp.status();
    // Drain a bounded amount so the connection closes cleanly.
    let _ = resp.take(4096).read_to_end(&mut Vec::new());
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("webhook returned HTTP {}", status.as_u16()))
    }
}

fn send_email(
    cfg: &ChannelConfig,
    password: Option<String>,
    n: &NotificationRecord,
) -> std::result::Result<(), String> {
    use lettre::message::{header::ContentType, Mailbox};
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{SmtpTransport, Transport};
    let ChannelConfig::Email {
        host,
        port,
        security,
        from,
        to,
        username,
    } = cfg
    else {
        return Err("not an email channel".into());
    };
    let mut builder = lettre::Message::builder()
        .from(
            from.parse::<Mailbox>()
                .map_err(|_| "invalid sender".to_string())?,
        )
        .subject(truncate(
            &format!("[CodeTwin {}] {}", n.severity.to_uppercase(), n.title),
            200,
        ))
        .header(ContentType::TEXT_PLAIN);
    for t in to {
        builder = builder.to(t
            .parse::<Mailbox>()
            .map_err(|_| "invalid recipient".to_string())?);
    }
    let text = format!(
        "{}\n\nSeverity: {}\nIncident: {}\nAlert: {}\nRaised: {} (epoch ms)\nNotification: {}\n\nOpen CodeTwin → Security → Endpoint Security Operations to review.",
        n.body, n.severity, n.incident_id.as_deref().unwrap_or("-"), n.alert_id.as_deref().unwrap_or("-"), n.created_ms, n.id
    );
    let message = builder
        .body(text)
        .map_err(|e| format!("could not build message: {e}"))?;
    let mut transport = match security.as_str() {
        "tls" => SmtpTransport::relay(host).map_err(|e| format!("SMTP TLS setup: {e}"))?,
        "starttls" => {
            SmtpTransport::starttls_relay(host).map_err(|e| format!("SMTP STARTTLS setup: {e}"))?
        }
        _ => SmtpTransport::builder_dangerous(host),
    }
    .port(*port)
    .timeout(Some(HTTP_TIMEOUT));
    if let Some(user) = username {
        let pass = password.ok_or("SMTP password is not available from its secret store")?;
        transport = transport.credentials(Credentials::new(user.clone(), pass));
    }
    transport.build().send(&message).map(|_| ()).map_err(|e| {
        truncate(
            &crate::redact::redact_text(&format!("SMTP delivery failed: {e}")).0,
            300,
        )
    })
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DeliveryReport {
    pub attempted: usize,
    pub delivered: usize,
    pub failed: usize,
    pub deferred: usize,
    pub errors: Vec<String>,
}

/// Prior attempts on `channel` for `notification`: (count, delivered, last failure ms).
fn attempts(soc: &Soc, notification: &str, channel: &str) -> Result<(i64, bool, Option<i64>)> {
    Ok(soc.conn.query_row(
        "SELECT COUNT(*), COALESCE(MAX(state = 'delivered'), 0), MAX(CASE WHEN state = 'failed' THEN at_ms END)
         FROM soc_notification_deliveries WHERE notification_id = ?1 AND channel = ?2",
        params![notification, channel],
        |r| Ok((r.get(0)?, r.get::<_, i64>(1)? == 1, r.get(2)?)),
    )?)
}

fn deliver_one(
    secrets: &dyn SecretStore,
    ch: &Channel,
    secret_ref: Option<&str>,
    n: &NotificationRecord,
) -> std::result::Result<(), String> {
    let secret = match secret_ref {
        Some(r) => secrets.get(r)?,
        None => None,
    };
    match &ch.config {
        ChannelConfig::Webhook { .. } => send_webhook(
            secret
                .as_deref()
                .ok_or("webhook URL is not available from its secret store")?,
            n,
        ),
        ChannelConfig::Email { .. } => send_email(&ch.config, secret, n),
        ChannelConfig::Os {} => Err("OS notifications are delivered by the desktop app".into()),
    }
}

/// Send pending notifications to every enabled webhook and email channel.
/// OS channels are delivered by the desktop app (see `pending_for`).
pub fn deliver_pending(soc: &Soc, secrets: &dyn SecretStore) -> Result<DeliveryReport> {
    let now = now_ms();
    let mut report = DeliveryReport::default();
    let pending = soc.notifications(false, 200)?;
    for ch in channels(soc)?
        .into_iter()
        .filter(|c| c.enabled && !matches!(c.config, ChannelConfig::Os {}))
    {
        let secret_ref: Option<String> = soc.conn.query_row(
            "SELECT secret_ref FROM soc_notification_channels WHERE id = ?1",
            [&ch.id],
            |r| r.get(0),
        )?;
        let min = Severity::parse(&ch.min_severity).unwrap_or(Severity::High);
        for n in pending.iter().filter(|n| {
            Severity::parse(&n.severity).unwrap_or(Severity::Info) >= min
                && n.created_ms
                    >= ch
                        .created_ms
                        .saturating_sub(MAX_AGE_MS)
                        .max(now - MAX_AGE_MS)
        }) {
            let (count, delivered, last_fail) = attempts(soc, &n.id, &ch.id)?;
            if delivered || count >= MAX_ATTEMPTS {
                continue;
            }
            if let Some(at) = last_fail {
                let wait = BACKOFF_MS[(count as usize - 1).min(BACKOFF_MS.len() - 1)];
                if now - at < wait {
                    report.deferred += 1;
                    continue;
                }
            }
            report.attempted += 1;
            let result = deliver_one(secrets, &ch, secret_ref.as_deref(), n);
            soc.record_delivery(&n.id, &ch.id, result.as_ref().err().map(String::as_str))?;
            match result {
                Ok(()) => report.delivered += 1,
                Err(e) => {
                    report.failed += 1;
                    if report.errors.len() < 10 {
                        report.errors.push(format!("{}: {e}", ch.name));
                    }
                }
            }
        }
    }
    Ok(report)
}

/// Notifications an OS channel still has to show (for the desktop app).
pub fn pending_for(soc: &Soc, channel_id: &str) -> Result<Vec<NotificationRecord>> {
    let ch = get_channel(soc, channel_id)?;
    if !ch.enabled {
        return Ok(Vec::new());
    }
    let min = Severity::parse(&ch.min_severity).unwrap_or(Severity::High);
    let now = now_ms();
    let mut out = Vec::new();
    for n in soc.notifications(false, 100)? {
        if Severity::parse(&n.severity).unwrap_or(Severity::Info) < min
            || n.created_ms < now - MAX_AGE_MS
        {
            continue;
        }
        let (count, delivered, _) = attempts(soc, &n.id, &ch.id)?;
        if !delivered && count < MAX_ATTEMPTS {
            out.push(n);
        }
    }
    Ok(out)
}

/// Send a clearly labelled test message through one channel now and record
/// the attempt against a dedicated test notification.
pub fn test_channel(soc: &Soc, secrets: &dyn SecretStore, id: &str, actor: &str) -> Result<Value> {
    let ch = get_channel(soc, id)?;
    let now = now_ms();
    let nid = crate::store::notify(
        soc.conn,
        &format!("test:{id}:{now}"),
        Severity::Info,
        "CodeTwin test notification",
        &format!(
            "Test message for channel \"{}\" requested by {actor}. No incident is involved.",
            ch.name
        ),
        None,
        None,
        now,
    )?
    .ok_or_else(|| SocError::Invalid("test already sent".into()))?;
    // Test notifications are not left open in the in-app list.
    soc.acknowledge_notification(&nid, actor)?;
    let record = soc
        .notifications(true, 500)?
        .into_iter()
        .find(|n| n.id == nid)
        .ok_or_else(|| SocError::NotFound(nid.clone()))?;
    let secret_ref: Option<String> = soc.conn.query_row(
        "SELECT secret_ref FROM soc_notification_channels WHERE id = ?1",
        [id],
        |r| r.get(0),
    )?;
    let result = deliver_one(secrets, &ch, secret_ref.as_deref(), &record);
    soc.record_delivery(&nid, &ch.id, result.as_ref().err().map(String::as_str))?;
    Ok(
        json!({"channel": ch.id, "notification_id": nid, "delivered": result.is_ok(), "error": result.err()}),
    )
}
