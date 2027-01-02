//! SQLite-backed, owner-authorized *anonymous read-only* discovery queue.
//! Durable receipts, bounded leases, deduplication and explicit recovery.
//! A GET may be repeated after an interruption: HTTP is at-least-once, never
//! advertised as exactly-once across a process crash. No cookies/tokens stored.

use crate::{
    web_security::{
        AuthorizedWebSecurityStore, WebEndpointInput, WebEvidenceInput, WebFindingInput,
        WebScanCoverageRecord,
    },
    Database,
};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    convert::TryFrom,
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;

const LEASE_MS: i64 = 60_000;
const MAX_RETRIES: i64 = 2;
// Bounded per-response resource use without an arbitrary fixed URL-count cap.
// HTTP response byte limits remain the primary source-side bound.
const MAX_RECEIPT_LINK_BYTES: usize = 32 * 1024 * 1024;
const INSERT_BATCH_ITEMS: usize = 256;
const MAX_QUEUED_URL_BYTES: usize = 16_384;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn count(x: i64) -> u64 {
    u64::try_from(x).unwrap_or(0)
}

/// Only a display/analysis reference, never a replay target. The authorized
/// GET worker keeps the exact queued URL in the private queue while passive
/// finding references and new evidence omit query values. Other stored
/// endpoint/inventory records may retain exact URLs for scoped work.
pub fn passive_report_url(raw: &str) -> Result<String, String> {
    let mut url = Url::parse(raw).map_err(err)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("passive report URL must be HTTP(S)".into());
    }
    url.set_query(None);
    url.set_fragment(None);
    url.set_username("")
        .map_err(|_| "cannot strip URL username".to_string())?;
    url.set_password(None)
        .map_err(|_| "cannot strip URL password".to_string())?;
    Ok(url.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebDiscoveryStatus {
    pub scan_id: String,
    pub status: String,
    pub queued: u64,
    pub leased: u64,
    pub completed: u64,
    pub failed: u64,
    pub skipped: u64,
    pub omitted_links: u64,
    pub truncated: u64,
    /// Responses or request failures durably acknowledged. Crashed in-flight
    /// requests may have reached the server without a recorded receipt.
    pub requests_observed: u64,
    pub response_bytes: u64,
    pub message: Option<String>,
    /// Origin of safe GET seeds; credentials and browser DOM data are not persisted.
    pub browser_session_id: Option<String>,
    pub browser_candidates: u64,
    pub browser_accepted: u64,
    pub browser_rejected: u64,
    pub browser_duplicates: u64,
    pub browser_incomplete: bool,
    /// True when this run must atomically store passive analysis per response.
    pub passive_required: bool,
    pub passive_checked: u64,
    /// Responses completed before passive analysis was enabled.
    pub passive_missing: u64,
    pub findings: u64,
    pub evidence: u64,
    /// Scoped child URLs seen in acknowledged responses, excluding self-links.
    pub candidate_links: u64,
    pub inserted_links: u64,
    pub duplicate_links: u64,
    pub ingestion_batches: u64,
}

impl WebDiscoveryStatus {
    pub fn known_urls(&self) -> u64 {
        self.queued + self.leased + self.completed + self.failed + self.skipped + self.omitted_links
    }
    pub fn remaining(&self) -> u64 {
        self.queued + self.leased
    }
    pub fn coverage_complete(&self) -> bool {
        self.status == "completed"
            && self.remaining() == 0
            && self.failed == 0
            && self.skipped == 0
            && self.omitted_links == 0
            && self.truncated == 0
            && !self.browser_incomplete
            && self.browser_rejected == 0
            && (!self.passive_required
                || (self.passive_missing == 0 && self.passive_checked == self.completed))
    }
}

/// A single redacted UI row; the exact request URL remains in the
/// privileged SQLite worker queue and is never returned through this API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebInventoryItem {
    pub id: i64,
    pub display_url: String,
    pub depth: usize,
    pub status: String,
    pub attempts: u64,
    pub response_status: Option<u16>,
    pub response_bytes: u64,
    pub truncated: bool,
    pub browser_observed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebInventoryPage {
    pub scan_id: String,
    pub items: Vec<WebInventoryItem>,
    pub next_cursor: Option<String>,
    pub snapshot_max_id: i64,
    pub limit: usize,
    /// Observed stored URL count at query time, not a promise that the
    /// target website has no undiscovered URLs or pages.
    pub observed_stored_rows: u64,
    pub omitted_links: u64,
}

/// A deliberately non-replayable UI representation: all query values are
/// removed and common dynamic identifiers are masked. The original queued
/// URL is used only inside the authorized Rust HTTP worker.
fn inventory_display_url(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw) else {
        return "[invalid queued URL]".into();
    };
    let had_query = url.query().is_some();
    // Defense in depth for legacy/manually imported database rows: even
    // if ingestion guards were bypassed, never expose URL authority secrets.
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    let mut previous = String::new();
    let mut segments = Vec::new();
    for segment in url.path().split('/') {
        let lower = segment.to_ascii_lowercase();
        let is_identifier = segment.parse::<u64>().is_ok()
            || segment.len() > 64
            || segment.contains('@')
            || lower.contains("%40")
            || (segment.len() >= 20 && segment.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
            || [
                "user",
                "users",
                "profile",
                "profiles",
                "account",
                "accounts",
                "customer",
                "customers",
                "client",
                "clients",
                "transaction",
                "transactions",
                "order",
                "orders",
                "invoice",
                "invoices",
                "session",
                "sessions",
                "token",
                "tokens",
                "key",
                "keys",
                "secret",
                "secrets",
                "patient",
                "patients",
            ]
            .contains(&previous.as_str());
        segments.push(if is_identifier {
            ":id".to_string()
        } else {
            segment.into()
        });
        previous = lower;
    }
    url.set_path(&segments.join("/"));
    let mut display = url.to_string();
    if had_query {
        display.push_str("?[query redacted]");
    }
    display
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebDiscoveryLease {
    pub id: i64,
    pub scan_id: String,
    pub url: String,
    pub depth: usize,
    pub attempts: u64,
}

#[derive(Debug, Clone)]
pub struct WebDiscoveryLink {
    pub url: String,
    pub depth: usize,
    /// True for known but intentionally unvisited links (e.g. depth policy).
    pub skipped: bool,
}

#[derive(Debug, Clone)]
pub struct WebDiscoveryReceipt {
    pub status_code: Option<u16>,
    pub response_bytes: usize,
    pub truncated: bool,
    pub failure: Option<String>,
    pub links: Vec<WebDiscoveryLink>,
    /// Number of raw links omitted by the bounded per-response parser.
    pub omitted_links: usize,
}

/// Only trusted native supervisor code may construct this payload. No raw
/// response bodies, authentication tokens or DOM data are persisted.
#[derive(Debug, Clone)]
pub struct WebDiscoveryPassiveFinding {
    pub finding: WebFindingInput,
    pub evidence: Vec<WebEvidenceInput>,
}
#[derive(Debug, Clone)]
pub struct WebDiscoveryPassiveEvidence {
    pub endpoint: WebEndpointInput,
    pub findings: Vec<WebDiscoveryPassiveFinding>,
}

pub struct WebDiscoveryQueue<'a> {
    db: &'a Database,
}

impl<'a> WebDiscoveryQueue<'a> {
    pub const fn new(db: &'a Database) -> Self {
        Self { db }
    }

    fn origin(&self, scan_id: &str) -> Result<Url, String> {
        let scan = AuthorizedWebSecurityStore::new(self.db)
            .get_scan(scan_id)
            .map_err(err)?
            .ok_or("scan not found")?;
        Url::parse(&scan.target_url).map_err(err)
    }

    /// Defense in depth: queue tasks never cross the target origin, contain
    /// credentials, fragments or arbitrary protocols. The live requester
    /// revalidates *all* host, path and DNS pinning scope constraints.
    fn checked_url(target: &Url, raw: &str) -> Result<String, String> {
        if raw.len() > MAX_QUEUED_URL_BYTES {
            return Err("individual URL exceeds the safe storage/IPC size limit".into());
        }
        let mut url = Url::parse(raw).map_err(err)?;
        if !matches!(url.scheme(), "http" | "https")
            || url.origin() != target.origin()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err("queued URL must be credential-free HTTP(S) on the target origin".into());
        }
        if url.query_pairs().any(|(name, _)| {
            matches!(
                name.to_ascii_lowercase().as_str(),
                "token"
                    | "access_token"
                    | "api_key"
                    | "apikey"
                    | "password"
                    | "secret"
                    | "session"
                    | "authorization"
                    | "auth"
            )
        }) {
            return Err("sensitive query parameters cannot be persisted in a URL queue".into());
        }
        url.set_fragment(None);
        let normalized = url.to_string();
        if normalized.len() > MAX_QUEUED_URL_BYTES {
            return Err("canonical URL exceeds safe storage size limit".into());
        }
        Ok(normalized)
    }

    pub fn start(&self, scan_id: &str) -> Result<WebDiscoveryStatus, String> {
        let scan = AuthorizedWebSecurityStore::new(self.db)
            .get_scan(scan_id)
            .map_err(err)?
            .ok_or("scan not found")?;
        if scan.status != "queued" {
            return Err("only a queued scan can start durable discovery".into());
        }
        let root = Self::checked_url(&self.origin(scan_id)?, &scan.target_url)?;
        let conn = self.db.connection();
        let tx = conn.unchecked_transaction().map_err(err)?;
        tx.execute(
            "INSERT INTO web_discovery_runs(scan_id,status) VALUES(?1,'running')",
            [scan_id],
        )
        .map_err(err)?;
        tx.execute(
            "INSERT INTO web_discovery_items(scan_id,url,depth) VALUES(?1,?2,0)",
            params![scan_id, root],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
        self.get(scan_id)
    }

    /// O(1) status from counters maintained atomically by SQLite triggers.
    pub fn get(&self, scan_id: &str) -> Result<WebDiscoveryStatus, String> {
        self.db
            .connection()
            .query_row(
                "SELECT scan_id,status,queued_count,leased_count,completed_count,
                    failed_count,skipped_count,omitted_links,truncated_count,
                    requests_observed,response_bytes,message,
                    browser_session_id,browser_candidates,browser_accepted,
                    browser_rejected,browser_duplicates,browser_incomplete,
                    passive_required,passive_checked_count,passive_missing_count,
                    finding_count,evidence_count,
                    candidate_links,inserted_links,duplicate_links,ingestion_batches
             FROM web_discovery_runs WHERE scan_id=?1",
                [scan_id],
                |row| {
                    Ok(WebDiscoveryStatus {
                        scan_id: row.get(0)?,
                        status: row.get(1)?,
                        queued: count(row.get(2)?),
                        leased: count(row.get(3)?),
                        completed: count(row.get(4)?),
                        failed: count(row.get(5)?),
                        skipped: count(row.get(6)?),
                        omitted_links: count(row.get(7)?),
                        truncated: count(row.get(8)?),
                        requests_observed: count(row.get(9)?),
                        response_bytes: count(row.get(10)?),
                        message: row.get(11)?,
                        browser_session_id: row.get(12)?,
                        browser_candidates: count(row.get(13)?),
                        browser_accepted: count(row.get(14)?),
                        browser_rejected: count(row.get(15)?),
                        browser_duplicates: count(row.get(16)?),
                        browser_incomplete: row.get::<_, i64>(17)? != 0,
                        passive_required: row.get::<_, i64>(18)? != 0,
                        passive_checked: count(row.get(19)?),
                        passive_missing: count(row.get(20)?),
                        findings: count(row.get(21)?),
                        evidence: count(row.get(22)?),
                        candidate_links: count(row.get(23)?),
                        inserted_links: count(row.get(24)?),
                        duplicate_links: count(row.get(25)?),
                        ingestion_batches: count(row.get(26)?),
                    })
                },
            )
            .optional()
            .map_err(err)?
            .ok_or_else(|| "discovery run not found".into())
    }

    /// Read one bounded, ordered slice of a scan's full SQLite inventory.
    /// No OFFSET scan, no global URL count materialization and no in-memory
    /// all-URLs list. Cursor freezes the upper row-id watermark on page one:
    /// newly discovered URLs appear after starting a fresh inventory view.
    /// Row statuses remain live and may change while scanning.
    pub fn inventory_page(
        &self,
        scan_id: &str,
        cursor: Option<&str>,
        requested_limit: Option<usize>,
    ) -> Result<WebInventoryPage, String> {
        // Keep the memory and IPC budget bounded *per page*, never impose a
        // limit on the number of URLs that can exist in the database.
        let limit = requested_limit.unwrap_or(100);
        if limit == 0 {
            return Err("inventory page size must be greater than zero".into());
        }
        let limit = limit.min(250);
        let status = self.get(scan_id)?;
        let (snapshot_max_id, after_id) = if let Some(cursor) = cursor {
            if cursor.is_empty() || cursor.len() > 48 {
                return Err("invalid inventory cursor".into());
            }
            let (watermark, last) = cursor
                .split_once(':')
                .ok_or_else(|| "invalid inventory cursor".to_string())?;
            let watermark = watermark
                .parse::<i64>()
                .map_err(|_| "invalid inventory cursor")?;
            let last = last
                .parse::<i64>()
                .map_err(|_| "invalid inventory cursor")?;
            if watermark <= 0 || last < 0 || last > watermark {
                return Err("invalid inventory cursor".into());
            }
            (watermark, last)
        } else {
            let latest = self
                .db
                .connection()
                .query_row(
                    "SELECT COALESCE(MAX(id),0) FROM web_discovery_items WHERE scan_id=?1",
                    [scan_id],
                    |row| row.get(0),
                )
                .map_err(err)?;
            (latest, 0i64)
        };
        // Validate a potentially user-manipulated cursor against this scan;
        // only visible rows owned by this scan can ever be returned.
        let latest_for_scan: i64 = self
            .db
            .connection()
            .query_row(
                "SELECT COALESCE(MAX(id),0) FROM web_discovery_items WHERE scan_id=?1",
                [scan_id],
                |row| row.get(0),
            )
            .map_err(err)?;
        if snapshot_max_id > latest_for_scan {
            return Err("inventory cursor watermark is not valid for this scan".into());
        }

        let mut stmt = self
            .db
            .connection()
            .prepare(
                "SELECT i.id,i.url,i.depth,i.status,i.attempts,
                    i.response_status,i.response_bytes,i.truncated,
                    (b.browser_session_id IS NOT NULL)
             FROM web_discovery_items i
             LEFT JOIN web_discovery_browser_sources b
               ON b.scan_id=i.scan_id AND b.url=i.url
             WHERE i.scan_id=?1 AND i.id>?2 AND i.id<=?3
             ORDER BY i.id LIMIT ?4",
            )
            .map_err(err)?;
        let rows = stmt
            .query_map(
                params![
                    scan_id,
                    after_id,
                    snapshot_max_id,
                    i64::try_from(limit + 1).unwrap_or(251)
                ],
                |row| {
                    let url: String = row.get(1)?;
                    let response: Option<i64> = row.get(5)?;
                    Ok(WebInventoryItem {
                        id: row.get(0)?,
                        display_url: inventory_display_url(&url),
                        depth: usize::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
                        status: row.get(3)?,
                        attempts: count(row.get(4)?),
                        response_status: response.and_then(|x| u16::try_from(x).ok()),
                        response_bytes: count(row.get(6)?),
                        truncated: row.get::<_, i64>(7)? != 0,
                        browser_observed: row.get::<_, i64>(8)? != 0,
                    })
                },
            )
            .map_err(err)?;
        let mut items = rows.collect::<Result<Vec<_>, _>>().map_err(err)?;
        let more = items.len() > limit;
        items.truncate(limit);
        let next_cursor = if more {
            items
                .last()
                .map(|last| format!("{snapshot_max_id}:{}", last.id))
        } else {
            None
        };
        Ok(WebInventoryPage {
            scan_id: scan_id.into(),
            items,
            next_cursor,
            snapshot_max_id,
            limit,
            observed_stored_rows: status.queued
                + status.leased
                + status.completed
                + status.failed
                + status.skipped,
            omitted_links: status.omitted_links,
        })
    }

    /// Attach a Rust-observed anonymous browser GET inventory to an existing
    /// queued HTTP discovery scan. The browser session must be live and bound
    /// to this origin. The caller has already applied browser evidence
    /// redaction checks and per-request ScopePolicy validation.
    ///
    /// All accepted URLs and provenance entries are persisted atomically,
    /// before any HTTP queue worker is launched. Unsafe or duplicate seeds
    /// cannot be mistaken for new requests or verified vulnerabilities.
    pub fn attach_anonymous_browser_gets(
        &self,
        scan_id: &str,
        browser_session_id: &str,
        raw_urls: &[String],
        rejected_before: usize,
        browser_incomplete: bool,
    ) -> Result<WebDiscoveryStatus, String> {
        if !browser_session_id.starts_with("p22-")
            || browser_session_id.len() > 128
            || raw_urls.len().saturating_add(rejected_before) > 500
        {
            return Err("invalid or oversized browser handoff receipt".into());
        }
        let scan = AuthorizedWebSecurityStore::new(self.db)
            .get_scan(scan_id)
            .map_err(err)?
            .ok_or("scan missing")?;
        let metadata: serde_json::Value =
            serde_json::from_str(&scan.auth_metadata_json).map_err(err)?;
        if metadata["mode"] != "anonymous_browser_http_handoff"
            || metadata["browser_session_id"] != browser_session_id
        {
            return Err("scan was not prepared for this browser handoff".into());
        }
        let target = self.origin(scan_id)?;
        let session_origin: Option<String> = self
            .db
            .connection()
            .query_row(
                "SELECT target_origin FROM autonomous_sessions
             WHERE id=?1 AND status='running'",
                [browser_session_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(err)?;
        if session_origin.as_deref() != Some(target.origin().ascii_serialization().as_str()) {
            return Err("browser session missing, terminal, or from a different origin".into());
        }

        let mut valid = std::collections::BTreeSet::new();
        let mut rejected = rejected_before;
        let mut safe_observations = 0usize;
        for raw in raw_urls {
            match Self::checked_url(&target, raw) {
                Ok(url) if Url::parse(&url).ok().is_some_and(|u| u.query().is_none()) => {
                    safe_observations += 1;
                    valid.insert(url);
                }
                _ => rejected += 1,
            }
        }
        let tx = self.db.connection().unchecked_transaction().map_err(err)?;
        // The work queue is started but its background worker has not launched
        // yet. Do not extend cancelled or terminal executions.
        let eligible: i64 = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM web_discovery_runs
                           WHERE scan_id=?1 AND status='running'
                             AND browser_session_id IS NULL)",
                [scan_id],
                |row| row.get(0),
            )
            .map_err(err)?;
        if eligible != 1 {
            return Err("browser handoff queue is not in a fresh running state".into());
        }
        let mut accepted = 0usize;
        for url in &valid {
            tx.execute(
                "INSERT INTO web_discovery_items(scan_id,url,depth,status)
                 VALUES(?1,?2,0,'queued')
                 ON CONFLICT(scan_id,url) DO NOTHING",
                params![scan_id, url],
            )
            .map_err(err)?;
            accepted += tx
                .execute(
                    "INSERT INTO web_discovery_browser_sources(
                   scan_id,url,browser_session_id,method,identity_kind)
                 VALUES(?1,?2,?3,'GET','anonymous')
                 ON CONFLICT(scan_id,url) DO NOTHING",
                    params![scan_id, url, browser_session_id],
                )
                .map_err(err)?;
        }
        let candidate_count = raw_urls.len().saturating_add(rejected_before);
        // Duplicate safe observations are intentionally not coverage failures.
        let total_rejected = rejected;
        let duplicates = safe_observations.saturating_sub(valid.len());
        let incomplete = browser_incomplete || accepted == 0;
        tx.execute(
            "UPDATE web_discovery_runs SET browser_session_id=?2,
                 browser_candidates=?3,browser_accepted=?4,browser_rejected=?5,
                 browser_duplicates=?6,browser_incomplete=?7,
                 omitted_links=omitted_links+?5,
                 updated_at=CURRENT_TIMESTAMP
             WHERE scan_id=?1 AND status='running'",
            params![
                scan_id,
                browser_session_id,
                i64::try_from(candidate_count).unwrap_or(i64::MAX),
                i64::try_from(accepted).unwrap_or(i64::MAX),
                i64::try_from(total_rejected).unwrap_or(i64::MAX),
                i64::try_from(duplicates).unwrap_or(i64::MAX),
                i64::from(incomplete)
            ],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
        self.get(scan_id)
    }

    /// Opt in to passive response checking before taking any new leases.
    /// Earlier completed items are explicitly counted as analysis gaps.
    /// No active/non-idempotent tests are enabled by this operation.
    pub fn enable_passive_analysis(&self, scan_id: &str) -> Result<WebDiscoveryStatus, String> {
        let changed = self
            .db
            .connection()
            .execute(
                "UPDATE web_discovery_runs SET passive_required=1,
               passive_missing_count=CASE WHEN passive_required=0
                   THEN completed_count ELSE passive_missing_count END,
               updated_at=CURRENT_TIMESTAMP
             WHERE scan_id=?1 AND status='running'",
                [scan_id],
            )
            .map_err(err)?;
        if changed != 1 {
            return Err("passive analysis requires a running discovery job".into());
        }
        self.get(scan_id)
    }

    /// One atomic UPDATE claims a single eligible GET. Separate partial
    /// indexes avoid scanning a large backlog of delayed retries. Due retries
    /// take priority over fresh pages to avoid starvation; depth/id ordering
    /// applies within the ready-first-attempt queue. Lease ownership is
    /// rechecked on acknowledgement so stale workers cannot commit results.
    pub fn claim(&self, scan_id: &str, worker: &str) -> Result<Option<WebDiscoveryLease>, String> {
        if worker.is_empty() || worker.len() > 128 {
            return Err("invalid worker identifier".into());
        }
        let now = now_ms();
        let mut stmt = self
            .db
            .connection()
            .prepare(
                "UPDATE web_discovery_items SET status='leased',lease_owner=?2,
                    lease_until_ms=?3,attempts=attempts+1,
                    updated_at=CURRENT_TIMESTAMP
             WHERE id=COALESCE(
                 -- Time-eligible retries first: no starvation under
                 -- large or continuously growing fresh URL inventories.
                 (SELECT i.id FROM web_discovery_items i INDEXED BY idx_web_discovery_retry_due
                  WHERE i.scan_id=?1 AND i.status='queued'
                    AND i.next_attempt_ms>0 AND i.next_attempt_ms<=?4
                  ORDER BY i.next_attempt_ms,i.depth,i.id LIMIT 1),
                 -- Fast first-attempt path skips all deferred retry rows.
                 (SELECT i.id FROM web_discovery_items i INDEXED BY idx_web_discovery_ready
                  WHERE i.scan_id=?1 AND i.status='queued'
                    AND i.next_attempt_ms<=0
                  ORDER BY i.depth,i.id LIMIT 1)
             )
               AND status='queued' AND next_attempt_ms<=?4
               AND EXISTS(
                   SELECT 1 FROM web_discovery_runs
                   WHERE scan_id=?1 AND status='running'
               )
             RETURNING id,scan_id,url,depth,attempts",
            )
            .map_err(err)?;
        stmt.query_row(
            params![scan_id, worker, now.saturating_add(LEASE_MS), now],
            |row| {
                Ok(WebDiscoveryLease {
                    id: row.get(0)?,
                    scan_id: row.get(1)?,
                    url: row.get(2)?,
                    depth: usize::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
                    attempts: count(row.get(4)?),
                })
            },
        )
        .optional()
        .map_err(err)
    }

    /// Return expired claims to the queue while a process remains alive.
    /// A stale worker's eventual receipt is rejected by its lease owner check.
    pub fn release_expired(&self, scan_id: &str) -> Result<u64, String> {
        let changed = self
            .db
            .connection()
            .execute(
                "UPDATE web_discovery_items SET status='queued',lease_owner=NULL,
                    lease_until_ms=NULL,next_attempt_ms=0,
                    updated_at=CURRENT_TIMESTAMP
             WHERE scan_id=?1 AND status='leased' AND lease_until_ms<?2
               AND EXISTS(SELECT 1 FROM web_discovery_runs
                          WHERE scan_id=?1 AND status='running')",
                params![scan_id, now_ms()],
            )
            .map_err(err)?;
        Ok(changed as u64)
    }

    /// A receipt, discovered children and counters are committed together.
    /// The caller must first scope-check every child through ScopePolicy.
    pub fn acknowledge(
        &self,
        lease: &WebDiscoveryLease,
        worker: &str,
        receipt: WebDiscoveryReceipt,
    ) -> Result<(), String> {
        self.acknowledge_with_passive_evidence(lease, worker, receipt, None)
    }

    /// Atomically commit an HTTP URL receipt, its endpoint, passive findings,
    /// redacted finding evidence and newly-discovered child URLs. Any error
    /// rolls *everything* back, retaining the lease for retry or recovery.
    pub fn acknowledge_with_passive_evidence(
        &self,
        lease: &WebDiscoveryLease,
        worker: &str,
        receipt: WebDiscoveryReceipt,
        passive: Option<WebDiscoveryPassiveEvidence>,
    ) -> Result<(), String> {
        if let Some(payload) = passive.as_ref() {
            let safe_report_url = passive_report_url(&lease.url)?;
            if receipt.failure.is_some()
                || receipt.status_code.is_none()
                || payload.endpoint.method != "GET"
                || payload.endpoint.url != lease.url
                || payload.endpoint.status_code != receipt.status_code
                || payload.endpoint.depth != lease.depth
                || payload.findings.iter().any(|entry| {
                    entry.finding.method != "GET"
                        || entry.finding.endpoint_url != safe_report_url
                        || entry.finding.target != safe_report_url
                })
            {
                return Err(
                    "passive payload does not correspond to the leased GET response".into(),
                );
            }
        }
        let target = self.origin(&lease.scan_id)?;
        let mut children = Vec::with_capacity(receipt.links.len());
        let mut candidate_bytes = 0usize;
        for link in receipt.links {
            let url = Self::checked_url(&target, &link.url)?;
            if url == lease.url {
                continue;
            }
            candidate_bytes = candidate_bytes.saturating_add(url.len());
            if candidate_bytes > MAX_RECEIPT_LINK_BYTES {
                return Err("per-response URL inventory exceeds safe ingestion byte budget".into());
            }
            children.push((url, link.depth, link.skipped));
        }
        let error_message = receipt
            .failure
            .as_deref()
            .map(|s| s.chars().take(500).collect::<String>());
        let (next_status, retry_at) = if error_message.is_none() {
            ("completed", 0i64)
        } else if i64::try_from(lease.attempts).unwrap_or(i64::MAX) < MAX_RETRIES {
            ("queued", now_ms().saturating_add(800))
        } else {
            ("failed", 0i64)
        };
        let tx = self.db.connection().unchecked_transaction().map_err(err)?;
        let changed = tx
            .execute(
                "UPDATE web_discovery_items SET status=?3,lease_owner=NULL,lease_until_ms=NULL,
                next_attempt_ms=?4,response_status=?5,response_bytes=?6,truncated=?7,
                last_error=?8,updated_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND scan_id=?2 AND status='leased' AND lease_owner=?9
               AND lease_until_ms>=?10
               AND EXISTS(SELECT 1 FROM web_discovery_runs
                          WHERE scan_id=?2 AND status='running')",
                params![
                    lease.id,
                    lease.scan_id,
                    next_status,
                    retry_at,
                    receipt.status_code.map(i64::from),
                    i64::try_from(receipt.response_bytes).unwrap_or(i64::MAX),
                    i64::from(receipt.truncated),
                    error_message,
                    worker,
                    now_ms()
                ],
            )
            .map_err(err)?;
        if changed != 1 {
            return Err("lease expired, stopped or owned by another worker".into());
        }
        if receipt.failure.is_none() {
            let required: i64 = tx
                .query_row(
                    "SELECT passive_required FROM web_discovery_runs WHERE scan_id=?1",
                    [&lease.scan_id],
                    |row| row.get(0),
                )
                .map_err(err)?;
            if required != 0 && passive.is_none() {
                return Err("passive analysis required for every acknowledged response".into());
            }
        }
        if let Some(payload) = passive {
            let store = AuthorizedWebSecurityStore::new(self.db);
            store
                .record_endpoint(&lease.scan_id, &payload.endpoint)
                .map_err(err)?;
            for entry in payload.findings {
                let saved = store
                    .record_finding(&lease.scan_id, &entry.finding)
                    .map_err(err)?;
                for evidence in entry.evidence {
                    store.record_evidence(&saved.id, &evidence).map_err(err)?;
                }
            }
            tx.execute(
                "UPDATE web_discovery_runs SET passive_checked_count=passive_checked_count+1
                 WHERE scan_id=?1",
                [&lease.scan_id],
            )
            .map_err(err)?;
        }
        let mut inserted = 0usize;
        let mut ingestion_batches = 0usize;
        if next_status == "completed" {
            // JSON1 accepts a fixed two-parameter statement independent of the
            // number of discovered URLs. Small chunks keep SQL parameter counts,
            // JSON buffers and temporary allocations bounded. All chunks and
            // the parent response receipt share one transaction.
            let mut insert = tx
                .prepare_cached(
                    "INSERT INTO web_discovery_items(scan_id,url,depth,status)
                 SELECT ?1,
                    json_extract(value,'$[0]'),
                    CAST(json_extract(value,'$[1]') AS INTEGER),
                    CASE WHEN json_extract(value,'$[2]')=1 THEN 'skipped'
                         ELSE 'queued' END
                 FROM json_each(?2) WHERE 1
                 ON CONFLICT(scan_id,url) DO NOTHING",
                )
                .map_err(err)?;
            for batch in children.chunks(INSERT_BATCH_ITEMS) {
                let encoded: Vec<_> = batch
                    .iter()
                    .map(|(url, depth, skipped)| {
                        (url, i64::try_from(*depth).unwrap_or(i64::MAX), skipped)
                    })
                    .collect();
                let payload = serde_json::to_string(&encoded).map_err(err)?;
                inserted += insert
                    .execute(params![lease.scan_id, payload])
                    .map_err(err)?;
                ingestion_batches += 1;
            }
        }
        let candidates = if next_status == "completed" {
            children.len()
        } else {
            0
        };
        let duplicates = candidates.saturating_sub(inserted);
        tx.execute(
            "UPDATE web_discovery_runs SET requests_observed=requests_observed+1,
                    response_bytes=response_bytes+?2,omitted_links=omitted_links+?3,
                    truncated_count=truncated_count+?4,
                    candidate_links=candidate_links+?5,
                    inserted_links=inserted_links+?6,
                    duplicate_links=duplicate_links+?7,
                    ingestion_batches=ingestion_batches+?8,
                    updated_at=CURRENT_TIMESTAMP
             WHERE scan_id=?1",
            params![
                lease.scan_id,
                i64::try_from(receipt.response_bytes).unwrap_or(i64::MAX),
                i64::try_from(receipt.omitted_links).unwrap_or(i64::MAX),
                i64::from(receipt.truncated),
                i64::try_from(candidates).unwrap_or(i64::MAX),
                i64::try_from(inserted).unwrap_or(i64::MAX),
                i64::try_from(duplicates).unwrap_or(i64::MAX),
                i64::try_from(ingestion_batches).unwrap_or(i64::MAX)
            ],
        )
        .map_err(err)?;
        tx.commit().map_err(err)
    }

    pub fn pause(&self, scan_id: &str, message: &str) -> Result<WebDiscoveryStatus, String> {
        let changed = self
            .db
            .connection()
            .execute(
                "UPDATE web_discovery_runs SET status='paused',message=?2,
                    updated_at=CURRENT_TIMESTAMP
             WHERE scan_id=?1 AND status='running'",
                params![scan_id, message.chars().take(500).collect::<String>()],
            )
            .map_err(err)?;
        if changed == 0 {
            return Err("only a running discovery job can pause".into());
        }
        self.get(scan_id)
    }

    /// An explicit confirmation is required even for anonymous GET requests.
    /// Interrupted regular scans are marked failed on startup; only a paused
    /// discovery job can transition that specific parent back to running.
    pub fn resume(&self, scan_id: &str, reauthorized: bool) -> Result<WebDiscoveryStatus, String> {
        if !reauthorized {
            return Err("renewed owner authorization required".into());
        }
        let tx = self.db.connection().unchecked_transaction().map_err(err)?;
        let changed = tx
            .execute(
                "UPDATE web_discovery_runs SET status='running',message=NULL,
                    updated_at=CURRENT_TIMESTAMP
             WHERE scan_id=?1 AND status='paused'",
                [scan_id],
            )
            .map_err(err)?;
        if changed != 1 {
            return Err("only a paused discovery job may resume".into());
        }
        let parent = tx
            .execute(
                "UPDATE web_security_scans SET status='running',phase='crawling',
                    finished_at=NULL,last_error=NULL
             WHERE id=?1 AND status IN ('queued','failed','running')",
                [scan_id],
            )
            .map_err(err)?;
        if parent != 1 {
            return Err("parent scan is not eligible for resume".into());
        }
        tx.commit().map_err(err)?;
        self.get(scan_id)
    }

    pub fn cancel(&self, scan_id: &str) -> Result<WebDiscoveryStatus, String> {
        let tx = self.db.connection().unchecked_transaction().map_err(err)?;
        let changed = tx
            .execute(
                "UPDATE web_discovery_runs SET status='cancelled',
                message='Cancelled by operator',updated_at=CURRENT_TIMESTAMP
             WHERE scan_id=?1 AND status IN ('running','paused')",
                [scan_id],
            )
            .map_err(err)?;
        if changed == 0 {
            return Err("discovery job is terminal or missing".into());
        }
        tx.execute(
            "UPDATE web_security_scans SET status='cancelled',phase='cancelled',
                    finished_at=CURRENT_TIMESTAMP,cancelled_at=CURRENT_TIMESTAMP
             WHERE id=?1 AND status IN ('queued','running','failed')",
            [scan_id],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
        self.get(scan_id)
    }

    /// Reconcile after desktop restart. Do not automatically resume requests:
    /// authorization and any in-memory identity context must be checked again.
    pub fn recover_interrupted(&self) -> Result<u64, String> {
        let tx = self.db.connection().unchecked_transaction().map_err(err)?;
        let changed = tx
            .execute(
                "UPDATE web_discovery_runs SET status='paused',
                    message='Restart detected; explicit resume required',
                    updated_at=CURRENT_TIMESTAMP WHERE status='running'",
                [],
            )
            .map_err(err)?;
        tx.execute(
            "UPDATE web_discovery_items SET status='queued',
                 lease_owner=NULL,lease_until_ms=NULL,next_attempt_ms=0,
                 updated_at=CURRENT_TIMESTAMP
             WHERE status='leased' AND scan_id IN (
               SELECT scan_id FROM web_discovery_runs WHERE status='paused')",
            [],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
        Ok(changed as u64)
    }

    /// Finish only when every known eligible item has a durable receipt.
    /// Coverage and both run statuses are committed in one transaction.
    pub fn finalize_if_drained(&self, scan_id: &str) -> Result<Option<WebDiscoveryStatus>, String> {
        let tx = self.db.connection().unchecked_transaction().map_err(err)?;
        // Atomically reserve terminal state only if the live queue is drained.
        // This prevents racing a pause or a concurrent completion receipt.
        let transitioned = tx
            .execute(
                "UPDATE web_discovery_runs SET status='completed',
                updated_at=CURRENT_TIMESTAMP
             WHERE scan_id=?1 AND status='running'
               AND queued_count=0 AND leased_count=0",
                [scan_id],
            )
            .map_err(err)?;
        if transitioned == 0 {
            return Ok(None);
        }
        let current = self.get(scan_id)?;
        let complete = current.failed == 0
            && current.skipped == 0
            && current.omitted_links == 0
            && current.truncated == 0
            && current.browser_rejected == 0
            && !current.browser_incomplete
            && (!current.passive_required
                || (current.passive_missing == 0 && current.passive_checked == current.completed));
        let coverage = WebScanCoverageRecord {
            scan_id:scan_id.into(),execution_finished:true,coverage_complete:complete,
            discovered_urls:usize::try_from(current.known_urls()).unwrap_or(usize::MAX),
            visited_urls:usize::try_from(current.completed).unwrap_or(usize::MAX),
            failed_urls:usize::try_from(current.failed).unwrap_or(usize::MAX),
            skipped_urls:usize::try_from(current.skipped + current.omitted_links).unwrap_or(usize::MAX),
            pending_urls:0,
            truncated_responses:usize::try_from(current.truncated).unwrap_or(usize::MAX),
            request_budget_exhausted:false,
            limitation_reason:(!complete).then_some("HTTP errors, skipped/truncated URLs, omitted browser candidates, partial Chromium discovery, or missing passive response checks; observed-scope coverage is incomplete".into()),
        };
        let store = AuthorizedWebSecurityStore::new(self.db);
        store.record_coverage(scan_id, &coverage).map_err(err)?;
        store
            .update_progress(
                scan_id,
                "completed",
                "completed",
                usize::try_from(current.known_urls()).unwrap_or(usize::MAX),
                usize::try_from(current.requests_observed).unwrap_or(usize::MAX),
                usize::try_from(current.findings).unwrap_or(usize::MAX),
            )
            .map_err(err)?;
        tx.execute(
            "UPDATE web_discovery_runs SET message=?2,updated_at=CURRENT_TIMESTAMP
             WHERE scan_id=?1 AND status='completed'",
            params![
                scan_id,
                if complete {
                    "Observed eligible scope completed"
                } else {
                    "Partial coverage: see coverage receipt"
                }
            ],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
        self.get(scan_id).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web_security::{AuthorizedWebSecurityStore, WebScanCreate};

    fn scan(db: &Database) -> String {
        AuthorizedWebSecurityStore::new(db)
            .create_scan(&WebScanCreate {
                website_id: None,
                project_id: None,
                target_url: "http://127.0.0.1:8057/".into(),
                authorization_confirmed: true,
                scope_json: "{}".into(),
                config_json: "{}".into(),
                auth_metadata_json: "{}".into(),
            })
            .unwrap()
            .id
    }

    fn passive_payload(url: &str, valid: bool) -> WebDiscoveryPassiveEvidence {
        WebDiscoveryPassiveEvidence {
            endpoint: WebEndpointInput {
                url: url.into(),
                route_template: None,
                method: "GET".into(),
                depth: 0,
                source: "resumable_http_discovery".into(),
                parameter_names: vec![],
                parameter_locations: Default::default(),
                response_header_names: vec![],
                cookie_names: vec![],
                content_type: Some("text/html".into()),
                status_code: Some(200),
                redirect_to: None,
            },
            findings: vec![WebDiscoveryPassiveFinding {
                finding: WebFindingInput {
                    fingerprint: "missing-csp".into(),
                    category: "csp".into(),
                    severity: "medium".into(),
                    confidence: "Likely".into(),
                    target: url.into(),
                    endpoint_url: url.into(),
                    method: "GET".into(),
                    parameter_name: None,
                    title: "CSP missing".into(),
                    description: "Header absent in observed HTML response".into(),
                    reproduction_summary: "Inspect response headers".into(),
                    impact: "Defense-in-depth may be reduced".into(),
                    remediation: "Add Content-Security-Policy".into(),
                    references: vec![],
                    source: None,
                },
                evidence: vec![WebEvidenceInput {
                    summary: "Passive GET observation".into(),
                    request_metadata_json: serde_json::json!({"method":"GET","url":url})
                        .to_string(),
                    response_metadata_json: if valid {
                        serde_json::json!({"status":200,"body_sha256":"abc","redacted":true})
                            .to_string()
                    } else {
                        "{bad json".into()
                    },
                }],
            }],
        }
    }

    #[test]
    fn passive_findings_evidence_endpoint_and_queue_receipt_are_one_transaction() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        q.enable_passive_analysis(&id).unwrap();
        let lease = q.claim(&id, "worker").unwrap().unwrap();
        let receipt = || WebDiscoveryReceipt {
            status_code: Some(200),
            response_bytes: 80,
            truncated: false,
            failure: None,
            links: vec![WebDiscoveryLink {
                url: "http://127.0.0.1:8057/next".into(),
                depth: 1,
                skipped: false,
            }],
            omitted_links: 0,
        };
        // Invalid evidence must unwind the endpoint, finding, discovered
        // child, counter changes AND leased URL status together.
        assert!(q
            .acknowledge_with_passive_evidence(
                &lease,
                "worker",
                receipt(),
                Some(passive_payload(&lease.url, false))
            )
            .is_err());
        let pending = q.get(&id).unwrap();
        assert_eq!(
            (pending.queued, pending.leased, pending.completed),
            (0, 1, 0)
        );
        assert_eq!(
            (pending.passive_checked, pending.findings, pending.evidence),
            (0, 0, 0)
        );
        let store = AuthorizedWebSecurityStore::new(&db);
        assert_eq!(store.list_endpoints(&id, 20).unwrap().len(), 0);
        assert!(store
            .list_findings(&id, &Default::default(), 20)
            .unwrap()
            .is_empty());
        q.acknowledge_with_passive_evidence(
            &lease,
            "worker",
            receipt(),
            Some(passive_payload(&lease.url, true)),
        )
        .unwrap();
        let after = q.get(&id).unwrap();
        assert_eq!(
            (after.queued, after.completed, after.passive_checked),
            (1, 1, 1)
        );
        assert_eq!((after.findings, after.evidence), (1, 1));
        assert_eq!(store.list_endpoints(&id, 20).unwrap().len(), 1);
        assert_eq!(
            store
                .list_findings(&id, &Default::default(), 20)
                .unwrap()
                .len(),
            1
        );
        assert!(q
            .acknowledge_with_passive_evidence(
                &lease,
                "worker",
                receipt(),
                Some(passive_payload(&lease.url, true))
            )
            .is_err());
        assert_eq!(
            (q.get(&id).unwrap().findings, q.get(&id).unwrap().evidence),
            (1, 1)
        );

        let next = q.claim(&id, "worker").unwrap().unwrap();
        q.acknowledge_with_passive_evidence(
            &next,
            "worker",
            WebDiscoveryReceipt {
                status_code: Some(200),
                response_bytes: 10,
                truncated: false,
                failure: None,
                links: vec![],
                omitted_links: 0,
            },
            Some(WebDiscoveryPassiveEvidence {
                endpoint: WebEndpointInput {
                    url: next.url.clone(),
                    route_template: None,
                    method: "GET".into(),
                    depth: next.depth,
                    source: "resumable_http_discovery".into(),
                    parameter_names: vec![],
                    parameter_locations: Default::default(),
                    response_header_names: vec![],
                    cookie_names: vec![],
                    content_type: Some("text/html".into()),
                    status_code: Some(200),
                    redirect_to: None,
                },
                findings: vec![],
            }),
        )
        .unwrap();
        assert!(q.finalize_if_drained(&id).unwrap().is_some());
        let done = q.get(&id).unwrap();
        assert!(done.coverage_complete());
        assert_eq!(
            (done.passive_checked, done.findings, done.evidence),
            (2, 1, 1)
        );
        let final_scan = store.get_scan(&id).unwrap().unwrap();
        assert_eq!(final_scan.findings_count, 1);
        assert_eq!(store.scan_coverage(&id).unwrap().unwrap().visited_urls, 2);
    }

    #[test]
    fn passive_finding_references_must_redact_lease_query_values() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        let root = q.claim(&id, "worker").unwrap().unwrap();
        let query_url = "http://127.0.0.1:8057/report?campaign=PRIVATE_QUERY_VALUE";
        q.acknowledge(
            &root,
            "worker",
            WebDiscoveryReceipt {
                status_code: Some(200),
                response_bytes: 40,
                truncated: false,
                failure: None,
                links: vec![WebDiscoveryLink {
                    url: query_url.into(),
                    depth: 1,
                    skipped: false,
                }],
                omitted_links: 0,
            },
        )
        .unwrap();
        q.enable_passive_analysis(&id).unwrap();
        let page = q.claim(&id, "worker").unwrap().unwrap();
        assert_eq!(page.url, query_url);
        let receipt = || WebDiscoveryReceipt {
            status_code: Some(200),
            response_bytes: 80,
            truncated: false,
            failure: None,
            links: vec![],
            omitted_links: 0,
        };
        // The original passive analyzer exposes raw URLs in the
        // FindingObservation. The persistence boundary must refuse them.
        let bad = passive_payload(&page.url, true);
        assert!(q
            .acknowledge_with_passive_evidence(&page, "worker", receipt(), Some(bad))
            .is_err());
        assert_eq!(q.get(&id).unwrap().leased, 1);
        assert_eq!(q.get(&id).unwrap().findings, 0);
        let expected = passive_report_url(query_url).unwrap();
        assert_eq!(expected, "http://127.0.0.1:8057/report");
        let mut good = passive_payload(&page.url, true);
        good.endpoint.depth = page.depth;
        good.findings[0].finding.target = expected.clone();
        good.findings[0].finding.endpoint_url = expected.clone();
        good.findings[0].evidence[0].request_metadata_json =
            serde_json::json!({"method":"GET","url":expected}).to_string();
        q.acknowledge_with_passive_evidence(&page, "worker", receipt(), Some(good))
            .unwrap();
        let finding = AuthorizedWebSecurityStore::new(&db)
            .list_findings(&id, &Default::default(), 10)
            .unwrap();
        assert_eq!(finding.len(), 1);
        assert!(!finding[0].target.contains("PRIVATE_QUERY_VALUE"));
        assert!(!finding[0].endpoint_url.contains("PRIVATE_QUERY_VALUE"));
        assert_eq!(q.get(&id).unwrap().passive_checked, 1);
        // Private queue remains exact for deduplication and scoped requests.
        assert_eq!(
            db.connection()
                .query_row(
                    "SELECT url FROM web_discovery_items WHERE scan_id=?1 AND depth=1",
                    [&id],
                    |row| row.get::<_, String>(0)
                )
                .unwrap(),
            query_url
        );
    }

    #[test]
    fn passive_report_url_rejects_non_http_and_credentials_are_stripped() {
        assert!(passive_report_url("file:///tmp/secret").is_err());
        assert!(passive_report_url("javascript:alert(1)").is_err());
        assert_eq!(
            passive_report_url("https://alice:password@local.test/a?q=token#part").unwrap(),
            "https://local.test/a"
        );
    }

    #[test]
    fn required_passive_analysis_cannot_be_skipped_or_backdated() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        q.enable_passive_analysis(&id).unwrap();
        let lease = q.claim(&id, "worker").unwrap().unwrap();
        assert!(q
            .acknowledge(
                &lease,
                "worker",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 10,
                    truncated: false,
                    failure: None,
                    links: vec![],
                    omitted_links: 0,
                }
            )
            .is_err());
        assert_eq!(q.get(&id).unwrap().leased, 1);
        q.acknowledge_with_passive_evidence(
            &lease,
            "worker",
            WebDiscoveryReceipt {
                status_code: Some(200),
                response_bytes: 10,
                truncated: false,
                failure: None,
                links: vec![],
                omitted_links: 0,
            },
            Some(WebDiscoveryPassiveEvidence {
                endpoint: WebEndpointInput {
                    url: lease.url.clone(),
                    route_template: None,
                    method: "GET".into(),
                    depth: 0,
                    source: "resumable_http_discovery".into(),
                    parameter_names: vec![],
                    parameter_locations: Default::default(),
                    response_header_names: vec![],
                    cookie_names: vec![],
                    content_type: Some("text/html".into()),
                    status_code: Some(200),
                    redirect_to: None,
                },
                findings: vec![],
            }),
        )
        .unwrap();
        assert!(q.finalize_if_drained(&id).unwrap().is_some());
        assert!(q.get(&id).unwrap().coverage_complete());
    }

    #[test]
    fn legacy_unchecked_pages_remain_explicit_partial_coverage_after_upgrade() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        let lease = q.claim(&id, "old-worker").unwrap().unwrap();
        q.acknowledge(
            &lease,
            "old-worker",
            WebDiscoveryReceipt {
                status_code: Some(200),
                response_bytes: 10,
                truncated: false,
                failure: None,
                links: vec![],
                omitted_links: 0,
            },
        )
        .unwrap();
        let status = q.enable_passive_analysis(&id).unwrap();
        assert_eq!(status.passive_missing, 1);
        assert_eq!(status.passive_checked, 0);
        q.finalize_if_drained(&id).unwrap().unwrap();
        assert!(!q.get(&id).unwrap().coverage_complete());
        assert!(
            !AuthorizedWebSecurityStore::new(&db)
                .scan_coverage(&id)
                .unwrap()
                .unwrap()
                .coverage_complete
        );
    }

    #[test]
    fn lease_receipts_deduplicate_and_finalize_atomically() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        assert_eq!(queue.start(&id).unwrap().queued, 1);
        let root = queue.claim(&id, "worker-a").unwrap().unwrap();
        assert!(queue.claim(&id, "worker-b").unwrap().is_none());
        queue
            .acknowledge(
                &root,
                "worker-a",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 50,
                    truncated: false,
                    failure: None,
                    omitted_links: 0,
                    links: vec![
                        WebDiscoveryLink {
                            url: "http://127.0.0.1:8057/a".into(),
                            depth: 1,
                            skipped: false,
                        },
                        WebDiscoveryLink {
                            url: "http://127.0.0.1:8057/a#frag".into(),
                            depth: 1,
                            skipped: false,
                        },
                        WebDiscoveryLink {
                            url: "http://127.0.0.1:8057/deep".into(),
                            depth: 2,
                            skipped: true,
                        },
                    ],
                },
            )
            .unwrap();
        let s = queue.get(&id).unwrap();
        assert_eq!((s.queued, s.completed, s.skipped), (1, 1, 1));
        let child = queue.claim(&id, "worker-b").unwrap().unwrap();
        assert_eq!(child.depth, 1);
        queue
            .acknowledge(
                &child,
                "worker-b",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 12,
                    truncated: false,
                    failure: None,
                    links: vec![],
                    omitted_links: 0,
                },
            )
            .unwrap();
        assert!(queue.finalize_if_drained(&id).unwrap().is_some());
        assert_eq!(queue.get(&id).unwrap().status, "completed");
        let receipt = AuthorizedWebSecurityStore::new(&db)
            .scan_coverage(&id)
            .unwrap()
            .unwrap();
        assert_eq!(receipt.visited_urls, 2);
        assert_eq!(receipt.skipped_urls, 1);
        assert!(!receipt.coverage_complete);
        assert_eq!(
            AuthorizedWebSecurityStore::new(&db)
                .get_scan(&id)
                .unwrap()
                .unwrap()
                .status,
            "completed"
        );
    }

    #[test]
    fn claim_skips_large_future_retry_backlog_without_losing_ready_urls() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&id).unwrap();
        // A large delayed retry backlog must not hide a fresh eligible item.
        for n in 0..2_000 {
            db.connection()
                .execute(
                    "INSERT INTO web_discovery_items(scan_id,url,depth,status,next_attempt_ms)
                 VALUES(?1,?2,0,'queued',?3)",
                    params![
                        id,
                        format!("http://127.0.0.1:8057/retry/{n}"),
                        now_ms().saturating_add(60_000)
                    ],
                )
                .unwrap();
        }
        db.connection()
            .execute(
                "INSERT INTO web_discovery_items(scan_id,url,depth,status,next_attempt_ms)
             VALUES(?1,'http://127.0.0.1:8057/ready',1,'queued',0)",
                [&id],
            )
            .unwrap();
        let initial = queue.claim(&id, "ready-worker").unwrap().unwrap();
        assert_eq!(initial.url, "http://127.0.0.1:8057/");
        let second = queue.claim(&id, "ready-worker").unwrap().unwrap();
        assert_eq!(second.url, "http://127.0.0.1:8057/ready");
        assert!(
            queue.claim(&id, "ready-worker").unwrap().is_none(),
            "future-dated URLs cannot be claimed before their retry delay"
        );
        assert_eq!(queue.get(&id).unwrap().queued, 2_000);
        assert_eq!(queue.get(&id).unwrap().leased, 2);
    }

    #[test]
    fn due_retries_are_claimed_before_fresh_items_without_starvation() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&id).unwrap();
        // Simulate a due retry with greater depth than an entirely fresh item.
        db.connection()
            .execute(
                "UPDATE web_discovery_items SET depth=5,next_attempt_ms=?2
             WHERE scan_id=?1",
                params![id, now_ms().saturating_sub(1)],
            )
            .unwrap();
        db.connection()
            .execute(
                "INSERT INTO web_discovery_items(scan_id,url,depth,status,next_attempt_ms)
             VALUES(?1,'http://127.0.0.1:8057/fresh',0,'queued',0)",
                [&id],
            )
            .unwrap();
        let retry = queue.claim(&id, "retry-worker").unwrap().unwrap();
        assert_eq!(retry.url, "http://127.0.0.1:8057/");
        assert_eq!(retry.depth, 5);
        let fresh = queue.claim(&id, "retry-worker").unwrap().unwrap();
        assert_eq!(fresh.url, "http://127.0.0.1:8057/fresh");
        assert!(queue.claim(&id, "retry-worker").unwrap().is_none());
    }

    #[test]
    fn nonpositive_legacy_ready_timestamp_is_not_stranded() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&id).unwrap();
        // DB versions before v88 did not constrain next_attempt_ms >= 0.
        // Nonpositive legacy timestamps must remain eligible.
        db.connection()
            .execute(
                "UPDATE web_discovery_items SET next_attempt_ms=?2
             WHERE scan_id=?1",
                params![id, now_ms().saturating_add(60_000)],
            )
            .unwrap();
        db.connection()
            .execute(
                "INSERT INTO web_discovery_items(scan_id,url,depth,status,next_attempt_ms)
             VALUES(?1,'http://127.0.0.1:8057/legacy',1,'queued',-1)",
                [&id],
            )
            .unwrap();
        let lease = queue.claim(&id, "worker").unwrap().unwrap();
        assert_eq!(lease.url, "http://127.0.0.1:8057/legacy");
        assert!(queue.claim(&id, "worker").unwrap().is_none());
    }

    #[test]
    fn indexed_queue_still_respects_cancelled_scan_and_scope_isolation() {
        let db = Database::open_in_memory().unwrap();
        let first = scan(&db);
        let second = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&first).unwrap();
        queue.start(&second).unwrap();
        queue.cancel(&first).unwrap();
        assert!(queue.claim(&first, "worker").unwrap().is_none());
        let lease = queue.claim(&second, "worker").unwrap().unwrap();
        assert_eq!(lease.scan_id, second);
        assert!(queue.claim(&second, "worker").unwrap().is_none());
    }

    #[test]
    fn recovery_and_resume_preserve_unique_work_and_reject_stale_workers() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        let first = q.claim(&id, "expired").unwrap().unwrap();
        assert_eq!(q.recover_interrupted().unwrap(), 1);
        assert_eq!(q.get(&id).unwrap().status, "paused");
        assert!(q.resume(&id, false).is_err());
        // Same behavior as startup's legacy scan recovery.
        AuthorizedWebSecurityStore::new(&db)
            .recover_interrupted_scans()
            .unwrap();
        q.resume(&id, true).unwrap();
        let lease = q.claim(&id, "new-worker").unwrap().unwrap();
        assert_eq!(lease.id, first.id);
        assert!(q
            .acknowledge(
                &first,
                "expired",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 0,
                    truncated: false,
                    failure: None,
                    links: vec![],
                    omitted_links: 0,
                }
            )
            .is_err());
        q.acknowledge(
            &lease,
            "new-worker",
            WebDiscoveryReceipt {
                status_code: Some(200),
                response_bytes: 0,
                truncated: false,
                failure: None,
                links: vec![],
                omitted_links: 0,
            },
        )
        .unwrap();
        q.finalize_if_drained(&id).unwrap().unwrap();
        assert_eq!(q.get(&id).unwrap().completed, 1);
        assert_eq!(q.get(&id).unwrap().requests_observed, 1);
    }

    #[test]
    fn five_thousand_links_from_one_response_are_chunked_and_exactly_deduplicated() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&id).unwrap();
        let root = queue.claim(&id, "large-page").unwrap().unwrap();
        let mut links: Vec<_> = (0..5120)
            .map(|i| WebDiscoveryLink {
                url: format!("http://127.0.0.1:8057/catalog/{i}"),
                depth: 1,
                skipped: i == 5119,
            })
            .collect();
        links.push(links[7].clone());
        links.push(WebDiscoveryLink {
            url: root.url.clone(),
            depth: 0,
            skipped: false,
        });
        queue
            .acknowledge(
                &root,
                "large-page",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 100_000,
                    truncated: false,
                    failure: None,
                    links,
                    omitted_links: 0,
                },
            )
            .unwrap();
        let state = queue.get(&id).unwrap();
        assert_eq!(state.completed, 1);
        assert_eq!(state.queued, 5119);
        assert_eq!(state.skipped, 1);
        assert_eq!(state.known_urls(), 5121);
        assert_eq!(state.candidate_links, 5121);
        assert_eq!(state.inserted_links, 5120);
        assert_eq!(state.duplicate_links, 1);
        assert_eq!(state.ingestion_batches, 21); // ceil(5121/256)
        assert_eq!(state.omitted_links, 0);
        assert!(queue.finalize_if_drained(&id).unwrap().is_none());
        assert!(queue.get(&id).unwrap().remaining() > 0);
    }

    #[test]
    fn failing_late_chunk_rolls_back_every_child_and_parent_receipt() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&id).unwrap();
        let lease = queue.claim(&id, "rollback-worker").unwrap().unwrap();
        db.connection()
            .execute_batch(
                "CREATE TRIGGER fail_late_web_ingest BEFORE INSERT ON web_discovery_items
             WHEN NEW.url LIKE '%/catalog/299'
             BEGIN SELECT RAISE(ABORT, 'synthetic late batch failure'); END;",
            )
            .unwrap();
        let links: Vec<_> = (0..300)
            .map(|i| WebDiscoveryLink {
                url: format!("http://127.0.0.1:8057/catalog/{i}"),
                depth: 1,
                skipped: false,
            })
            .collect();
        let result = queue.acknowledge(
            &lease,
            "rollback-worker",
            WebDiscoveryReceipt {
                status_code: Some(200),
                response_bytes: 5_000,
                truncated: false,
                failure: None,
                links: links.clone(),
                omitted_links: 0,
            },
        );
        assert!(result.is_err());
        let failed = queue.get(&id).unwrap();
        assert_eq!((failed.queued, failed.leased, failed.completed), (0, 1, 0));
        assert_eq!(
            (
                failed.candidate_links,
                failed.inserted_links,
                failed.duplicate_links,
                failed.ingestion_batches
            ),
            (0, 0, 0, 0)
        );
        let child_count: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM web_discovery_items WHERE scan_id=?1",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(child_count, 1, "first batch must roll back too");
        db.connection()
            .execute_batch("DROP TRIGGER fail_late_web_ingest")
            .unwrap();
        queue
            .acknowledge(
                &lease,
                "rollback-worker",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 5_000,
                    truncated: false,
                    failure: None,
                    links,
                    omitted_links: 0,
                },
            )
            .unwrap();
        let result = queue.get(&id).unwrap();
        assert_eq!((result.completed, result.queued), (1, 300));
        assert_eq!((result.inserted_links, result.ingestion_batches), (300, 2));
    }

    #[test]
    fn failed_response_never_claims_new_link_ingestion() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&id).unwrap();
        let lease = queue.claim(&id, "failed-worker").unwrap().unwrap();
        queue
            .acknowledge(
                &lease,
                "failed-worker",
                WebDiscoveryReceipt {
                    status_code: None,
                    response_bytes: 0,
                    truncated: false,
                    failure: Some("connection reset".into()),
                    links: vec![WebDiscoveryLink {
                        url: "http://127.0.0.1:8057/unconfirmed".into(),
                        depth: 1,
                        skipped: false,
                    }],
                    omitted_links: 0,
                },
            )
            .unwrap();
        let state = queue.get(&id).unwrap();
        assert_eq!(state.queued, 1);
        assert_eq!(state.inserted_links, 0);
        assert_eq!(state.candidate_links, 0);
        assert_eq!(state.duplicate_links, 0);
    }

    #[test]
    fn twenty_thousand_synthetic_urls_use_durable_counts_without_running_http() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        for batch in 0..10 {
            let lease = q.claim(&id, "inventory-worker").unwrap().unwrap();
            let links = (0..2000)
                .map(|i| WebDiscoveryLink {
                    url: format!("http://127.0.0.1:8057/items/{}", batch * 2000 + i),
                    depth: 1,
                    skipped: false,
                })
                .collect();
            q.acknowledge(
                &lease,
                "inventory-worker",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 50,
                    truncated: false,
                    failure: None,
                    omitted_links: 0,
                    links,
                },
            )
            .unwrap();
        }
        let s = q.get(&id).unwrap();
        assert_eq!(s.known_urls(), 20_001);
        assert_eq!(s.completed, 10);
        assert_eq!(s.queued, 19_991);
        assert_eq!(s.leased, 0);
        assert!(q.finalize_if_drained(&id).unwrap().is_none());
        q.pause(&id, "controlled inventory checkpoint").unwrap();
        assert_eq!(q.get(&id).unwrap().status, "paused");
        q.resume(&id, true).unwrap();
        assert_eq!(q.get(&id).unwrap().known_urls(), 20_001);
        // No fabricated completion or full website vulnerability claim.
        assert!(!q.get(&id).unwrap().coverage_complete());
    }

    #[test]
    fn inventory_keyset_pages_are_bounded_redacted_and_cross_scan_isolated() {
        let db = Database::open_in_memory().unwrap();
        let first = scan(&db);
        let other = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&first).unwrap();
        queue.start(&other).unwrap();
        let origin = "http://127.0.0.1:8057";
        for i in 0..511 {
            db.connection()
                .execute(
                    "INSERT INTO web_discovery_items(scan_id,url,depth)
                 VALUES(?1,?2,1)",
                    params![
                        first,
                        format!("{origin}/items/{i}?private_token_value=abc123")
                    ],
                )
                .unwrap();
        }
        let mut page = queue.inventory_page(&first, None, Some(10_000)).unwrap();
        assert_eq!(
            page.items.len(),
            250,
            "page size is bounded, not total inventory"
        );
        assert_eq!(page.observed_stored_rows, 512);
        assert!(!page.items.iter().any(|i| i.display_url.contains("abc123")));
        assert!(page
            .items
            .iter()
            .any(|i| i.display_url.contains("query redacted")));
        assert!(page.items.iter().any(|i| i.display_url.contains(":id")));
        assert!(page.next_cursor.is_some());
        let snapshot = page.snapshot_max_id;
        let mut visited = std::collections::BTreeSet::new();
        let mut all_rows = 0;
        loop {
            assert!(page.items.len() <= 250);
            for item in &page.items {
                assert!(visited.insert(item.id), "duplicate inventory cursor row");
                all_rows += 1;
                assert!(!item.display_url.contains("abc123"));
            }
            let Some(cursor) = page.next_cursor else {
                break;
            };
            // Insert a new in-scope URL while the client is paginating.
            // The original snapshot remains frozen at its initial watermark.
            if all_rows == 250 {
                db.connection()
                    .execute(
                        "INSERT INTO web_discovery_items(scan_id,url,depth)
                     VALUES(?1,?2,1)",
                        params![first, format!("{origin}/late-arrival")],
                    )
                    .unwrap();
            }
            page = queue
                .inventory_page(&first, Some(&cursor), Some(250))
                .unwrap();
            assert_eq!(page.snapshot_max_id, snapshot);
        }
        assert_eq!(all_rows, 512);
        let fresh = queue.inventory_page(&first, None, Some(250)).unwrap();
        assert!(fresh.snapshot_max_id > snapshot);
        assert_eq!(fresh.observed_stored_rows, 513);
        let foreign = queue.inventory_page(&other, None, Some(250)).unwrap();
        assert_eq!(foreign.items.len(), 1);
        assert_eq!(foreign.observed_stored_rows, 1);
    }

    #[test]
    fn inventory_rejects_malformed_cursor_and_hides_sensitive_path_segments() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&id).unwrap();
        for cursor in [
            "",
            ":",
            "0:0",
            "1:-1",
            "2:1",
            "nan:3",
            "1:2",
            "999999999999999999999999:1",
        ] {
            assert!(
                queue.inventory_page(&id, Some(cursor), Some(20)).is_err(),
                "cursor should be refused: {cursor}"
            );
        }
        assert!(queue.inventory_page(&id, None, Some(0)).is_err());
        let massive = format!("http://127.0.0.1:8057/{}", "a".repeat(17_000));
        assert!(WebDiscoveryQueue::checked_url(
            &Url::parse("http://127.0.0.1:8057/").unwrap(),
            &massive
        )
        .is_err());
        assert_eq!(
            queue
                .inventory_page(&id, None, Some(20))
                .unwrap()
                .items
                .len(),
            1
        );
        assert_eq!(
            queue
                .inventory_page(&id, Some("1:0"), Some(20))
                .unwrap()
                .items
                .len(),
            1
        );
        for raw in [
            "https://test.local/users/alice?auth=token-value",
            "https://test.local/accounts/12345",
            "https://test.local/sessions/0123456789abcdef01234567",
            "https://test.local/profile/jane%40test.local",
        ] {
            let safe = inventory_display_url(raw);
            assert!(!safe.contains("alice"));
            assert!(!safe.contains("12345"));
            assert!(!safe.contains("token-value"));
            assert!(!safe.contains("0123456789abcdef"));
            assert!(!safe.contains("jane"));
        }
    }

    #[test]
    fn inventory_labels_browser_provenance_without_exposing_session_id() {
        let db = Database::open_in_memory().unwrap();
        crate::autonomous_store::AutonomousStore(&db)
            .create("p22-inventory", "http://127.0.0.1:8057", 10)
            .unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&id).unwrap();
        db.connection()
            .execute(
                "INSERT INTO web_discovery_browser_sources(
               scan_id,url,browser_session_id,method,identity_kind)
             VALUES (?1,'http://127.0.0.1:8057/','p22-inventory','GET','anonymous')",
                [&id],
            )
            .unwrap();
        let page = queue.inventory_page(&id, None, Some(10)).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.items[0].browser_observed);
        assert!(!page.items[0].display_url.contains("p22-inventory"));
    }

    #[test]
    fn paused_discovery_rejects_late_receipts_atomically() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let queue = WebDiscoveryQueue::new(&db);
        queue.start(&id).unwrap();
        let lease = queue.claim(&id, "worker").unwrap().unwrap();
        queue.pause(&id, "authorization invalidated").unwrap();
        assert!(queue
            .acknowledge(
                &lease,
                "worker",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 20,
                    truncated: false,
                    failure: None,
                    links: vec![],
                    omitted_links: 0,
                },
            )
            .is_err());
        let status = queue.get(&id).unwrap();
        assert_eq!(status.status, "paused");
        assert_eq!(status.requests_observed, 0);
        assert_eq!(status.completed, 0);
    }

    #[test]
    fn cancellation_disallows_future_claims_and_resume() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        q.cancel(&id).unwrap();
        assert!(q.claim(&id, "worker").unwrap().is_none());
        assert!(q.resume(&id, true).is_err());
        assert!(q.finalize_if_drained(&id).unwrap().is_none());
    }

    #[test]
    fn rejected_external_children_do_not_consume_valid_lease() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        let item = q.claim(&id, "worker").unwrap().unwrap();
        assert!(q
            .acknowledge(
                &item,
                "worker",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 0,
                    truncated: false,
                    failure: None,
                    links: vec![WebDiscoveryLink {
                        url: "https://example.org/escaped".into(),
                        depth: 1,
                        skipped: false,
                    }],
                    omitted_links: 0,
                }
            )
            .is_err());
        assert_eq!(q.get(&id).unwrap().leased, 1);
    }

    #[test]
    fn anonymous_browser_handoff_is_durable_deduplicated_and_incomplete_on_withheld_urls() {
        let db = Database::open_in_memory().unwrap();
        crate::autonomous_store::AutonomousStore(&db)
            .create("p22-anon", "http://127.0.0.1:8057", 10)
            .unwrap();
        let scan = AuthorizedWebSecurityStore::new(&db)
            .create_scan(&WebScanCreate {
                website_id: None,
                project_id: None,
                target_url: "http://127.0.0.1:8057/".into(),
                authorization_confirmed: true,
                scope_json: "{}".into(),
                config_json: "{}".into(),
                auth_metadata_json: serde_json::json!({
                    "mode":"anonymous_browser_http_handoff",
                    "browser_session_id":"p22-anon"
                })
                .to_string(),
            })
            .unwrap();
        let q = WebDiscoveryQueue::new(&db);
        q.start(&scan.id).unwrap();
        let status = q
            .attach_anonymous_browser_gets(
                &scan.id,
                "p22-anon",
                &[
                    "http://127.0.0.1:8057/catalog".into(),
                    "http://127.0.0.1:8057/catalog#fragment".into(),
                    "http://127.0.0.1:8057/?api_key=secret".into(),
                    "https://external.test/catalog".into(),
                ],
                1,
                true,
            )
            .unwrap();
        assert_eq!(status.browser_candidates, 5);
        assert_eq!(status.browser_accepted, 1);
        assert_eq!(status.browser_rejected, 3);
        assert_eq!(status.browser_duplicates, 1);
        assert_eq!(status.queued, 2); // root + one safe browser URL
        assert_eq!(status.omitted_links, 3);
        assert!(status.browser_incomplete);
        assert!(!status.coverage_complete());
        let source_count: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM web_discovery_browser_sources
             WHERE scan_id=?1 AND browser_session_id='p22-anon'",
                [&scan.id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(source_count, 1);
        let stored_urls: String = db
            .connection()
            .query_row(
                "SELECT group_concat(url,'|') FROM web_discovery_items WHERE scan_id=?1",
                [&scan.id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!stored_urls.contains("secret"));
        assert!(!stored_urls.contains("external.test"));
        assert!(q
            .attach_anonymous_browser_gets(
                &scan.id,
                "p22-anon",
                &["http://127.0.0.1:8057/catalog".into()],
                0,
                false
            )
            .is_err()); // one handoff per scan
    }

    #[test]
    fn browser_handoff_rejects_unrelated_sessions_and_preserves_unseeded_queue() {
        let db = Database::open_in_memory().unwrap();
        crate::autonomous_store::AutonomousStore(&db)
            .create("p22-other", "https://outside.test", 10)
            .unwrap();
        let scan = AuthorizedWebSecurityStore::new(&db)
            .create_scan(&WebScanCreate {
                website_id: None,
                project_id: None,
                target_url: "http://127.0.0.1:8057/".into(),
                authorization_confirmed: true,
                scope_json: "{}".into(),
                config_json: "{}".into(),
                auth_metadata_json: serde_json::json!({
                    "mode":"anonymous_browser_http_handoff",
                    "browser_session_id":"p22-other"
                })
                .to_string(),
            })
            .unwrap();
        let q = WebDiscoveryQueue::new(&db);
        q.start(&scan.id).unwrap();
        assert!(q
            .attach_anonymous_browser_gets(
                &scan.id,
                "p22-other",
                &["http://127.0.0.1:8057/catalog".into()],
                0,
                false
            )
            .is_err());
        assert_eq!(q.get(&scan.id).unwrap().queued, 1);
        assert_eq!(q.get(&scan.id).unwrap().browser_accepted, 0);
    }

    #[test]
    fn expired_lease_is_requeued_and_old_receipt_is_rejected() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        let stale = q.claim(&id, "first").unwrap().unwrap();
        db.connection()
            .execute(
                "UPDATE web_discovery_items SET lease_until_ms=0 WHERE id=?1",
                [stale.id],
            )
            .unwrap();
        assert_eq!(q.release_expired(&id).unwrap(), 1);
        let current = q.claim(&id, "second").unwrap().unwrap();
        assert_eq!(current.id, stale.id);
        assert!(q
            .acknowledge(
                &stale,
                "first",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 0,
                    truncated: false,
                    failure: None,
                    links: vec![],
                    omitted_links: 0,
                }
            )
            .is_err());
        q.acknowledge(
            &current,
            "second",
            WebDiscoveryReceipt {
                status_code: Some(200),
                response_bytes: 0,
                truncated: false,
                failure: None,
                links: vec![],
                omitted_links: 0,
            },
        )
        .unwrap();
        assert_eq!(q.get(&id).unwrap().completed, 1);
    }

    #[test]
    fn sensitive_query_credentials_cannot_enter_persistent_inventory() {
        let db = Database::open_in_memory().unwrap();
        let id = scan(&db);
        let q = WebDiscoveryQueue::new(&db);
        q.start(&id).unwrap();
        let lease = q.claim(&id, "worker").unwrap().unwrap();
        assert!(q
            .acknowledge(
                &lease,
                "worker",
                WebDiscoveryReceipt {
                    status_code: Some(200),
                    response_bytes: 0,
                    truncated: false,
                    failure: None,
                    links: vec![WebDiscoveryLink {
                        url: "http://127.0.0.1:8057/profile?access_token=private".into(),
                        depth: 1,
                        skipped: false,
                    }],
                    omitted_links: 0,
                }
            )
            .is_err());
        assert_eq!(q.get(&id).unwrap().leased, 1);
    }
}
