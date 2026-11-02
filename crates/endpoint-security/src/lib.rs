//! CodeTwin native endpoint security (P1).
//!
//! A local-first SIEM/XDR foundation: a versioned event schema with
//! validation, redaction and deduplication; a declarative detection engine
//! (field matching, IOC lookups, thresholds and ordered sequences) that never
//! executes code; alert deduplication and incident correlation; file
//! integrity monitoring; host inventory, posture and offline vulnerability
//! correlation; an evidence-bound investigation layer; human-approved
//! response actions; notifications and a persistent monitoring scheduler.
//!
//! Storage is the CodeTwin SQLite database (migration 0047). Every type here
//! borrows a `rusqlite::Connection`; the caller owns opening and migrating it.

pub mod alerting;
pub mod analyst;
pub mod collectors;
pub mod detect;
pub mod feeds;
pub mod fim;
pub mod fleet;
pub mod monitor;
pub mod realtime;
pub mod redact;
pub mod response;
pub mod rules;
pub mod schema;
pub mod store;
pub mod util;
pub mod vuln;

pub use schema::{RawEvent, SecurityEvent, Severity, SourceKind};
pub use store::Soc;

#[derive(Debug, thiserror::Error)]
pub enum SocError {
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("refused: {0}")]
    Refused(String),
    #[error("unsupported on this platform: {0}")]
    Unsupported(String),
    #[error("cancelled")]
    Cancelled,
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, SocError>;
