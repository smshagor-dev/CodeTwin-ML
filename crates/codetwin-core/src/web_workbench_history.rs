//! Bounded, opt-in metadata history for completed HTTP workbench requests.
//! Deliberately excludes URL paths, queries, credentials, response bodies,
//! header values, fingerprints and all security verdicts.
use rusqlite::params;
use serde::Serialize;
use url::Url;

use crate::Database;

pub const HISTORY_LIMIT: i64 = 100;

#[derive(Debug, Serialize)]
pub struct HistoryRow {
    pub id: String,
    pub observed_ms: i64,
    pub origin: String,
    pub method: String,
    pub profile: String,
    pub authenticated: bool,
    pub http_status: i64,
    pub elapsed_ms: i64,
    pub body_bytes: i64,
    pub truncated: bool,
    pub requests_used: i64,
}

pub struct HistoryObservation<'a> {
    pub id: &'a str,
    pub observed_ms: i64,
    pub target: &'a Url,
    pub method: &'a str,
    pub profile: &'a str,
    pub authenticated: bool,
    pub http_status: u16,
    pub elapsed_ms: u64,
    pub body_bytes: usize,
    pub truncated: bool,
    pub requests_used: usize,
}

pub struct WorkbenchHistory<'a>(pub &'a Database);

impl WorkbenchHistory<'_> {
    pub fn record(&self, observation: HistoryObservation<'_>) -> Result<(), String> {
        if observation.target.scheme() != "https"
            || observation.target.host_str().is_none()
            || !observation.target.username().is_empty()
            || observation.target.password().is_some()
        {
            return Err("History accepts only credential-free HTTPS origins.".into());
        }
        // Never serialize the target URL itself, even if it is already redacted.
        let origin = observation.target.origin().ascii_serialization();
        let elapsed_ms =
            i64::try_from(observation.elapsed_ms).map_err(|_| "Invalid response duration.")?;
        let body_bytes =
            i64::try_from(observation.body_bytes).map_err(|_| "Invalid response size.")?;
        let requests_used =
            i64::try_from(observation.requests_used).map_err(|_| "Invalid request count.")?;
        let tx = self
            .0
            .connection()
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO web_workbench_history(
                id, observed_ms, origin, method, profile, authenticated,
                http_status, elapsed_ms, body_bytes, truncated, requests_used
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                observation.id,
                observation.observed_ms,
                origin,
                observation.method,
                observation.profile,
                observation.authenticated,
                i64::from(observation.http_status),
                elapsed_ms,
                body_bytes,
                observation.truncated,
                requests_used,
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.execute(
            "DELETE FROM web_workbench_history WHERE id NOT IN (
                SELECT id FROM web_workbench_history ORDER BY observed_ms DESC, id DESC LIMIT ?1
             )",
            [HISTORY_LIMIT],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn list(&self) -> Result<Vec<HistoryRow>, String> {
        let mut stmt = self
            .0
            .connection()
            .prepare(
                "SELECT id, observed_ms, origin, method, profile, authenticated,
                        http_status, elapsed_ms, body_bytes, truncated, requests_used
                 FROM web_workbench_history
                 ORDER BY observed_ms DESC, id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([HISTORY_LIMIT], |row| {
                Ok(HistoryRow {
                    id: row.get(0)?,
                    observed_ms: row.get(1)?,
                    origin: row.get(2)?,
                    method: row.get(3)?,
                    profile: row.get(4)?,
                    authenticated: row.get(5)?,
                    http_status: row.get(6)?,
                    elapsed_ms: row.get(7)?,
                    body_bytes: row.get(8)?,
                    truncated: row.get(9)?,
                    requests_used: row.get(10)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let result = rows.collect::<Result<Vec<_>, _>>();
        result.map_err(|e| e.to_string())
    }

    pub fn clear(&self) -> Result<usize, String> {
        self.0
            .connection()
            .execute("DELETE FROM web_workbench_history", [])
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation<'a>(id: &'a str, target: &'a Url, timestamp: i64) -> HistoryObservation<'a> {
        HistoryObservation {
            id,
            observed_ms: timestamp,
            target,
            method: "GET",
            profile: "http",
            authenticated: true,
            http_status: 200,
            elapsed_ms: 12,
            body_bytes: 32,
            truncated: false,
            requests_used: 1,
        }
    }

    #[test]
    fn history_persists_only_origin_metadata_and_can_be_cleared() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("history.sqlite3");
        let raw = "https://example.com:8443/private/synthetic-id?token=fixture#fragment";
        let target = Url::parse(raw).unwrap();
        let id = "web-request_000000000000000000000001";
        {
            let db = Database::open(&path).unwrap();
            WorkbenchHistory(&db)
                .record(observation(id, &target, 1))
                .unwrap();
        }
        let db = Database::open(&path).unwrap();
        let history = WorkbenchHistory(&db);
        let rows = history.list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].origin, "https://example.com:8443");
        assert!(rows[0].authenticated);
        let serialized = serde_json::to_string(&rows).unwrap();
        for secret in ["private", "synthetic-id", "token", "fixture", "fragment"] {
            assert!(!serialized.contains(secret));
        }
        assert_eq!(history.clear().unwrap(), 1);
        assert!(history.list().unwrap().is_empty());
        drop(db);
        let reopened = Database::open(&path).unwrap();
        assert!(WorkbenchHistory(&reopened).list().unwrap().is_empty());
    }

    #[test]
    fn history_retains_only_the_latest_hundred_observations() {
        let db = Database::open_in_memory().unwrap();
        let history = WorkbenchHistory(&db);
        let target = Url::parse("https://example.com/").unwrap();
        for index in 1..=105 {
            let id = format!("web-request_{index:024x}");
            history.record(observation(&id, &target, index)).unwrap();
        }
        let rows = history.list().unwrap();
        assert_eq!(rows.len(), HISTORY_LIMIT as usize);
        assert_eq!(rows.first().unwrap().observed_ms, 105);
        assert_eq!(rows.last().unwrap().observed_ms, 6);
        let count: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM web_workbench_history", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, HISTORY_LIMIT);
    }

    #[test]
    fn history_rejects_non_https_credentials_and_invalid_metadata() {
        let db = Database::open_in_memory().unwrap();
        let history = WorkbenchHistory(&db);
        let id = "web-request_000000000000000000000001";
        for raw in ["http://example.com/", "https://user:secret@example.com/"] {
            let target = Url::parse(raw).unwrap();
            assert!(history.record(observation(id, &target, 1)).is_err());
        }
        let target = Url::parse("https://example.com/").unwrap();
        let mut input = observation(id, &target, 1);
        input.method = "POST";
        assert!(history.record(input).is_err());
        let mut input = observation(id, &target, 1);
        input.requests_used = 4;
        assert!(history.record(input).is_err());
        assert!(history.list().unwrap().is_empty());
    }

    #[test]
    fn history_migration_rolls_back_without_removing_existing_tables() {
        let db = Database::open_in_memory().unwrap();
        db.rollback_to(102).unwrap();
        assert_eq!(db.schema_version().unwrap(), Some(102));
        let present: bool = db
            .connection()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='web_workbench_history')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!present);
        let existing: bool = db
            .connection()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='scan_authorizations')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(existing);
    }
}
