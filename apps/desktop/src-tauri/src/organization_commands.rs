//! Organization profile: the operator's own organization details (name,
//! address, contact and other info). Stored as a single JSON row in the generic
//! `settings` table (`scope='organization'`, `key='profile'`). This is used on
//! the Organization page and is also surfaced to the project AI chat so answers
//! can reference who owns/operates the project.

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::{with_database, AppState};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Organization {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub legal_name: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub website: String,
    #[serde(default)]
    pub registration_id: String,
    #[serde(default)]
    pub contact_person: String,
    #[serde(default)]
    pub notes: String,
}

/// Read the stored organization profile (empty defaults if none saved yet).
#[tauri::command]
pub fn get_organization(state: tauri::State<'_, AppState>) -> Result<Organization, String> {
    with_database(&state, |database| {
        let json: Option<String> = database
            .connection()
            .query_row(
                "SELECT value_json FROM settings WHERE scope='organization' AND key='profile'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        match json {
            Some(json) => serde_json::from_str(&json).map_err(|error| error.to_string()),
            None => Ok(Organization::default()),
        }
    })
}

/// Create or update the organization profile.
#[tauri::command]
pub fn save_organization(
    organization: Organization,
    state: tauri::State<'_, AppState>,
) -> Result<Organization, String> {
    let json = serde_json::to_string(&organization).map_err(|error| error.to_string())?;
    with_database(&state, |database| {
        database
            .connection()
            .execute(
                "INSERT INTO settings (scope, key, value_json, updated_at) \
                 VALUES ('organization', 'profile', ?1, CURRENT_TIMESTAMP) \
                 ON CONFLICT(scope, key) DO UPDATE SET \
                    value_json = excluded.value_json, updated_at = excluded.updated_at",
                params![json],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    })?;
    Ok(organization)
}
