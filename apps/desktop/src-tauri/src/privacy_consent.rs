//! First-run privacy-policy consent for OpenMindAI Technologies Limited.
//!
//! Consent is persisted as a small JSON file in the CodeTwin data directory so
//! it survives localStorage clears and app updates. When the bundled policy
//! version is bumped, a previously-recorded consent for an older version no
//! longer counts as accepted, so the user is re-prompted.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tauri::Manager;

use crate::data_dir::DataDirExt;

/// Current privacy-policy version. Bump when the policy text changes materially
/// so existing users are asked to review and re-accept.
pub const PRIVACY_POLICY_VERSION: &str = "1.0.0";

/// Legal entity that owns the policy.
pub const PRIVACY_POLICY_OWNER: &str = "OpenMindAI Technologies Limited";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConsent {
    /// Whether consent is recorded *and* matches the current policy version.
    pub accepted: bool,
    /// Policy version this consent applies to (the stored one when present,
    /// otherwise the current bundled version).
    pub version: String,
    /// Current bundled policy version, so the UI can detect a version change.
    pub current_version: String,
    /// Legal owner of the policy.
    pub owner: String,
    /// Unix epoch seconds (as a string) of acceptance, if recorded.
    pub accepted_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoredConsent {
    version: String,
    accepted_at: String,
}

fn now_epoch_seconds() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

fn consent_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .codetwin_data_dir()
        .map_err(|e| e.to_string())?;
    Ok(dir.join("privacy-consent.json"))
}

fn read_stored(app: &tauri::AppHandle) -> Option<StoredConsent> {
    let path = consent_path(app).ok()?;
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<StoredConsent>(&raw).ok()
}

fn not_accepted() -> PrivacyConsent {
    PrivacyConsent {
        accepted: false,
        version: PRIVACY_POLICY_VERSION.to_string(),
        current_version: PRIVACY_POLICY_VERSION.to_string(),
        owner: PRIVACY_POLICY_OWNER.to_string(),
        accepted_at: None,
    }
}

/// Returns the current consent state. `accepted` is only true when a stored
/// record exists *and* its version matches the current bundled policy.
#[tauri::command]
pub fn get_privacy_consent(app: tauri::AppHandle) -> Result<PrivacyConsent, String> {
    match read_stored(&app) {
        Some(stored) if stored.version == PRIVACY_POLICY_VERSION => Ok(PrivacyConsent {
            accepted: true,
            version: stored.version,
            current_version: PRIVACY_POLICY_VERSION.to_string(),
            owner: PRIVACY_POLICY_OWNER.to_string(),
            accepted_at: Some(stored.accepted_at),
        }),
        _ => Ok(not_accepted()),
    }
}

/// Records acceptance of the current privacy policy version.
#[tauri::command]
pub fn accept_privacy_consent(app: tauri::AppHandle) -> Result<PrivacyConsent, String> {
    let path = consent_path(&app)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let accepted_at = now_epoch_seconds();
    let stored = StoredConsent {
        version: PRIVACY_POLICY_VERSION.to_string(),
        accepted_at: accepted_at.clone(),
    };
    let raw = serde_json::to_string_pretty(&stored).map_err(|e| e.to_string())?;
    fs::write(&path, raw).map_err(|e| e.to_string())?;
    Ok(PrivacyConsent {
        accepted: true,
        version: PRIVACY_POLICY_VERSION.to_string(),
        current_version: PRIVACY_POLICY_VERSION.to_string(),
        owner: PRIVACY_POLICY_OWNER.to_string(),
        accepted_at: Some(accepted_at),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_round_trips() {
        let stored = StoredConsent {
            version: PRIVACY_POLICY_VERSION.to_string(),
            accepted_at: "1763000000".to_string(),
        };
        let raw = serde_json::to_string(&stored).unwrap();
        let back: StoredConsent = serde_json::from_str(&raw).unwrap();
        assert_eq!(back.version, PRIVACY_POLICY_VERSION);
    }

    #[test]
    fn not_accepted_reports_current_version() {
        let state = not_accepted();
        assert!(!state.accepted);
        assert_eq!(state.current_version, PRIVACY_POLICY_VERSION);
        assert_eq!(state.owner, PRIVACY_POLICY_OWNER);
    }
}
