//! Conservative OIDC discovery document review. This module never follows
//! metadata endpoints, handles credentials, initiates login or validates tokens.
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MetadataObservation {
    pub check: &'static str,
    pub status: &'static str,
    pub detail: &'static str,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct OidcMetadataReview {
    pub status: &'static str,
    pub observations: Vec<MetadataObservation>,
}

fn observation(
    check: &'static str,
    status: &'static str,
    detail: &'static str,
) -> MetadataObservation {
    MetadataObservation {
        check,
        status,
        detail,
    }
}

fn https_endpoint(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .filter(|raw| !raw.contains('#'))
        .and_then(|raw| crate::normalize_url(raw).ok())
        .is_some_and(|url| url.scheme() == "https")
}

fn has_array_value(metadata: &Value, key: &str, expected: &str) -> bool {
    metadata[key]
        .as_array()
        .is_some_and(|values| values.iter().any(|value| value.as_str() == Some(expected)))
}

/// Inspect a complete 200 response from an explicitly approved OIDC discovery
/// request. Missing or unusual metadata is a review observation, not proof of
/// a vulnerable authorization server.
pub fn review_oidc_metadata(
    discovery_url: &str,
    status: u16,
    body: &[u8],
    truncated: bool,
) -> OidcMetadataReview {
    let unknown = || OidcMetadataReview {
        status: "unverified",
        observations: vec![observation(
            "document",
            "unverified",
            "A complete, bounded JSON discovery document was not observed.",
        )],
    };
    if status != 200 || truncated || body.len() > 262_144 {
        return unknown();
    }
    let Ok(document) = serde_json::from_slice::<Value>(body) else {
        return unknown();
    };
    if !document.is_object() {
        return unknown();
    }
    let Ok(discovery) = crate::normalize_url(discovery_url) else {
        return unknown();
    };
    let Some(issuer_path) = discovery
        .path()
        .strip_suffix("/.well-known/openid-configuration")
    else {
        return unknown();
    };
    let expected_issuer = format!(
        "{}{}",
        discovery.origin().ascii_serialization(),
        issuer_path
    );
    let mut observations = Vec::new();
    let issuer_matches = document["issuer"].as_str() == Some(expected_issuer.as_str())
        && https_endpoint(document.get("issuer"));
    observations.push(if issuer_matches {
        observation("issuer", "observed", "Issuer matches the requested discovery location.")
    } else {
        observation(
            "issuer",
            "review",
            "Issuer is missing or differs from the requested discovery location; confirm the intended issuer.",
        )
    });
    for field in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
        observations.push(if https_endpoint(document.get(field)) {
            observation(
                field,
                "observed",
                "An HTTPS URL was declared; it was not contacted.",
            )
        } else {
            // Fixed messages only, never reflect supplied metadata values.
            observation(
                field,
                "review",
                "Endpoint missing or not a valid HTTPS URL; confirm provider configuration.",
            )
        });
    }
    observations.push(
        if has_array_value(&document, "code_challenge_methods_supported", "S256") {
            observation("pkce_s256", "observed", "Metadata advertises S256 PKCE.")
        } else {
            observation(
            "pkce_s256",
            "review",
            "S256 PKCE is not advertised; absence alone does not establish missing enforcement.",
        )
        },
    );
    if has_array_value(&document, "id_token_signing_alg_values_supported", "none") {
        observations.push(observation(
            "id_token_signing",
            "review",
            "Unsigned ID tokens are advertised; review client and provider signature policy.",
        ));
    }
    if has_array_value(&document, "grant_types_supported", "password") {
        observations.push(observation(
            "password_grant",
            "review",
            "The password grant is advertised; review whether legacy support is required.",
        ));
    }
    OidcMetadataReview {
        status: "metadata_observed",
        observations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_checks_do_not_claim_runtime_authentication() {
        let fixture = br#"{
            "issuer":"https://identity.example.test",
            "authorization_endpoint":"https://identity.example.test/authorize",
            "token_endpoint":"https://identity.example.test/token",
            "jwks_uri":"https://identity.example.test/jwks",
            "code_challenge_methods_supported":["S256"]
        }"#;
        let result = review_oidc_metadata(
            "https://identity.example.test/.well-known/openid-configuration",
            200,
            fixture,
            false,
        );
        assert_eq!(result.status, "metadata_observed");
        assert!(result
            .observations
            .iter()
            .all(|item| item.status == "observed"));
    }

    #[test]
    fn partial_wrong_or_non_json_metadata_is_not_verified() {
        let target = "https://identity.example.test/.well-known/openid-configuration";
        assert_eq!(
            review_oidc_metadata(target, 200, b"{}", true).status,
            "unverified"
        );
        assert_eq!(
            review_oidc_metadata(target, 403, b"{}", false).status,
            "unverified"
        );
        assert_eq!(
            review_oidc_metadata(target, 200, b"not-json", false).status,
            "unverified"
        );
        let risk = br#"{"issuer":"http://identity.example.test","id_token_signing_alg_values_supported":["none"]}"#;
        let review = review_oidc_metadata(target, 200, risk, false);
        assert!(review
            .observations
            .iter()
            .any(|item| item.check == "issuer" && item.status == "review"));
        assert!(review
            .observations
            .iter()
            .any(|item| item.check == "id_token_signing"));
    }
}
