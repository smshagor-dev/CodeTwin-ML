//! Differential evidence from owner-provided synthetic JWT fixtures.
//! Never produces, mutates, decodes, logs or persists tokens. This is a
//! bounded endpoint behavior check, not cryptographic token verification.
use serde::Serialize;

use crate::ObservedResponse;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JwtControl {
    pub http_status: u16,
    pub fixture_observed: bool,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct JwtRuntimeReview {
    pub status: &'static str,
    pub valid: JwtControl,
    pub anonymous: Option<JwtControl>,
    pub negative: Option<JwtControl>,
}

pub fn inspect(response: &ObservedResponse, marker: &str) -> JwtControl {
    let complete = !response.truncated;
    let fixture_observed = complete
        && response.body.len() <= 262_144
        && response.content_type.as_deref().is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        })
        && serde_json::from_slice::<serde_json::Value>(&response.body)
            .ok()
            .and_then(|json| {
                json.get("codetwin_fixture")
                    .and_then(serde_json::Value::as_str)
                    .map(|value| value == marker)
            })
            == Some(true);
    JwtControl {
        http_status: response.status,
        fixture_observed,
        complete,
    }
}

fn successful(control: &JwtControl) -> bool {
    control.complete && (200..300).contains(&control.http_status) && control.fixture_observed
}

fn denied(control: &JwtControl) -> bool {
    control.complete && matches!(control.http_status, 401 | 403) && !control.fixture_observed
}

pub fn baseline_usable(control: &JwtControl) -> bool {
    successful(control)
}

/// A negative control is defined and supplied by the owner. Its intended
/// reason for rejection is not independently verified by this module.
pub fn review(
    valid: JwtControl,
    anonymous: Option<JwtControl>,
    negative: Option<JwtControl>,
) -> JwtRuntimeReview {
    let status = if !successful(&valid) {
        "inconclusive_baseline"
    } else if anonymous.as_ref().is_some_and(successful) {
        "review_anonymous_fixture_exposed"
    } else if !anonymous.as_ref().is_some_and(denied) {
        "inconclusive_anonymous"
    } else if negative.as_ref().is_some_and(successful) {
        "review_negative_fixture_accepted"
    } else if negative.as_ref().is_some_and(denied) {
        "fixture_controls_rejected"
    } else {
        "inconclusive_negative"
    };
    JwtRuntimeReview {
        status,
        valid,
        anonymous,
        negative,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn control(status: u16, marker: bool, complete: bool) -> JwtControl {
        JwtControl {
            http_status: status,
            fixture_observed: marker,
            complete,
        }
    }

    #[test]
    fn only_observed_controls_produce_a_rejection_verdict() {
        let baseline = control(200, true, true);
        let denied = control(401, false, true);
        let result = review(baseline.clone(), Some(denied.clone()), Some(denied.clone()));
        assert_eq!(result.status, "fixture_controls_rejected");
        let result = review(
            baseline.clone(),
            Some(denied.clone()),
            Some(baseline.clone()),
        );
        assert_eq!(result.status, "review_negative_fixture_accepted");
        let result = review(baseline.clone(), Some(baseline.clone()), None);
        assert_eq!(result.status, "review_anonymous_fixture_exposed");
        let result = review(
            baseline.clone(),
            Some(denied.clone()),
            Some(control(200, false, true)),
        );
        assert_eq!(result.status, "inconclusive_negative");
        let result = review(
            control(200, true, false),
            Some(denied.clone()),
            Some(denied),
        );
        assert_eq!(result.status, "inconclusive_baseline");
    }

    #[test]
    fn marker_requires_complete_json_response() {
        let mut response = ObservedResponse {
            status: 200,
            body: br#"{"codetwin_fixture":"codetwin-fixture-demo"}"#.to_vec(),
            headers: Vec::new(),
            content_type: Some("application/json".into()),
            location: None,
            elapsed_ms: 0,
            truncated: false,
            redaction_secrets: Vec::new(),
        };
        assert!(inspect(&response, "codetwin-fixture-demo").fixture_observed);
        assert!(!inspect(&response, "codetwin-fixture-other").fixture_observed);
        response.truncated = true;
        assert!(!inspect(&response, "codetwin-fixture-demo").fixture_observed);
        response.truncated = false;
        response.content_type = Some("text/html".into());
        assert!(!inspect(&response, "codetwin-fixture-demo").fixture_observed);
    }
}
