//! Bounded, read-only GraphQL discovery. Schema visibility is not itself a
//! vulnerability; no mutations, subscriptions, enumeration or deep queries.
use serde::Serialize;
use serde_json::Value;

pub const ROOT_SCHEMA_QUERY: &str =
    "query CodeTwinSchemaReview{__schema{queryType{name} mutationType{name} subscriptionType{name}}}";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GraphqlMetadataReview {
    pub status: &'static str,
    pub query_root_declared: Option<bool>,
    pub mutation_root_declared: Option<bool>,
    pub subscription_root_declared: Option<bool>,
}

fn has_root(value: &Value) -> Option<bool> {
    if value.is_null() {
        Some(false)
    } else {
        value["name"]
            .as_str()
            .filter(|name| !name.is_empty() && name.len() <= 128)
            .map(|_| true)
    }
}

/// A complete JSON result must contain an error-free, bounded root-schema
/// response. Transport failure, disabled introspection and auth rejection are
/// inconclusive rather than proof of a secure or insecure GraphQL server.
pub fn review_graphql_metadata(status: u16, body: &[u8], truncated: bool) -> GraphqlMetadataReview {
    let unknown = || GraphqlMetadataReview {
        status: "unverified",
        query_root_declared: None,
        mutation_root_declared: None,
        subscription_root_declared: None,
    };
    if status != 200 || truncated || body.len() > 262_144 {
        return unknown();
    }
    let Ok(result) = serde_json::from_slice::<Value>(body) else {
        return unknown();
    };
    if result
        .get("errors")
        .is_some_and(|errors| !errors.as_array().is_some_and(Vec::is_empty))
    {
        return unknown();
    }
    let Some(schema) = result.pointer("/data/__schema").and_then(Value::as_object) else {
        return unknown();
    };
    let query = schema.get("queryType").and_then(has_root);
    let mutation = schema.get("mutationType").and_then(has_root);
    let subscription = schema.get("subscriptionType").and_then(has_root);
    if query != Some(true) || mutation.is_none() || subscription.is_none() {
        return unknown();
    }
    GraphqlMetadataReview {
        status: "metadata_observed",
        query_root_declared: query,
        mutation_root_declared: mutation,
        subscription_root_declared: subscription,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_schema_root_response_records_declared_roots_only() {
        let response = br#"{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"subscriptionType":null}}}"#;
        let result = review_graphql_metadata(200, response, false);
        assert_eq!(result.status, "metadata_observed");
        assert_eq!(result.query_root_declared, Some(true));
        assert_eq!(result.mutation_root_declared, Some(true));
        assert_eq!(result.subscription_root_declared, Some(false));
        // The fixed operation must remain a shallow, non-mutating query.
        assert!(ROOT_SCHEMA_QUERY.starts_with("query "));
        assert!(!ROOT_SCHEMA_QUERY.contains("mutation "));
    }

    #[test]
    fn missing_fields_errors_and_partial_responses_are_inconclusive() {
        let incomplete = br#"{"data":{"__schema":{"queryType":{"name":"Query"}}}}"#;
        let denied = br#"{"errors":[{"message":"Introspection disabled"}]}"#;
        assert_eq!(
            review_graphql_metadata(200, incomplete, false).status,
            "unverified"
        );
        assert_eq!(
            review_graphql_metadata(200, denied, false).status,
            "unverified"
        );
        assert_eq!(
            review_graphql_metadata(403, b"{}", false).status,
            "unverified"
        );
        assert_eq!(
            review_graphql_metadata(200, b"{}", true).status,
            "unverified"
        );
    }
}
