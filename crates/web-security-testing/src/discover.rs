use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use url::Url;

use crate::{
    endpoint_request_key, insert_parameter_location, passive, query_parameters,
    EndpointObservation, FindingObservation, ObservedResponse, ParameterLocations,
    RequestSeedContext, ScanConfig, ScanCoverage, ScanError, ScopePolicy, ScopedRequester,
    SourceEndpointSeed,
};

pub(crate) struct DiscoveryResult {
    pub endpoints: Vec<EndpointObservation>,
    pub findings: Vec<FindingObservation>,
    pub responses: HashMap<String, ObservedResponse>,
    pub request_seeds: HashMap<String, RequestSeedContext>,
    pub coverage: ScanCoverage,
    /// OpenAPI document paths omitted by the current bounded parser.
    pub openapi_paths_omitted: usize,
}

pub fn crawl_with_seeds(
    policy: &ScopePolicy,
    requester: &ScopedRequester,
    config: &ScanConfig,
    source_seeds: &[SourceEndpointSeed],
    cancelled: Arc<AtomicBool>,
    on_progress: &mut impl FnMut(usize, usize),
) -> Result<DiscoveryResult, ScanError> {
    let mut queue = VecDeque::new();
    let mut seen = HashSet::new();
    let mut script_owners = HashMap::<String, Vec<Url>>::new();
    let mut script_redirects = HashMap::<String, String>::new();
    let mut script_calls = HashMap::<String, Vec<crate::javascript::ApiCall>>::new();
    let mut endpoint_keys = HashMap::new();
    let mut endpoints = Vec::new();
    let mut findings = Vec::new();
    let mut responses = HashMap::new();
    let mut request_seeds = HashMap::<String, RequestSeedContext>::new();
    let mut source_seed_by_url = HashMap::<String, SourceEndpointSeed>::new();
    let mut coverage = ScanCoverage::default();
    let mut over_depth = HashSet::<String>::new();
    let mut exhausted_url: Option<String> = None;
    let mut openapi_paths_omitted = 0usize;

    for seed in source_seeds.iter().take(1_000) {
        let Ok(template_url) = policy.normalize_and_assert(&seed.url) else {
            continue;
        };
        let method = seed.method.trim().to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD"
        ) {
            continue;
        }

        if method == "GET" {
            let discovery_raw = seed.discovery_url.as_deref().unwrap_or(&seed.url);
            let Ok(discovery_url) = policy.normalize_and_assert(discovery_raw) else {
                continue;
            };
            let key = normalized_key(&discovery_url);
            source_seed_by_url
                .entry(key)
                .and_modify(|existing| merge_source_seed(existing, seed))
                .or_insert_with(|| seed.clone());
            if discovery_url != *policy.target() {
                queue.push_back((discovery_url, 0, "source_route".to_string(), 0));
            }
            continue;
        }

        let concrete_url = seed
            .discovery_url
            .as_deref()
            .and_then(|raw| policy.normalize_and_assert(raw).ok())
            .unwrap_or_else(|| template_url.clone());
        add_endpoint(
            &mut endpoints,
            &mut endpoint_keys,
            EndpointObservation {
                url: concrete_url.to_string(),
                route_template: Some(template_url.to_string()),
                method,
                depth: 0,
                source: seed.source_label.clone(),
                parameter_names: seed.parameter_names.clone(),
                parameter_locations: seed.parameter_locations.clone(),
                response_header_names: Vec::new(),
                cookie_names: Vec::new(),
                content_type: seed.content_type.clone(),
                status_code: None,
                redirect_to: None,
            },
        );
    }

    // Source-backed GET routes are queued before the generic target so the
    // authorized crawl spends its bounded request budget on known application
    // endpoints first. The ordinary target seed still runs afterwards to
    // discover links/forms/routes that static source analysis did not see.
    queue.push_back((policy.target().clone(), 0usize, "seed".to_string(), 0usize));

    while let Some((url, depth, source, redirects)) = queue.pop_front() {
        if cancelled.load(Ordering::SeqCst) {
            return Err(ScanError::Cancelled);
        }
        let normalized = normalized_key(&url);
        if depth > policy.config().max_crawl_depth {
            if !seen.contains(&normalized) {
                over_depth.insert(normalized);
            }
            continue;
        }
        if !seen.insert(normalized.clone()) {
            continue;
        }
        over_depth.remove(&normalized);

        if crate::browser::potentially_mutating_navigation(&url) {
            coverage.skipped_urls += 1;
            add_endpoint(
                &mut endpoints,
                &mut endpoint_keys,
                EndpointObservation {
                    url: url.to_string(),
                    route_template: None,
                    method: "GET".into(),
                    depth,
                    source: "unsafe_navigation_skipped".into(),
                    parameter_names: query_parameters(&url),
                    parameter_locations: Default::default(),
                    response_header_names: Vec::new(),
                    cookie_names: Vec::new(),
                    content_type: None,
                    status_code: None,
                    redirect_to: None,
                },
            );
            continue;
        }
        let response = match requester.get(&url) {
            Ok(value) => {
                coverage.visited_urls += 1;
                if value.truncated {
                    coverage.truncated_responses += 1;
                }
                value
            }
            Err(crate::RequestError::BudgetExhausted) => {
                coverage.request_budget_exhausted = true;
                exhausted_url = Some(normalized);
                break;
            }
            Err(crate::RequestError::Cancelled) => return Err(ScanError::Cancelled),
            Err(_) => {
                coverage.failed_urls += 1;
                continue;
            }
        };
        let source_seed = source_seed_by_url.get(&normalized);
        let mut parameter_names = query_parameters(&url);
        if let Some(seed) = source_seed {
            parameter_names.extend(seed.parameter_names.clone());
        }
        parameter_names.sort();
        parameter_names.dedup();
        let mut parameter_locations = ParameterLocations::new();
        for name in &parameter_names {
            insert_parameter_location(&mut parameter_locations, name.clone(), "query");
        }
        if let Some(seed) = source_seed {
            for (name, locations) in &seed.parameter_locations {
                for location in locations {
                    insert_parameter_location(
                        &mut parameter_locations,
                        name.clone(),
                        location.clone(),
                    );
                }
            }
        }
        let (response_header_names, cookie_names) = response_inventory(&response);
        let endpoint = EndpointObservation {
            url: url.to_string(),
            route_template: source_seed.map(|seed| seed.url.clone()),
            method: "GET".to_string(),
            depth,
            source: source_seed
                .map(|seed| seed.source_label.clone())
                .unwrap_or(source),
            parameter_names,
            parameter_locations,
            response_header_names,
            cookie_names,
            content_type: source_seed
                .and_then(|seed| seed.content_type.clone())
                .or_else(|| response.content_type.clone()),
            status_code: Some(response.status),
            redirect_to: response.location.clone(),
        };
        add_endpoint(&mut endpoints, &mut endpoint_keys, endpoint.clone());

        findings.extend(passive::analyze_response(
            &url,
            &endpoint,
            &response,
            &config.checks,
        ));

        if (300..400).contains(&response.status) {
            if let Some(location) = response.location.as_deref() {
                if redirects < policy.config().redirect_limit {
                    if let Ok(next) = resolve_url(&url, location) {
                        if policy.assert_url(&next).is_ok() {
                            script_redirects.insert(normalized.clone(), normalized_key(&next));
                            if let Some(owners) = script_owners.get(&normalized).cloned() {
                                let target_owners =
                                    script_owners.entry(normalized_key(&next)).or_default();
                                for owner in owners {
                                    if target_owners.len() < 256 && !target_owners.contains(&owner)
                                    {
                                        target_owners.push(owner);
                                    }
                                }
                            }
                            queue.push_back((next, depth, "redirect".to_string(), redirects + 1));
                        }
                    }
                }
            }
        } else {
            responses.insert(normalized.clone(), response.clone());
            if depth < policy.config().max_crawl_depth {
                let content_type = response
                    .content_type
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if content_type.contains("text/html") {
                    let body = String::from_utf8_lossy(&response.body);
                    if !response.truncated {
                        let document_base = tags(&body, "base")
                            .iter()
                            .find_map(|tag| attribute_from_tag(tag, "href"))
                            .and_then(|href| resolve_url(&url, &href).ok())
                            .unwrap_or_else(|| url.clone());
                        for (asset, calls) in script_sources(&body) {
                            if let Some(asset) = asset {
                                if let Ok(asset_url) = resolve_url(&document_base, &asset) {
                                    if policy.assert_url(&asset_url).is_ok() {
                                        let mut key = normalized_key(&asset_url);
                                        for _ in 0..policy.config().redirect_limit {
                                            let Some(next) = script_redirects.get(&key) else {
                                                break;
                                            };
                                            key = next.clone();
                                        }
                                        let owners = script_owners.entry(key.clone()).or_default();
                                        if owners.len() < 256 && !owners.contains(&document_base) {
                                            owners.push(document_base.clone());
                                            if let Some(calls) = script_calls.get(&key) {
                                                queue_javascript_calls(
                                                    policy,
                                                    &document_base,
                                                    calls,
                                                    depth + 1,
                                                    &mut queue,
                                                    &mut endpoints,
                                                    &mut endpoint_keys,
                                                );
                                            }
                                        }
                                        queue.push_back((asset_url, depth + 1, "html".into(), 0));
                                    }
                                }
                            } else {
                                queue_javascript_calls(
                                    policy,
                                    &document_base,
                                    &calls,
                                    depth + 1,
                                    &mut queue,
                                    &mut endpoints,
                                    &mut endpoint_keys,
                                );
                            }
                        }
                    }
                    for next in extract_links(&url, &body) {
                        if policy.assert_url(&next).is_ok() {
                            queue.push_back((next, depth + 1, "html".to_string(), 0));
                        }
                    }
                    let forms = extract_forms(&url, &body);
                    for form in forms {
                        let mut parameter_locations = ParameterLocations::new();
                        for name in &form.parameters {
                            insert_parameter_location(
                                &mut parameter_locations,
                                name.clone(),
                                if form.method == "GET" {
                                    "query"
                                } else {
                                    "form"
                                },
                            );
                        }
                        let form_endpoint = EndpointObservation {
                            url: form.action.to_string(),
                            route_template: None,
                            method: form.method.clone(),
                            depth: depth + 1,
                            source: "form".to_string(),
                            parameter_names: form.parameters.clone(),
                            parameter_locations,
                            response_header_names: Vec::new(),
                            cookie_names: Vec::new(),
                            content_type: if form.method == "GET" {
                                None
                            } else {
                                Some("application/x-www-form-urlencoded".to_string())
                            },
                            status_code: None,
                            redirect_to: None,
                        };
                        if policy.assert_url(&form.action).is_ok() {
                            findings.extend(passive::analyze_form(
                                &form.action,
                                &form_endpoint,
                                &form.hidden_names,
                                &config.checks,
                            ));
                            if !form.protected_names.is_empty() || !form.default_values.is_empty() {
                                let key =
                                    endpoint_request_key(&form_endpoint.method, &form_endpoint.url);
                                let context = request_seeds.entry(key).or_default();
                                context
                                    .protected_parameters
                                    .extend(form.protected_names.iter().cloned());
                                for (name, value) in &form.default_values {
                                    context.values.insert(
                                        name.clone(),
                                        serde_json::Value::String(value.clone()),
                                    );
                                    if !value.trim().is_empty() && value.len() <= 2_048 {
                                        context.redaction_secrets.push(value.clone());
                                    }
                                }
                                context.protected_parameters.sort();
                                context.protected_parameters.dedup();
                                context.redaction_secrets.sort();
                                context.redaction_secrets.dedup();
                            }
                            add_endpoint(&mut endpoints, &mut endpoint_keys, form_endpoint);
                        }
                    }
                } else if matches!(
                    content_type.split(';').next().unwrap_or("").trim(),
                    "application/javascript"
                        | "text/javascript"
                        | "application/ecmascript"
                        | "text/ecmascript"
                ) && !response.truncated
                {
                    let body = String::from_utf8_lossy(&response.body);
                    let calls = crate::javascript::calls(&body);
                    if let Some(owners) = script_owners.get(&normalized) {
                        for owner in owners {
                            queue_javascript_calls(
                                policy,
                                owner,
                                &calls,
                                depth + 1,
                                &mut queue,
                                &mut endpoints,
                                &mut endpoint_keys,
                            );
                        }
                    } else {
                        // Direct JS scan targets have no document provenance.
                        let absolute: Vec<_> = calls
                            .iter()
                            .filter(|value| {
                                value.url.starts_with('/')
                                    || value.url.starts_with("http://")
                                    || value.url.starts_with("https://")
                            })
                            .cloned()
                            .collect();
                        queue_javascript_calls(
                            policy,
                            policy.target(),
                            &absolute,
                            depth + 1,
                            &mut queue,
                            &mut endpoints,
                            &mut endpoint_keys,
                        );
                    }
                    script_calls.insert(normalized.clone(), calls);
                } else if content_type.contains("application/json") {
                    openapi_paths_omitted += discover_openapi(
                        policy,
                        &url,
                        &response.body,
                        depth,
                        &mut endpoints,
                        &mut endpoint_keys,
                        &mut request_seeds,
                    );
                }
            }
        }
        on_progress(endpoints.len(), findings.len());
    }

    // Count distinct known URLs, not queue insertions. The exhausted URL is
    // already in 'seen', but was never requested; count it as pending.
    let pending: HashSet<String> = queue
        .iter()
        .map(|(url, _, _, _)| normalized_key(url))
        .filter(|key| !seen.contains(key) && !over_depth.contains(key))
        .collect();
    let mut discovered = seen.clone();
    discovered.extend(over_depth.iter().cloned());
    discovered.extend(pending.iter().cloned());
    coverage.discovered_urls = discovered.len();
    coverage.skipped_urls += over_depth.len();
    coverage.pending_urls = pending.len() + usize::from(exhausted_url.is_some());
    coverage.coverage_complete = coverage.pending_urls == 0
        && coverage.failed_urls == 0
        && coverage.skipped_urls == 0
        && coverage.truncated_responses == 0
        && !coverage.request_budget_exhausted;

    Ok(DiscoveryResult {
        endpoints,
        findings,
        responses,
        request_seeds,
        coverage,
        openapi_paths_omitted,
    })
}

fn queue_javascript_calls(
    policy: &ScopePolicy,
    document: &Url,
    calls: &[crate::javascript::ApiCall],
    depth: usize,
    queue: &mut VecDeque<(Url, usize, String, usize)>,
    endpoints: &mut Vec<EndpointObservation>,
    endpoint_keys: &mut HashMap<String, usize>,
) {
    for literal in calls {
        if let Ok(next) = resolve_url(document, &literal.url) {
            if policy.assert_url(&next).is_ok() {
                if literal.method == "GET" {
                    queue.push_back((next, depth, "javascript_call".into(), 0));
                } else {
                    let parameter_names = query_parameters(&next);
                    let mut parameter_locations = ParameterLocations::new();
                    for name in &parameter_names {
                        insert_parameter_location(&mut parameter_locations, name.clone(), "query");
                    }
                    add_endpoint(
                        endpoints,
                        endpoint_keys,
                        EndpointObservation {
                            url: next.to_string(),
                            route_template: None,
                            method: literal.method.clone(),
                            depth,
                            source: "javascript_call".into(),
                            parameter_names,
                            parameter_locations,
                            response_header_names: Vec::new(),
                            cookie_names: Vec::new(),
                            content_type: None,
                            status_code: None,
                            redirect_to: None,
                        },
                    );
                }
            }
        }
    }
}

/// Extract bounded script elements, excluding HTML comments and data scripts.
fn script_sources(html: &str) -> Vec<(Option<String>, Vec<crate::javascript::ApiCall>)> {
    let mut clean = html.to_string();
    let mut cursor = 0;
    while let Some(relative) = clean[cursor..].find("<!--") {
        let start = cursor + relative;
        let Some(end) = clean[start + 4..].find("-->") else {
            clean.truncate(start);
            break;
        };
        let end = start + 4 + end + 3;
        clean.replace_range(start..end, &" ".repeat(end - start));
        cursor = end;
    }
    let lower = clean.to_ascii_lowercase();
    let mut cursor = 0;
    let mut output = Vec::new();
    while output.len() < 256 {
        let Some(relative) = lower[cursor..].find("<script") else {
            break;
        };
        let start = cursor + relative;
        let after = start + 7;
        if lower
            .as_bytes()
            .get(after)
            .is_some_and(|b| !b.is_ascii_whitespace() && *b != b'>')
        {
            cursor = after;
            continue;
        }
        let Some(end) = lower[after..].find('>') else {
            break;
        };
        let body_start = after + end + 1;
        let Some(close) = lower[body_start..].find("</script") else {
            break;
        };
        let body_end = body_start + close;
        let tag = &clean[start..body_start];
        let kind = attribute_from_tag(tag, "type")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if matches!(
            kind.as_str(),
            "" | "module"
                | "text/javascript"
                | "application/javascript"
                | "text/ecmascript"
                | "application/ecmascript"
        ) {
            let asset = attribute_from_tag(tag, "src");
            let calls = if asset.is_none() {
                crate::javascript::calls(&clean[body_start..body_end])
            } else {
                Vec::new()
            };
            output.push((asset, calls));
        }
        cursor = body_end + 8;
        if cursor >= lower.len() {
            break;
        }
    }
    output
}

#[derive(Debug)]
struct FormObservation {
    action: Url,
    method: String,
    parameters: Vec<String>,
    hidden_names: Vec<String>,
    protected_names: Vec<String>,
    default_values: BTreeMap<String, String>,
}

fn add_endpoint(
    endpoints: &mut Vec<EndpointObservation>,
    keys: &mut HashMap<String, usize>,
    mut endpoint: EndpointObservation,
) {
    normalize_endpoint_metadata(&mut endpoint);
    let key = format!(
        "{} {}",
        endpoint.method,
        normalized_url_string(&endpoint.url)
    );
    if let Some(index) = keys.get(&key).copied() {
        if let Some(existing) = endpoints.get_mut(index) {
            merge_endpoint(existing, endpoint);
        }
        return;
    }
    let index = endpoints.len();
    endpoints.push(endpoint);
    keys.insert(key, index);
}

fn normalize_endpoint_metadata(endpoint: &mut EndpointObservation) {
    endpoint.parameter_names.sort();
    endpoint.parameter_names.dedup();
    endpoint.response_header_names.sort();
    endpoint.response_header_names.dedup();
    endpoint.cookie_names.sort();
    endpoint.cookie_names.dedup();
    for locations in endpoint.parameter_locations.values_mut() {
        locations.sort();
        locations.dedup();
    }
}

fn merge_endpoint(existing: &mut EndpointObservation, mut incoming: EndpointObservation) {
    normalize_endpoint_metadata(&mut incoming);
    let incoming_priority = source_priority(&incoming.source);
    let existing_priority = source_priority(&existing.source);
    let incoming_preferred = incoming_priority > existing_priority
        || (incoming_priority == existing_priority && incoming.source < existing.source);

    existing.depth = existing.depth.min(incoming.depth);

    existing.parameter_names.extend(incoming.parameter_names);
    existing.parameter_names.sort();
    existing.parameter_names.dedup();
    for (name, locations) in incoming.parameter_locations {
        for location in locations {
            insert_parameter_location(&mut existing.parameter_locations, name.clone(), location);
        }
    }

    existing
        .response_header_names
        .extend(incoming.response_header_names);
    existing.response_header_names.sort();
    existing.response_header_names.dedup();
    existing.cookie_names.extend(incoming.cookie_names);
    existing.cookie_names.sort();
    existing.cookie_names.dedup();

    if existing.route_template.is_none()
        || (incoming.route_template.is_some() && incoming_preferred)
    {
        existing.route_template = incoming.route_template;
    }
    existing.content_type = merge_content_type(
        existing.content_type.take(),
        incoming.content_type,
        incoming_preferred,
    );
    if existing.status_code.is_none() {
        existing.status_code = incoming.status_code;
    }
    if existing.redirect_to.is_none() {
        existing.redirect_to = incoming.redirect_to;
    }
    if incoming_preferred {
        existing.source = incoming.source;
    }
}

fn merge_content_type(
    existing: Option<String>,
    incoming: Option<String>,
    incoming_preferred: bool,
) -> Option<String> {
    match (existing, incoming) {
        (None, value) | (value, None) => value,
        (Some(left), Some(right)) if left.eq_ignore_ascii_case(&right) => Some(left),
        (Some(_), Some(right)) if incoming_preferred => Some(right),
        (Some(left), Some(_)) => Some(left),
    }
}

fn source_priority(source: &str) -> u8 {
    if source.starts_with("source_route:") {
        5
    } else {
        match source {
            "openapi" => 4,
            "form" => 3,
            "html" | "javascript_reference" | "javascript_call" => 2,
            "redirect" => 1,
            _ => 0,
        }
    }
}

fn merge_source_seed(existing: &mut SourceEndpointSeed, incoming: &SourceEndpointSeed) {
    existing
        .parameter_names
        .extend(incoming.parameter_names.iter().cloned());
    existing.parameter_names.sort();
    existing.parameter_names.dedup();
    for (name, locations) in &incoming.parameter_locations {
        for location in locations {
            insert_parameter_location(
                &mut existing.parameter_locations,
                name.clone(),
                location.clone(),
            );
        }
    }

    existing.content_type = match (&existing.content_type, &incoming.content_type) {
        (None, value) => value.clone(),
        (Some(_), None) => existing.content_type.clone(),
        (Some(left), Some(right)) if left.eq_ignore_ascii_case(right) => {
            existing.content_type.clone()
        }
        (Some(_), Some(_)) => None,
    };

    let incoming_preferred = incoming.source_label < existing.source_label;
    if incoming_preferred {
        existing.source_label = incoming.source_label.clone();
        existing.url = incoming.url.clone();
        existing.discovery_url = incoming.discovery_url.clone();
    } else if existing.discovery_url.is_none() {
        existing.discovery_url = incoming.discovery_url.clone();
    }
}

fn normalized_key(url: &Url) -> String {
    let mut value = url.clone();
    value.set_fragment(None);
    value.to_string()
}

fn normalized_url_string(raw: &str) -> String {
    Url::parse(raw)
        .map(|value| normalized_key(&value))
        .unwrap_or_else(|_| raw.to_string())
}

fn resolve_url(base: &Url, value: &str) -> Result<Url, url::ParseError> {
    if value.starts_with("http://") || value.starts_with("https://") {
        Url::parse(value)
    } else {
        base.join(value)
    }
}

/// Read-only queue discovery deliberately excludes form actions: a POST
/// form target must never become a guessed GET navigation after restart.
pub fn extract_links_for_queue(base: &Url, html: &str) -> Vec<Url> {
    let mut output = Vec::new();
    for attribute in ["href", "src"] {
        for raw in attribute_values(html, attribute) {
            if raw.starts_with('#')
                || raw.starts_with("javascript:")
                || raw.starts_with("mailto:")
                || raw.starts_with("data:")
            {
                continue;
            }
            if let Ok(url) = resolve_url(base, &raw) {
                if matches!(url.scheme(), "http" | "https") {
                    output.push(url);
                }
            }
        }
    }
    output.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    output.dedup_by(|left, right| left.as_str() == right.as_str());
    output
}

fn extract_links(base: &Url, html: &str) -> Vec<Url> {
    let mut output = Vec::new();
    for attribute in ["href", "src", "action"] {
        for value in attribute_values(html, attribute) {
            if value.starts_with('#')
                || value.starts_with("javascript:")
                || value.starts_with("mailto:")
                || value.starts_with("data:")
            {
                continue;
            }
            if let Ok(url) = resolve_url(base, &value) {
                if matches!(url.scheme(), "http" | "https") {
                    output.push(url);
                }
            }
        }
    }
    output.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    output.dedup_by(|left, right| left.as_str() == right.as_str());
    output
}

fn extract_forms(base: &Url, html: &str) -> Vec<FormObservation> {
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    let mut forms = Vec::new();
    while let Some(relative) = lower[cursor..].find("<form") {
        let start = cursor + relative;
        let after_name = start + "<form".len();
        if lower
            .as_bytes()
            .get(after_name)
            .is_some_and(|byte| !byte.is_ascii_whitespace() && !matches!(*byte, b'>' | b'/'))
        {
            cursor = after_name;
            continue;
        }
        let Some(tag_end_relative) = lower[start..].find('>') else {
            break;
        };
        let tag_end = start + tag_end_relative + 1;
        let Some(close_relative) = lower[tag_end..].find("</form>") else {
            break;
        };
        let close = tag_end + close_relative;
        let tag = &html[start..tag_end];
        let body = &html[tag_end..close];
        let action = attribute_from_tag(tag, "action").unwrap_or_else(|| base.path().to_string());
        let method = attribute_from_tag(tag, "method")
            .unwrap_or_else(|| "GET".to_string())
            .to_ascii_uppercase();

        if let Ok(action) = resolve_url(base, &action) {
            let mut parameters = Vec::new();
            let mut hidden_names = Vec::new();
            let mut protected_names = Vec::new();
            let mut default_values = BTreeMap::new();

            for input_tag in tags(body, "input") {
                if tag_has_attribute(input_tag, "disabled") {
                    continue;
                }
                let Some(name) = attribute_from_tag(input_tag, "name")
                    .filter(|name| !name.is_empty() && name.len() <= 256)
                else {
                    continue;
                };
                let input_type = attribute_from_tag(input_tag, "type")
                    .unwrap_or_else(|| "text".to_string())
                    .to_ascii_lowercase();
                if matches!(input_type.as_str(), "submit" | "reset" | "button" | "image") {
                    continue;
                }

                parameters.push(name.clone());
                match input_type.as_str() {
                    "hidden" => {
                        hidden_names.push(name.clone());
                        protected_names.push(name.clone());
                        if let Some(value) =
                            bounded_form_value(attribute_from_tag(input_tag, "value"))
                        {
                            default_values.insert(name, value);
                        }
                    }
                    "checkbox" | "radio" => {
                        protected_names.push(name.clone());
                        if tag_has_attribute(input_tag, "checked") {
                            let value = bounded_form_value(attribute_from_tag(input_tag, "value"))
                                .unwrap_or_else(|| "on".to_string());
                            default_values.insert(name, value);
                        }
                    }
                    "file" => {
                        protected_names.push(name);
                    }
                    _ => {
                        if let Some(value) =
                            bounded_form_value(attribute_from_tag(input_tag, "value"))
                        {
                            default_values.insert(name, value);
                        }
                    }
                }
            }

            for (select_tag, select_body) in element_bodies(body, "select") {
                if tag_has_attribute(select_tag, "disabled") {
                    continue;
                }
                let Some(name) = attribute_from_tag(select_tag, "name")
                    .filter(|name| !name.is_empty() && name.len() <= 256)
                else {
                    continue;
                };
                parameters.push(name.clone());
                if tag_has_attribute(select_tag, "multiple") {
                    protected_names.push(name);
                    continue;
                }
                if let Some(value) = select_default_value(select_body) {
                    default_values.insert(name, value);
                }
            }

            for (textarea_tag, textarea_body) in element_bodies(body, "textarea") {
                if tag_has_attribute(textarea_tag, "disabled") {
                    continue;
                }
                let Some(name) = attribute_from_tag(textarea_tag, "name")
                    .filter(|name| !name.is_empty() && name.len() <= 256)
                else {
                    continue;
                };
                parameters.push(name.clone());
                if let Some(value) = simple_control_text(textarea_body, 2_048) {
                    default_values.insert(name, value);
                }
            }

            parameters.sort();
            parameters.dedup();
            hidden_names.sort();
            hidden_names.dedup();
            protected_names.sort();
            protected_names.dedup();
            forms.push(FormObservation {
                action,
                method,
                parameters,
                hidden_names,
                protected_names,
                default_values,
            });
        }
        cursor = close + "</form>".len();
    }
    forms
}

fn bounded_form_value(value: Option<String>) -> Option<String> {
    value.filter(|value| value.len() <= 2_048)
}

fn element_bodies<'a>(html: &'a str, name: &str) -> Vec<(&'a str, &'a str)> {
    let lower = html.to_ascii_lowercase();
    let needle = format!("<{name}");
    let close_needle = format!("</{name}>");
    let mut cursor = 0usize;
    let mut output = Vec::new();

    while let Some(relative) = lower[cursor..].find(&needle) {
        let start = cursor + relative;
        let after_name = start + needle.len();
        if lower
            .as_bytes()
            .get(after_name)
            .is_some_and(|byte| !byte.is_ascii_whitespace() && !matches!(*byte, b'>' | b'/'))
        {
            cursor = after_name;
            continue;
        }
        let Some(open_end_relative) = lower[start..].find('>') else {
            break;
        };
        let open_end = start + open_end_relative + 1;
        let Some(close_relative) = lower[open_end..].find(&close_needle) else {
            break;
        };
        let close = open_end + close_relative;
        output.push((&html[start..open_end], &html[open_end..close]));
        cursor = close + close_needle.len();
    }
    output
}

fn tag_has_attribute(tag: &str, name: &str) -> bool {
    let bytes = tag.as_bytes();
    let target = name.as_bytes();
    let mut index = 0usize;

    while index < bytes.len() {
        while index < bytes.len()
            && (bytes[index].is_ascii_whitespace() || matches!(bytes[index], b'<' | b'/' | b'>'))
        {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }

        let name_start = index;
        while index < bytes.len()
            && !bytes[index].is_ascii_whitespace()
            && !matches!(bytes[index], b'=' | b'>' | b'/')
        {
            index += 1;
        }
        let attribute_name = &bytes[name_start..index];
        if attribute_name.eq_ignore_ascii_case(target) {
            return true;
        }

        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index < bytes.len() && bytes[index] == b'=' {
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            if index < bytes.len() && matches!(bytes[index], b'"' | b'\'') {
                let quote = bytes[index];
                index += 1;
                while index < bytes.len() && bytes[index] != quote {
                    index += 1;
                }
                if index < bytes.len() {
                    index += 1;
                }
            } else {
                while index < bytes.len()
                    && !bytes[index].is_ascii_whitespace()
                    && bytes[index] != b'>'
                {
                    index += 1;
                }
            }
        }
    }
    false
}

fn select_default_value(body: &str) -> Option<String> {
    let options = element_bodies(body, "option");
    let mut first = None;
    for (option_tag, option_body) in options {
        if tag_has_attribute(option_tag, "disabled") {
            continue;
        }
        let value = bounded_form_value(attribute_from_tag(option_tag, "value"))
            .or_else(|| simple_control_text(option_body, 256));
        let Some(value) = value else {
            continue;
        };
        if first.is_none() {
            first = Some(value.clone());
        }
        if tag_has_attribute(option_tag, "selected") {
            return Some(value);
        }
    }
    first
}

fn simple_control_text(value: &str, max: usize) -> Option<String> {
    let value = value.trim();
    if value.len() > max || value.contains('<') || value.contains('&') {
        return None;
    }
    Some(value.to_string())
}

fn tags<'a>(html: &'a str, name: &str) -> Vec<&'a str> {
    let lower = html.to_ascii_lowercase();
    let needle = format!("<{name}");
    let mut cursor = 0usize;
    let mut output = Vec::new();
    while let Some(relative) = lower[cursor..].find(&needle) {
        let start = cursor + relative;
        let after_name = start + needle.len();
        if lower
            .as_bytes()
            .get(after_name)
            .is_some_and(|byte| !byte.is_ascii_whitespace() && !matches!(*byte, b'>' | b'/'))
        {
            cursor = after_name;
            continue;
        }
        let Some(end_relative) = lower[start..].find('>') else {
            break;
        };
        let end = start + end_relative + 1;
        output.push(&html[start..end]);
        cursor = end;
    }
    output
}

fn attribute_values(html: &str, attribute: &str) -> Vec<String> {
    let mut values = Vec::new();
    for tag_name in ["a", "link", "script", "img", "form"] {
        for tag in tags(html, tag_name) {
            if let Some(value) = attribute_from_tag(tag, attribute) {
                values.push(value);
            }
        }
    }
    values
}

pub(crate) fn attribute_from_tag(tag: &str, name: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let target = name.as_bytes();
    let mut index = 0usize;

    while index < bytes.len() {
        while index < bytes.len()
            && (bytes[index].is_ascii_whitespace() || matches!(bytes[index], b'<' | b'/' | b'>'))
        {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }

        let name_start = index;
        while index < bytes.len()
            && !bytes[index].is_ascii_whitespace()
            && !matches!(bytes[index], b'=' | b'>' | b'/')
        {
            index += 1;
        }
        let attribute_name = &bytes[name_start..index];
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'=' {
            // Valueless attribute (or the tag name itself): `index` already points
            // at the next token, so resume scanning there instead of skipping it.
            continue;
        }
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }

        let value_start;
        let value_end;
        if index < bytes.len() && matches!(bytes[index], b'"' | b'\'') {
            let quote = bytes[index];
            index += 1;
            value_start = index;
            while index < bytes.len() && bytes[index] != quote {
                index += 1;
            }
            value_end = index;
            if index < bytes.len() {
                index += 1;
            }
        } else {
            value_start = index;
            while index < bytes.len() && !bytes[index].is_ascii_whitespace() && bytes[index] != b'>'
            {
                index += 1;
            }
            value_end = index;
        }

        if attribute_name.eq_ignore_ascii_case(target) {
            return Some(
                String::from_utf8_lossy(&bytes[value_start..value_end])
                    .trim()
                    .to_string(),
            );
        }
    }
    None
}

const MAX_OPENAPI_REF_DEPTH: usize = 8;
const MAX_OPENAPI_SCHEMA_FIELDS: usize = 256;

fn discover_openapi(
    policy: &ScopePolicy,
    base: &Url,
    body: &[u8],
    depth: usize,
    endpoints: &mut Vec<EndpointObservation>,
    keys: &mut HashMap<String, usize>,
    request_seeds: &mut HashMap<String, RequestSeedContext>,
) -> usize {
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(body) else {
        return 0;
    };
    if document.get("openapi").is_none() && document.get("swagger").is_none() {
        return 0;
    }
    let Some(paths) = document.get("paths").and_then(|value| value.as_object()) else {
        return 0;
    };
    let omitted = paths.len().saturating_sub(500);

    for (path, raw_path_item) in paths.iter().take(500) {
        let Some(path_item) = resolve_local_openapi_ref(&document, raw_path_item, 0) else {
            continue;
        };
        let Some(methods) = path_item.as_object() else {
            continue;
        };

        for (method, raw_operation) in methods {
            let method_upper = method.to_ascii_uppercase();
            if !matches!(
                method_upper.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD"
            ) {
                continue;
            }
            let Some(operation) = resolve_local_openapi_ref(&document, raw_operation, 0) else {
                continue;
            };
            let server_base = openapi_operation_base(policy, base, &document, path_item, operation);
            let Some(url) = server_base
                .as_ref()
                .and_then(|server| join_openapi_path(server, path))
                .and_then(|url| policy.normalize_and_assert(url.as_str()).ok())
            else {
                continue;
            };

            let mut parameter_locations = ParameterLocations::new();
            let mut seed_context = RequestSeedContext::default();
            collect_parameter_array(
                &document,
                path_item.get("parameters"),
                &mut parameter_locations,
                &mut seed_context,
            );
            collect_parameter_array(
                &document,
                operation.get("parameters"),
                &mut parameter_locations,
                &mut seed_context,
            );
            let request_content_type = collect_request_body_parameters(
                &document,
                operation,
                &mut parameter_locations,
                &mut seed_context,
            );

            let mut parameter_names: Vec<String> = parameter_locations.keys().cloned().collect();
            parameter_names.sort();
            let endpoint = EndpointObservation {
                url: url.to_string(),
                route_template: path.contains('{').then(|| url.to_string()),
                method: method_upper,
                depth: depth + 1,
                source: "openapi".to_string(),
                parameter_names,
                parameter_locations,
                response_header_names: Vec::new(),
                cookie_names: Vec::new(),
                content_type: request_content_type,
                status_code: None,
                redirect_to: None,
            };
            if !seed_context.values.is_empty() {
                request_seeds.insert(
                    endpoint_request_key(&endpoint.method, &endpoint.url),
                    seed_context,
                );
            }
            add_endpoint(endpoints, keys, endpoint);
        }
    }
    omitted
}

fn resolve_local_openapi_ref<'a>(
    document: &'a serde_json::Value,
    value: &'a serde_json::Value,
    depth: usize,
) -> Option<&'a serde_json::Value> {
    if depth > MAX_OPENAPI_REF_DEPTH {
        return None;
    }
    let Some(reference) = value.get("$ref").and_then(|value| value.as_str()) else {
        return Some(value);
    };
    if reference.len() > 512 || !reference.starts_with("#/") {
        return None;
    }
    let pointer = reference.strip_prefix('#')?;
    let target = document.pointer(pointer)?;
    resolve_local_openapi_ref(document, target, depth + 1)
}

fn openapi_operation_base(
    policy: &ScopePolicy,
    document_url: &Url,
    document: &serde_json::Value,
    path_item: &serde_json::Value,
    operation: &serde_json::Value,
) -> Option<Url> {
    for servers in [
        operation.get("servers"),
        path_item.get("servers"),
        document.get("servers"),
    ] {
        let Some(servers) = servers.and_then(|value| value.as_array()) else {
            continue;
        };
        for server in servers.iter().take(16) {
            let Some(raw) = expand_openapi_server_url(server) else {
                continue;
            };
            let Ok(candidate) = resolve_url(document_url, &raw) else {
                continue;
            };
            if let Ok(authorized) = policy.normalize_and_assert(candidate.as_str()) {
                return Some(authorized);
            }
        }
    }

    let mut fallback = document_url.clone();
    fallback.set_path("/");
    fallback.set_query(None);
    fallback.set_fragment(None);
    policy.normalize_and_assert(fallback.as_str()).ok()
}

fn expand_openapi_server_url(server: &serde_json::Value) -> Option<String> {
    let raw = server.get("url")?.as_str()?.trim();
    if raw.is_empty() || raw.len() > 2_048 {
        return None;
    }
    let mut expanded = raw.to_string();
    if let Some(variables) = server.get("variables").and_then(|value| value.as_object()) {
        for (name, definition) in variables.iter().take(64) {
            let placeholder = format!("{{{name}}}");
            if !expanded.contains(&placeholder) {
                continue;
            }
            let default = definition
                .get("default")
                .and_then(bounded_scalar_value)
                .and_then(seed_to_form_value)?;
            if default.len() > 256 {
                return None;
            }
            expanded = expanded.replace(&placeholder, &default);
        }
    }
    if expanded.contains('{') || expanded.contains('}') {
        return None;
    }
    Some(expanded)
}

fn join_openapi_path(server: &Url, path: &str) -> Option<Url> {
    if path.len() > 2_048 {
        return None;
    }
    let mut url = server.clone();
    url.set_query(None);
    url.set_fragment(None);
    let prefix = url.path().trim_end_matches('/');
    let suffix = path.trim_start_matches('/');
    let joined = if prefix.is_empty() || prefix == "/" {
        format!("/{suffix}")
    } else if suffix.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}/{suffix}")
    };
    url.set_path(&joined);
    Some(url)
}

fn collect_parameter_array(
    document: &serde_json::Value,
    value: Option<&serde_json::Value>,
    output: &mut ParameterLocations,
    seeds: &mut RequestSeedContext,
) {
    let Some(values) = value.and_then(|value| value.as_array()) else {
        return;
    };
    for raw_parameter in values.iter().take(MAX_OPENAPI_SCHEMA_FIELDS) {
        let Some(parameter) = resolve_local_openapi_ref(document, raw_parameter, 0) else {
            continue;
        };
        let Some(name) = parameter.get("name").and_then(|value| value.as_str()) else {
            continue;
        };
        if name.is_empty() || name.len() > 256 {
            continue;
        }
        let Some(location) = parameter
            .get("in")
            .and_then(|value| value.as_str())
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };
        if matches!(location.as_str(), "query" | "path" | "header" | "cookie") {
            insert_parameter_location(output, name.to_string(), location.clone());
            if location == "path" {
                let seed = parameter
                    .get("example")
                    .and_then(bounded_scalar_value)
                    .or_else(|| {
                        parameter.get("schema").and_then(|schema| {
                            bounded_schema_seed_from_document(document, schema, 0)
                        })
                    });
                if let Some(seed) = seed {
                    seeds.values.entry(name.to_string()).or_insert(seed);
                }
            }
        }
    }
}

fn collect_request_body_parameters(
    document: &serde_json::Value,
    operation: &serde_json::Value,
    output: &mut ParameterLocations,
    seeds: &mut RequestSeedContext,
) -> Option<String> {
    let request_body = operation
        .get("requestBody")
        .and_then(|value| resolve_local_openapi_ref(document, value, 0))?;
    let content = request_body
        .get("content")
        .and_then(|value| value.as_object())?;

    for (content_type, location) in [
        ("application/json", "json"),
        ("application/x-www-form-urlencoded", "form"),
        ("multipart/form-data", "form"),
    ] {
        let Some(media) = content.get(content_type) else {
            continue;
        };
        let Some(schema) = media
            .get("schema")
            .and_then(|value| resolve_local_openapi_ref(document, value, 0))
        else {
            return Some(content_type.to_string());
        };
        let mut remaining = MAX_OPENAPI_SCHEMA_FIELDS;
        collect_openapi_schema_fields(document, schema, location, output, seeds, &mut remaining, 0);
        return Some(content_type.to_string());
    }
    None
}

fn collect_openapi_schema_fields(
    document: &serde_json::Value,
    raw_schema: &serde_json::Value,
    location: &str,
    output: &mut ParameterLocations,
    seeds: &mut RequestSeedContext,
    remaining: &mut usize,
    depth: usize,
) {
    if depth > MAX_OPENAPI_REF_DEPTH || *remaining == 0 {
        return;
    }
    let Some(schema) = resolve_local_openapi_ref(document, raw_schema, depth) else {
        return;
    };

    if let Some(properties) = schema.get("properties").and_then(|value| value.as_object()) {
        for (name, property_schema) in properties {
            if *remaining == 0 {
                break;
            }
            if name.is_empty() || name.len() > 256 {
                continue;
            }
            *remaining -= 1;
            insert_parameter_location(output, name.clone(), location);
            if let Some(seed) =
                bounded_schema_seed_from_document(document, property_schema, depth + 1)
            {
                if location == "json" {
                    seeds.values.entry(name.clone()).or_insert(seed);
                } else if let Some(seed) = seed_to_form_value(seed) {
                    seeds
                        .values
                        .entry(name.clone())
                        .or_insert(serde_json::Value::String(seed));
                }
            }
        }
    }

    if let Some(all_of) = schema.get("allOf").and_then(|value| value.as_array()) {
        for component in all_of.iter().take(16) {
            collect_openapi_schema_fields(
                document,
                component,
                location,
                output,
                seeds,
                remaining,
                depth + 1,
            );
            if *remaining == 0 {
                break;
            }
        }
    }
}

fn bounded_schema_seed_from_document(
    document: &serde_json::Value,
    raw_schema: &serde_json::Value,
    depth: usize,
) -> Option<serde_json::Value> {
    if depth > MAX_OPENAPI_REF_DEPTH {
        return None;
    }
    let schema = resolve_local_openapi_ref(document, raw_schema, depth)?;
    if let Some(seed) = bounded_schema_seed(schema) {
        return Some(seed);
    }
    schema
        .get("allOf")
        .and_then(|value| value.as_array())
        .and_then(|values| {
            values
                .iter()
                .take(16)
                .find_map(|value| bounded_schema_seed_from_document(document, value, depth + 1))
        })
}

fn bounded_schema_seed(schema: &serde_json::Value) -> Option<serde_json::Value> {
    for key in ["default", "example"] {
        if let Some(value) = schema.get(key).and_then(bounded_scalar_value) {
            return Some(value);
        }
    }
    if let Some(value) = schema
        .get("enum")
        .and_then(|value| value.as_array())
        .and_then(|values| values.first())
        .and_then(bounded_scalar_value)
    {
        return Some(value);
    }

    match schema.get("type").and_then(|value| value.as_str()) {
        Some("string") => {
            let value = match schema.get("format").and_then(|value| value.as_str()) {
                Some("email") => "codetwin@example.invalid",
                Some("uuid") => "00000000-0000-4000-8000-000000000001",
                Some("date") => "2000-01-01",
                Some("date-time") => "2000-01-01T00:00:00Z",
                _ => "codetwin-test",
            };
            Some(serde_json::Value::String(value.to_string()))
        }
        Some("integer") => Some(serde_json::Value::Number(serde_json::Number::from(1))),
        Some("number") => serde_json::Number::from_f64(1.0).map(serde_json::Value::Number),
        Some("boolean") => Some(serde_json::Value::Bool(true)),
        _ => None,
    }
}

fn bounded_scalar_value(value: &serde_json::Value) -> Option<serde_json::Value> {
    match value {
        serde_json::Value::String(text) if text.len() <= 256 => Some(value.clone()),
        serde_json::Value::Bool(_) | serde_json::Value::Number(_) | serde_json::Value::Null => {
            Some(value.clone())
        }
        _ => None,
    }
}

fn seed_to_form_value(value: serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(value) => Some(value),
        serde_json::Value::Bool(value) => Some(value.to_string()),
        serde_json::Value::Number(value) => Some(value.to_string()),
        serde_json::Value::Null => Some(String::new()),
        _ => None,
    }
}

fn response_inventory(response: &ObservedResponse) -> (Vec<String>, Vec<String>) {
    let mut header_names: Vec<String> = response
        .headers
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();
    header_names.sort();
    header_names.dedup();

    let mut cookie_names: Vec<String> = response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, value)| value.split('=').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect();
    cookie_names.sort();
    cookie_names.dedup();
    (header_names, cookie_names)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use url::Url;

    use super::{
        add_endpoint, attribute_from_tag, bounded_schema_seed, discover_openapi,
        expand_openapi_server_url, extract_forms, extract_links, merge_source_seed,
    };
    use crate::{
        EndpointObservation, ParameterLocations, ScopeConfig, ScopePolicy, SourceEndpointSeed,
    };

    #[test]
    fn openapi_parser_records_omitted_paths_instead_of_claiming_full_coverage() {
        let policy = ScopePolicy::new(ScopeConfig {
            target_url: "http://127.0.0.1:4321/openapi.json".into(),
            allowed_hostnames: vec!["127.0.0.1".into()],
            allowed_subdomains: vec![],
            allowed_paths: vec!["/".into()],
            excluded_paths: vec![],
            max_crawl_depth: 2,
            max_requests: 2_000,
            concurrency: 1,
            timeout_ms: 1_000,
            response_limit_bytes: 200_000,
            redirect_limit: 0,
            retry_limit: 0,
            active_testing: false,
            allow_non_idempotent_methods: false,
            allow_private_networks: true,
            enable_timing_probes: false,
            authorization_confirmed: true,
        })
        .expect("authorized loopback scope");
        let paths: serde_json::Map<String, serde_json::Value> = (0..501)
            .map(|index| {
                (
                    format!("/resource/{index}"),
                    serde_json::json!({ "get": {} }),
                )
            })
            .collect();
        let spec = serde_json::json!({"openapi": "3.0.0", "paths": paths});
        let mut endpoints = Vec::new();
        let mut keys = HashMap::new();
        let mut seeds = HashMap::new();
        let omitted = discover_openapi(
            &policy,
            &Url::parse("http://127.0.0.1:4321/openapi.json").unwrap(),
            &serde_json::to_vec(&spec).unwrap(),
            0,
            &mut endpoints,
            &mut keys,
            &mut seeds,
        );
        assert_eq!(omitted, 1);
        assert_eq!(endpoints.len(), 500);
    }

    #[test]
    fn resumable_get_queue_extracts_thousands_of_links_from_a_single_page() {
        let base = Url::parse("http://127.0.0.1:8057/").unwrap();
        let mut html = String::from("<html><body>");
        for n in 0..4096 {
            html.push_str(&format!(r#"<a href="/catalog/{n}">Item</a>"#));
        }
        html.push_str("<form method='POST' action='/checkout'></form></body></html>");
        let links = super::extract_links_for_queue(&base, &html);
        assert_eq!(links.len(), 4096);
        assert!(links.iter().any(|url| url.path() == "/catalog/4095"));
        assert!(!links.iter().any(|url| url.path() == "/checkout"));
    }

    #[test]
    fn resumable_get_queue_never_treats_post_form_action_as_navigation() {
        let base = Url::parse("http://127.0.0.1:8057/").unwrap();
        let html = r#"<a href="/help">Help</a><form method="post" action="/charge">
          <button>Pay</button></form><script src="/app.js"></script>"#;
        let urls = super::extract_links_for_queue(&base, html);
        assert!(urls.iter().any(|u| u.path() == "/help"));
        assert!(urls.iter().any(|u| u.path() == "/app.js"));
        assert!(!urls.iter().any(|u| u.path() == "/charge"));
    }

    #[test]
    fn duplicate_endpoints_merge_richer_metadata_without_overwrite() {
        let mut endpoints = Vec::new();
        let mut keys = HashMap::new();

        add_endpoint(
            &mut endpoints,
            &mut keys,
            EndpointObservation {
                url: "https://example.test/api/items/1?id=1".into(),
                route_template: Some("https://example.test/api/items/{id}?id=1".into()),
                method: "GET".into(),
                depth: 0,
                source: "source_route:express:src/routes.ts:10".into(),
                parameter_names: vec!["id".into()],
                parameter_locations: ParameterLocations::from([("id".into(), vec!["path".into()])]),
                response_header_names: Vec::new(),
                cookie_names: Vec::new(),
                content_type: Some("application/json".into()),
                status_code: None,
                redirect_to: None,
            },
        );
        add_endpoint(
            &mut endpoints,
            &mut keys,
            EndpointObservation {
                url: "https://example.test/api/items/1?id=1#fragment".into(),
                route_template: None,
                method: "GET".into(),
                depth: 2,
                source: "openapi".into(),
                parameter_names: vec!["id".into(), "q".into()],
                parameter_locations: ParameterLocations::from([
                    ("id".into(), vec!["query".into()]),
                    ("q".into(), vec!["query".into()]),
                ]),
                response_header_names: vec!["content-type".into()],
                cookie_names: vec!["session".into()],
                content_type: None,
                status_code: Some(200),
                redirect_to: None,
            },
        );

        assert_eq!(endpoints.len(), 1);
        let endpoint = &endpoints[0];
        assert_eq!(endpoint.depth, 0);
        assert_eq!(
            endpoint.parameter_names,
            vec!["id".to_string(), "q".to_string()]
        );
        assert_eq!(
            endpoint.parameter_locations.get("id"),
            Some(&vec!["path".to_string(), "query".to_string()])
        );
        assert_eq!(
            endpoint.parameter_locations.get("q"),
            Some(&vec!["query".to_string()])
        );
        assert_eq!(
            endpoint.response_header_names,
            vec!["content-type".to_string()]
        );
        assert_eq!(endpoint.cookie_names, vec!["session".to_string()]);
        assert_eq!(endpoint.content_type.as_deref(), Some("application/json"));
        assert_eq!(endpoint.status_code, Some(200));
        assert!(endpoint.source.starts_with("source_route:"));
        assert!(endpoint.route_template.is_some());
    }

    #[test]
    fn duplicate_get_source_seeds_union_parameters_and_fail_closed_on_content_type_conflict() {
        let mut existing = SourceEndpointSeed {
            url: "https://example.test/api/items/{id}".into(),
            discovery_url: Some("https://example.test/api/items/1".into()),
            method: "GET".into(),
            parameter_names: vec!["id".into()],
            parameter_locations: ParameterLocations::from([("id".into(), vec!["path".into()])]),
            content_type: Some("application/json".into()),
            source_label: "source_route:express:a.ts:1".into(),
        };
        let incoming = SourceEndpointSeed {
            url: "https://example.test/api/items/{id}".into(),
            discovery_url: Some("https://example.test/api/items/1".into()),
            method: "GET".into(),
            parameter_names: vec!["id".into(), "filter".into()],
            parameter_locations: ParameterLocations::from([
                ("id".into(), vec!["query".into()]),
                ("filter".into(), vec!["query".into()]),
            ]),
            content_type: Some("application/x-www-form-urlencoded".into()),
            source_label: "source_route:express:b.ts:2".into(),
        };

        merge_source_seed(&mut existing, &incoming);

        assert_eq!(
            existing.parameter_names,
            vec!["filter".to_string(), "id".to_string()]
        );
        assert_eq!(
            existing.parameter_locations.get("id"),
            Some(&vec!["path".to_string(), "query".to_string()])
        );
        assert_eq!(
            existing.parameter_locations.get("filter"),
            Some(&vec!["query".to_string()])
        );
        assert!(
            existing.content_type.is_none(),
            "conflicting request content types must not be guessed"
        );
    }

    #[test]
    fn extracts_links_and_forms_without_executing_html() {
        let base = Url::parse("http://localhost:8080/app/").expect("base");
        let html = r#"<a href="/app/users?id=1">Users</a>
            <form data-action="/wrong" action="/app/search" method="post">
              <input type="hidden" data-name="wrong" name="csrf_token" value="csrf-secret-123">
              <input name="q">
            </form>"#;
        let links = extract_links(&base, html);
        assert!(links
            .iter()
            .any(|url| url.as_str().contains("/app/users?id=1")));
        let forms = extract_forms(&base, html);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].method, "POST");
        assert_eq!(forms[0].action.path(), "/app/search");
        assert_eq!(forms[0].parameters, vec!["csrf_token", "q"]);
        assert_eq!(forms[0].hidden_names, vec!["csrf_token"]);
        assert_eq!(
            forms[0]
                .default_values
                .get("csrf_token")
                .map(String::as_str),
            Some("csrf-secret-123")
        );
        assert_eq!(forms[0].protected_names, vec!["csrf_token"]);
        assert_eq!(
            attribute_from_tag(r#"<a href="/x">"#, "href").as_deref(),
            Some("/x")
        );
        assert_eq!(
            attribute_from_tag(r#"<form data-action="/wrong" action="/right">"#, "action")
                .as_deref(),
            Some("/right")
        );
        assert!(
            attribute_from_tag(r#"<input data-name="wrong" value="x">"#, "name").is_none(),
            "data-name must not be mistaken for name"
        );
        assert!(
            extract_forms(&base, r#"<formality action="/wrong"></formality>"#).is_empty(),
            "tag-name prefixes must not be treated as form elements"
        );
    }

    #[test]
    fn form_controls_preserve_browser_defaults_without_mutating_choice_controls() {
        let base = Url::parse("http://localhost:8080/").expect("base");
        let html = r#"
            <form action="/profile" method="post">
              <input type="text" name="display_name" value="Alice">
              <input type="checkbox" name="remember" value="yes" checked>
              <input type="radio" name="tier" value="free">
              <input type="radio" name="tier" value="pro" checked>
              <input type="file" name="avatar">
              <input type="submit" name="submit_action" value="save">
              <input name="ignored" value="x" disabled>
              <select name="region">
                <option value="eu">Europe</option>
                <option value="us" selected>United States</option>
              </select>
              <select name="roles" multiple>
                <option value="reader" selected>Reader</option>
              </select>
              <textarea name="bio">hello world</textarea>
            </form>
        "#;
        let forms = extract_forms(&base, html);
        assert_eq!(forms.len(), 1);
        let form = &forms[0];
        assert_eq!(
            form.parameters,
            vec![
                "avatar".to_string(),
                "bio".to_string(),
                "display_name".to_string(),
                "region".to_string(),
                "remember".to_string(),
                "roles".to_string(),
                "tier".to_string(),
            ]
        );
        assert_eq!(
            form.default_values.get("display_name").map(String::as_str),
            Some("Alice")
        );
        assert_eq!(
            form.default_values.get("remember").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            form.default_values.get("tier").map(String::as_str),
            Some("pro")
        );
        assert_eq!(
            form.default_values.get("region").map(String::as_str),
            Some("us")
        );
        assert!(
            !form.default_values.contains_key("roles"),
            "multi-select values are repeated-key semantics and must not be collapsed into one seed"
        );
        assert_eq!(
            form.default_values.get("bio").map(String::as_str),
            Some("hello world")
        );
        assert_eq!(
            form.protected_names,
            vec![
                "avatar".to_string(),
                "remember".to_string(),
                "roles".to_string(),
                "tier".to_string(),
            ]
        );
        assert!(!form.parameters.iter().any(|name| name == "submit_action"));
        assert!(!form.parameters.iter().any(|name| name == "ignored"));
    }

    #[test]
    fn openapi_local_refs_all_of_and_server_defaults_are_resolved_boundedly() {
        use std::collections::HashMap;
        let config = crate::ScopeConfig {
            target_url: "http://127.0.0.1:8080/openapi.json".into(),
            allowed_hostnames: vec!["127.0.0.1".into()],
            allowed_subdomains: Vec::new(),
            allowed_paths: vec!["/".into()],
            excluded_paths: Vec::new(),
            max_crawl_depth: 1,
            max_requests: 8,
            concurrency: 1,
            timeout_ms: 500,
            response_limit_bytes: 16_384,
            redirect_limit: 0,
            retry_limit: 0,
            active_testing: false,
            allow_non_idempotent_methods: false,
            allow_private_networks: true,
            enable_timing_probes: false,
            authorization_confirmed: true,
        };
        let policy = crate::ScopePolicy::new(config).expect("scope");
        let base = Url::parse("http://127.0.0.1:8080/openapi.json").expect("base");
        let document = serde_json::json!({
            "openapi": "3.0.3",
            "servers": [{
                "url": "/api/{version}",
                "variables": { "version": { "default": "v1" } }
            }],
            "components": {
                "parameters": {
                    "Trace": { "name": "trace", "in": "query", "schema": { "type": "string" } }
                },
                "requestBodies": {
                    "CreateUser": {
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/CreateUser" }
                            }
                        }
                    }
                },
                "schemas": {
                    "BaseUser": {
                        "type": "object",
                        "properties": {
                            "email": { "type": "string", "format": "email" }
                        }
                    },
                    "CreateUser": {
                        "allOf": [
                            { "$ref": "#/components/schemas/BaseUser" },
                            {
                                "type": "object",
                                "properties": {
                                    "enabled": { "type": "boolean" },
                                    "count": { "type": "integer", "default": 2 }
                                }
                            }
                        ]
                    }
                }
            },
            "paths": {
                "/users/{id}": {
                    "parameters": [
                        { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
                    ],
                    "post": {
                        "parameters": [
                            { "$ref": "#/components/parameters/Trace" }
                        ],
                        "requestBody": { "$ref": "#/components/requestBodies/CreateUser" }
                    }
                }
            }
        });
        let mut endpoints = Vec::new();
        let mut keys = HashMap::new();
        let mut request_seeds = HashMap::new();

        discover_openapi(
            &policy,
            &base,
            document.to_string().as_bytes(),
            0,
            &mut endpoints,
            &mut keys,
            &mut request_seeds,
        );

        assert_eq!(endpoints.len(), 1);
        let endpoint = &endpoints[0];
        assert!(endpoint.url.contains("/api/v1/users/"));
        assert_eq!(
            endpoint.parameter_locations.get("id"),
            Some(&vec!["path".to_string()])
        );
        assert_eq!(
            endpoint.parameter_locations.get("trace"),
            Some(&vec!["query".to_string()])
        );
        for field in ["email", "enabled", "count"] {
            assert_eq!(
                endpoint.parameter_locations.get(field),
                Some(&vec!["json".to_string()])
            );
        }
        let seeds = request_seeds
            .get(&crate::endpoint_request_key(
                &endpoint.method,
                &endpoint.url,
            ))
            .expect("request seeds");
        assert_eq!(
            seeds.values.get("id"),
            Some(&serde_json::json!("codetwin-test"))
        );
        assert_eq!(
            seeds.values.get("email"),
            Some(&serde_json::json!("codetwin@example.invalid"))
        );
        assert_eq!(seeds.values.get("enabled"), Some(&serde_json::json!(true)));
        assert_eq!(seeds.values.get("count"), Some(&serde_json::json!(2)));
    }

    #[test]
    fn openapi_external_refs_and_unresolved_server_variables_fail_closed() {
        let external = serde_json::json!({ "$ref": "https://example.invalid/schema.json" });
        assert!(
            super::resolve_local_openapi_ref(&external, &external, 0).is_none(),
            "remote references must never be fetched or trusted"
        );
        assert!(
            expand_openapi_server_url(&serde_json::json!({
                "url": "/api/{tenant}",
                "variables": { "tenant": {} }
            }))
            .is_none(),
            "server variables without bounded defaults must be ignored"
        );
    }

    #[test]
    fn openapi_scalar_seed_values_preserve_simple_json_types() {
        assert_eq!(
            bounded_schema_seed(&serde_json::json!({"type":"integer"})),
            Some(serde_json::json!(1))
        );
        assert_eq!(
            bounded_schema_seed(&serde_json::json!({"type":"boolean"})),
            Some(serde_json::json!(true))
        );
        assert_eq!(
            bounded_schema_seed(&serde_json::json!({"type":"string","format":"email"})),
            Some(serde_json::json!("codetwin@example.invalid"))
        );
        assert_eq!(
            bounded_schema_seed(&serde_json::json!({"type":"object"})),
            None,
            "complex request shapes must remain fail-closed instead of being guessed"
        );
    }
}
