use super::*;

pub fn prepare(a: &Assessment, cancelled: Arc<AtomicBool>) -> Result<Plan, String> {
    let policy = validate(a)?;
    let tests = build_tests(a)?;
    let budget = RequestBudget::new(policy.config().max_requests.min(300));
    let requester = ScopedRequester::new(
        policy.clone(),
        AuthContext::default(),
        budget,
        cancelled.clone(),
    );
    let mut seeds = a.source_seeds.clone();
    seeds.extend(a.browser_seeds.clone());
    let crawl = crate::discover::crawl_with_seeds(
        &policy,
        &requester,
        &ScanConfig {
            scope: policy.config().clone(),
            checks: CheckConfig::default(),
        },
        &seeds,
        cancelled,
        &mut |_, _| {},
    )
    .map_err(|e| e.to_string())?;
    let mut inventory: BTreeMap<(String, String), InventoryRoute> = BTreeMap::new();
    for e in crawl.endpoints {
        let key = (e.method.clone(), e.url.clone());
        let r = inventory.entry(key).or_insert(InventoryRoute {
            method: e.method,
            url: e.url,
            sources: Vec::new(),
            classifications: Vec::new(),
            observed_status: e.status_code,
        });
        if !r.sources.contains(&e.source) {
            r.sources.push(e.source);
        }
    }
    for s in &seeds {
        if let Ok(u) = policy.normalize_and_assert(&s.url) {
            let key = (s.method.clone(), u.to_string());
            let r = inventory.entry(key).or_insert(InventoryRoute {
                method: s.method.clone(),
                url: u.to_string(),
                sources: Vec::new(),
                classifications: Vec::new(),
                observed_status: None,
            });
            if !r.sources.contains(&s.source_label) {
                r.sources.push(s.source_label.clone());
            }
        }
    }
    for p in &a.authorization {
        let u = assert_path(&policy, &p.path)?;
        inventory
            .entry((p.method.clone(), u.to_string()))
            .or_insert(InventoryRoute {
                method: p.method.clone(),
                url: u.to_string(),
                sources: vec!["owner_contract".into()],
                classifications: Vec::new(),
                observed_status: None,
            });
    }
    let mut coverage = BTreeMap::new();
    for r in inventory.values_mut() {
        for s in &r.sources {
            *coverage.entry(s.clone()).or_insert(0) += 1;
        }
        if !r
            .sources
            .iter()
            .any(|s| s.to_ascii_lowercase().contains("openapi"))
        {
            r.classifications.push("possibly_undocumented".into());
        }
        if !r
            .sources
            .iter()
            .any(|s| s.contains("link") || s.contains("navigation"))
        {
            r.classifications.push("unlinked_candidate".into());
        }
        if r.url.contains("/admin") {
            r.classifications.push("privileged_candidate".into());
        }
        if r.url.contains("legacy") || r.url.contains("/v1/") {
            r.classifications.push("legacy_candidate".into());
        }
    }
    coverage.insert("input/source_route_seeds".into(), a.source_seeds.len());
    coverage.insert("input/browser_observations".into(), a.browser_seeds.len());
    coverage.insert("discovery/http_requests".into(), requester.budget().used());
    coverage.insert("inventory/routes".into(), inventory.len());
    coverage.insert(
        "inventory/observed_responses".into(),
        inventory
            .values()
            .filter(|r| r.observed_status.is_some())
            .count(),
    );
    let secrets: Vec<String> = a
        .identities
        .iter()
        .flat_map(|i| i.auth.redaction_values())
        .collect();
    for r in inventory.values_mut() {
        if let Ok(u) = url::Url::parse(&r.url) {
            r.url = crate::evidence::redact_url_with_secrets(&u, &secrets);
        }
    }
    let digest = hash(&serde_json::to_string(a).map_err(|e| e.to_string())?);
    let mut uncertainty: Vec<String> = vec!["Coverage is bounded, not proof that every hidden API was discovered.".into(),"Route names are hints; privilege and business-rule findings require observed enforcement evidence.".into(),"Browser seeds are owner-captured navigation/network observations, not a built-in browser recorder.".into()];
    for w in a.workflows.iter().filter(|w| w.object.is_none()) {
        uncertainty.push(format!("Workflow '{}' declares no object model: its cross-identity cases judge roles and tenants, not resource ownership.", w.id));
    }
    Ok(Plan {
        digest,
        created_ms: now_ms(),
        routes: inventory.into_values().collect(),
        workflows: a.workflows.clone(),
        tests,
        coverage,
        uncertainty,
    })
}
