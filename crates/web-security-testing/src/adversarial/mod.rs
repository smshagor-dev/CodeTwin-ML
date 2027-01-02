//! Owner-approved, synthetic business-logic tests. Transport, DNS pinning,
//! redirection, credential isolation and budgets reuse the existing scanner.
use crate::{
    AuthContext, CheckConfig, RequestBudget, ScanConfig, ScopeConfig, ScopePolicy, ScopedRequester,
    SourceEndpointSeed,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}
fn hash(s: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(s.as_ref()))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Identity {
    pub id: String,
    pub role: String,
    pub tenant: String,
    pub synthetic: bool,
    pub auth: AuthContext,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoutePolicy {
    pub method: String,
    pub path: String,
    pub allowed_roles: Vec<String>,
    pub tenant_isolated: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub owner_tenant: Option<String>,
    /// Object-level owner: other non-admin identities must be denied even within the tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_identity: Option<String>,
    /// Synthetic object the route acts on, created by the workflow's owning actor before
    /// each identity's request, so authorization is judged on a real object (not a 404)
    /// and forbidden requests are checked against the state oracle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<PolicySetup>,
    /// Identities granted this route on the owner's object by delegation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegates: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicySetup {
    pub workflow: String,
    pub steps: Vec<String>,
}
pub const SUPPORTED_ROLES: [&str; 8] = [
    "anonymous",
    "user",
    "privileged",
    "admin",
    "tenant_admin",
    "global_admin",
    "cross_tenant",
    "expired_session",
];

/// Object-level access model of a workflow's synthetic object: the workflow actor owns
/// (and creates) it. Without this model, workflow cases judge tenants only and say so.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObjectModel {
    /// Resource kind, e.g. "order".
    pub resource: String,
    /// Identities granted access to the owner's objects by delegation.
    #[serde(default)]
    pub delegates: Vec<String>,
    /// Transitions a delegate may perform; all others stay owner-only.
    #[serde(default)]
    pub delegate_transitions: Vec<String>,
    /// Administrators of the owning tenant may operate on the object (role rules still apply).
    #[serde(default)]
    pub tenant_admin_access: bool,
    /// `global_admin` identities may operate on objects of any tenant.
    #[serde(default)]
    pub global_admin_access: bool,
    /// State pointer attesting that the object exists, so a 404 on a prepared object
    /// counts as a denial rather than a missing fixture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exists_pointer: Option<String>,
}

/// How an identity relates to a synthetic object, independent of its role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    Owner,
    Delegate,
    SameTenantNonOwner,
    OtherTenant,
    TenantAdmin,
    GlobalAdmin,
    Anonymous,
    ExpiredSession,
}
impl Relation {
    pub fn of(i: &Identity, owner: &Identity, delegates: &[String]) -> Self {
        match i.role.as_str() {
            "anonymous" => Self::Anonymous,
            "expired_session" => Self::ExpiredSession,
            _ if i.id == owner.id => Self::Owner,
            "global_admin" => Self::GlobalAdmin,
            _ if i.tenant != owner.tenant => Self::OtherTenant,
            "admin" | "tenant_admin" => Self::TenantAdmin,
            _ if delegates.contains(&i.id) => Self::Delegate,
            _ => Self::SameTenantNonOwner,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Delegate => "delegate",
            Self::SameTenantNonOwner => "same_tenant_non_owner",
            Self::OtherTenant => "other_tenant",
            Self::TenantAdmin => "tenant_admin",
            Self::GlobalAdmin => "global_admin",
            Self::Anonymous => "anonymous",
            Self::ExpiredSession => "expired_session",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transition {
    pub id: String,
    pub from: String,
    pub to: String,
    pub method: String,
    pub path: String,
    pub body: Value,
    pub prerequisites: Vec<String>,
    pub allowed_roles: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Predicate {
    pub pointer: String,
    pub operator: String,
    pub value: Value,
}
impl Predicate {
    fn evaluate(&self, state: &Value) -> Option<bool> {
        let v = state.pointer(&self.pointer)?;
        // *_field operators compare against another state field (e.g. usage vs quota).
        let other = match self.operator.as_str() {
            "eq_field" | "lte_field" => state.pointer(self.value.as_str()?)?,
            _ => &self.value,
        };
        match self.operator.as_str() {
            "eq" | "eq_field" => Some(v == other),
            "gt" | "lte" | "lte_field" => {
                let order = if let (Some(a), Some(b)) = (v.as_i64(), other.as_i64()) {
                    Some(a.cmp(&b))
                } else if let (Some(a), Some(b)) = (v.as_u64(), other.as_u64()) {
                    Some(a.cmp(&b))
                } else {
                    v.as_f64()?.partial_cmp(&other.as_f64()?)
                }?;
                Some(if self.operator == "gt" {
                    order.is_gt()
                } else {
                    !order.is_gt()
                })
            }
            _ => None,
        }
    }
}
pub const PREDICATE_OPERATORS: [&str; 5] = ["eq", "gt", "lte", "eq_field", "lte_field"];
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invariant {
    pub id: String,
    pub description: String,
    pub when: Predicate,
    pub must: Predicate,
    pub impact: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Workflow {
    pub id: String,
    pub owner_tenant: String,
    pub actor_id: String,
    pub state_path: String,
    #[serde(default)]
    pub state_pointer: Option<String>,
    pub transitions: Vec<Transition>,
    pub invariants: Vec<Invariant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<ObjectModel>,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEnvironment {
    Local,
    Staging,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Assessment {
    pub environment: SandboxEnvironment,
    pub scope: ScopeConfig,
    pub project_id: Option<String>,
    pub source_seeds: Vec<SourceEndpointSeed>,
    /// Captured browser navigation and network evidence, supplied by the owner.
    pub browser_seeds: Vec<SourceEndpointSeed>,
    pub identities: Vec<Identity>,
    pub authorization: Vec<RoutePolicy>,
    pub workflows: Vec<Workflow>,
    pub sandbox_origin: String,
    pub synthetic_data_confirmed: bool,
    /// P2.7 relationship policy: memberships, shared and inherited resources, grants,
    /// denies and lifecycle changes (see `access`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<RelationshipPolicy>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InventoryRoute {
    pub method: String,
    pub url: String,
    pub sources: Vec<String>,
    pub classifications: Vec<String>,
    pub observed_status: Option<u16>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TestCase {
    pub id: String,
    pub kind: String,
    pub identity_id: String,
    pub workflow_id: Option<String>,
    pub transition_id: Option<String>,
    pub method: String,
    pub path: String,
    pub expected_allowed: bool,
    pub setup: Vec<String>,
    pub repeat: usize,
    pub requires_mutation_approval: bool,
    /// Authorization case whose `setup` steps come from this workflow (see `PolicySetup`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_workflow_id: Option<String>,
    /// The identity's relation to the case's synthetic object, when an owner is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<Relation>,
    /// The case's object exists (prepared by its owner) and its access is judged by an
    /// owner-declared object model, so a 404 is a denial, not a missing fixture.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub object_bound: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Plan {
    pub digest: String,
    pub created_ms: u64,
    pub routes: Vec<InventoryRoute>,
    pub workflows: Vec<Workflow>,
    pub tests: Vec<TestCase>,
    pub coverage: BTreeMap<String, usize>,
    pub uncertainty: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Approval {
    pub digest: String,
    pub expires_ms: u64,
    pub state_changes_approved: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule: String,
    pub test_id: String,
    pub timestamp_ms: u64,
    pub confidence: String,
    pub impact: String,
    pub expected: String,
    pub actual: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TestResult {
    pub test_id: String,
    pub status: String,
    pub identity_id: String,
    pub method: String,
    pub url: String,
    pub timestamp_ms: u64,
    pub response_status: Option<u16>,
    pub response_sha256: Option<String>,
    pub state_before_sha256: Option<String>,
    pub state_after_sha256: Option<String>,
    pub reason: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub session_id: String,
    pub digest: String,
    pub started_ms: u64,
    pub finished_ms: u64,
    pub status: String,
    pub results: Vec<TestResult>,
    pub findings: Vec<Finding>,
    pub requests_used: usize,
}

/// Digest binding an owner contract to a prepared plan and its approvals.
pub fn assessment_digest(a: &Assessment) -> Result<String, String> {
    validate(a)?;
    Ok(hash(&serde_json::to_string(a).map_err(|e| e.to_string())?))
}

fn validate(a: &Assessment) -> Result<ScopePolicy, String> {
    if a.identities.len() > 16
        || a.workflows.len() > 16
        || a.authorization.len() > 200
        || a.source_seeds.len() + a.browser_seeds.len() > 1000
    {
        return Err("assessment exceeds bounded input limits".into());
    }
    if serde_json::to_vec(a).map_err(|e| e.to_string())?.len() > 262_144 {
        return Err("assessment contract exceeds 256 KiB".into());
    }
    let target = crate::normalize_url(&a.scope.target_url).map_err(|e| e.to_string())?;
    if !a.scope.authorization_confirmed || !a.synthetic_data_confirmed {
        return Err("Confirm authorization and isolated synthetic data before testing.".into());
    }
    if !a.scope.allowed_subdomains.is_empty()
        || a.scope.allowed_hostnames.iter().any(|host| {
            !host
                .trim()
                .trim_matches('.')
                .eq_ignore_ascii_case(target.host_str().unwrap_or_default())
        })
    {
        return Err("Synthetic assessments require a single exact origin.".into());
    }
    if matches!(a.environment, SandboxEnvironment::Staging)
        && (target.scheme() != "https"
            || !matches!(target.host(), Some(url::Host::Domain(_)))
            || target
                .host_str()
                .is_some_and(|host| host == "localhost" || host.ends_with(".localhost"))
            || a.scope.allow_private_networks
            || a.scope.enable_timing_probes
            || a.scope.timeout_ms > 30_000)
    {
        return Err("Staging requires public HTTPS, no private networks or timing probes, and a timeout of at most 30 seconds.".into());
    }
    let policy = ScopePolicy::new(a.scope.clone()).map_err(|e| e.to_string())?;
    if matches!(a.environment, SandboxEnvironment::Local) {
        let is_loopback = match policy.target().host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        let hosts_local = policy.config().allowed_hostnames.iter().all(|h| {
            h.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        });
        if !is_loopback || !hosts_local {
            return Err("local sandbox requires a single literal loopback origin; public targets require an explicit staging contract".into());
        }
    }
    let mut ids = BTreeSet::new();
    for i in &a.identities {
        if i.tenant.len() > 64
            || !i
                .tenant
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("tenant identifiers must be bounded alphanumeric labels".into());
        }
        if !i.synthetic
            || i.id.is_empty()
            || i.id.len() > 128
            || !ids.insert(&i.id)
            || !SUPPORTED_ROLES.contains(&i.role.as_str())
        {
            return Err(
                "distinct owner-provided synthetic identities with supported roles are required"
                    .into(),
            );
        }
        if i.role == "anonymous" && i.auth != AuthContext::default() {
            return Err("anonymous identity must not carry credentials".into());
        }
    }
    let origin = target.origin().ascii_serialization();
    if a.sandbox_origin != origin {
        return Err("sandbox origin must exactly match the authorized target origin".into());
    }
    let mut workflow_ids = BTreeSet::new();
    for w in &a.workflows {
        if w.id.is_empty() || w.id.len() > 128 || !workflow_ids.insert(&w.id) {
            return Err("workflow identifiers must be nonempty and unique".into());
        }
        if w.state_pointer
            .as_ref()
            .is_some_and(|p| !p.starts_with('/'))
        {
            return Err("invalid workflow state pointer".into());
        }
        if w.invariants.is_empty() && w.state_pointer.is_none() {
            return Err("workflow requires a verifiable invariant or state pointer".into());
        }
        if w.transitions.len() > 32
            || w.invariants.len() > 32
            || !a
                .identities
                .iter()
                .any(|i| i.id == w.actor_id && i.tenant == w.owner_tenant)
        {
            return Err("workflow exceeds limits or has no synthetic owning actor".into());
        }
        if !w.state_path.contains("{{case_id}}") {
            return Err("state readback must bind the isolated synthetic case identifier".into());
        }
        assert_path(&policy, &w.state_path)?;
        let unique: BTreeSet<_> = w.transitions.iter().map(|t| &t.id).collect();
        if unique.len() != w.transitions.len() {
            return Err("duplicate transition identifier".into());
        }
        for t in &w.transitions {
            if t.id.is_empty()
                || t.id.len() > 128
                || t.from.is_empty()
                || t.to.is_empty()
                || t.from.len() > 128
                || t.to.len() > 128
            {
                return Err("workflow labels must be bounded nonempty identifiers".into());
            }
            if !t.path.contains("{{case_id}}") && !t.body.to_string().contains("{{case_id}}") {
                return Err(
                    "workflow operations must bind the isolated synthetic case identifier".into(),
                );
            }
            assert_path(&policy, &t.path)?;
            if !["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&t.method.as_str())
                || t.body.to_string().len() > 16_384
            {
                return Err("invalid transition method or oversized synthetic body".into());
            }
            prerequisites(w, &t.id, &mut BTreeSet::new(), &mut Vec::new())?;
        }
        if let Some(o) = &w.object {
            if o.resource.is_empty()
                || o.resource.len() > 64
                || o.delegates.len() > 16
                || o.delegates
                    .iter()
                    .any(|d| d == &w.actor_id || !a.identities.iter().any(|i| &i.id == d))
                || o.delegate_transitions
                    .iter()
                    .any(|t| !w.transitions.iter().any(|x| &x.id == t))
                || o.exists_pointer
                    .as_ref()
                    .is_some_and(|p| !p.starts_with('/') || p.len() > 512)
            {
                return Err("object model needs a bounded resource, declared non-owner delegates and known transitions".into());
            }
        }
        let mut rule_ids = BTreeSet::new();
        for rule in &w.invariants {
            if rule.id.is_empty()
                || rule.id.len() > 128
                || rule.description.len() > 1024
                || rule.impact.len() > 1024
                || !rule_ids.insert(&rule.id)
            {
                return Err("invariant identifiers must be nonempty and unique".into());
            }
            for p in [&rule.when, &rule.must] {
                if p.pointer.len() > 512
                    || p.value.is_array()
                    || p.value.is_object()
                    || p.value.to_string().len() > 4096
                    || !p.pointer.starts_with('/')
                    || !PREDICATE_OPERATORS.contains(&p.operator.as_str())
                    || (p.operator.ends_with("_field")
                        && !p
                            .value
                            .as_str()
                            .is_some_and(|f| f.starts_with('/') && f.len() <= 512))
                {
                    return Err("invalid invariant predicate".into());
                }
            }
        }
    }
    for r in &a.authorization {
        if r.owner_identity
            .as_ref()
            .is_some_and(|o| !a.identities.iter().any(|i| &i.id == o))
        {
            return Err("object owner must be a declared synthetic identity".into());
        }
        if !r.delegates.is_empty()
            && (r.owner_identity.is_none()
                || r.delegates.len() > 16
                || r.delegates.iter().any(|d| {
                    Some(d) == r.owner_identity.as_ref() || !a.identities.iter().any(|i| &i.id == d)
                }))
        {
            return Err(
                "route delegates must be declared non-owner identities of an owned object".into(),
            );
        }
        if r.tenant_isolated && r.owner_tenant.as_ref().is_none_or(|t| t.is_empty()) {
            return Err(
                "tenant-isolated authorization policies require an explicit owner tenant".into(),
            );
        }
        if !r.read_only && !r.path.contains("{{case_id}}") {
            return Err("potentially mutating authorization routes must bind a synthetic case ID; use a workflow contract for request bodies".into());
        }
        if r.read_only && !["GET", "HEAD", "OPTIONS"].contains(&r.method.as_str()) {
            return Err("read-only authorization contracts require safe HTTP methods".into());
        }
        if let Some(s) = &r.setup {
            let w = a
                .workflows
                .iter()
                .find(|w| w.id == s.workflow)
                .ok_or("authorization setup names an unknown workflow")?;
            if s.steps.is_empty()
                || s.steps.len() > 8
                || s.steps
                    .iter()
                    .any(|step| !w.transitions.iter().any(|t| &t.id == step))
            {
                return Err(
                    "authorization setup steps must be 1-8 transitions of its workflow".into(),
                );
            }
            if !r.path.contains("{{case_id}}")
                || (r.tenant_isolated && r.owner_tenant.as_ref() != Some(&w.owner_tenant))
            {
                return Err(
                    "authorization setup must bind the case and its workflow's owner tenant".into(),
                );
            }
        }
        assert_path(&policy, &r.path)?;
        if !["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
            .contains(&r.method.as_str())
        {
            return Err("invalid authorization method".into());
        }
    }
    access::validate_access(a, &policy)?;
    Ok(policy)
}
fn assert_path(policy: &ScopePolicy, path: &str) -> Result<url::Url, String> {
    if path.len() > 2048 || !path.starts_with('/') || path.starts_with("//") || path.contains('#') {
        return Err("only same-origin absolute paths are accepted".into());
    }
    let u = policy.target().join(path).map_err(|e| e.to_string())?;
    if u.origin() != policy.target().origin() {
        return Err("cross-origin route rejected".into());
    }
    policy.assert_url(&u).map_err(|e| e.to_string())?;
    Ok(u)
}
fn prerequisites(
    w: &Workflow,
    id: &str,
    visiting: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) -> Result<(), String> {
    if !visiting.insert(id.into()) {
        return Err("cyclic workflow prerequisites".into());
    }
    let t = w
        .transitions
        .iter()
        .find(|t| t.id == id)
        .ok_or("unknown workflow prerequisite")?;
    for p in &t.prerequisites {
        if !out.contains(p) {
            prerequisites(w, p, visiting, out)?;
            out.push(p.clone());
        }
    }
    visiting.remove(id);
    Ok(())
}

mod access;
mod concurrency;
mod coverage;
mod discovery;
mod executor;
mod intelligence;
mod investigate;
mod ledger;
mod planner;
mod remediate;
pub use access::{
    access_coverage, access_plan, decision_str, execute_access, AccessCase, AccessCoverage,
    AccessCoverageCell, AccessEdge, AccessGraph, AccessNode, AccessPlan, AccessReport,
    AccessResult, Attest, Decision, Deny, Effect, Grant, HttpStep, LifecycleProbe,
    LifecycleScenario, Membership, Operation, Organization, Permission, PolicyChange,
    RelationshipPolicy, ResourceAttestation, ResourceDecl, Visibility,
};
pub use concurrency::{run_concurrency, ConcurrencyResult, ConcurrencyRound, ConcurrencySpec};
pub use coverage::{
    adopt_proposals, coverage, CoverageCell, CoverageReport, PermissionCoverage, ProposedPolicy,
    RouteCoverage, TransitionCoverage,
};
pub use discovery::prepare;
pub use executor::{execute, execute_selected, execute_with_progress};
pub use intelligence::*;
pub use investigate::{investigate, route_runtime, runtime_findings, Investigation};
pub use ledger::{
    coverage_ledger, CoverageLedger, LedgerInvariant, LedgerRoute, LedgerTransition,
    LedgerWorkflow, Metric,
};
use planner::build_tests;
pub use remediate::{
    apply_patch, preview_patch, revert_patch, run_project_tests, verify_remediation, AppliedFile,
    AppliedPatch, FileEdit, FilePreview, PatchApproval, PatchProposal, ProjectTestRun,
    RemediationOutcome,
};

#[cfg(test)]
mod policy_setup_tests {
    use super::*;

    fn lab() -> Assessment {
        serde_json::from_str(include_str!(
            "../../../../fixtures/p25-laravel-lab/contract.json"
        ))
        .unwrap()
    }

    #[test]
    fn setup_cases_create_the_object_and_always_need_state_change_approval() {
        let a = lab();
        let tests = build_tests(&a).unwrap();
        let read = tests
            .iter()
            .find(|t| t.path == "/api/orders/{{case_id}}" && t.identity_id == "peer")
            .unwrap();
        assert_eq!(read.setup, ["order"]);
        assert_eq!(read.setup_workflow_id.as_deref(), Some("commerce"));
        assert!(
            read.requires_mutation_approval,
            "creating the object is a state change"
        );
        let approve = tests
            .iter()
            .find(|t| t.path.contains("/approve") && t.identity_id == "admin")
            .unwrap();
        // Each step brings its prerequisites, in order and once.
        assert_eq!(approve.setup, ["order", "pay", "request_refund"]);
        assert!(approve.expected_allowed);
        // Policies without a setup serialize exactly as before.
        let plain = tests
            .iter()
            .find(|t| t.path == "/api/admin/reports/revenue")
            .unwrap();
        assert!(plain.setup.is_empty() && !plain.requires_mutation_approval);
        assert!(!serde_json::to_string(plain)
            .unwrap()
            .contains("setup_workflow_id"));
    }

    #[test]
    fn invalid_setups_are_rejected() {
        let cases: [(&str, fn(&mut Assessment)); 5] = [
            ("unknown workflow", |a| {
                a.authorization[0].setup.as_mut().unwrap().workflow = "nope".into()
            }),
            ("unknown step", |a| {
                a.authorization[0].setup.as_mut().unwrap().steps = vec!["teleport".into()]
            }),
            ("no steps", |a| {
                a.authorization[0].setup.as_mut().unwrap().steps.clear()
            }),
            ("unbound case", |a| {
                a.authorization[0].path = "/api/orders/fixed".into()
            }),
            ("foreign tenant", |a| {
                a.authorization[0].owner_tenant = Some("tenant-b".into())
            }),
        ];
        for (name, break_it) in cases {
            let mut a = lab();
            break_it(&mut a);
            assert!(assessment_digest(&a).is_err(), "{name} must be rejected");
        }
        assert!(assessment_digest(&lab()).is_ok());
    }

    #[test]
    fn unapproved_state_changes_skip_setup_cases_without_sending_anything() {
        let a = lab();
        let plan = prepare(&a, Arc::new(AtomicBool::new(false))).unwrap();
        let mut only = BTreeSet::new();
        only.insert(
            plan.tests
                .iter()
                .find(|t| t.setup_workflow_id.is_some() && t.method == "GET")
                .unwrap()
                .id
                .clone(),
        );
        let approval = Approval {
            digest: plan.digest.clone(),
            expires_ms: now_ms() + 60_000,
            state_changes_approved: false,
        };
        // Nothing listens on the contract's port: a case that tried to send would not skip.
        let r = execute_selected(
            &a,
            &plan,
            &approval,
            "p25-unapproved",
            Arc::new(AtomicBool::new(false)),
            &only,
        )
        .unwrap();
        assert_eq!(r.results[0].status, "skipped");
        assert_eq!(r.requests_used, 0);
    }
}

#[cfg(test)]
mod object_model_tests {
    use super::*;

    fn lab() -> Assessment {
        serde_json::from_str(include_str!(
            "../../../../fixtures/p25-laravel-lab/contract-ownership.json"
        ))
        .unwrap()
    }
    fn case<'a>(tests: &'a [TestCase], transition: &str, who: &str) -> &'a TestCase {
        tests
            .iter()
            .find(|t| {
                t.kind == "cross_route_access"
                    && t.transition_id.as_deref() == Some(transition)
                    && t.identity_id == who
            })
            .unwrap()
    }

    #[test]
    fn relations_separate_tenant_membership_from_ownership() {
        let a = lab();
        let id = |n: &str| a.identities.iter().find(|i| i.id == n).unwrap();
        let owner = id("regular");
        let d = vec!["delegate".to_string()];
        let rel = |n: &str| Relation::of(id(n), owner, &d);
        assert_eq!(rel("regular"), Relation::Owner);
        assert_eq!(rel("peer"), Relation::SameTenantNonOwner);
        assert_eq!(rel("delegate"), Relation::Delegate);
        assert_eq!(rel("other"), Relation::OtherTenant);
        assert_eq!(rel("admin"), Relation::TenantAdmin);
        assert_eq!(rel("foreign_admin"), Relation::OtherTenant);
        assert_eq!(rel("anonymous"), Relation::Anonymous);
        assert_eq!(rel("expired"), Relation::ExpiredSession);
        let global = Identity {
            role: "global_admin".into(),
            tenant: "tenant-z".into(),
            ..id("admin").clone()
        };
        assert_eq!(Relation::of(&global, owner, &d), Relation::GlobalAdmin);
    }

    #[test]
    fn same_tenant_non_owners_are_denied_on_a_real_prepared_object() {
        let tests = build_tests(&lab()).unwrap();
        let peer = case(&tests, "pay", "peer");
        assert!(!peer.expected_allowed && peer.object_bound);
        assert_eq!(peer.relation, Some(Relation::SameTenantNonOwner));
        // The owner creates the object first, so a refusal is a real verdict, not a 404.
        assert_eq!(peer.setup, ["order"]);
        // Creating one's own object is not an ownership question.
        let create = case(&tests, "order", "peer");
        assert!(create.expected_allowed && create.setup.is_empty());
        // Delegation covers only the declared operations.
        let read = tests
            .iter()
            .find(|t| {
                t.method == "GET"
                    && t.path == "/api/orders/{{case_id}}"
                    && t.identity_id == "delegate"
            })
            .unwrap();
        assert!(read.expected_allowed);
        assert!(!case(&tests, "express_refund", "delegate").expected_allowed);
    }

    #[test]
    fn object_model_grants_follow_the_declared_policy() {
        let mut a = lab();
        let w = a.workflows.iter_mut().find(|w| w.id == "commerce").unwrap();
        let o = w.object.as_mut().unwrap();
        o.delegate_transitions = vec!["cashback".into()];
        o.tenant_admin_access = true;
        w.transitions
            .iter_mut()
            .find(|t| t.id == "request_refund")
            .unwrap()
            .allowed_roles
            .push("admin".into());
        let tests = build_tests(&a).unwrap();
        assert!(case(&tests, "cashback", "delegate").expected_allowed);
        assert!(!case(&tests, "pay", "delegate").expected_allowed);
        assert!(case(&tests, "request_refund", "admin").expected_allowed);
        // The role layer still applies to tenant administrators.
        assert!(!case(&tests, "pay", "admin").expected_allowed);
        assert!(!case(&tests, "request_refund", "foreign_admin").expected_allowed);
    }

    #[test]
    fn identities_of_the_same_class_are_tested_once() {
        let mut a = lab();
        let mut twin = a
            .identities
            .iter()
            .find(|i| i.id == "peer")
            .unwrap()
            .clone();
        twin.id = "peer-2".into();
        a.identities.push(twin);
        let tests = build_tests(&a).unwrap();
        assert!(!tests
            .iter()
            .any(|t| t.kind == "cross_route_access" && t.identity_id == "peer-2"));
        // Route policies still list every identity.
        assert!(tests
            .iter()
            .any(|t| t.kind == "authorization_matrix" && t.identity_id == "peer-2"));
    }

    #[test]
    fn workflows_without_an_object_model_report_the_uncertainty() {
        let mut a = lab();
        for w in &mut a.workflows {
            w.object = None;
        }
        let tests = build_tests(&a).unwrap();
        let peer = case(&tests, "pay", "peer");
        // Tenant-only knowledge: no ownership verdict, and no object preparation is implied.
        assert!(peer.expected_allowed && !peer.object_bound);
        let plan = prepare(&a, Arc::new(AtomicBool::new(false))).unwrap();
        assert!(plan
            .uncertainty
            .iter()
            .any(|u| u.contains("'commerce' declares no object model")));
    }

    #[test]
    fn synthetic_scope_rejects_missing_confirmation_and_expanded_origin() {
        let mut a = lab();
        a.synthetic_data_confirmed = false;
        assert!(assessment_digest(&a).is_err());
        let mut a = lab();
        a.scope.allowed_subdomains.push("example.test".into());
        assert!(assessment_digest(&a).is_err());
        let mut a = lab();
        a.scope.allowed_hostnames.push("other.example.test".into());
        assert!(assessment_digest(&a).is_err());
        let mut a = lab();
        a.environment = SandboxEnvironment::Staging;
        assert!(assessment_digest(&a).is_err());
    }

    #[test]
    fn invalid_object_models_are_rejected() {
        let cases: [(&str, fn(&mut Assessment)); 5] = [
            ("unknown delegate", |a| {
                a.workflows[0].object.as_mut().unwrap().delegates = vec!["ghost".into()]
            }),
            ("owner as delegate", |a| {
                a.workflows[0].object.as_mut().unwrap().delegates = vec!["regular".into()]
            }),
            ("unknown transition", |a| {
                a.workflows[0].object.as_mut().unwrap().delegate_transitions = vec!["x".into()]
            }),
            ("relative pointer", |a| {
                a.workflows[0].object.as_mut().unwrap().exists_pointer = Some("exists".into())
            }),
            ("route delegate without owner", |a| {
                a.authorization[3].delegates = vec!["peer".into()]
            }),
        ];
        for (name, break_it) in cases {
            let mut a = lab();
            break_it(&mut a);
            assert!(assessment_digest(&a).is_err(), "{name} must be rejected");
        }
        assert!(assessment_digest(&lab()).is_ok());
    }
}

#[cfg(test)]
mod predicate_tests {
    use super::*;
    #[test]
    fn integer_money_limits_do_not_round_above_double_precision() {
        let p = Predicate {
            pointer: "/amount".into(),
            operator: "gt".into(),
            value: serde_json::json!(9007199254740992_u64),
        };
        assert_eq!(
            p.evaluate(&serde_json::json!({"amount":9007199254740993_u64})),
            Some(true)
        );
        assert_eq!(p.evaluate(&serde_json::json!({})), None);
    }

    #[test]
    fn field_predicates_compare_usage_against_limits() {
        let within = Predicate {
            pointer: "/seats_used".into(),
            operator: "lte_field".into(),
            value: serde_json::json!("/seat_limit"),
        };
        let s = |used: u64, limit: u64| serde_json::json!({"seats_used": used, "seat_limit": limit, "plan":"pro","want":"pro"});
        assert_eq!(within.evaluate(&s(1, 1)), Some(true));
        assert_eq!(within.evaluate(&s(2, 1)), Some(false));
        // A missing comparison field is unknown, never a pass.
        assert_eq!(within.evaluate(&serde_json::json!({"seats_used": 1})), None);
        let same = Predicate {
            pointer: "/plan".into(),
            operator: "eq_field".into(),
            value: serde_json::json!("/want"),
        };
        assert_eq!(same.evaluate(&s(0, 1)), Some(true));
        let literal = Predicate {
            value: serde_json::json!(5),
            ..within.clone()
        };
        assert_eq!(literal.evaluate(&s(0, 1)), None);
    }
}
