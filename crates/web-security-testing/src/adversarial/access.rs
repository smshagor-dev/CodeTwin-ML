//! P2.7 relationship-based authorization. The owner declares organizations, memberships,
//! resources (several owners, parents, visibility), grants (direct, organization-wide,
//! inherited, delegated, time-limited) and explicit denies. CodeTwin evaluates the
//! effective permission of every identity deterministically,
//!
//! Identity → Membership → Role → Resource → Ownership/Sharing → Action → Effective permission,
//!
//! then verifies it against the running target, including after revocations, ownership
//! transfers, role changes and membership removals performed during the session.
//!
//! Precedence (see `docs/architecture/AUTHORIZATION_GRAPH_P27.md`):
//! 1. Unauthenticated callers only reach `public` resources, and only to `read`.
//! 2. Ownership confers `owner_actions` (every action when empty).
//! 3. An explicit deny on the resource, or an inherited deny on an ancestor, overrides
//!    every non-owner allow: grants, sharing, membership, visibility and admin roles.
//! 4. Administrator roles confer `tenant_admin_actions` in their own tenant and
//!    `global_admin_actions` everywhere; they are not ownership.
//! 5. Grants: direct, to an organization (through membership), inherited from an ancestor
//!    when marked `inherit`. A delegated grant is capped by the delegator's own permission.
//!    Expired grants and memberships confer nothing.
//! 6. Organization visibility confers `role_actions[role]` to members; tenant visibility
//!    confers `read` to the tenant; public visibility confers `read` to everyone.
//! 7. Otherwise the action is denied. Tenant membership alone is never ownership.
//!
//! Anything the policy cannot decide (an expiry inside the assessment window, a delegation
//! chain beyond the bound) is `unknown`, and its cases are reported as inconclusive.
use super::*;

/// Expiries closer than this to the evaluation instant are undecidable for one approval window.
const EXPIRY_MARGIN_MS: u64 = 20 * 60 * 1000;
const MAX_DELEGATION_DEPTH: usize = 4;
const MAX_CASES: usize = 600;
const MAX_LIFECYCLE_PROBES: usize = 6;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct RelationshipPolicy {
    #[serde(default)]
    pub organizations: Vec<Organization>,
    #[serde(default)]
    pub memberships: Vec<Membership>,
    /// Actions each organization role confers where its organization has access.
    #[serde(default)]
    pub role_actions: BTreeMap<String, Vec<String>>,
    /// Actions owners hold; every declared action when empty.
    #[serde(default)]
    pub owner_actions: Vec<String>,
    #[serde(default)]
    pub tenant_admin_actions: Vec<String>,
    #[serde(default)]
    pub global_admin_actions: Vec<String>,
    pub resources: Vec<ResourceDecl>,
    #[serde(default)]
    pub grants: Vec<Grant>,
    #[serde(default)]
    pub denies: Vec<Deny>,
    pub operations: Vec<Operation>,
    #[serde(default)]
    pub changes: Vec<PolicyChange>,
    /// Restores the seeded synthetic state. Required for allowed mutating cases and for
    /// lifecycle changes, so one case can never leak state into the next.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset: Option<HttpStep>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Organization {
    pub id: String,
    pub tenant: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Membership {
    pub identity: String,
    pub organization: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    #[default]
    Private,
    Organization,
    Tenant,
    Public,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Attest {
    pub pointer: String,
    pub equals: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ResourceDecl {
    pub id: String,
    pub kind: String,
    /// Value substituted for `{{resource}}` in operation paths.
    pub reference: String,
    pub tenant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    pub owners: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(default)]
    pub visibility: Visibility,
    /// State oracle path; `attest` predicates must hold there before cases run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exists_pointer: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attest: Vec<Attest>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Grant {
    pub id: String,
    /// `identity:<id>` or `organization:<id>`.
    pub subject: String,
    pub resource: String,
    pub actions: Vec<String>,
    /// Also applies to descendants of `resource`.
    #[serde(default)]
    pub inherit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    /// Delegation: never more than the delegator's own effective permission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_by: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Deny {
    pub id: String,
    pub subject: String,
    pub resource: String,
    pub actions: Vec<String>,
    #[serde(default)]
    pub inherit: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Operation {
    pub id: String,
    pub method: String,
    /// Same-origin path containing `{{resource}}`.
    pub path: String,
    pub kind: String,
    pub action: String,
    #[serde(default)]
    pub body: Value,
}
impl Operation {
    pub fn mutating(&self) -> bool {
        !["GET", "HEAD", "OPTIONS"].contains(&self.method.as_str())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct HttpStep {
    /// Identity whose credentials send the step.
    pub actor: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Value,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Effect {
    Revoke {
        grant: String,
    },
    Transfer {
        resource: String,
        to: String,
    },
    AddOwner {
        resource: String,
        identity: String,
    },
    RemoveOwner {
        resource: String,
        identity: String,
    },
    SetRole {
        identity: String,
        organization: String,
        role: String,
    },
    RemoveMembership {
        identity: String,
        organization: String,
    },
    Share {
        grant: Grant,
    },
}
impl Effect {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Revoke { .. } => "revocation",
            Self::Transfer { .. } => "ownership_transfer",
            Self::AddOwner { .. } => "owner_added",
            Self::RemoveOwner { .. } => "owner_removed",
            Self::SetRole { .. } => "role_change",
            Self::RemoveMembership { .. } => "membership_removal",
            Self::Share { .. } => "share",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PolicyChange {
    pub id: String,
    pub step: HttpStep,
    pub effect: Effect,
    /// Oracle predicates on the effect's resource that must hold after the change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attest_after: Vec<Attest>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Permission {
    pub identity: String,
    pub resource: String,
    pub action: String,
    pub decision: Decision,
    /// Relationship chain that decided it, e.g. `membership:acme(editor)`, `grant:g1@folder`.
    pub basis: Vec<String>,
    /// Relationship class used for coverage and representative selection.
    pub relation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

enum Subject<'a> {
    Identity(&'a str),
    Organization(&'a str),
}
fn subject(s: &str) -> Option<Subject<'_>> {
    if let Some(i) = s.strip_prefix("identity:") {
        Some(Subject::Identity(i))
    } else {
        s.strip_prefix("organization:").map(Subject::Organization)
    }
}
pub fn decision_str(d: Decision) -> &'static str {
    match d {
        Decision::Allow => "allow",
        Decision::Deny => "deny",
        Decision::Unknown => "unknown",
    }
}

/// Live view of the policy while lifecycle effects are applied.
#[derive(Clone)]
struct Model<'a> {
    identities: &'a [Identity],
    p: RelationshipPolicy,
}
impl Model<'_> {
    fn resource(&self, id: &str) -> Option<&ResourceDecl> {
        self.p.resources.iter().find(|r| r.id == id)
    }
    /// The resource followed by its ancestors (bounded and cycle-free after validation).
    fn chain(&self, id: &str) -> Vec<&ResourceDecl> {
        let mut out: Vec<&ResourceDecl> = Vec::new();
        let mut cur = self.resource(id);
        while let Some(r) = cur {
            if out.len() > 16 || out.iter().any(|x| x.id == r.id) {
                break;
            }
            out.push(r);
            cur = r.parent.as_deref().and_then(|p| self.resource(p));
        }
        out
    }
    fn all_actions(&self, kind: &str) -> BTreeSet<&str> {
        self.p
            .operations
            .iter()
            .filter(|o| o.kind == kind)
            .map(|o| o.action.as_str())
            .collect()
    }
    /// Memberships of an identity, each with whether it is still live at `now`.
    fn memberships(&self, identity: &str, now: u64) -> Vec<(&Membership, bool)> {
        self.p
            .memberships
            .iter()
            .filter(|m| m.identity == identity)
            .map(|m| (m, m.expires_ms.is_none_or(|e| e > now)))
            .collect()
    }
    fn apply(&mut self, e: &Effect) {
        fn resource<'p>(p: &'p mut RelationshipPolicy, id: &str) -> Option<&'p mut Vec<String>> {
            p.resources
                .iter_mut()
                .find(|r| r.id == id)
                .map(|r| &mut r.owners)
        }
        let p = &mut self.p;
        match e {
            Effect::Revoke { grant } => p.grants.retain(|g| &g.id != grant),
            Effect::Transfer { resource: r, to } => {
                if let Some(owners) = resource(p, r) {
                    *owners = vec![to.clone()];
                }
            }
            Effect::AddOwner {
                resource: r,
                identity,
            } => {
                if let Some(owners) = resource(p, r) {
                    if !owners.contains(identity) {
                        owners.push(identity.clone());
                    }
                }
            }
            Effect::RemoveOwner {
                resource: r,
                identity,
            } => {
                if let Some(owners) = resource(p, r) {
                    owners.retain(|o| o != identity);
                }
            }
            Effect::SetRole {
                identity,
                organization,
                role,
            } => {
                for m in p.memberships.iter_mut() {
                    if &m.identity == identity && &m.organization == organization {
                        m.role = role.clone();
                    }
                }
            }
            Effect::RemoveMembership {
                identity,
                organization,
            } => p
                .memberships
                .retain(|m| !(&m.identity == identity && &m.organization == organization)),
            Effect::Share { grant } => p.grants.push(grant.clone()),
        }
    }

    fn evaluate(&self, identity: &str, resource: &str, action: &str, now: u64) -> Permission {
        self.evaluate_depth(identity, resource, action, now, 0)
    }

    fn evaluate_depth(
        &self,
        identity: &str,
        resource: &str,
        action: &str,
        now: u64,
        depth: usize,
    ) -> Permission {
        let mut perm = Permission {
            identity: identity.into(),
            resource: resource.into(),
            action: action.into(),
            decision: Decision::Deny,
            basis: vec![format!("identity:{identity}")],
            relation: String::new(),
            reason: None,
        };
        let (Some(i), Some(r)) = (
            self.identities.iter().find(|i| i.id == identity),
            self.resource(resource),
        ) else {
            perm.decision = Decision::Unknown;
            perm.relation = "undeclared".into();
            perm.reason = Some("identity or resource is not declared in the access policy".into());
            return perm;
        };
        let mut decide =
            |d: Decision, relation: &str, basis: Vec<String>, reason: Option<String>| {
                perm.decision = d;
                perm.relation = relation.into();
                perm.basis.extend(basis);
                perm.basis.push(format!("action:{action}"));
                perm.basis.push(format!("effective:{}", decision_str(d)));
                perm.reason = reason;
            };
        if ["anonymous", "expired_session"].contains(&i.role.as_str()) {
            let public = r.visibility == Visibility::Public && action == "read";
            decide(
                if public {
                    Decision::Allow
                } else {
                    Decision::Deny
                },
                i.role.as_str(),
                vec![if public {
                    "visibility:public"
                } else {
                    "unauthenticated"
                }
                .into()],
                None,
            );
            return perm;
        }
        let owner_may =
            self.p.owner_actions.is_empty() || self.p.owner_actions.iter().any(|a| a == action);
        if owner_may && r.owners.iter().any(|o| o == identity) {
            let rel = if r.owners.len() > 1 {
                "co_owner"
            } else {
                "owner"
            };
            decide(
                Decision::Allow,
                rel,
                vec![format!("ownership:{}", r.id)],
                None,
            );
            return perm;
        }
        let chain = self.chain(resource);
        let orgs = self.memberships(identity, now);
        let subject_matches = |s: &str| match subject(s) {
            Some(Subject::Identity(x)) => x == identity,
            Some(Subject::Organization(o)) => {
                orgs.iter().any(|(m, live)| *live && m.organization == o)
            }
            None => false,
        };
        for (n, node) in chain.iter().enumerate() {
            if let Some(d) = self.p.denies.iter().find(|d| {
                d.resource == node.id
                    && (n == 0 || d.inherit)
                    && d.actions.iter().any(|a| a == action)
                    && subject_matches(&d.subject)
            }) {
                let basis = if n == 0 {
                    format!("deny:{}", d.id)
                } else {
                    format!("deny:{} (inherited from {})", d.id, node.id)
                };
                decide(Decision::Deny, "explicit_deny", vec![basis], None);
                return perm;
            }
        }
        if i.role == "global_admin" && self.p.global_admin_actions.iter().any(|a| a == action) {
            decide(
                Decision::Allow,
                "global_admin",
                vec!["role:global_admin".into()],
                None,
            );
            return perm;
        }
        if ["admin", "tenant_admin"].contains(&i.role.as_str())
            && i.tenant == r.tenant
            && self.p.tenant_admin_actions.iter().any(|a| a == action)
        {
            let basis = vec![format!("role:{}@{}", i.role, i.tenant)];
            decide(Decision::Allow, "tenant_admin", basis, None);
            return perm;
        }
        let mut notes = Vec::new();
        for (n, node) in chain.iter().enumerate() {
            for g in self.p.grants.iter().filter(|g| {
                g.resource == node.id
                    && (n == 0 || g.inherit)
                    && g.actions.iter().any(|a| a == action)
            }) {
                let membership = match subject(&g.subject) {
                    Some(Subject::Identity(x)) if x == identity => None,
                    Some(Subject::Organization(o)) => {
                        match orgs.iter().find(|(m, _)| m.organization == o) {
                            Some((m, true)) => {
                                if m.expires_ms
                                    .is_some_and(|e| e.abs_diff(now) < EXPIRY_MARGIN_MS)
                                {
                                    let why = format!(
                                        "membership of {o} expires within the assessment window"
                                    );
                                    decide(
                                        Decision::Unknown,
                                        "organization_share",
                                        vec![],
                                        Some(why),
                                    );
                                    return perm;
                                }
                                Some(*m)
                            }
                            Some((_, false)) => {
                                notes.push(format!("membership of {o} expired"));
                                continue;
                            }
                            None => continue,
                        }
                    }
                    _ => continue,
                };
                if let Some(e) = g.expires_ms {
                    if e.abs_diff(now) < EXPIRY_MARGIN_MS {
                        let why = format!("grant {} expires within the assessment window", g.id);
                        decide(
                            Decision::Unknown,
                            "time_limited_grant",
                            vec![format!("grant:{}", g.id)],
                            Some(why),
                        );
                        return perm;
                    }
                    if e <= now {
                        notes.push(format!("grant {} expired", g.id));
                        continue;
                    }
                }
                // An organization grant is scoped by the member's role when roles are defined.
                if let Some(m) = membership {
                    if let Some(actions) = self.p.role_actions.get(&m.role) {
                        if !actions.iter().any(|a| a == action) {
                            notes.push(format!(
                                "role {} lacks {action} on organization grants",
                                m.role
                            ));
                            continue;
                        }
                    }
                }
                let mut basis: Vec<String> = membership
                    .iter()
                    .map(|m| format!("membership:{}({})", m.organization, m.role))
                    .collect();
                basis.push(if n == 0 {
                    format!("grant:{}@{}", g.id, node.id)
                } else {
                    format!("grant:{}@{} (inherited)", g.id, node.id)
                });
                let mut rel = match (membership, n) {
                    (Some(_), _) => "organization_share",
                    (None, 0) => "direct_share",
                    (None, _) => "inherited_share",
                };
                if let Some(by) = &g.delegated_by {
                    if depth >= MAX_DELEGATION_DEPTH {
                        let why = "delegation chain exceeds the analysis bound".to_string();
                        decide(Decision::Unknown, "delegate", basis, Some(why));
                        return perm;
                    }
                    let mut without = self.clone();
                    without.p.grants.retain(|x| x.id != g.id);
                    let upstream = without.evaluate_depth(by, resource, action, now, depth + 1);
                    match upstream.decision {
                        Decision::Allow => {}
                        Decision::Unknown => {
                            decide(Decision::Unknown, "delegate", basis, upstream.reason);
                            return perm;
                        }
                        Decision::Deny => {
                            notes.push(format!("grant {} exceeds what {by} may delegate", g.id));
                            continue;
                        }
                    }
                    basis.push(format!("delegated_by:{by}"));
                    rel = "delegate";
                }
                decide(Decision::Allow, rel, basis, None);
                return perm;
            }
        }
        if r.visibility == Visibility::Organization {
            if let Some((m, live)) = orgs
                .iter()
                .find(|(m, _)| Some(&m.organization) == r.organization.as_ref())
            {
                let conferred = self
                    .p
                    .role_actions
                    .get(&m.role)
                    .is_some_and(|a| a.iter().any(|a| a == action));
                if *live && conferred {
                    let basis = vec![
                        format!("membership:{}({})", m.organization, m.role),
                        format!("role:{}", m.role),
                        "visibility:organization".into(),
                    ];
                    decide(Decision::Allow, "organization_member", basis, None);
                    return perm;
                }
                notes.push(format!("organization role {} confers no {action}", m.role));
            }
        }
        if action == "read"
            && (r.visibility == Visibility::Public
                || (r.visibility == Visibility::Tenant && i.tenant == r.tenant))
        {
            let v = if r.visibility == Visibility::Public {
                "public"
            } else {
                "tenant"
            };
            decide(
                Decision::Allow,
                &format!("{v}_visibility"),
                vec![format!("visibility:{v}")],
                None,
            );
            return perm;
        }
        let rel = if notes.iter().any(|n| n.contains("expired")) {
            "expired_grant"
        } else if i.tenant != r.tenant {
            "other_tenant"
        } else if orgs
            .iter()
            .any(|(m, _)| Some(&m.organization) == r.organization.as_ref())
        {
            "organization_member"
        } else if ["admin", "tenant_admin", "global_admin"].contains(&i.role.as_str()) {
            "admin_without_action"
        } else {
            "same_tenant_non_owner"
        };
        let reason = (!notes.is_empty()).then(|| notes.join("; "));
        decide(
            Decision::Deny,
            rel,
            vec!["no ownership, grant or membership confers it".into()],
            reason,
        );
        perm
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AccessNode {
    pub id: String,
    pub kind: String,
    pub label: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AccessEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AccessGraph {
    pub nodes: Vec<AccessNode>,
    pub edges: Vec<AccessEdge>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AccessCase {
    pub id: String,
    pub kind: String,
    pub operation: String,
    pub method: String,
    pub path: String,
    pub resource: String,
    pub identity_id: String,
    pub action: String,
    pub expected: Decision,
    pub relation: String,
    pub basis: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LifecycleProbe {
    pub identity_id: String,
    pub resource: String,
    pub operation: String,
    pub before: Decision,
    pub after: Decision,
    pub before_relation: String,
    pub after_relation: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LifecycleScenario {
    pub id: String,
    pub change: String,
    pub effect: String,
    pub probes: Vec<LifecycleProbe>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AccessPlan {
    pub digest: String,
    pub evaluated_ms: u64,
    pub graph: AccessGraph,
    pub permissions: Vec<Permission>,
    pub cases: Vec<AccessCase>,
    pub lifecycle: Vec<LifecycleScenario>,
    pub uncertainty: Vec<String>,
}

fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:@".contains(&b))
}

pub(super) fn validate_access(a: &Assessment, policy: &ScopePolicy) -> Result<(), String> {
    let Some(p) = &a.access else { return Ok(()) };
    if p.organizations.len() > 16
        || p.memberships.len() > 64
        || p.resources.len() > 64
        || p.grants.len() > 128
        || p.denies.len() > 64
        || p.operations.len() > 32
        || p.changes.len() > 16
        || p.role_actions.len() > 16
    {
        return Err("access policy exceeds bounded input limits".into());
    }
    let known = |id: &str| a.identities.iter().any(|i| i.id == id);
    let actions_ok = |xs: &[String]| xs.len() <= 16 && xs.iter().all(|x| ident(x));
    if !actions_ok(&p.owner_actions)
        || !actions_ok(&p.tenant_admin_actions)
        || !actions_ok(&p.global_admin_actions)
        || p.role_actions
            .iter()
            .any(|(k, v)| !ident(k) || !actions_ok(v))
    {
        return Err("access policy actions must be bounded identifiers".into());
    }
    let mut seen = BTreeSet::new();
    for o in &p.organizations {
        if !ident(&o.id) || !seen.insert(&o.id) || !ident(&o.tenant) {
            return Err("organizations need unique identifiers and a tenant".into());
        }
    }
    let org = |id: &str| p.organizations.iter().any(|o| o.id == id);
    for m in &p.memberships {
        if !known(&m.identity) || !org(&m.organization) || !ident(&m.role) {
            return Err(
                "memberships must join declared identities to declared organizations".into(),
            );
        }
    }
    let mut rids = BTreeSet::new();
    for r in &p.resources {
        if !ident(&r.id)
            || !rids.insert(r.id.as_str())
            || !ident(&r.kind)
            || r.reference.is_empty()
            || r.reference.len() > 128
            || !r
                .reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || !ident(&r.tenant)
            || r.owners.len() > 8
            || r.owners.iter().any(|o| !known(o))
            || r.organization.as_deref().is_some_and(|o| !org(o))
            || (r.visibility == Visibility::Organization && r.organization.is_none())
            || r.attest.len() > 8
            || r.attest
                .iter()
                .any(|t| !t.pointer.starts_with('/') || t.pointer.len() > 512)
            || r.exists_pointer
                .as_ref()
                .is_some_and(|x| !x.starts_with('/') || x.len() > 512)
            || ((!r.attest.is_empty() || r.exists_pointer.is_some()) && r.oracle.is_none())
        {
            return Err(format!("invalid access resource {}", r.id));
        }
        if let Some(o) = &r.oracle {
            assert_path(policy, &o.replace("{{resource}}", &r.reference))?;
        }
    }
    for r in &p.resources {
        if r.parent.as_deref().is_some_and(|x| !rids.contains(x)) {
            return Err("resource parent is undeclared".into());
        }
        let mut cur = r.parent.clone();
        let mut hops = 0;
        while let Some(x) = cur {
            hops += 1;
            if x == r.id || hops > 16 {
                return Err("resource parent chain is cyclic or too deep".into());
            }
            cur = p
                .resources
                .iter()
                .find(|y| y.id == x)
                .and_then(|y| y.parent.clone());
        }
    }
    let subject_ok = |s: &str| match subject(s) {
        Some(Subject::Identity(i)) => known(i),
        Some(Subject::Organization(o)) => org(o),
        None => false,
    };
    let grant_ok = |g: &Grant, gids: &mut BTreeSet<String>| {
        ident(&g.id)
            && gids.insert(g.id.clone())
            && subject_ok(&g.subject)
            && rids.contains(g.resource.as_str())
            && !g.actions.is_empty()
            && actions_ok(&g.actions)
            && g.delegated_by.as_deref().is_none_or(known)
    };
    let mut gids = BTreeSet::new();
    for g in &p.grants {
        if !grant_ok(g, &mut gids) {
            return Err(format!("invalid grant {}", g.id));
        }
    }
    let mut dids = BTreeSet::new();
    for d in &p.denies {
        let denies_owner = p.resources.iter().any(|r| {
            r.id == d.resource
                && matches!(subject(&d.subject), Some(Subject::Identity(i)) if r.owners.iter().any(|o| o == i))
        });
        if !ident(&d.id)
            || !dids.insert(&d.id)
            || !subject_ok(&d.subject)
            || !rids.contains(d.resource.as_str())
            || d.actions.is_empty()
            || !actions_ok(&d.actions)
        {
            return Err(format!("invalid deny {}", d.id));
        }
        if denies_owner {
            return Err(format!(
                "invalid deny {}: owners cannot be denied their own resource",
                d.id
            ));
        }
    }
    let mut oids = BTreeSet::new();
    for o in &p.operations {
        if !ident(&o.id)
            || !oids.insert(&o.id)
            || !ident(&o.kind)
            || !ident(&o.action)
            || !o.path.contains("{{resource}}")
            || !["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
                .contains(&o.method.as_str())
            || o.body.to_string().len() > 16_384
        {
            return Err(format!("invalid access operation {}", o.id));
        }
        assert_path(policy, &o.path.replace("{{resource}}", "x"))?;
    }
    let step_ok = |s: &HttpStep| {
        known(&s.actor)
            && ["POST", "PUT", "PATCH", "DELETE"].contains(&s.method.as_str())
            && s.body.to_string().len() <= 16_384
            && assert_path(policy, &s.path).is_ok()
    };
    if p.reset.as_ref().is_some_and(|s| !step_ok(s)) {
        return Err(
            "access reset must be a state-changing same-origin step of a declared identity".into(),
        );
    }
    let mut cids = BTreeSet::new();
    for c in &p.changes {
        let refs_ok = match &c.effect {
            Effect::Revoke { grant } => gids.contains(grant),
            Effect::Transfer {
                resource,
                to: identity,
            }
            | Effect::AddOwner { resource, identity }
            | Effect::RemoveOwner { resource, identity } => {
                rids.contains(resource.as_str()) && known(identity)
            }
            Effect::SetRole {
                identity,
                organization,
                role,
            } => known(identity) && org(organization) && ident(role),
            Effect::RemoveMembership {
                identity,
                organization,
            } => known(identity) && org(organization),
            Effect::Share { grant } => grant_ok(grant, &mut gids.clone()),
        };
        if !ident(&c.id)
            || !cids.insert(&c.id)
            || !step_ok(&c.step)
            || !refs_ok
            || c.attest_after.len() > 8
            || c.attest_after.iter().any(|t| !t.pointer.starts_with('/'))
        {
            return Err(format!("invalid policy change {}", c.id));
        }
    }
    Ok(())
}

fn graph(m: &Model, permissions: &[Permission]) -> AccessGraph {
    let mut g = AccessGraph::default();
    let mut nodes = BTreeSet::new();
    let mut node = |g: &mut AccessGraph, id: String, kind: &str, label: String| {
        if nodes.insert(id.clone()) {
            g.nodes.push(AccessNode {
                id,
                kind: kind.into(),
                label,
            });
        }
    };
    for i in m.identities {
        node(
            &mut g,
            format!("identity:{}", i.id),
            "identity",
            format!("{} ({}, {})", i.id, i.role, i.tenant),
        );
    }
    for o in &m.p.organizations {
        node(
            &mut g,
            format!("organization:{}", o.id),
            "organization",
            format!("{} ({})", o.id, o.tenant),
        );
    }
    for ms in &m.p.memberships {
        node(
            &mut g,
            format!("membership:{}@{}", ms.identity, ms.organization),
            "membership",
            format!("{} in {}", ms.identity, ms.organization),
        );
        node(
            &mut g,
            format!("role:{}/{}", ms.organization, ms.role),
            "role",
            ms.role.clone(),
        );
    }
    for r in &m.p.resources {
        let v = serde_json::to_value(r.visibility)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        node(
            &mut g,
            format!("resource:{}", r.id),
            "resource",
            format!("{} {} ({v})", r.kind, r.id),
        );
    }
    for gr in &m.p.grants {
        node(
            &mut g,
            format!("grant:{}", gr.id),
            "grant",
            format!("{} → {}", gr.subject, gr.actions.join(",")),
        );
    }
    for d in &m.p.denies {
        node(
            &mut g,
            format!("deny:{}", d.id),
            "deny",
            format!("{} ✕ {}", d.subject, d.actions.join(",")),
        );
    }
    for p in permissions {
        node(
            &mut g,
            format!("action:{}#{}", p.resource, p.action),
            "action",
            format!("{} on {}", p.action, p.resource),
        );
    }
    let mut edges = BTreeSet::new();
    let mut edge = |g: &mut AccessGraph, from: String, to: String, kind: &str| {
        if edges.insert((from.clone(), to.clone(), kind.to_string())) {
            g.edges.push(AccessEdge {
                from,
                to,
                kind: kind.into(),
            });
        }
    };
    for ms in &m.p.memberships {
        let mid = format!("membership:{}@{}", ms.identity, ms.organization);
        edge(
            &mut g,
            format!("identity:{}", ms.identity),
            mid.clone(),
            "member_of",
        );
        edge(
            &mut g,
            mid.clone(),
            format!("organization:{}", ms.organization),
            "membership_in",
        );
        edge(
            &mut g,
            mid,
            format!("role:{}/{}", ms.organization, ms.role),
            "has_role",
        );
    }
    for r in &m.p.resources {
        for o in &r.owners {
            edge(
                &mut g,
                format!("identity:{o}"),
                format!("resource:{}", r.id),
                "owns",
            );
        }
        if let Some(parent) = &r.parent {
            edge(
                &mut g,
                format!("resource:{parent}"),
                format!("resource:{}", r.id),
                "parent_of",
            );
        }
        if let Some(o) = &r.organization {
            edge(
                &mut g,
                format!("organization:{o}"),
                format!("resource:{}", r.id),
                "organization_resource",
            );
        }
    }
    for gr in &m.p.grants {
        edge(
            &mut g,
            gr.subject.clone(),
            format!("grant:{}", gr.id),
            "shared_with",
        );
        let kind = if gr.inherit {
            "grants_inherited"
        } else {
            "grants"
        };
        edge(
            &mut g,
            format!("grant:{}", gr.id),
            format!("resource:{}", gr.resource),
            kind,
        );
        if let Some(by) = &gr.delegated_by {
            edge(
                &mut g,
                format!("identity:{by}"),
                format!("grant:{}", gr.id),
                "delegates",
            );
        }
    }
    for d in &m.p.denies {
        edge(
            &mut g,
            d.subject.clone(),
            format!("deny:{}", d.id),
            "denied",
        );
        let kind = if d.inherit {
            "denies_inherited"
        } else {
            "denies"
        };
        edge(
            &mut g,
            format!("deny:{}", d.id),
            format!("resource:{}", d.resource),
            kind,
        );
    }
    for p in permissions.iter().filter(|p| p.decision != Decision::Deny) {
        let action = format!("action:{}#{}", p.resource, p.action);
        edge(
            &mut g,
            format!("resource:{}", p.resource),
            action.clone(),
            "action",
        );
        let kind = if p.decision == Decision::Allow {
            "effective_allow"
        } else {
            "effective_unknown"
        };
        edge(&mut g, format!("identity:{}", p.identity), action, kind);
    }
    g
}

/// Deterministic plan: the effective-permission matrix, one case per distinct relationship
/// class of every (operation, resource), and lifecycle probes for each declared change.
pub fn access_plan(a: &Assessment, now: u64) -> Result<AccessPlan, String> {
    let digest = assessment_digest(a)?;
    let p = a
        .access
        .clone()
        .ok_or("assessment declares no access policy")?;
    let model = Model {
        identities: &a.identities,
        p: p.clone(),
    };
    let mut permissions = Vec::new();
    let mut cases = Vec::new();
    let mut uncertainty = Vec::new();
    for r in &p.resources {
        for action in model.all_actions(&r.kind) {
            for i in &a.identities {
                permissions.push(model.evaluate(&i.id, &r.id, action, now));
            }
        }
        if !p.operations.iter().any(|o| o.kind == r.kind) {
            uncertainty.push(format!("resource {} has no declared operation; its permissions are modelled but untestable", r.id));
        }
    }
    for o in &p.operations {
        for r in p.resources.iter().filter(|r| r.kind == o.kind) {
            let mut classes = BTreeSet::new();
            for i in &a.identities {
                let perm = model.evaluate(&i.id, &r.id, &o.action, now);
                // One identity per (decision, relation, role, tenant side) class.
                let class = (
                    perm.decision,
                    perm.relation.clone(),
                    i.role.clone(),
                    i.tenant == r.tenant,
                );
                if !classes.insert(class) {
                    continue;
                }
                cases.push(AccessCase {
                    id: String::new(),
                    kind: "policy_matrix".into(),
                    operation: o.id.clone(),
                    method: o.method.clone(),
                    path: o.path.clone(),
                    resource: r.id.clone(),
                    identity_id: i.id.clone(),
                    action: o.action.clone(),
                    expected: perm.decision,
                    relation: perm.relation,
                    basis: perm.basis,
                    reason: perm.reason,
                });
            }
        }
    }
    if cases.len() > MAX_CASES {
        return Err(format!("access plan exceeds {MAX_CASES} cases"));
    }
    for (n, c) in cases.iter_mut().enumerate() {
        c.id = format!("access-{}", n + 1);
    }
    let mut lifecycle = Vec::new();
    for c in &p.changes {
        let mut after = model.clone();
        after.apply(&c.effect);
        let mut probes: Vec<LifecycleProbe> = Vec::new();
        // Probes use safe operations only: a change is verified by what it makes readable.
        // Allow→deny first (the security-relevant direction), then deny→allow.
        for want in [
            (Decision::Allow, Decision::Deny),
            (Decision::Deny, Decision::Allow),
        ] {
            for o in p.operations.iter().filter(|o| !o.mutating()) {
                for r in p.resources.iter().filter(|r| r.kind == o.kind) {
                    for i in &a.identities {
                        let b = model.evaluate(&i.id, &r.id, &o.action, now);
                        let x = after.evaluate(&i.id, &r.id, &o.action, now);
                        if probes.len() < MAX_LIFECYCLE_PROBES
                            && (b.decision, x.decision) == want
                            && !probes
                                .iter()
                                .any(|p| p.identity_id == i.id && p.resource == r.id)
                        {
                            probes.push(LifecycleProbe {
                                identity_id: i.id.clone(),
                                resource: r.id.clone(),
                                operation: o.id.clone(),
                                before: b.decision,
                                after: x.decision,
                                before_relation: b.relation,
                                after_relation: x.relation,
                            });
                        }
                    }
                }
            }
        }
        if probes.is_empty() {
            uncertainty.push(format!(
                "change {} alters no permission observable through a safe operation",
                c.id
            ));
        }
        if p.reset.is_none() {
            uncertainty.push(format!(
                "change {} needs a declared reset step and will be skipped",
                c.id
            ));
        }
        lifecycle.push(LifecycleScenario {
            id: format!("lifecycle-{}", lifecycle.len() + 1),
            change: c.id.clone(),
            effect: c.effect.label().into(),
            probes,
        });
    }
    let mutating_allowed = cases.iter().any(|c| {
        c.expected == Decision::Allow
            && p.operations
                .iter()
                .any(|o| o.id == c.operation && o.mutating())
    });
    if p.reset.is_none() && mutating_allowed {
        uncertainty.push(
            "allowed state-changing cases need a declared reset step and will be skipped".into(),
        );
    }
    let unknown = permissions
        .iter()
        .filter(|p| p.decision == Decision::Unknown)
        .count();
    if unknown > 0 {
        uncertainty.push(format!("{unknown} permission(s) are undecidable from the declared policy and will be reported as inconclusive"));
    }
    Ok(AccessPlan {
        digest,
        evaluated_ms: now,
        graph: graph(&model, &permissions),
        permissions,
        cases,
        lifecycle,
        uncertainty,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AccessResult {
    pub case_id: String,
    pub kind: String,
    pub identity_id: String,
    pub resource: String,
    pub action: String,
    pub operation: String,
    pub method: String,
    pub url: String,
    pub expected: Decision,
    pub relation: String,
    pub status: String,
    pub response_status: Option<u16>,
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ResourceAttestation {
    pub resource: String,
    /// `attested`, `mismatch`, `unavailable` or `undeclared`.
    pub status: String,
    pub detail: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccessReport {
    pub session_id: String,
    pub digest: String,
    pub started_ms: u64,
    pub finished_ms: u64,
    pub status: String,
    pub attestations: Vec<ResourceAttestation>,
    pub results: Vec<AccessResult>,
    pub findings: Vec<Finding>,
    pub requests_used: usize,
}

struct Runner<'a> {
    a: &'a Assessment,
    p: &'a RelationshipPolicy,
    policy: ScopePolicy,
    budget: RequestBudget,
    cancelled: Arc<AtomicBool>,
    approval: &'a Approval,
}
/// Outcome of one probe: status, HTTP status, reason, and whether oracle state changed.
type Probed = (String, Option<u16>, Option<String>, Option<bool>);
impl Runner<'_> {
    fn requester(&self, identity: &str) -> Result<ScopedRequester, String> {
        let i = self
            .a
            .identities
            .iter()
            .find(|i| i.id == identity)
            .ok_or("access identity missing")?;
        Ok(ScopedRequester::new(
            self.policy.clone(),
            i.auth.clone(),
            self.budget.clone(),
            self.cancelled.clone(),
        ))
    }
    fn step(&self, s: &HttpStep) -> Result<u16, String> {
        if self.approval.expires_ms < now_ms() {
            return Err("approval expired during execution".into());
        }
        let u = assert_path(&self.policy, &s.path)?;
        let body = (!s.body.is_null()).then(|| s.body.to_string());
        let r = self
            .requester(&s.actor)?
            .send(
                Method::from_bytes(s.method.as_bytes()).map_err(|e| e.to_string())?,
                &u,
                body.as_deref(),
                &[("Content-Type", "application/json")],
            )
            .map_err(|e| e.to_string())?;
        Ok(r.status)
    }
    fn reset(&self) -> Result<(), String> {
        let s = self.p.reset.as_ref().ok_or("no reset step declared")?;
        match self.step(s) {
            Ok(200..=299) => Ok(()),
            Ok(code) => Err(format!("reset step was rejected (HTTP {code})")),
            Err(e) => Err(format!("reset step failed: {e}")),
        }
    }
    /// Oracle readback of a resource, read by the reset actor or the resource's first owner.
    fn oracle(&self, r: &ResourceDecl) -> Result<Option<Value>, String> {
        let Some(path) = &r.oracle else {
            return Ok(None);
        };
        let reader = self
            .p
            .reset
            .as_ref()
            .map(|s| s.actor.clone())
            .or_else(|| r.owners.first().cloned())
            .ok_or("no identity can read the state oracle")?;
        let u = assert_path(&self.policy, &path.replace("{{resource}}", &r.reference))?;
        let resp = self
            .requester(&reader)?
            .get(&u)
            .map_err(|e| e.to_string())?;
        if !(200..300).contains(&resp.status) || resp.truncated {
            return Err("state oracle unavailable or truncated".into());
        }
        serde_json::from_slice(&resp.body)
            .map(Some)
            .map_err(|_| "state oracle returned invalid JSON".into())
    }
    fn attest(&self, r: &ResourceDecl, checks: &[Attest]) -> ResourceAttestation {
        let mut out = ResourceAttestation {
            resource: r.id.clone(),
            status: "undeclared".into(),
            detail: None,
        };
        match self.oracle(r) {
            Err(e) => {
                out.status = "unavailable".into();
                out.detail = Some(e);
            }
            Ok(None) => {}
            Ok(Some(v)) => {
                let bad: Vec<_> = checks
                    .iter()
                    .filter(|t| v.pointer(&t.pointer) != Some(&t.equals))
                    .map(|t| t.pointer.clone())
                    .collect();
                let exists = r
                    .exists_pointer
                    .as_ref()
                    .is_none_or(|p| v.pointer(p) == Some(&Value::Bool(true)));
                if bad.is_empty() && exists {
                    out.status = "attested".into();
                } else {
                    out.status = "mismatch".into();
                    out.detail = Some(if exists {
                        format!(
                            "oracle disagrees with the declared relationships at {}",
                            bad.join(", ")
                        )
                    } else {
                        "oracle does not attest that the resource exists".into()
                    });
                }
            }
        }
        out
    }
    fn probe(&self, o: &Operation, r: &ResourceDecl, identity: &str, expected: Decision) -> Probed {
        let path = o
            .path
            .replace("{{resource}}", &r.reference)
            .replace("{{tenant}}", &r.tenant);
        let attempt = (|| -> Result<_, String> {
            let u = assert_path(&self.policy, &path)?;
            if self.approval.expires_ms < now_ms() {
                return Err("approval expired during execution".into());
            }
            // A forbidden mutation is also judged by the oracle: a refusal that still
            // changed state is a finding.
            let before = if o.mutating() {
                self.oracle(r).ok().flatten()
            } else {
                None
            };
            let body = (!o.body.is_null())
                .then(|| o.body.to_string().replace("{{resource}}", &r.reference));
            let resp = self
                .requester(identity)?
                .send(
                    Method::from_bytes(o.method.as_bytes()).map_err(|e| e.to_string())?,
                    &u,
                    body.as_deref(),
                    &[("Content-Type", "application/json")],
                )
                .map_err(|e| e.to_string())?;
            let after = if before.is_some() {
                self.oracle(r).ok().flatten()
            } else {
                None
            };
            Ok((resp.status, before.zip(after).map(|(b, a)| b != a)))
        })();
        let (code, changed) = match attempt {
            Err(e) => return ("inconclusive".into(), None, Some(e), None),
            Ok(x) => x,
        };
        let allowed = (200..300).contains(&code);
        // A 404 hides a resource only when its oracle attested that it exists.
        let denied = [401, 403].contains(&code) || (code == 404 && r.exists_pointer.is_some());
        let (status, reason) = match expected {
            Decision::Unknown => ("inconclusive", Some("policy expectation unavailable".to_string())),
            Decision::Allow if allowed => ("passed", None),
            Decision::Deny if allowed || changed == Some(true) => ("failed", None),
            Decision::Deny if denied => ("passed", None),
            Decision::Allow if denied => (
                "inconclusive",
                Some("target denied access the declared policy allows (functional mismatch, not a security finding)".into()),
            ),
            _ if code == 404 => (
                "inconclusive",
                Some("404 without an oracle-attested existing resource is not authorization evidence".into()),
            ),
            _ => ("inconclusive", Some(format!("HTTP {code} is not authorization evidence"))),
        };
        (status.into(), Some(code), reason, changed)
    }
}

fn effect_resource(p: &RelationshipPolicy, e: &Effect) -> Option<String> {
    match e {
        Effect::Transfer { resource, .. }
        | Effect::AddOwner { resource, .. }
        | Effect::RemoveOwner { resource, .. } => Some(resource.clone()),
        Effect::Revoke { grant } => p
            .grants
            .iter()
            .find(|g| &g.id == grant)
            .map(|g| g.resource.clone()),
        Effect::Share { grant } => Some(grant.resource.clone()),
        Effect::SetRole { .. } | Effect::RemoveMembership { .. } => None,
    }
}

/// Executes an approved access plan. Each resource's declared relationships are attested
/// through its state oracle first; cases on an unattested resource stay inconclusive.
pub fn execute_access(
    a: &Assessment,
    plan: &AccessPlan,
    approval: &Approval,
    session_id: &str,
    cancelled: Arc<AtomicBool>,
    on_result: &mut impl FnMut(&AccessResult, usize) -> Result<(), String>,
) -> Result<AccessReport, String> {
    let policy = validate(a)?;
    let digest = assessment_digest(a)?;
    if plan.digest != digest
        || approval.digest != digest
        || approval.expires_ms < now_ms()
        || approval.expires_ms > now_ms() + 900_000
    {
        return Err("expired or mismatched access plan approval".into());
    }
    if session_id.is_empty()
        || session_id.len() > 96
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err("invalid session identifier".into());
    }
    let rebuilt = access_plan(a, plan.evaluated_ms)?;
    if rebuilt.cases != plan.cases || rebuilt.lifecycle != plan.lifecycle {
        return Err("access plan differs from the approved assessment".into());
    }
    let p = a
        .access
        .as_ref()
        .ok_or("assessment declares no access policy")?;
    let runner = Runner {
        a,
        p,
        policy: policy.clone(),
        budget: RequestBudget::new(policy.config().max_requests),
        cancelled: cancelled.clone(),
        approval,
    };
    let mutation_ok = a.scope.active_testing
        && a.scope.allow_non_idempotent_methods
        && a.synthetic_data_confirmed
        && approval.state_changes_approved;
    let started_ms = now_ms();
    let mut results = Vec::new();
    let mut findings = Vec::new();
    // A cancelled run sends nothing, not even the reset; every case is reported skipped.
    let live = !cancelled.load(Ordering::SeqCst);
    if live && p.reset.is_some() && mutation_ok {
        runner.reset()?;
    }
    let attestations: Vec<_> = p
        .resources
        .iter()
        .filter(|_| live)
        .map(|r| runner.attest(r, &r.attest))
        .collect();
    let attestation = |rid: &str| attestations.iter().find(|x| x.resource == rid);
    let finding =
        |rule: &str, case: &str, impact: String, expected: String, actual: String| Finding {
            id: hash(format!("{session_id}:{case}:{rule}")),
            rule: rule.into(),
            test_id: case.into(),
            timestamp_ms: now_ms(),
            confidence: "observed".into(),
            impact,
            expected,
            actual,
        };
    for c in &plan.cases {
        let o = p
            .operations
            .iter()
            .find(|o| o.id == c.operation)
            .ok_or("operation missing")?;
        let r = p
            .resources
            .iter()
            .find(|r| r.id == c.resource)
            .ok_or("resource missing")?;
        let mut res = AccessResult {
            case_id: c.id.clone(),
            kind: c.kind.clone(),
            identity_id: c.identity_id.clone(),
            resource: c.resource.clone(),
            action: c.action.clone(),
            operation: c.operation.clone(),
            method: c.method.clone(),
            url: o.path.replace("{{resource}}", &r.reference),
            expected: c.expected,
            relation: c.relation.clone(),
            status: "skipped".into(),
            response_status: None,
            reason: None,
            change: None,
            phase: None,
        };
        let att = attestation(&r.id);
        let skip = if cancelled.load(Ordering::SeqCst) {
            Some("cancelled".to_string())
        } else if c.expected == Decision::Unknown {
            res.status = "inconclusive".into();
            Some(format!(
                "policy expectation unavailable: {}",
                c.reason.clone().unwrap_or_default()
            ))
        } else if att.is_some_and(|x| !["attested", "undeclared"].contains(&x.status.as_str())) {
            res.status = "inconclusive".into();
            Some(format!(
                "declared relationships not attested: {}",
                att.and_then(|x| x.detail.clone()).unwrap_or_default()
            ))
        } else if o.mutating() && !mutation_ok {
            Some("state-changing tests require approved scope and synthetic sandbox".into())
        } else if o.mutating() && c.expected == Decision::Allow && p.reset.is_none() {
            Some("allowed state-changing case needs a declared reset step".into())
        } else {
            None
        };
        if let Some(reason) = skip {
            res.reason = Some(reason);
            on_result(&res, runner.budget.used())?;
            results.push(res);
            continue;
        }
        let (status, code, reason, changed) = runner.probe(o, r, &c.identity_id, c.expected);
        res.status = status;
        res.response_status = code;
        res.reason = reason;
        if res.status == "failed" {
            let same_tenant = a
                .identities
                .iter()
                .any(|i| i.id == c.identity_id && i.tenant == r.tenant);
            let refused = !code.is_some_and(|c| (200..300).contains(&c));
            let rule = if changed == Some(true) && refused {
                "unauthorized_state_change"
            } else {
                "object_authorization"
            };
            findings.push(finding(
                rule,
                &c.id,
                format!(
                    "{} identity ({}) could {} {} {}",
                    if same_tenant {
                        "A same-tenant"
                    } else {
                        "A cross-tenant"
                    },
                    c.relation,
                    c.action,
                    r.kind,
                    r.id
                ),
                format!("deny ({})", c.basis.join(" → ")),
                format!(
                    "HTTP {}{}",
                    code.unwrap_or_default(),
                    if changed == Some(true) {
                        ", oracle state changed"
                    } else {
                        ""
                    }
                ),
            ));
        }
        let reset_error = (o.mutating() && p.reset.is_some())
            .then(|| runner.reset().err())
            .flatten();
        on_result(&res, runner.budget.used())?;
        results.push(res);
        if let Some(e) = reset_error {
            // Never continue on state a failed reset may have left behind.
            return Err(format!(
                "access reset failed after {}; later cases would run on altered state: {e}",
                c.id
            ));
        }
    }
    for (scenario, change) in plan.lifecycle.iter().zip(&p.changes) {
        let op = |id: &str| p.operations.iter().find(|o| o.id == id);
        let record = |phase: &str,
                      probe: &LifecycleProbe,
                      status: &str,
                      code: Option<u16>,
                      reason: Option<String>| {
            let o = op(&probe.operation);
            let r = p.resources.iter().find(|r| r.id == probe.resource);
            let before = phase == "before";
            AccessResult {
                case_id: format!(
                    "{}-{phase}-{}-{}",
                    scenario.id, probe.identity_id, probe.resource
                ),
                kind: "lifecycle".into(),
                identity_id: probe.identity_id.clone(),
                resource: probe.resource.clone(),
                action: o.map(|o| o.action.clone()).unwrap_or_default(),
                operation: probe.operation.clone(),
                method: o.map(|o| o.method.clone()).unwrap_or_default(),
                url: o
                    .zip(r)
                    .map(|(o, r)| o.path.replace("{{resource}}", &r.reference))
                    .unwrap_or_default(),
                expected: if before { probe.before } else { probe.after },
                relation: if before {
                    probe.before_relation.clone()
                } else {
                    probe.after_relation.clone()
                },
                status: status.into(),
                response_status: code,
                reason,
                change: Some(change.id.clone()),
                phase: Some(phase.into()),
            }
        };
        let skip = if cancelled.load(Ordering::SeqCst) {
            Some("cancelled".to_string())
        } else if p.reset.is_none() {
            Some("lifecycle changes need a declared reset step".into())
        } else if !mutation_ok {
            Some("state-changing tests require approved scope and synthetic sandbox".into())
        } else {
            None
        };
        if let Some(reason) = skip {
            for probe in &scenario.probes {
                let r = record("after", probe, "skipped", None, Some(reason.clone()));
                on_result(&r, runner.budget.used())?;
                results.push(r);
            }
            continue;
        }
        let rows = (|| -> Result<Vec<AccessResult>, String> {
            runner.reset()?;
            let mut out = Vec::new();
            let mut preconditions = true;
            for probe in &scenario.probes {
                let o = op(&probe.operation).ok_or("operation missing")?;
                let r = p
                    .resources
                    .iter()
                    .find(|r| r.id == probe.resource)
                    .ok_or("resource missing")?;
                let (status, code, reason, _) =
                    runner.probe(o, r, &probe.identity_id, probe.before);
                preconditions &= status == "passed";
                out.push(record("before", probe, &status, code, reason));
            }
            let code = runner.step(&change.step)?;
            // Seeded predicates may legitimately change; only the post-change ones apply.
            let attested = effect_resource(p, &change.effect)
                .and_then(|id| p.resources.iter().find(|r| r.id == id))
                .filter(|_| !change.attest_after.is_empty())
                .map(|r| runner.attest(r, &change.attest_after));
            for probe in &scenario.probes {
                let o = op(&probe.operation).ok_or("operation missing")?;
                let r = p
                    .resources
                    .iter()
                    .find(|r| r.id == probe.resource)
                    .ok_or("resource missing")?;
                let row = if !(200..300).contains(&code) {
                    record(
                        "after",
                        probe,
                        "inconclusive",
                        None,
                        Some(format!("change step was rejected (HTTP {code})")),
                    )
                } else if !preconditions {
                    let why =
                        "pre-change access did not match the policy; the change cannot be judged";
                    record("after", probe, "inconclusive", None, Some(why.into()))
                } else if let Some(x) = attested.as_ref().filter(|x| x.status != "attested") {
                    let why = format!(
                        "oracle does not attest the change: {}",
                        x.detail.clone().unwrap_or_default()
                    );
                    record("after", probe, "inconclusive", None, Some(why))
                } else {
                    let (status, code, reason, _) =
                        runner.probe(o, r, &probe.identity_id, probe.after);
                    record("after", probe, &status, code, reason)
                };
                out.push(row);
            }
            runner.reset()?;
            Ok(out)
        })();
        match rows {
            Err(e) => {
                for probe in &scenario.probes {
                    let r = record("after", probe, "inconclusive", None, Some(e.clone()));
                    on_result(&r, runner.budget.used())?;
                    results.push(r);
                }
                // A failed reset may leave altered state behind: stop instead of building on it.
                if e.contains("reset") {
                    break;
                }
            }
            Ok(rows) => {
                for x in rows {
                    if x.status == "failed" && x.phase.as_deref() == Some("after") {
                        let rule = match scenario.effect.as_str() {
                            "revocation" => "revocation_not_enforced",
                            "ownership_transfer" | "owner_removed" => {
                                "ownership_transfer_not_enforced"
                            }
                            "role_change" => "role_change_not_enforced",
                            "membership_removal" => "membership_removal_not_enforced",
                            _ => "stale_permission",
                        };
                        findings.push(finding(
                            rule,
                            &x.case_id,
                            format!(
                                "Access survived a {} ({})",
                                scenario.effect.replace('_', " "),
                                change.id
                            ),
                            format!("{} denied to {} after the change", x.action, x.identity_id),
                            format!("HTTP {}", x.response_status.unwrap_or_default()),
                        ));
                    }
                    on_result(&x, runner.budget.used())?;
                    results.push(x);
                }
            }
        }
    }
    let status = if cancelled.load(Ordering::SeqCst) {
        "cancelled"
    } else if results
        .iter()
        .any(|r| ["skipped", "inconclusive"].contains(&r.status.as_str()))
    {
        "partial"
    } else {
        "completed"
    };
    Ok(AccessReport {
        session_id: session_id.into(),
        digest,
        started_ms,
        finished_ms: now_ms(),
        status: status.into(),
        attestations,
        results,
        findings,
        requests_used: runner.budget.used(),
    })
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AccessCoverageCell {
    pub planned: usize,
    pub tested: usize,
    pub passed: usize,
    pub failed: usize,
    pub inconclusive: usize,
    pub skipped: usize,
    pub unsupported: usize,
}
/// Coverage by identity, role, tenant side, relation, resource, action and lifecycle
/// effect. A case counts as `tested` only when a request produced a verdict.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AccessCoverage {
    pub dimensions: BTreeMap<String, BTreeMap<String, AccessCoverageCell>>,
    /// Why cases were not tested, with counts.
    pub reasons: BTreeMap<String, usize>,
}
pub fn access_coverage(
    a: &Assessment,
    plan: &AccessPlan,
    report: Option<&AccessReport>,
) -> AccessCoverage {
    let mut cov = AccessCoverage::default();
    let lifecycle: Vec<AccessCase> = plan
        .lifecycle
        .iter()
        .flat_map(|s| {
            s.probes.iter().map(move |p| AccessCase {
                id: format!("{}-after-{}-{}", s.id, p.identity_id, p.resource),
                kind: format!("lifecycle:{}", s.effect),
                operation: p.operation.clone(),
                method: String::new(),
                path: String::new(),
                resource: p.resource.clone(),
                identity_id: p.identity_id.clone(),
                action: String::new(),
                expected: p.after,
                relation: p.after_relation.clone(),
                basis: vec![],
                reason: None,
            })
        })
        .collect();
    let resources = a
        .access
        .as_ref()
        .map(|p| p.resources.as_slice())
        .unwrap_or(&[]);
    for c in plan.cases.iter().chain(&lifecycle) {
        let result = report.and_then(|r| r.results.iter().find(|x| x.case_id == c.id));
        let i = a.identities.iter().find(|i| i.id == c.identity_id);
        let tenant = resources
            .iter()
            .find(|r| r.id == c.resource)
            .map(|r| r.tenant.as_str());
        let side = match (i, tenant) {
            (Some(i), Some(t)) if i.tenant == t => "same_tenant",
            _ => "cross_tenant",
        };
        let mut keys = vec![
            ("identity", c.identity_id.clone()),
            ("role", i.map(|i| i.role.clone()).unwrap_or_default()),
            ("tenant", side.to_string()),
            ("relation", c.relation.clone()),
            ("resource", c.resource.clone()),
        ];
        match c.kind.strip_prefix("lifecycle:") {
            Some(effect) => keys.push(("lifecycle", effect.to_string())),
            None => keys.push(("action", c.action.clone())),
        }
        let status = result.map(|r| r.status.as_str());
        for (dim, key) in keys {
            let cell = cov
                .dimensions
                .entry(dim.into())
                .or_default()
                .entry(key)
                .or_default();
            cell.planned += 1;
            match status {
                _ if c.expected == Decision::Unknown => cell.unsupported += 1,
                Some("passed") => {
                    cell.tested += 1;
                    cell.passed += 1;
                }
                Some("failed") => {
                    cell.tested += 1;
                    cell.failed += 1;
                }
                Some("inconclusive") => cell.inconclusive += 1,
                _ => cell.skipped += 1,
            }
        }
        let reason = match result {
            None => Some("not executed".to_string()),
            Some(r) if !["passed", "failed"].contains(&r.status.as_str()) => r.reason.clone(),
            _ => None,
        };
        if let Some(reason) = reason {
            *cov.reasons.entry(reason).or_default() += 1;
        }
    }
    cov
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(id: &str, role: &str, tenant: &str) -> Identity {
        Identity {
            id: id.into(),
            role: role.into(),
            tenant: tenant.into(),
            synthetic: true,
            auth: AuthContext {
                bearer_token: (role != "anonymous").then(|| format!("t-{id}")),
                ..AuthContext::default()
            },
        }
    }
    fn assessment(policy: RelationshipPolicy) -> Assessment {
        let mut a: Assessment = serde_json::from_str(include_str!(
            "../../../../fixtures/p25-laravel-lab/contract.json"
        ))
        .unwrap();
        a.authorization.clear();
        a.workflows.clear();
        a.identities = vec![
            identity("alice", "user", "t1"),
            identity("bob", "user", "t1"),
            identity("cora", "user", "t1"),
            identity("dan", "user", "t1"),
            identity("eve", "user", "t1"),
            identity("adm", "admin", "t1"),
            identity("foreign", "user", "t2"),
            identity("root", "global_admin", "t2"),
            identity("anon", "anonymous", "t1"),
        ];
        a.access = Some(policy);
        a
    }
    fn policy() -> RelationshipPolicy {
        serde_json::from_value(serde_json::json!({
            "organizations":[{"id":"acme","tenant":"t1"}],
            "memberships":[
                {"identity":"cora","organization":"acme","role":"editor"},
                {"identity":"dan","organization":"acme","role":"viewer"}
            ],
            "role_actions":{"editor":["read","update"],"viewer":["read"]},
            "tenant_admin_actions":["read"],
            "global_admin_actions":["read","update","delete"],
            "resources":[
                {"id":"folder","kind":"doc","reference":"f1","tenant":"t1","organization":"acme","owners":["alice"]},
                {"id":"doc","kind":"doc","reference":"d1","tenant":"t1","organization":"acme","owners":["alice","bob"],"parent":"folder"},
                {"id":"secret","kind":"doc","reference":"d2","tenant":"t1","organization":"acme","owners":["alice"],"parent":"folder"},
                {"id":"team","kind":"doc","reference":"d3","tenant":"t1","organization":"acme","owners":["alice"],"visibility":"organization"}
            ],
            "grants":[
                {"id":"g-folder","subject":"identity:eve","resource":"folder","actions":["read"],"inherit":true},
                {"id":"g-org","subject":"organization:acme","resource":"doc","actions":["read","update"]},
                {"id":"g-old","subject":"identity:dan","resource":"secret","actions":["read"],"expires_ms":1000},
                {"id":"g-deleg","subject":"identity:dan","resource":"doc","actions":["delete"],"delegated_by":"eve"}
            ],
            "denies":[{"id":"no-secret","subject":"identity:eve","resource":"secret","actions":["read"]}],
            "operations":[
                {"id":"read","method":"GET","path":"/api/docs/{{resource}}","kind":"doc","action":"read"},
                {"id":"update","method":"PATCH","path":"/api/docs/{{resource}}","kind":"doc","action":"update"},
                {"id":"delete","method":"DELETE","path":"/api/docs/{{resource}}","kind":"doc","action":"delete"}
            ],
            "changes":[
                {"id":"revoke-eve","step":{"actor":"alice","method":"DELETE","path":"/api/shares/g-folder"},"effect":{"type":"revoke","grant":"g-folder"}},
                {"id":"give-team","step":{"actor":"alice","method":"POST","path":"/api/docs/d3/transfer"},"effect":{"type":"transfer","resource":"team","to":"bob"}},
                {"id":"remove-dan","step":{"actor":"alice","method":"DELETE","path":"/api/orgs/acme/members/dan"},"effect":{"type":"remove_membership","identity":"dan","organization":"acme"}}
            ],
            "reset":{"actor":"alice","method":"POST","path":"/api/lab/reset"}
        }))
        .unwrap()
    }
    const NOW: u64 = 10_000_000_000;
    fn decide(a: &Assessment, i: &str, r: &str, act: &str) -> Permission {
        Model {
            identities: &a.identities,
            p: a.access.clone().unwrap(),
        }
        .evaluate(i, r, act, NOW)
    }

    #[test]
    fn co_owners_share_access_and_tenant_is_not_ownership() {
        let a = assessment(policy());
        assert_eq!(decide(&a, "alice", "doc", "delete").relation, "co_owner");
        assert_eq!(decide(&a, "bob", "doc", "delete").decision, Decision::Allow);
        // Bob shares the tenant but neither owns the secret nor belongs to the organization.
        let p = decide(&a, "bob", "secret", "read");
        assert_eq!(
            (p.decision, p.relation.as_str()),
            (Decision::Deny, "same_tenant_non_owner")
        );
        assert_eq!(
            decide(&a, "foreign", "doc", "read").relation,
            "other_tenant"
        );
    }

    #[test]
    fn organization_grants_are_scoped_by_role() {
        let a = assessment(policy());
        let p = decide(&a, "cora", "doc", "update");
        assert_eq!(p.decision, Decision::Allow);
        assert!(
            p.basis.contains(&"membership:acme(editor)".to_string()),
            "{:?}",
            p.basis
        );
        let v = decide(&a, "dan", "doc", "update");
        assert_eq!(v.decision, Decision::Deny);
        assert!(v.reason.unwrap().contains("viewer lacks update"));
        assert_eq!(
            decide(&a, "dan", "team", "read").relation,
            "organization_member"
        );
        assert_eq!(decide(&a, "dan", "team", "update").decision, Decision::Deny);
    }

    #[test]
    fn inheritance_explicit_deny_and_expiry() {
        let a = assessment(policy());
        let p = decide(&a, "eve", "doc", "read");
        assert_eq!(
            (p.decision, p.relation.as_str()),
            (Decision::Allow, "inherited_share")
        );
        let d = decide(&a, "eve", "secret", "read");
        assert_eq!(
            (d.decision, d.relation.as_str()),
            (Decision::Deny, "explicit_deny")
        );
        let x = decide(&a, "dan", "secret", "read");
        assert_eq!(
            (x.decision, x.relation.as_str()),
            (Decision::Deny, "expired_grant")
        );
    }

    #[test]
    fn delegation_never_exceeds_the_delegator() {
        let a = assessment(policy());
        // Eve may only read; her delete delegation to Dan confers nothing.
        let p = decide(&a, "dan", "doc", "delete");
        assert_eq!(p.decision, Decision::Deny);
        assert!(p.reason.unwrap().contains("exceeds what eve may delegate"));
        let mut pol = policy();
        pol.grants[3].delegated_by = Some("bob".into());
        let a = assessment(pol);
        let p = decide(&a, "dan", "doc", "delete");
        assert_eq!(
            (p.decision, p.relation.as_str()),
            (Decision::Allow, "delegate")
        );
    }

    #[test]
    fn admins_are_bounded_and_anonymous_is_denied() {
        let a = assessment(policy());
        assert_eq!(decide(&a, "adm", "doc", "read").relation, "tenant_admin");
        assert_eq!(decide(&a, "adm", "doc", "delete").decision, Decision::Deny);
        assert_eq!(decide(&a, "root", "doc", "delete").relation, "global_admin");
        assert_eq!(decide(&a, "anon", "doc", "read").decision, Decision::Deny);
    }

    #[test]
    fn expiry_inside_the_window_is_unknown() {
        let mut pol = policy();
        pol.grants[2].expires_ms = Some(NOW + 60_000);
        let a = assessment(pol);
        assert_eq!(
            decide(&a, "dan", "secret", "read").decision,
            Decision::Unknown
        );
    }

    #[test]
    fn plan_is_deterministic_and_lifecycle_probes_follow_effects() {
        let a = assessment(policy());
        let p1 = access_plan(&a, NOW).unwrap();
        assert_eq!(p1, access_plan(&a, NOW).unwrap());
        assert!(
            p1.cases.len() < a.identities.len() * 4 * 3,
            "classes dedupe identities"
        );
        let revoke = &p1.lifecycle[0];
        assert_eq!(revoke.effect, "revocation");
        assert!(revoke.probes.iter().any(|p| p.identity_id == "eve"
            && p.before == Decision::Allow
            && p.after == Decision::Deny));
        let transfer = &p1.lifecycle[1];
        assert!(transfer
            .probes
            .iter()
            .any(|p| p.identity_id == "alice" && p.after == Decision::Deny));
        assert!(transfer
            .probes
            .iter()
            .any(|p| p.identity_id == "bob" && p.after == Decision::Allow));
        let removal = &p1.lifecycle[2];
        assert!(removal
            .probes
            .iter()
            .any(|p| p.identity_id == "dan" && p.resource == "team"));
        for kind in [
            "identity",
            "membership",
            "role",
            "resource",
            "grant",
            "deny",
            "action",
        ] {
            assert!(p1.graph.nodes.iter().any(|n| n.kind == kind), "{kind}");
        }
        assert!(p1.graph.edges.iter().any(|e| e.kind == "grants_inherited"));
    }

    #[test]
    fn invalid_policies_are_rejected() {
        let mut pol = policy();
        pol.denies.push(Deny {
            id: "x".into(),
            subject: "identity:alice".into(),
            resource: "doc".into(),
            actions: vec!["read".into()],
            inherit: false,
        });
        assert!(assessment_digest(&assessment(pol))
            .unwrap_err()
            .contains("owners cannot be denied"));
        let mut pol = policy();
        pol.resources[0].parent = Some("doc".into());
        assert!(assessment_digest(&assessment(pol)).is_err());
        let mut pol = policy();
        pol.operations[0].path = "https://evil.test/{{resource}}".into();
        assert!(assessment_digest(&assessment(pol)).is_err());
    }

    #[test]
    fn coverage_counts_unknown_as_unsupported_and_unexecuted_as_skipped() {
        let mut pol = policy();
        pol.grants[2].expires_ms = Some(NOW + 60_000);
        let a = assessment(pol);
        let plan = access_plan(&a, NOW).unwrap();
        let cov = access_coverage(&a, &plan, None);
        assert!(cov.dimensions["relation"]["time_limited_grant"].unsupported >= 1);
        assert_eq!(
            cov.dimensions["relation"]
                .values()
                .map(|c| c.tested)
                .sum::<usize>(),
            0
        );
        assert!(cov.reasons["not executed"] > 0);
    }
}
