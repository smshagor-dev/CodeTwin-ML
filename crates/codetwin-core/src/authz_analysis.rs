//! Authorization analysis (Stage 5.7, migration 0072).
//!
//! Finds security-sensitive endpoints / operations (admin access, privileged
//! APIs, payments, refunds, cashback, payouts, account modifications) and decides
//! whether an authorization guard **demonstrably applies** to the handler.
//!
//! The central rule is that guard PRESENCE, a guard-looking NAME, or a route
//! annotation alone never prove enforcement. A guard counts as applied only when
//! it structurally wraps the handler:
//!   * a known auth/authz DECORATOR or ANNOTATION on the declaration itself, or
//!   * an in-body authorization check that DOMINATES the sensitive operation
//!     (appears before it in the same function body).
//!
//! A guard that merely exists elsewhere, or an authz token that does not clearly
//! gate the operation, is recorded as `partial`/`ambiguous` and is NOT treated as
//! enforcement — and is NOT emitted as a confirmed finding.
//!
//! Only a **missing** guard on a sensitive operation (and a narrow IDOR pattern)
//! produces a finding, at **rung-3 (potential)** — structurally no guard protects
//! the operation, but static analysis cannot prove the endpoint is reachable
//! unauthenticated at run time, so it is never rung-4/5 and never auto-confirmed.

use crate::cross_language::blank_comments;
use crate::identity::deterministic_id;
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

pub const ANALYZER_ID: &str = "authz";
pub const ANALYZER_VERSION: &str = "authz-v1";

pub const RUN_PENDING: &str = "pending";
pub const RUN_RUNNING: &str = "running";
pub const RUN_COMPLETED: &str = "completed";
pub const RUN_PARTIAL: &str = "partial";
pub const RUN_FAILED: &str = "failed";
pub const RUN_UNAVAILABLE: &str = "unavailable";

/// Evidence rung (see security_flow). Missing-guard findings are rung-3; a guard
/// crossing is never auto-confirmed (no rung-5).
pub const RUNG_POTENTIAL: i64 = 3;

#[derive(Debug, Clone)]
pub struct SourceFile<'a> {
    pub relative_path: &'a str,
    pub language: &'a str,
    pub content: &'a str,
    pub content_hash: &'a str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuthzFinding {
    pub relative_path: String,
    pub language: String,
    pub function_name: Option<String>,
    pub handler_line: Option<i64>,
    pub route_method: Option<String>,
    pub route_template: Option<String>,
    pub sensitive_operation: String,
    pub operation_line: Option<i64>,
    pub operation_evidence: String,
    pub finding_class: String,
    pub guard_state: String,
    pub guards_json: Option<String>,
    pub confidence_rung: i64,
    pub cwe: Option<String>,
    pub source_content_hash: String,
    pub evidence: String,
    pub resolution_detail: Option<String>,
}

// ---- vocabularies ----

/// Sensitive-operation tokens → category. Word-boundary matched on blanked code.
fn sensitive_op_specs() -> Vec<(Regex, &'static str)> {
    // Payment/refund verbs commonly appear as a suffix of a compound identifier
    // (`process_refund`, `issueRefund`), so they are matched case-insensitively as
    // a substring; the admin/account tokens below are already full identifiers.
    let spec: &[(&str, &str)] = &[
        (r"(?i)refund", "refund"),
        (r"(?i)chargeback", "refund"),
        (r"(?i)cashback", "cashback"),
        (r"(?i)payout", "payment"),
        (
            r"\b(?:process_payment|processPayment|capture_payment|capturePayment|charge_card|chargeCard|charge_customer|chargeCustomer)\b",
            "payment",
        ),
        (
            r"\b(?:transfer_funds|transferFunds|wire_transfer|wireTransfer|withdraw(?:al)?)\b",
            "payment",
        ),
        (
            r"\b(?:credit_account|creditAccount|debit_account|debitAccount)\b",
            "payment",
        ),
        (
            r"\b(?:make_admin|makeAdmin|grant_admin|grantAdmin|promote_to_admin|promoteToAdmin|add_admin|set_superuser|setSuperuser)\b",
            "admin_access",
        ),
        (
            r"\b(?:set_role|setRole|update_role|updateRole|assign_role|assignRole|grant_permission|grantPermission|revoke_permission|revokePermission)\b",
            "account_modification",
        ),
        (
            r"\b(?:delete_user|deleteUser|remove_user|removeUser|deactivate_account|deactivateAccount|disable_user|disableUser|reset_password|resetPassword|change_password|changePassword|update_email|updateEmail)\b",
            "account_modification",
        ),
    ];
    spec.iter()
        .map(|(p, c)| (Regex::new(p).expect("sensitive op re"), *c))
        .collect()
}

/// A route path (from a decorator/annotation) → sensitive category, or None.
fn route_sensitivity(path: &str) -> Option<&'static str> {
    let p = path.to_ascii_lowercase();
    if p.contains("/admin") || p.contains("/superuser") {
        Some("admin_access")
    } else if p.contains("/refund") {
        Some("refund")
    } else if p.contains("/cashback") {
        Some("cashback")
    } else if p.contains("/payout")
        || p.contains("/payment")
        || p.contains("/charge")
        || p.contains("/transfer")
        || p.contains("/withdraw")
    {
        Some("payment")
    } else if p.contains("/role") || p.contains("/permission") || p.contains("/deactivate") {
        Some("account_modification")
    } else {
        None
    }
}

/// The kind of protection a guard provides.
///
/// This distinction matters: proving the caller is *logged in*
/// (`Authentication`) is not the same as proving they are allowed to perform a
/// *specific privileged operation* (`Authorization`). A refund or admin action
/// guarded only by authentication is still reachable by any authenticated user,
/// so it is reported (as `authentication_only`) rather than treated as enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardKind {
    Authentication,
    Authorization,
}

/// Classify a decorator/annotation (by name, with its raw source text available
/// to disambiguate parameterized attributes like `[Authorize(Roles="Admin")]`).
/// Returns `None` when the name is not a recognized guard.
fn decorator_guard_kind(name: &str, raw: &str) -> Option<GuardKind> {
    let last = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
    let raw_l = raw.to_ascii_lowercase();
    let names_role = raw_l.contains("role") || raw_l.contains("policy") || raw_l.contains("perm");
    match last.as_str() {
        // Authentication-only: establishes identity, not operation-level rights.
        "login_required" | "requires_auth" | "auth_required" | "authenticated" | "jwt_required"
        | "token_required" | "is_authenticated" | "isauthenticated" | "authenticate"
        | "authenticate_user" => Some(GuardKind::Authentication),
        // `[Authorize]` / `@Authorize` (ASP.NET, generic) is authentication unless
        // it names a role or policy, in which case it is operation authorization.
        "authorize" | "authorized" => {
            if names_role {
                Some(GuardKind::Authorization)
            } else {
                Some(GuardKind::Authentication)
            }
        }
        // Everything else recognized gates on a role / permission / policy.
        "admin_required"
        | "require_admin"
        | "staff_member_required"
        | "permission_required"
        | "permissions_required"
        | "roles_required"
        | "role_required"
        | "requires_role"
        | "require_role"
        | "requires_permission"
        | "has_permission"
        | "has_role"
        | "preauthorize"
        | "postauthorize"
        | "secured"
        | "rolesallowed"
        | "denyall"
        | "useguards"
        | "roles" => Some(GuardKind::Authorization),
        _ => None,
    }
}

/// Decorator/annotation names (bare, no `@`) that are recognized AUTH/AUTHZ
/// guards applied to a declaration.
fn is_guard_decorator(name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
    matches!(
        last.as_str(),
        "login_required"
            | "requires_auth"
            | "auth_required"
            | "authenticated"
            | "jwt_required"
            | "token_required"
            | "admin_required"
            | "require_admin"
            | "staff_member_required"
            | "permission_required"
            | "permissions_required"
            | "roles_required"
            | "role_required"
            | "requires_role"
            | "require_role"
            | "requires_permission"
            | "has_permission"
            | "has_role"
            | "preauthorize"
            | "postauthorize"
            | "secured"
            | "rolesallowed"
            | "denyall"
            | "authorize"
            | "authorized"
            // NestJS (TypeScript) guard decorators.
            | "useguards"
            | "roles"
    )
}

/// In-body check regexes. An authorization check references a role / permission
/// / ownership token; an authentication check references only identity presence.
/// `control` restricts both to control statements. Heuristic but conservative.
///
/// Returns `(authz_identity, authn_identity, control)`. A line is classified as
/// an authorization check if it matches `authz_identity`; failing that, an
/// authentication check if it matches `authn_identity` — authorization wins when
/// both match (e.g. `if not current_user.is_admin`).
fn authz_regexes() -> (Regex, Regex, Regex) {
    let authz_identity = Regex::new(
        r"(?i)(\bis_admin\b|\bisadmin\b|\bis_staff\b|\bis_superuser\b|\bhas_role\b|\bhasrole\b|\bhas_permission\b|\bhaspermission\b|\bcheck_permission\b|\bcheckpermission\b|\brequire_permission\b|\bcan_access\b|\bcan\?|\badmin\?|\bauthorize!|user\.role|user\.is_admin|\baccessdenied\b|\baccess_denied\b|\bforbidden\b|\bowner_id\b|\bbelongs_to\b|\bis_owner\b|\bisowner\b|\bowned_by\b|hasauthority|hasrole)",
    )
    .expect("authz identity re");
    let authn_identity = Regex::new(
        r"(?i)(\bcurrent_user\b|\bcurrentuser\b|request\.user|req\.user|g\.user|session\.user|\bis_authenticated\b|\bisauthenticated\b|\bgetprincipal\b|\bsecuritycontext\b|ctx\.user|\bunauthorized\b|\blogged_in\b|\bsigned_in\b)",
    )
    .expect("authn identity re");
    let control = Regex::new(r"(?i)(\b(?:if|unless|abort|raise|throw|return|assert|guard|require|head|redirect)\b|authorize!|authorize\b)").expect("control re");
    (authz_identity, authn_identity, control)
}

/// A user-controlled identifier source (for the IDOR pattern).
fn user_id_source_re() -> Regex {
    Regex::new(
        r"(?i)(request\.(?:args|form|values|json|view_args|GET|POST)|req\.(?:params|query|body)|r\.(?:FormValue|URL\.Query|PathValue)|getparameter|pathvariable|requestparam)",
    )
    .expect("user id source re")
}

/// An object access keyed by an identifier (the sink of an IDOR).
fn object_access_re() -> Regex {
    Regex::new(
        r"(?i)(\.get\s*\(|\.find\s*\(|\.find_by_id\s*\(|\.findbyid\s*\(|\.get_object_or_404\s*\(|objects\.get\s*\(|\.query\s*\(|findone|find_one|where\s*\(|get_by_id|getbyid|\.load\s*\()",
    )
    .expect("object access re")
}

/// An ownership comparison (defuses IDOR): the accessed object/id is compared to
/// the authenticated principal.
fn ownership_re() -> Regex {
    Regex::new(
        r"(?i)(current_user|request\.user|req\.user|g\.user|session|\.owner|owner_id|user_id\s*==|\.user_id|belongs_to|is_owner|isowner|owned_by|principal)",
    )
    .expect("ownership re")
}

fn indent_width(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

/// A function/method unit: its declaration, body line range and the decorator /
/// annotation lines attached to the declaration.
struct Unit {
    name: String,
    decl_idx: usize,
    body_start: usize,
    body_end: usize,
    decorators: Vec<String>,
    /// Raw (trimmed) source text of each decorator/annotation, index-aligned with
    /// `decorators`. Lets guard classification inspect attribute arguments such as
    /// `[Authorize(Roles = "Admin")]` that a bare name does not reveal.
    decorator_raw: Vec<String>,
    route_path: Option<String>,
    route_method: Option<String>,
}

impl Unit {
    /// The strongest guard kind demonstrably applied to this declaration by a
    /// decorator/annotation (authorization outranks authentication).
    fn decorator_guard_kind(&self) -> Option<GuardKind> {
        let mut kind = None;
        for (name, raw) in self.decorators.iter().zip(self.decorator_raw.iter()) {
            match decorator_guard_kind(name, raw) {
                Some(GuardKind::Authorization) => return Some(GuardKind::Authorization),
                Some(GuardKind::Authentication) => kind = Some(GuardKind::Authentication),
                None => {}
            }
        }
        kind
    }
}

fn lang_family(language: &str) -> &'static str {
    match language {
        "Python" => "python",
        "JavaScript" | "TypeScript" | "Go" | "Java" | "C#" => "brace",
        _ => "other",
    }
}

/// Extract Python units (def + indentation body) with their decorators.
fn python_units(lines: &[&str]) -> Vec<Unit> {
    let def_re = Regex::new(r"^(\s*)def\s+([A-Za-z_]\w*)\s*\(").expect("def re");
    let dec_re = Regex::new(r"^\s*@\s*([\w.]+)").expect("dec re");
    let route_re =
        Regex::new(r#"@\s*[\w.]*\.?(route|get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]"#)
            .expect("route re");
    let mut units = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(caps) = def_re.captures(line) else {
            continue;
        };
        let def_indent = caps[1].len();
        let name = caps[2].to_string();
        let mut decorators = Vec::new();
        let mut decorator_raw = Vec::new();
        let mut route_path = None;
        let mut route_method = None;
        let mut j = i;
        while j > 0 {
            let prev = lines[j - 1];
            if prev.trim().is_empty() {
                j -= 1;
                continue;
            }
            if let Some(d) = dec_re.captures(prev) {
                decorators.push(d[1].to_string());
                decorator_raw.push(prev.trim().to_string());
                if let Some(r) = route_re.captures(prev) {
                    route_method = Some(r[1].to_ascii_uppercase());
                    route_path = Some(r[2].to_string());
                }
                j -= 1;
            } else {
                break;
            }
        }
        let mut end = lines.len();
        for (k, l) in lines.iter().enumerate().skip(i + 1) {
            if l.trim().is_empty() {
                continue;
            }
            if indent_width(l) <= def_indent && !dec_re.is_match(l) {
                end = k;
                break;
            }
        }
        units.push(Unit {
            name,
            decl_idx: i,
            body_start: i + 1,
            body_end: end,
            decorators,
            decorator_raw,
            route_path,
            route_method,
        });
    }
    units
}

/// Extract brace-language units (JS/TS, Go, Java) via a header regex + brace
/// matching, collecting annotation lines above (Java).
fn brace_units(blanked: &str, lines: &[&str], language: &str) -> Vec<Unit> {
    let header_res: Vec<Regex> = match language {
        // C# method declarations look like Java's (access modifier + return type
        // + name(params) {), so they share the header pattern.
        "Java" | "C#" => vec![Regex::new(
            r"^\s*(?:public|protected|private)[\w\s<>\[\],.]*\s([A-Za-z_]\w*)\s*\([^;{}]*\)[^;{}]*\{",
        )
        .expect("java header")],
        "Go" => vec![Regex::new(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(").expect("go header")],
        _ => vec![
            Regex::new(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(")
                .expect("js fn"),
            Regex::new(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{")
                .expect("js arrow"),
            Regex::new(r"^\s*(?:async\s+)?([A-Za-z_]\w*)\s*\([^)]*\)\s*\{").expect("js method"),
        ],
    };
    let ann_re = Regex::new(r#"^\s*@\s*([\w.]+)(?:\s*\(\s*(?:value\s*=\s*)?['"]?([^'")]*)['"]?)?"#)
        .expect("ann re");
    // C# attributes: `[Authorize]`, `[Authorize(Roles = "Admin")]`, `[HttpGet]`.
    let attr_re =
        Regex::new(r#"^\s*\[\s*([\w.]+)(?:\s*\(\s*['"]?([^'")]*)['"]?)?"#).expect("attr re");
    let line_starts = line_start_offsets(lines);
    let chars: Vec<char> = blanked.chars().collect();
    let mut units = Vec::new();
    'lines: for (i, line) in lines.iter().enumerate() {
        let mut name = None;
        for re in &header_res {
            if let Some(c) = re.captures(line) {
                name = Some(c[1].to_string());
                break;
            }
        }
        let Some(name) = name else { continue };
        if matches!(
            name.as_str(),
            "if" | "for" | "while" | "switch" | "catch" | "return"
        ) {
            continue;
        }
        let from = line_starts[i];
        let mut k = from;
        while k < chars.len() && chars[k] != '{' {
            if chars[k] == ';' {
                continue 'lines;
            }
            k += 1;
        }
        if k >= chars.len() {
            continue;
        }
        let mut depth = 0i32;
        let mut end_byte = chars.len();
        for (idx, c) in chars.iter().enumerate().skip(k) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end_byte = idx;
                        break;
                    }
                }
                _ => {}
            }
        }
        let body_start = line_index_of(&line_starts, k) + 1;
        let body_end = (line_index_of(&line_starts, end_byte) + 1).min(lines.len());
        let mut decorators = Vec::new();
        let mut decorator_raw = Vec::new();
        let mut route_path = None;
        let mut route_method = None;
        let mut j = i;
        while j > 0 {
            let prev = lines[j - 1];
            if prev.trim().is_empty() {
                j -= 1;
                continue;
            }
            if let Some(a) = ann_re.captures(prev).or_else(|| attr_re.captures(prev)) {
                let anno = a[1].to_string();
                if let Some(path) = a
                    .get(2)
                    .map(|m| m.as_str().to_string())
                    .filter(|s| s.starts_with('/'))
                {
                    route_path = Some(path);
                    route_method = java_route_method(&anno);
                }
                decorators.push(anno);
                decorator_raw.push(prev.trim().to_string());
                j -= 1;
            } else {
                break;
            }
        }
        units.push(Unit {
            name,
            decl_idx: i,
            body_start,
            body_end,
            decorators,
            decorator_raw,
            route_path,
            route_method,
        });
    }
    units
}

fn java_route_method(anno: &str) -> Option<String> {
    let last = anno.rsplit('.').next().unwrap_or(anno);
    match last {
        "GetMapping" => Some("GET".into()),
        "PostMapping" => Some("POST".into()),
        "PutMapping" => Some("PUT".into()),
        "DeleteMapping" => Some("DELETE".into()),
        "PatchMapping" => Some("PATCH".into()),
        _ => None,
    }
}

fn line_start_offsets(lines: &[&str]) -> Vec<usize> {
    let mut starts = Vec::with_capacity(lines.len());
    let mut acc = 0usize;
    for l in lines {
        starts.push(acc);
        acc += l.chars().count() + 1; // + newline
    }
    starts
}

fn line_index_of(line_starts: &[usize], char_offset: usize) -> usize {
    match line_starts.binary_search(&char_offset) {
        Ok(i) => i,
        Err(i) => i.saturating_sub(1),
    }
}

/// Analyze every supported file and return authorization findings.
pub fn analyze(files: &[SourceFile]) -> Vec<AuthzFinding> {
    let op_specs = sensitive_op_specs();
    let (authz_id_re, authn_id_re, control_re) = authz_regexes();
    let uid_re = user_id_source_re();
    let obj_re = object_access_re();
    let own_re = ownership_re();
    let mut findings = Vec::new();

    // Ruby (Rails) uses class-level `before_action` callbacks and inheritance
    // rather than per-declaration decorators, so it has a dedicated analyzer.
    findings.extend(analyze_ruby(files, &op_specs, &uid_re, &obj_re, &own_re));

    for file in files {
        let family = lang_family(file.language);
        if family == "other" {
            continue;
        }
        let blanked = blank_comments(file.content, file.language);
        let lines: Vec<&str> = blanked.lines().collect();
        let units = match family {
            "python" => python_units(&lines),
            _ => brace_units(&blanked, &lines, file.language),
        };

        for unit in &units {
            let body = &lines[unit.body_start.min(lines.len())..unit.body_end.min(lines.len())];

            // 1) Sensitivity: a sensitive route, or a sensitive op token in the body.
            let mut sensitive: Option<(&'static str, i64, String)> = None;
            if let Some(path) = &unit.route_path {
                if let Some(cat) = route_sensitivity(path) {
                    sensitive = Some((cat, (unit.decl_idx + 1) as i64, format!("route {path}")));
                }
            }
            for (li, l) in body.iter().enumerate() {
                let mut found = false;
                for (re, cat) in &op_specs {
                    if re.is_match(l) {
                        sensitive =
                            Some((cat, (unit.body_start + li + 1) as i64, l.trim().to_string()));
                        found = true;
                        break;
                    }
                }
                if found {
                    break;
                }
            }
            // IDOR is evaluated for EVERY unit (an unguarded object-by-user-id
            // read is a bypass risk even without a payment/admin verb).
            let reads_user_id = body.iter().any(|l| uid_re.is_match(l));
            // An object access keyed by an id — but NOT a `.get()`/`.query()` on the
            // request object itself (that is a source read, not an object lookup).
            let object_access = body
                .iter()
                .any(|l| obj_re.is_match(l) && !uid_re.is_match(l));

            if sensitive.is_none() && !(reads_user_id && object_access) {
                continue; // neither a sensitive operation nor an IDOR shape
            }

            let decl_line = (unit.decl_idx + 1) as i64;
            // The operation line that a guard must dominate: the sensitive-op line
            // if any, else the first object-access line (IDOR), else the decl.
            let op_line = sensitive.as_ref().map(|s| s.1).unwrap_or_else(|| {
                body.iter()
                    .enumerate()
                    .find(|(_, l)| obj_re.is_match(l))
                    .map(|(li, _)| (unit.body_start + li + 1) as i64)
                    .unwrap_or(decl_line)
            });

            // 2) Guard applicability. Structural only: a known decorator/annotation
            // ON the declaration, or an in-body check that dominates the operation.
            // Authorization (role/permission/ownership) and authentication (logged
            // in) are tracked SEPARATELY — a sensitive operation protected only by
            // authentication is not authorized, only identified.
            let decorator_kind = unit.decorator_guard_kind();
            let decorator_authz = decorator_kind == Some(GuardKind::Authorization);
            let decorator_authn = decorator_kind == Some(GuardKind::Authentication);
            let (mut authz_before, mut authz_any) = (false, false);
            let (mut authn_before, mut authn_any) = (false, false);
            for (li, l) in body.iter().enumerate() {
                if !control_re.is_match(l) {
                    continue;
                }
                let dominates = (unit.body_start + li + 1) as i64 <= op_line;
                if authz_id_re.is_match(l) {
                    authz_any = true;
                    authz_before |= dominates;
                } else if authn_id_re.is_match(l) {
                    authn_any = true;
                    authn_before |= dominates;
                }
            }
            let authz_applies = decorator_authz || authz_before;
            let authn_applies = decorator_authn || authn_before;
            let in_body_guard_any = authz_any || authn_any;
            let guards: Vec<String> = unit
                .decorators
                .iter()
                .filter(|d| is_guard_decorator(d))
                .cloned()
                .collect();
            // `enforced`  = operation-level authorization demonstrably applies.
            // `authenticated` = only authentication applies (reported separately).
            // `partial`   = a check exists but does not dominate the operation.
            // `missing`   = no guard at all.
            let guard_state = if authz_applies {
                "enforced"
            } else if authn_applies {
                "authenticated"
            } else if in_body_guard_any {
                "partial"
            } else {
                "missing"
            };
            // Only an authorization guard (role/permission/ownership) defuses an
            // IDOR; mere authentication does not — any logged-in user could still
            // reach another principal's object.
            let has_ownership = body.iter().any(|l| own_re.is_match(l)) || authz_applies;

            // 3) IDOR: a user-controlled id into an object access with no ownership
            // check anywhere in the body (narrow, conservative). CWE-639.
            if reads_user_id && object_access && !has_ownership {
                findings.push(AuthzFinding {
                    relative_path: file.relative_path.to_string(),
                    language: file.language.to_string(),
                    function_name: Some(unit.name.clone()),
                    handler_line: Some(decl_line),
                    route_method: unit.route_method.clone(),
                    route_template: unit.route_path.clone(),
                    sensitive_operation: sensitive
                        .as_ref()
                        .map(|s| s.0.to_string())
                        .unwrap_or_else(|| "resource_access".to_string()),
                    operation_line: Some(op_line),
                    operation_evidence: "user-controlled identifier used to access an object"
                        .to_string(),
                    finding_class: "idor".to_string(),
                    guard_state: "missing".to_string(),
                    guards_json: None,
                    confidence_rung: RUNG_POTENTIAL,
                    cwe: Some("CWE-639".to_string()),
                    source_content_hash: file.content_hash.to_string(),
                    evidence: format!(
                        "{}() reads a user-controlled identifier and accesses an object by it with no ownership check — possible IDOR",
                        unit.name
                    ),
                    resolution_detail: Some(
                        "no ownership/authorization comparison found in the handler body; potential (rung-3), not a confirmed bypass".to_string(),
                    ),
                });
            }

            // 4) Missing (or authentication-only) authorization on a sensitive op.
            if let Some((category, s_op_line, op_evidence)) = &sensitive {
                if guard_state == "missing" || guard_state == "authenticated" {
                    let guards_json = serde_json::to_string(&serde_json::json!({
                        "decorators": unit.decorators,
                        "recognized_guards": guards,
                        "authorization_check": authz_any,
                        "authentication_check": authn_any,
                        "dominates_operation": authz_before || authn_before,
                    }))
                    .ok();
                    let (finding_class, evidence, resolution_detail) = if guard_state
                        == "authenticated"
                    {
                        (
                            "authentication_only",
                            format!(
                                "the {category} operation in {}() is protected by authentication but no role/ownership authorization is applied — any authenticated caller can perform it",
                                unit.name
                            ),
                            "the handler requires a logged-in caller but performs no operation-specific role or ownership check; potential (rung-3), not a confirmed bypass",
                        )
                    } else {
                        (
                            "missing_authorization",
                            format!(
                                "the {category} operation in {}() has no authorization guard applied to the handler",
                                unit.name
                            ),
                            "no guard decorator/annotation on the declaration and no in-body authorization check dominates the operation; potential (rung-3), not a confirmed bypass",
                        )
                    };
                    findings.push(AuthzFinding {
                        relative_path: file.relative_path.to_string(),
                        language: file.language.to_string(),
                        function_name: Some(unit.name.clone()),
                        handler_line: Some(decl_line),
                        route_method: unit.route_method.clone(),
                        route_template: unit.route_path.clone(),
                        sensitive_operation: category.to_string(),
                        operation_line: Some(*s_op_line),
                        operation_evidence: op_evidence.clone(),
                        finding_class: finding_class.to_string(),
                        guard_state: guard_state.to_string(),
                        guards_json,
                        confidence_rung: RUNG_POTENTIAL,
                        cwe: Some("CWE-862".to_string()),
                        source_content_hash: file.content_hash.to_string(),
                        evidence,
                        resolution_detail: Some(resolution_detail.to_string()),
                    });
                }
            }
        }
    }

    findings.sort_by(|a, b| {
        (
            &a.relative_path,
            a.handler_line,
            &a.finding_class,
            &a.sensitive_operation,
        )
            .cmp(&(
                &b.relative_path,
                b.handler_line,
                &b.finding_class,
                &b.sensitive_operation,
            ))
    });
    findings.dedup();
    findings
}

// ---- Ruby (Rails) authorization ----
//
// Rails expresses authorization with class-level `before_action` callbacks that
// apply to a controller's actions (optionally narrowed by `only:`/`except:`),
// inherited down the `<` superclass chain and removable by `skip_before_action`.
// None of that fits the per-declaration decorator model used for the other
// languages, so Ruby has its own extractor. The analyzer is lexical (consistent
// with the rest of this module); block nesting is tracked by `def`/`class`/`end`.

/// A `before_action`/`skip_before_action` callback with its action filters.
#[derive(Debug, Clone)]
struct RubyCallback {
    name: String,
    only: Vec<String>,
    except: Vec<String>,
}

impl RubyCallback {
    /// Whether this callback is in force for the given action method.
    fn applies_to(&self, action: &str) -> bool {
        if !self.only.is_empty() && !self.only.iter().any(|a| a == action) {
            return false;
        }
        if self.except.iter().any(|a| a == action) {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone)]
struct RubyMethod {
    name: String,
    decl_idx: usize,
    body_start: usize,
    body_end: usize,
}

#[derive(Debug, Clone)]
struct RubyClass {
    name: String,
    parent: Option<String>,
    before: Vec<RubyCallback>,
    skip: Vec<RubyCallback>,
    methods: Vec<RubyMethod>,
    file_idx: usize,
}

/// Classify a Rails callback name as authentication vs authorization (vs not a
/// guard at all). Conservative substring matching on the callback identifier.
fn ruby_guard_kind(name: &str) -> Option<GuardKind> {
    let n = name.trim_end_matches(['!', '?']).to_ascii_lowercase();
    if n.contains("admin")
        || n.contains("role")
        || n.contains("permission")
        || n.contains("authorize")
        || n.contains("authorise")
        || n.contains("owner")
        || n.contains("staff")
        || n.contains("privilege")
        || n.contains("policy")
        || n.starts_with("can_")
        || n.contains("ensure_")
    {
        Some(GuardKind::Authorization)
    } else if n.contains("authenticate")
        || n.contains("authentication")
        || n.contains("login")
        || n.contains("logged_in")
        || n.contains("signed_in")
        || n.contains("require_user")
        || n.contains("current_user")
        || n.contains("verify_user")
        || n.contains("require_login")
    {
        Some(GuardKind::Authentication)
    } else {
        None
    }
}

/// Extract `:symbol` tokens (Ruby symbols) from a fragment.
fn ruby_symbols(fragment: &str) -> Vec<String> {
    let re = Regex::new(r":([A-Za-z_]\w*[!?]?)").expect("ruby symbol re");
    re.captures_iter(fragment)
        .map(|c| c[1].to_string())
        .collect()
}

/// Parse the argument tail of a `before_action`/`skip_before_action` line into
/// its callbacks, each carrying any shared `only:`/`except:` filter.
fn parse_ruby_callbacks(tail: &str) -> Vec<RubyCallback> {
    let only_pos = tail.find("only:");
    let except_pos = tail.find("except:");
    let seg = |start: usize| -> String {
        let end = [only_pos, except_pos]
            .iter()
            .flatten()
            .copied()
            .filter(|&p| p > start)
            .min()
            .unwrap_or(tail.len());
        tail[start..end].to_string()
    };
    let first_kw = [only_pos, except_pos].iter().flatten().copied().min();
    let cb_seg = &tail[..first_kw.unwrap_or(tail.len())];
    let names = ruby_symbols(cb_seg);
    let only = only_pos.map(|p| ruby_symbols(&seg(p))).unwrap_or_default();
    let except = except_pos
        .map(|p| ruby_symbols(&seg(p)))
        .unwrap_or_default();
    names
        .into_iter()
        .map(|name| RubyCallback {
            name,
            only: only.clone(),
            except: except.clone(),
        })
        .collect()
}

/// Parse Ruby classes (name, superclass, callbacks, methods) from one blanked
/// file. Nesting is tracked lexically via `class`/`module`/`def`/block openers
/// and `end`.
fn parse_ruby_file(file_idx: usize, lines: &[&str]) -> Vec<RubyClass> {
    let class_re = Regex::new(r"^\s*class\s+([A-Za-z_][\w:]*)(?:\s*<\s*([A-Za-z_][\w:]*))?")
        .expect("class re");
    let def_re = Regex::new(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?=]?)").expect("def re");
    let before_re =
        Regex::new(r"^\s*(?:prepend_|append_)?before_(?:action|filter)\b(.*)$").expect("before re");
    let skip_re = Regex::new(r"^\s*skip_before_(?:action|filter)\b(.*)$").expect("skip re");
    let opener_re =
        Regex::new(r"^\s*(?:module|if|unless|while|until|for|case|begin)\b").expect("opener re");
    let do_re = Regex::new(r"\bdo\b(\s*\|[^|]*\|)?\s*$").expect("do re");
    let end_re = Regex::new(r"^\s*end\b").expect("end re");
    let last = |s: &str| s.rsplit("::").next().unwrap_or(s).to_string();

    enum Frame {
        Class(usize),
        Def {
            class_idx: Option<usize>,
            name: String,
            start: usize,
        },
        Other,
    }
    let mut classes: Vec<RubyClass> = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    let nearest_class = |stack: &[Frame]| -> Option<usize> {
        for f in stack.iter().rev() {
            match f {
                Frame::Class(idx) => return Some(*idx),
                Frame::Def { .. } => return None,
                Frame::Other => continue,
            }
        }
        None
    };

    for (i, raw) in lines.iter().enumerate() {
        let line = *raw;
        if line.trim().is_empty() {
            continue;
        }
        // A trailing `end` on its own closes the innermost frame.
        if end_re.is_match(line) {
            // Always pop the innermost frame; only a `def` with a known enclosing
            // class contributes a method.
            if let Some(Frame::Def {
                class_idx: Some(ci),
                name,
                start,
            }) = stack.pop()
            {
                classes[ci].methods.push(RubyMethod {
                    name,
                    decl_idx: start,
                    body_start: start + 1,
                    body_end: i,
                });
            }
            continue;
        }
        if let Some(c) = class_re.captures(line) {
            let idx = classes.len();
            classes.push(RubyClass {
                name: last(&c[1]),
                parent: c.get(2).map(|m| last(m.as_str())),
                before: Vec::new(),
                skip: Vec::new(),
                methods: Vec::new(),
                file_idx,
            });
            stack.push(Frame::Class(idx));
            continue;
        }
        if let Some(c) = def_re.captures(line) {
            let class_idx = nearest_class(&stack);
            let name = c[1].to_string();
            // One-line method (`def x; ...; end`) closes on the same line.
            if end_re.is_match(line.trim_start_matches(|ch: char| ch != ';'))
                || line.trim_end().ends_with("end")
            {
                if let Some(ci) = class_idx {
                    classes[ci].methods.push(RubyMethod {
                        name,
                        decl_idx: i,
                        body_start: i,
                        body_end: i + 1,
                    });
                }
            } else {
                stack.push(Frame::Def {
                    class_idx,
                    name,
                    start: i,
                });
            }
            continue;
        }
        if let Some(c) = before_re.captures(line) {
            if let Some(ci) = nearest_class(&stack) {
                classes[ci].before.extend(parse_ruby_callbacks(&c[1]));
            }
            continue;
        }
        if let Some(c) = skip_re.captures(line) {
            if let Some(ci) = nearest_class(&stack) {
                classes[ci].skip.extend(parse_ruby_callbacks(&c[1]));
            }
            continue;
        }
        if opener_re.is_match(line) || do_re.is_match(line) {
            stack.push(Frame::Other);
        }
    }
    classes
}

/// The before-action callbacks effectively in force for `action`, resolved up
/// the inheritance chain and with `skip_before_action` removed. Returns the
/// effective callback names.
fn effective_ruby_callbacks(
    classes: &[RubyClass],
    by_name: &std::collections::HashMap<String, usize>,
    start_idx: usize,
    action: &str,
) -> Vec<String> {
    // Walk self → ancestors (bounded, cycle-guarded).
    let mut chain = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut cur = Some(start_idx);
    while let Some(idx) = cur {
        if !seen.insert(idx) || chain.len() > 16 {
            break;
        }
        chain.push(idx);
        cur = classes[idx]
            .parent
            .as_ref()
            .and_then(|p| by_name.get(p).copied());
    }
    let mut befores: Vec<String> = Vec::new();
    let mut skips: std::collections::HashSet<String> = std::collections::HashSet::new();
    for &idx in &chain {
        for cb in &classes[idx].before {
            if cb.applies_to(action) {
                befores.push(cb.name.clone());
            }
        }
        for cb in &classes[idx].skip {
            if cb.applies_to(action) {
                skips.insert(cb.name.clone());
            }
        }
    }
    befores.into_iter().filter(|n| !skips.contains(n)).collect()
}

/// Analyze Ruby/Rails files for missing or authentication-only authorization.
fn analyze_ruby(
    files: &[SourceFile],
    op_specs: &[(Regex, &'static str)],
    uid_re: &Regex,
    obj_re: &Regex,
    own_re: &Regex,
) -> Vec<AuthzFinding> {
    let ruby_idx: Vec<usize> = files
        .iter()
        .enumerate()
        .filter(|(_, f)| f.language == "Ruby")
        .map(|(i, _)| i)
        .collect();
    if ruby_idx.is_empty() {
        return Vec::new();
    }
    let (authz_id_re, authn_id_re, control_re) = authz_regexes();
    let params_re = Regex::new(r"params\s*\[").expect("ruby params re");

    // Blank + split every Ruby file, parse its classes, and keep the lines so
    // method bodies (which may live in a different file than an ancestor class)
    // stay addressable during cross-file inheritance resolution.
    let mut blanked: Vec<String> = Vec::with_capacity(files.len());
    for f in files {
        if f.language == "Ruby" {
            blanked.push(blank_comments(f.content, "Python")); // Ruby uses `#` line comments
        } else {
            blanked.push(String::new());
        }
    }
    let file_lines: Vec<Vec<&str>> = blanked.iter().map(|b| b.lines().collect()).collect();
    let mut classes: Vec<RubyClass> = Vec::new();
    for &fi in &ruby_idx {
        classes.extend(parse_ruby_file(fi, &file_lines[fi]));
    }
    let mut by_name: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (i, c) in classes.iter().enumerate() {
        by_name.entry(c.name.clone()).or_insert(i);
    }

    let mut findings = Vec::new();
    for class_idx in 0..classes.len() {
        let file_idx = classes[class_idx].file_idx;
        let file = &files[file_idx];
        let lines = &file_lines[file_idx];
        // Clone the method list to avoid borrowing `classes` while reading it.
        let methods = classes[class_idx].methods.clone();
        for method in &methods {
            let body = &lines[method.body_start.min(lines.len())..method.body_end.min(lines.len())];
            let decl_line = (method.decl_idx + 1) as i64;

            // Sensitivity: prefer a concrete sensitive operation IN the body (which
            // gives a precise line a guard must dominate); fall back to the action
            // name, in which case the operation is the action as a whole and any
            // in-body guard dominates it.
            let mut sensitive: Option<(&'static str, i64, String)> = None;
            let mut op_line_override: Option<i64> = None;
            'body: for (li, l) in body.iter().enumerate() {
                // A guard line (e.g. `authorize! :refund`) is not the operation.
                if authz_id_re.is_match(l) || authn_id_re.is_match(l) {
                    continue;
                }
                for (re, cat) in op_specs {
                    if re.is_match(l) {
                        let line = (method.body_start + li + 1) as i64;
                        sensitive = Some((cat, line, l.trim().to_string()));
                        op_line_override = Some(line);
                        break 'body;
                    }
                }
            }
            if sensitive.is_none() {
                for (re, cat) in op_specs {
                    if re.is_match(&method.name) {
                        sensitive = Some((cat, decl_line, format!("action {}", method.name)));
                        op_line_override = Some((method.body_end + 1) as i64);
                        break;
                    }
                }
            }
            let reads_user_id = body
                .iter()
                .any(|l| params_re.is_match(l) || uid_re.is_match(l));
            let object_access = body
                .iter()
                .any(|l| obj_re.is_match(l) && !uid_re.is_match(l) && !params_re.is_match(l));
            if sensitive.is_none() && !(reads_user_id && object_access) {
                continue;
            }

            let op_line = op_line_override.unwrap_or_else(|| {
                body.iter()
                    .enumerate()
                    .find(|(_, l)| obj_re.is_match(l))
                    .map(|(li, _)| (method.body_start + li + 1) as i64)
                    .unwrap_or(decl_line)
            });

            // Effective before_action callbacks (inheritance + only/except + skip).
            let effective = effective_ruby_callbacks(&classes, &by_name, class_idx, &method.name);
            let cb_authz = effective
                .iter()
                .any(|n| ruby_guard_kind(n) == Some(GuardKind::Authorization));
            let cb_authn = effective
                .iter()
                .any(|n| ruby_guard_kind(n) == Some(GuardKind::Authentication));

            // In-body checks (e.g. `authorize! :refund` / `head :forbidden unless admin?`).
            let (mut authz_before, mut authn_before) = (false, false);
            let (mut authz_any, mut authn_any) = (false, false);
            for (li, l) in body.iter().enumerate() {
                if !control_re.is_match(l) {
                    continue;
                }
                let dominates = (method.body_start + li + 1) as i64 <= op_line;
                if authz_id_re.is_match(l) {
                    authz_any = true;
                    authz_before |= dominates;
                } else if authn_id_re.is_match(l) {
                    authn_any = true;
                    authn_before |= dominates;
                }
            }
            let authz_applies = cb_authz || authz_before;
            let authn_applies = cb_authn || authn_before;
            let guard_state = if authz_applies {
                "enforced"
            } else if authn_applies {
                "authenticated"
            } else if authz_any || authn_any {
                "partial"
            } else {
                "missing"
            };
            let has_ownership = body.iter().any(|l| own_re.is_match(l)) || authz_applies;

            if reads_user_id && object_access && !has_ownership {
                findings.push(AuthzFinding {
                    relative_path: file.relative_path.to_string(),
                    language: file.language.to_string(),
                    function_name: Some(method.name.clone()),
                    handler_line: Some(decl_line),
                    route_method: None,
                    route_template: None,
                    sensitive_operation: sensitive
                        .as_ref()
                        .map(|s| s.0.to_string())
                        .unwrap_or_else(|| "resource_access".to_string()),
                    operation_line: Some(op_line),
                    operation_evidence: "user-controlled identifier used to access an object".to_string(),
                    finding_class: "idor".to_string(),
                    guard_state: "missing".to_string(),
                    guards_json: None,
                    confidence_rung: RUNG_POTENTIAL,
                    cwe: Some("CWE-639".to_string()),
                    source_content_hash: file.content_hash.to_string(),
                    evidence: format!(
                        "{}() reads a user-controlled identifier and accesses an object by it with no ownership check — possible IDOR",
                        method.name
                    ),
                    resolution_detail: Some(
                        "no ownership/authorization comparison found in the action body; potential (rung-3), not a confirmed bypass".to_string(),
                    ),
                });
            }

            if let Some((category, s_op_line, op_evidence)) = &sensitive {
                if guard_state == "missing" || guard_state == "authenticated" {
                    let guards_json = serde_json::to_string(&serde_json::json!({
                        "effective_before_actions": effective,
                        "authorization_check": authz_any,
                        "authentication_check": authn_any,
                    }))
                    .ok();
                    let (finding_class, evidence, resolution_detail) = if guard_state
                        == "authenticated"
                    {
                        (
                            "authentication_only",
                            format!(
                                "the {category} action {}() is protected by authentication (before_action) but no role/ownership authorization is applied — any authenticated user can perform it",
                                method.name
                            ),
                            "a before_action enforces authentication but no operation-specific role or ownership check applies; potential (rung-3), not a confirmed bypass",
                        )
                    } else {
                        (
                            "missing_authorization",
                            format!(
                                "the {category} action {}() has no authorization before_action applied (directly or by inheritance)",
                                method.name
                            ),
                            "no before_action authorization callback is in force for this action and no in-body check dominates the operation; potential (rung-3), not a confirmed bypass",
                        )
                    };
                    findings.push(AuthzFinding {
                        relative_path: file.relative_path.to_string(),
                        language: file.language.to_string(),
                        function_name: Some(method.name.clone()),
                        handler_line: Some(decl_line),
                        route_method: None,
                        route_template: None,
                        sensitive_operation: category.to_string(),
                        operation_line: Some(*s_op_line),
                        operation_evidence: op_evidence.clone(),
                        finding_class: finding_class.to_string(),
                        guard_state: guard_state.to_string(),
                        guards_json,
                        confidence_rung: RUNG_POTENTIAL,
                        cwe: Some("CWE-862".to_string()),
                        source_content_hash: file.content_hash.to_string(),
                        evidence,
                        resolution_detail: Some(resolution_detail.to_string()),
                    });
                }
            }
        }
    }
    findings
}

// ---- persistence (mirrors security_flow) ----

fn insert_finding(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    f: &AuthzFinding,
) -> Result<(), rusqlite::Error> {
    let id = deterministic_id(
        "authz-finding",
        &[
            project_id,
            run_id,
            &f.relative_path,
            &f.handler_line.unwrap_or(0).to_string(),
            &f.finding_class,
            &f.sensitive_operation,
            &f.operation_line.unwrap_or(0).to_string(),
        ],
    );
    connection.execute(
        "INSERT INTO authz_findings( \
           id, project_id, run_id, relative_path, language, function_name, handler_line, \
           route_method, route_template, sensitive_operation, operation_line, operation_evidence, \
           finding_class, guard_state, guards_json, confidence_rung, cwe, source_content_hash, \
           evidence, resolution_detail, analyzer_id, analyzer_version \
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22) \
         ON CONFLICT(id) DO UPDATE SET guard_state=excluded.guard_state, guards_json=excluded.guards_json, \
           confidence_rung=excluded.confidence_rung, cwe=excluded.cwe, evidence=excluded.evidence, \
           resolution_detail=excluded.resolution_detail, source_content_hash=excluded.source_content_hash, \
           analyzer_version=excluded.analyzer_version",
        params![
            id,
            project_id,
            run_id,
            f.relative_path,
            f.language,
            f.function_name,
            f.handler_line,
            f.route_method,
            f.route_template,
            f.sensitive_operation,
            f.operation_line,
            f.operation_evidence,
            f.finding_class,
            f.guard_state,
            f.guards_json,
            f.confidence_rung,
            f.cwe,
            f.source_content_hash,
            f.evidence,
            f.resolution_detail,
            ANALYZER_ID,
            ANALYZER_VERSION,
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn record_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    state: &str,
    units_analyzed: u64,
    files_skipped: u64,
    findings_found: u64,
    reason: Option<&str>,
) -> Result<(), rusqlite::Error> {
    connection.execute(
        "INSERT INTO authz_analysis_runs( \
           run_id, project_id, state, units_analyzed, files_skipped, findings_found, reason, \
           analyzer_id, analyzer_version \
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) \
         ON CONFLICT(run_id) DO UPDATE SET state=excluded.state, units_analyzed=excluded.units_analyzed, \
           files_skipped=excluded.files_skipped, findings_found=excluded.findings_found, reason=excluded.reason",
        params![
            run_id,
            project_id,
            state,
            units_analyzed as i64,
            files_skipped as i64,
            findings_found as i64,
            reason,
            ANALYZER_ID,
            ANALYZER_VERSION,
        ],
    )?;
    Ok(())
}

/// Persist all findings for a run AND the terminal record atomically.
#[allow(clippy::too_many_arguments)]
pub fn persist_with_record(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
    findings: &[AuthzFinding],
    state: &str,
    units_analyzed: u64,
    files_skipped: u64,
    reason: Option<&str>,
) -> Result<(), rusqlite::Error> {
    let tx = connection.unchecked_transaction()?;
    for f in findings {
        insert_finding(&tx, project_id, run_id, f)?;
    }
    record_run(
        &tx,
        project_id,
        run_id,
        state,
        units_analyzed,
        files_skipped,
        findings.len() as u64,
        reason,
    )?;
    tx.commit()?;
    Ok(())
}

pub fn recover_interrupted(connection: &Connection) -> Result<usize, rusqlite::Error> {
    let recovered = connection.execute(
        "UPDATE authz_analysis_runs SET state = ?1, \
           reason = 'authorization analysis interrupted before completion; recovered at startup' \
         WHERE state IN (?2, ?3)",
        params![RUN_FAILED, RUN_PENDING, RUN_RUNNING],
    )?;
    Ok(recovered)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuthzRun {
    pub run_id: String,
    pub project_id: String,
    pub state: String,
    pub units_analyzed: i64,
    pub files_skipped: i64,
    pub findings_found: i64,
    pub reason: Option<String>,
}

pub fn load_run(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Option<AuthzRun>, rusqlite::Error> {
    connection
        .query_row(
            "SELECT run_id, project_id, state, units_analyzed, files_skipped, findings_found, reason \
             FROM authz_analysis_runs WHERE project_id = ?1 AND run_id = ?2",
            params![project_id, run_id],
            |row| {
                Ok(AuthzRun {
                    run_id: row.get(0)?,
                    project_id: row.get(1)?,
                    state: row.get(2)?,
                    units_analyzed: row.get(3)?,
                    files_skipped: row.get(4)?,
                    findings_found: row.get(5)?,
                    reason: row.get(6)?,
                })
            },
        )
        .optional()
}

pub fn list_findings(
    connection: &Connection,
    project_id: &str,
    run_id: &str,
) -> Result<Vec<AuthzFinding>, rusqlite::Error> {
    let mut statement = connection.prepare(
        "SELECT relative_path, language, function_name, handler_line, route_method, route_template, \
                sensitive_operation, operation_line, operation_evidence, finding_class, guard_state, \
                guards_json, confidence_rung, cwe, source_content_hash, evidence, resolution_detail \
         FROM authz_findings WHERE project_id = ?1 AND run_id = ?2 \
         ORDER BY relative_path, handler_line, finding_class",
    )?;
    let rows = statement.query_map(params![project_id, run_id], |row| {
        Ok(AuthzFinding {
            relative_path: row.get(0)?,
            language: row.get(1)?,
            function_name: row.get(2)?,
            handler_line: row.get(3)?,
            route_method: row.get(4)?,
            route_template: row.get(5)?,
            sensitive_operation: row.get(6)?,
            operation_line: row.get(7)?,
            operation_evidence: row.get(8)?,
            finding_class: row.get(9)?,
            guard_state: row.get(10)?,
            guards_json: row.get(11)?,
            confidence_rung: row.get(12)?,
            cwe: row.get(13)?,
            source_content_hash: row.get(14)?,
            evidence: row.get(15)?,
            resolution_detail: row.get(16)?,
        })
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file<'a>(path: &'a str, lang: &'a str, content: &'a str) -> SourceFile<'a> {
        SourceFile {
            relative_path: path,
            language: lang,
            content,
            content_hash: "h",
        }
    }

    #[test]
    fn missing_guard_on_a_refund_handler_is_a_cwe862_finding() {
        let py = "def refund_order(order_id):\n    amount = lookup(order_id)\n    process_refund(amount)\n";
        let f = analyze(&[file("pay.py", "Python", py)]);
        let missing: Vec<_> = f
            .iter()
            .filter(|x| x.finding_class == "missing_authorization")
            .collect();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].cwe.as_deref(), Some("CWE-862"));
        assert_eq!(missing[0].sensitive_operation, "refund");
        assert_eq!(missing[0].guard_state, "missing");
        assert_eq!(missing[0].confidence_rung, 3);
    }

    #[test]
    fn a_guard_decorator_on_the_handler_is_enforced_no_finding() {
        let py = "@admin_required\ndef refund_order(order_id):\n    process_refund(order_id)\n";
        let f = analyze(&[file("pay.py", "Python", py)]);
        assert!(
            f.iter().all(|x| x.finding_class != "missing_authorization"),
            "a guard decorator ON the handler is applied enforcement"
        );
    }

    #[test]
    fn a_guard_on_a_different_handler_does_not_protect_this_one() {
        let py = "@admin_required\ndef dashboard():\n    render()\n\ndef refund_order(order_id):\n    process_refund(order_id)\n";
        let f = analyze(&[file("pay.py", "Python", py)]);
        let missing: Vec<_> = f
            .iter()
            .filter(|x| {
                x.finding_class == "missing_authorization"
                    && x.function_name.as_deref() == Some("refund_order")
            })
            .collect();
        assert_eq!(
            missing.len(),
            1,
            "the unguarded refund handler is still flagged"
        );
    }

    #[test]
    fn an_in_body_check_that_dominates_the_operation_is_enforced() {
        let py = "def refund_order(order_id):\n    if not current_user.is_admin:\n        abort(403)\n    process_refund(order_id)\n";
        let f = analyze(&[file("pay.py", "Python", py)]);
        assert!(f.iter().all(|x| x.finding_class != "missing_authorization"));
    }

    #[test]
    fn a_non_sensitive_handler_is_never_flagged() {
        let py = "def list_products():\n    return products.all()\n";
        let f = analyze(&[file("app.py", "Python", py)]);
        assert!(f.is_empty());
    }

    #[test]
    fn java_preauthorize_annotation_is_enforced() {
        let java = "public class AdminController {\n  @PreAuthorize(\"hasRole('ADMIN')\")\n  public void makeAdmin(long id) {\n    grantAdmin(id);\n  }\n}\n";
        let f = analyze(&[file("A.java", "Java", java)]);
        assert!(
            f.iter().all(|x| x.finding_class != "missing_authorization"),
            "@PreAuthorize wraps the method"
        );
    }

    #[test]
    fn java_sensitive_method_without_annotation_is_flagged() {
        let java = "public class AdminController {\n  public void makeAdmin(long id) {\n    grantAdmin(id);\n  }\n}\n";
        let f = analyze(&[file("A.java", "Java", java)]);
        let missing: Vec<_> = f
            .iter()
            .filter(|x| x.finding_class == "missing_authorization")
            .collect();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].sensitive_operation, "admin_access");
    }

    #[test]
    fn nestjs_useguards_decorator_is_applied_enforcement() {
        let ts = "class UsersController {\n  @Delete(':id')\n  @UseGuards(AuthGuard)\n  remove(id) {\n    deleteUser(id);\n  }\n}\n";
        let f = analyze(&[file("c.ts", "TypeScript", ts)]);
        assert!(
            f.iter().all(|x| x.finding_class != "missing_authorization"),
            "@UseGuards on the handler is applied enforcement"
        );
    }

    #[test]
    fn nestjs_sensitive_handler_without_a_guard_is_flagged() {
        let ts = "class UsersController {\n  @Delete(':id')\n  remove(id) {\n    deleteUser(id);\n  }\n}\n";
        let f = analyze(&[file("c.ts", "TypeScript", ts)]);
        assert_eq!(
            f.iter()
                .filter(|x| x.finding_class == "missing_authorization")
                .count(),
            1,
            "an unguarded account-modification handler is flagged"
        );
    }

    #[test]
    fn aspnet_authorize_attribute_is_applied_enforcement() {
        let cs = "public class AdminController {\n  [HttpPost]\n  [Authorize(Roles = \"Admin\")]\n  public void MakeAdmin(int id) {\n    grantAdmin(id);\n  }\n}\n";
        let f = analyze(&[file("A.cs", "C#", cs)]);
        assert!(
            f.iter().all(|x| x.finding_class != "missing_authorization"),
            "[Authorize] on the action is applied enforcement"
        );
    }

    #[test]
    fn aspnet_sensitive_action_without_authorize_is_flagged() {
        let cs = "public class AdminController {\n  [HttpPost]\n  public void MakeAdmin(int id) {\n    grantAdmin(id);\n  }\n}\n";
        let f = analyze(&[file("A.cs", "C#", cs)]);
        assert_eq!(
            f.iter()
                .filter(|x| x.finding_class == "missing_authorization")
                .count(),
            1,
            "an unguarded admin action is flagged"
        );
    }

    #[test]
    fn idor_user_id_to_object_access_without_ownership_is_cwe639() {
        let py = "def get_invoice():\n    iid = request.args.get('id')\n    invoice = Invoice.objects.get(iid)\n    refund_order(invoice)\n";
        let f = analyze(&[file("inv.py", "Python", py)]);
        let idor: Vec<_> = f.iter().filter(|x| x.finding_class == "idor").collect();
        assert_eq!(idor.len(), 1);
        assert_eq!(idor[0].cwe.as_deref(), Some("CWE-639"));
    }

    #[test]
    fn idor_with_ownership_check_is_not_flagged() {
        let py = "def get_invoice():\n    iid = request.args.get('id')\n    invoice = Invoice.objects.get(iid)\n    if invoice.owner_id != current_user.id:\n        abort(403)\n    refund_order(invoice)\n";
        let f = analyze(&[file("inv.py", "Python", py)]);
        assert!(
            f.iter().all(|x| x.finding_class != "idor"),
            "an ownership comparison defuses the IDOR"
        );
    }

    // ---- authentication vs authorization distinction ----

    #[test]
    fn authentication_only_guard_on_a_sensitive_handler_is_reported_separately() {
        // `@login_required` proves identity, not authorization for a refund.
        let py = "@login_required\ndef refund_order(order_id):\n    process_refund(order_id)\n";
        let f = analyze(&[file("pay.py", "Python", py)]);
        assert!(
            f.iter().all(|x| x.finding_class != "missing_authorization"),
            "authentication is present, so it is not 'missing'"
        );
        let authn: Vec<_> = f
            .iter()
            .filter(|x| x.finding_class == "authentication_only")
            .collect();
        assert_eq!(
            authn.len(),
            1,
            "authenticated but not authorized is its own class"
        );
        assert_eq!(authn[0].guard_state, "authenticated");
        assert_eq!(authn[0].cwe.as_deref(), Some("CWE-862"));
    }

    #[test]
    fn aspnet_bare_authorize_is_authentication_only_but_roles_is_authorization() {
        let bare = "public class AdminController {\n  [HttpPost]\n  [Authorize]\n  public void MakeAdmin(int id) {\n    grantAdmin(id);\n  }\n}\n";
        let f = analyze(&[file("A.cs", "C#", bare)]);
        assert_eq!(
            f.iter()
                .filter(|x| x.finding_class == "authentication_only")
                .count(),
            1,
            "[Authorize] with no role is authentication only"
        );
        let roled = "public class AdminController {\n  [HttpPost]\n  [Authorize(Roles = \"Admin\")]\n  public void MakeAdmin(int id) {\n    grantAdmin(id);\n  }\n}\n";
        let f2 = analyze(&[file("A.cs", "C#", roled)]);
        assert!(
            f2.is_empty(),
            "[Authorize(Roles=...)] is operation authorization — enforced, no finding: {f2:?}"
        );
    }

    // ---- Rails before_action authorization ----

    #[test]
    fn rails_unguarded_refund_action_is_missing_authorization() {
        let rb = "class PaymentsController < ApplicationController\n  def refund\n    process_refund(params[:id])\n  end\nend\n";
        let f = analyze(&[file("payments_controller.rb", "Ruby", rb)]);
        let missing: Vec<_> = f
            .iter()
            .filter(|x| x.finding_class == "missing_authorization")
            .collect();
        assert_eq!(missing.len(), 1, "no before_action protects refund: {f:?}");
        assert_eq!(missing[0].sensitive_operation, "refund");
        assert_eq!(missing[0].function_name.as_deref(), Some("refund"));
    }

    #[test]
    fn rails_before_action_admin_enforces_authorization() {
        let rb = "class PaymentsController < ApplicationController\n  before_action :require_admin\n  def refund\n    process_refund(params[:id])\n  end\nend\n";
        let f = analyze(&[file("payments_controller.rb", "Ruby", rb)]);
        assert!(
            f.is_empty(),
            "require_admin before_action authorizes refund: {f:?}"
        );
    }

    #[test]
    fn rails_before_action_authenticate_is_authentication_only() {
        let rb = "class PaymentsController < ApplicationController\n  before_action :authenticate_user!\n  def refund\n    process_refund(params[:id])\n  end\nend\n";
        let f = analyze(&[file("payments_controller.rb", "Ruby", rb)]);
        let authn: Vec<_> = f
            .iter()
            .filter(|x| x.finding_class == "authentication_only")
            .collect();
        assert_eq!(authn.len(), 1, "authenticated but not authorized: {f:?}");
    }

    #[test]
    fn rails_only_filter_scopes_the_guard_to_listed_actions() {
        // require_admin only applies to :refund; :payout is left unguarded.
        let rb = "class PaymentsController < ApplicationController\n  before_action :require_admin, only: [:refund]\n  def refund\n    process_refund(params[:id])\n  end\n  def payout\n    issue_payout(params[:id])\n  end\nend\n";
        let f = analyze(&[file("payments_controller.rb", "Ruby", rb)]);
        assert!(
            f.iter()
                .all(|x| x.function_name.as_deref() != Some("refund")),
            "refund is covered by only: [:refund]: {f:?}"
        );
        assert_eq!(
            f.iter()
                .filter(|x| x.function_name.as_deref() == Some("payout"))
                .count(),
            1,
            "payout is NOT in only: so it is unguarded: {f:?}"
        );
    }

    #[test]
    fn rails_except_filter_excludes_the_named_action() {
        let rb = "class PaymentsController < ApplicationController\n  before_action :require_admin, except: [:refund]\n  def refund\n    process_refund(params[:id])\n  end\nend\n";
        let f = analyze(&[file("payments_controller.rb", "Ruby", rb)]);
        assert_eq!(
            f.iter()
                .filter(|x| x.finding_class == "missing_authorization")
                .count(),
            1,
            "refund is excluded from require_admin, so it is unguarded: {f:?}"
        );
    }

    #[test]
    fn rails_inherits_before_action_from_a_parent_controller() {
        let base = "class ApplicationController < ActionController::Base\n  before_action :require_admin\nend\n";
        let child = "class PaymentsController < ApplicationController\n  def refund\n    process_refund(params[:id])\n  end\nend\n";
        let f = analyze(&[
            file("application_controller.rb", "Ruby", base),
            file("payments_controller.rb", "Ruby", child),
        ]);
        assert!(
            f.is_empty(),
            "require_admin inherited from ApplicationController authorizes refund: {f:?}"
        );
    }

    #[test]
    fn rails_skip_before_action_removes_an_inherited_guard() {
        let base = "class ApplicationController < ActionController::Base\n  before_action :require_admin\nend\n";
        let child = "class PaymentsController < ApplicationController\n  skip_before_action :require_admin, only: [:refund]\n  def refund\n    process_refund(params[:id])\n  end\nend\n";
        let f = analyze(&[
            file("application_controller.rb", "Ruby", base),
            file("payments_controller.rb", "Ruby", child),
        ]);
        assert_eq!(
            f.iter()
                .filter(|x| x.finding_class == "missing_authorization")
                .count(),
            1,
            "skip_before_action removes the inherited guard for refund: {f:?}"
        );
    }

    #[test]
    fn rails_in_body_authorize_bang_dominates_the_operation() {
        let rb = "class PaymentsController < ApplicationController\n  def refund\n    authorize! :refund, @order\n    process_refund(params[:id])\n  end\nend\n";
        let f = analyze(&[file("payments_controller.rb", "Ruby", rb)]);
        assert!(f.is_empty(), "authorize! dominates the refund op: {f:?}");
    }

    #[test]
    fn rails_non_sensitive_action_is_never_flagged() {
        let rb = "class ProductsController < ApplicationController\n  def index\n    @products = Product.all\n  end\nend\n";
        let f = analyze(&[file("products_controller.rb", "Ruby", rb)]);
        assert!(f.is_empty(), "a plain index action is not sensitive: {f:?}");
    }

    #[test]
    fn persist_and_list_round_trips_and_is_run_scoped() {
        let db = crate::db::Database::open_in_memory().unwrap();
        db.connection()
            .execute_batch(
                "INSERT INTO projects(id,root_path,display_name) VALUES ('p','/p','p');
                 INSERT INTO analysis_runs(id,project_id,status,analyzer_version,run_kind) \
                   VALUES ('r','p','completed','v','source_index');",
            )
            .unwrap();
        let py = "def refund_order(order_id):\n    process_refund(order_id)\n";
        let f = analyze(&[file("pay.py", "Python", py)]);
        persist_with_record(db.connection(), "p", "r", &f, RUN_COMPLETED, 1, 0, None).unwrap();
        persist_with_record(db.connection(), "p", "r", &f, RUN_COMPLETED, 1, 0, None).unwrap();
        let listed = list_findings(db.connection(), "p", "r").unwrap();
        assert_eq!(listed.len(), 1, "dedup on rescan");
        let run = load_run(db.connection(), "p", "r").unwrap().unwrap();
        assert_eq!(run.state, RUN_COMPLETED);
        assert_eq!(run.findings_found, 1);
    }
}
