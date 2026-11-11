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
        (r"\b(?:process_payment|processPayment|capture_payment|capturePayment|charge_card|chargeCard|charge_customer|chargeCustomer)\b", "payment"),
        (r"\b(?:transfer_funds|transferFunds|wire_transfer|wireTransfer|withdraw(?:al)?)\b", "payment"),
        (r"\b(?:credit_account|creditAccount|debit_account|debitAccount)\b", "payment"),
        (r"\b(?:make_admin|makeAdmin|grant_admin|grantAdmin|promote_to_admin|promoteToAdmin|add_admin|set_superuser|setSuperuser)\b", "admin_access"),
        (r"\b(?:set_role|setRole|update_role|updateRole|assign_role|assignRole|grant_permission|grantPermission|revoke_permission|revokePermission)\b", "account_modification"),
        (r"\b(?:delete_user|deleteUser|remove_user|removeUser|deactivate_account|deactivateAccount|disable_user|disableUser|reset_password|resetPassword|change_password|changePassword|update_email|updateEmail)\b", "account_modification"),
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
    } else if p.contains("/payout") || p.contains("/payment") || p.contains("/charge") || p.contains("/transfer") || p.contains("/withdraw") {
        Some("payment")
    } else if p.contains("/role") || p.contains("/permission") || p.contains("/deactivate") {
        Some("account_modification")
    } else {
        None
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

/// An in-body authorization CHECK: references an identity / role / permission
/// token AND is a control statement. Heuristic but conservative.
fn authz_regexes() -> (Regex, Regex) {
    let identity = Regex::new(
        r"(?i)\b(current_user|currentuser|request\.user|req\.user|g\.user|session\.user|is_admin|isadmin|is_staff|is_superuser|has_role|hasrole|has_permission|haspermission|check_permission|checkpermission|require_permission|can_access|isauthenticated|is_authenticated|getprincipal|securitycontext|ctx\.user|user\.role|user\.is_admin|unauthorized|forbidden|accessdenied|access_denied)\b",
    )
    .expect("identity re");
    let control = Regex::new(r"(?i)\b(if|unless|abort|raise|throw|return|assert|guard|require)\b").expect("control re");
    (identity, control)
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
    route_path: Option<String>,
    route_method: Option<String>,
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
    let route_re = Regex::new(r#"@\s*[\w.]*\.?(route|get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]"#)
        .expect("route re");
    let mut units = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(caps) = def_re.captures(line) else { continue };
        let def_indent = caps[1].len();
        let name = caps[2].to_string();
        let mut decorators = Vec::new();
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
    let ann_re = Regex::new(r#"^\s*@\s*([\w.]+)(?:\s*\(\s*(?:value\s*=\s*)?['"]?([^'")]*)['"]?)?"#).expect("ann re");
    // C# attributes: `[Authorize]`, `[Authorize(Roles = "Admin")]`, `[HttpGet]`.
    let attr_re = Regex::new(r#"^\s*\[\s*([\w.]+)(?:\s*\(\s*['"]?([^'")]*)['"]?)?"#).expect("attr re");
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
        if matches!(name.as_str(), "if" | "for" | "while" | "switch" | "catch" | "return") {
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
                if let Some(path) = a.get(2).map(|m| m.as_str().to_string()).filter(|s| s.starts_with('/')) {
                    route_path = Some(path);
                    route_method = java_route_method(&anno);
                }
                decorators.push(anno);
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
    let (identity_re, control_re) = authz_regexes();
    let uid_re = user_id_source_re();
    let obj_re = object_access_re();
    let own_re = ownership_re();
    let mut findings = Vec::new();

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
                        sensitive = Some((cat, (unit.body_start + li + 1) as i64, l.trim().to_string()));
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
            let object_access = body.iter().any(|l| obj_re.is_match(l) && !uid_re.is_match(l));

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
            let decorator_guard = unit.decorators.iter().any(|d| is_guard_decorator(d));
            let mut in_body_guard_before = false;
            let mut in_body_guard_any = false;
            for (li, l) in body.iter().enumerate() {
                if identity_re.is_match(l) && control_re.is_match(l) {
                    in_body_guard_any = true;
                    if (unit.body_start + li + 1) as i64 <= op_line {
                        in_body_guard_before = true;
                    }
                }
            }
            let guards: Vec<String> = unit
                .decorators
                .iter()
                .filter(|d| is_guard_decorator(d))
                .cloned()
                .collect();
            let (guard_state, applied) = if decorator_guard || in_body_guard_before {
                ("enforced", true)
            } else if in_body_guard_any {
                // An authz check exists but does not dominate the operation (it runs
                // after it, or not on every path) → applicability unproven. A
                // non-guard decorator (e.g. a bare route annotation) is NOT a guard
                // signal and does not downgrade the verdict.
                ("partial", false)
            } else {
                ("missing", false)
            };
            let has_ownership = body.iter().any(|l| own_re.is_match(l)) || applied;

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

            // 4) Missing authorization on a sensitive operation.
            if let Some((category, s_op_line, op_evidence)) = &sensitive {
                if guard_state == "missing" {
                    let guards_json = serde_json::to_string(&serde_json::json!({
                        "decorators": unit.decorators,
                        "recognized_guards": guards,
                        "in_body_check": in_body_guard_any,
                        "dominates_operation": in_body_guard_before,
                    }))
                    .ok();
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
                        finding_class: "missing_authorization".to_string(),
                        guard_state: guard_state.to_string(),
                        guards_json,
                        confidence_rung: RUNG_POTENTIAL,
                        cwe: Some("CWE-862".to_string()),
                        source_content_hash: file.content_hash.to_string(),
                        evidence: format!(
                            "the {category} operation in {}() has no authorization guard applied to the handler",
                            unit.name
                        ),
                        resolution_detail: Some(
                            "no guard decorator/annotation on the declaration and no in-body authorization check dominates the operation; potential (rung-3), not a confirmed bypass".to_string(),
                        ),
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
            .cmp(&(&b.relative_path, b.handler_line, &b.finding_class, &b.sensitive_operation))
    });
    findings.dedup();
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
        SourceFile { relative_path: path, language: lang, content, content_hash: "h" }
    }

    #[test]
    fn missing_guard_on_a_refund_handler_is_a_cwe862_finding() {
        let py = "def refund_order(order_id):\n    amount = lookup(order_id)\n    process_refund(amount)\n";
        let f = analyze(&[file("pay.py", "Python", py)]);
        let missing: Vec<_> = f.iter().filter(|x| x.finding_class == "missing_authorization").collect();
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
        let missing: Vec<_> = f.iter().filter(|x| x.finding_class == "missing_authorization" && x.function_name.as_deref() == Some("refund_order")).collect();
        assert_eq!(missing.len(), 1, "the unguarded refund handler is still flagged");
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
        assert!(f.iter().all(|x| x.finding_class != "missing_authorization"), "@PreAuthorize wraps the method");
    }

    #[test]
    fn java_sensitive_method_without_annotation_is_flagged() {
        let java = "public class AdminController {\n  public void makeAdmin(long id) {\n    grantAdmin(id);\n  }\n}\n";
        let f = analyze(&[file("A.java", "Java", java)]);
        let missing: Vec<_> = f.iter().filter(|x| x.finding_class == "missing_authorization").collect();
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
            f.iter().filter(|x| x.finding_class == "missing_authorization").count(),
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
            f.iter().filter(|x| x.finding_class == "missing_authorization").count(),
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
        assert!(f.iter().all(|x| x.finding_class != "idor"), "an ownership comparison defuses the IDOR");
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
