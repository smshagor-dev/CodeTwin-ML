//! Allowlisted Cargo build/lint actions transported through the existing strict
//! detached-project sandbox. These are command outcomes, never test verdicts.
use std::{path::Path, sync::atomic::AtomicBool};

use serde::{Deserialize, Serialize};

use crate::{
    current_backend_info, missing_capabilities, strict_execution_policy, validate_request,
    BackendExecutionError, ExecutionCommand, ExecutionInputSnapshot, ExecutionPlanStatus,
    ExecutionRunStatus, PlanError, RawExecutionOutcome, SandboxCapabilities, SandboxPolicy,
    TestExecutionPlan, TestExecutionRequest, TestRunnerKind, TrustedToolchain,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CargoAction {
    Build,
    Lint,
    PythonSyntax,
    PythonLint,
    GoBuild,
    GoVet,
    JavaScriptSyntax,
    JavaScriptLint,
    TypeScriptSyntax,
    TypeScriptTypecheck,
    PhpLint,
}

impl CargoAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Lint => "lint",
            Self::PythonSyntax => "python_syntax",
            Self::PythonLint => "python_lint",
            Self::GoBuild => "go_build",
            Self::GoVet => "go_vet",
            Self::JavaScriptSyntax => "javascript_syntax",
            Self::JavaScriptLint => "javascript_lint",
            Self::TypeScriptSyntax => "typescript_syntax",
            Self::TypeScriptTypecheck => "typescript_typecheck",
            Self::PhpLint => "php_lint",
        }
    }

    pub const fn is_cargo(self) -> bool {
        matches!(self, Self::Build | Self::Lint)
    }

    pub const fn extension(self) -> Option<&'static str> {
        match self {
            Self::PythonSyntax | Self::PythonLint => Some("py"),
            Self::GoBuild | Self::GoVet => Some("go"),
            Self::JavaScriptSyntax | Self::JavaScriptLint => Some("js"),
            Self::TypeScriptSyntax | Self::TypeScriptTypecheck => Some("ts"),
            Self::PhpLint => Some("php"),
            _ => None,
        }
    }

    pub const fn is_web(self) -> bool {
        matches!(
            self,
            Self::JavaScriptSyntax
                | Self::JavaScriptLint
                | Self::TypeScriptSyntax
                | Self::TypeScriptTypecheck
                | Self::PhpLint
        )
    }

    pub fn matches_source(self, target: &str) -> bool {
        let ext = Path::new(target)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match self {
            Self::JavaScriptSyntax | Self::JavaScriptLint => {
                matches!(ext.as_str(), "js" | "mjs" | "cjs")
            }
            Self::TypeScriptSyntax | Self::TypeScriptTypecheck => {
                matches!(ext.as_str(), "ts" | "tsx" | "mts" | "cts")
            }
            _ => self.extension() == Some(ext.as_str()),
        }
    }

    fn args(self, targets: &[String]) -> Vec<String> {
        match self {
            Self::PythonSyntax => {
                let script = "import sys; from pathlib import Path; [compile(Path(p).read_bytes(), p, 'exec', dont_inherit=True) for p in sys.argv[1:]]";
                let mut args = vec![
                    "-I".into(),
                    "-S".into(),
                    "-B".into(),
                    "-c".into(),
                    script.into(),
                ];
                args.extend(targets.iter().cloned());
                return args;
            }
            Self::PythonLint => {
                let mut args = vec![
                    "check".into(),
                    "--isolated".into(),
                    "--no-cache".into(),
                    "--".into(),
                ];
                args.extend(targets.iter().cloned());
                return args;
            }
            Self::GoBuild => {
                return [
                    "build",
                    "-mod=readonly",
                    "-o",
                    "../artifacts/go-build/",
                    "./...",
                ]
                .map(str::to_owned)
                .to_vec()
            }
            Self::GoVet => {
                return ["vet", "-mod=readonly", "./..."]
                    .map(str::to_owned)
                    .to_vec()
            }
            Self::JavaScriptSyntax
            | Self::JavaScriptLint
            | Self::TypeScriptSyntax
            | Self::TypeScriptTypecheck => {
                let script = match self {
                    Self::JavaScriptSyntax => "const {spawnSync}=require('node:child_process'); for(const p of process.argv.slice(1)){const r=spawnSync(process.execPath,['--check','--',p],{stdio:'inherit',timeout:30000,windowsHide:true});if(r.error||r.status!==0)process.exit(1);}",
                    Self::JavaScriptLint => "const {spawnSync}=require('node:child_process');const path=require('node:path');const cli=path.join(path.dirname(process.execPath),'node_modules','eslint','bin','eslint.js');const r=spawnSync(process.execPath,[cli,'--no-config-lookup','--no-ignore','--no-cache','--rule','no-unreachable:error','--rule','no-debugger:error','--rule','no-duplicate-case:error','--max-warnings','0','--',...process.argv.slice(1)],{stdio:'inherit',timeout:120000,windowsHide:true});process.exit(r.error||r.status!==0?1:0);",
                    Self::TypeScriptSyntax => "const path=require('node:path'),fs=require('node:fs');const ts=require(path.join(path.dirname(process.execPath),'node_modules','typescript','lib','typescript.js'));let bad=false;for(const p of process.argv.slice(1)){const f=ts.createSourceFile(p,fs.readFileSync(p,'utf8'),ts.ScriptTarget.Latest,true);for(const d of f.parseDiagnostics){console.error(p+': '+ts.flattenDiagnosticMessageText(d.messageText,' '));bad=true;}}process.exit(bad?1:0);",
                    Self::TypeScriptTypecheck => "const path=require('node:path');const ts=require(path.join(path.dirname(process.execPath),'node_modules','typescript','lib','typescript.js'));const cfg=ts.readConfigFile('tsconfig.json',ts.sys.readFile);if(cfg.error){console.error(ts.flattenDiagnosticMessageText(cfg.error.messageText,' '));process.exit(1);}const parsed=ts.parseJsonConfigFileContent(cfg.config,ts.sys,process.cwd());const prog=ts.createProgram({rootNames:parsed.fileNames,options:{...parsed.options,noEmit:true},projectReferences:parsed.projectReferences});for(const p of process.argv.slice(1)){if(p==='tsconfig.json')continue;if(!prog.getSourceFile(path.resolve(p))){console.error('Changed file outside compiler project: '+p);process.exit(1);}}const ds=[...parsed.errors,...ts.getPreEmitDiagnostics(prog)];for(const d of ds){console.error((d.file?d.file.fileName+': ':'')+ts.flattenDiagnosticMessageText(d.messageText,' '));}process.exit(ds.length?1:0);",
                    _ => unreachable!(),
                };
                let mut args = vec![
                    "--input-type=commonjs".into(),
                    "-e".into(),
                    script.into(),
                    "--".into(),
                ];
                args.extend(targets.iter().cloned());
                return args;
            }
            Self::PhpLint => {
                let mut args = vec!["-n".into(), "-l".into()];
                args.extend(targets.iter().cloned());
                return args;
            }
            _ => {}
        }
        let mut args = vec![
            match self {
                Self::Build => "build",
                Self::Lint => "clippy",
                _ => unreachable!("non-Cargo actions handled above"),
            }
            .to_owned(),
            "--offline".to_owned(),
            "--locked".to_owned(),
            "--manifest-path".to_owned(),
            "Cargo.toml".to_owned(),
        ];
        if self == Self::Lint {
            args.extend(["--".to_owned(), "-D".to_owned(), "warnings".to_owned()]);
        }
        args
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoValidationPlan {
    pub action: CargoAction,
    // Internal transport only: the existing sandbox expects this plan shape.
    // RustCargoTest identifies the Cargo toolchain family, not a test claim.
    pub sandbox: TestExecutionPlan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoValidationOutcome {
    pub action: CargoAction,
    pub status: ExecutionRunStatus,
    pub exit_code: Option<i32>,
    pub command_passed: Option<bool>,
    pub stdout: crate::BoundedOutput,
    pub stderr: crate::BoundedOutput,
    pub duration_ms: u64,
    pub backend: crate::ExecutionBackendInfo,
}

pub fn plan_cargo_action(
    action: CargoAction,
    toolchain: TrustedToolchain,
    policy: SandboxPolicy,
    capabilities: SandboxCapabilities,
) -> Result<CargoValidationPlan, PlanError> {
    if !action.is_cargo() {
        return Err(PlanError::InvalidPolicy(
            "Use the source action planner for non-Cargo validation".into(),
        ));
    }
    plan_repair_action(
        action,
        vec!["Cargo.toml".into(), "Cargo.lock".into()],
        toolchain,
        policy,
        capabilities,
    )
}

pub fn plan_repair_action(
    action: CargoAction,
    mut targets: Vec<String>,
    toolchain: TrustedToolchain,
    policy: SandboxPolicy,
    capabilities: SandboxCapabilities,
) -> Result<CargoValidationPlan, PlanError> {
    if !action.is_cargo() {
        targets.sort();
        targets.dedup();
    }
    let (runner, names): (TestRunnerKind, &[&str]) = match action {
        CargoAction::Build | CargoAction::Lint => {
            (TestRunnerKind::RustCargoTest, &["cargo", "cargo.exe"])
        }
        CargoAction::PythonSyntax => (
            TestRunnerKind::Pytest,
            &["python", "python3", "python.exe", "python3.exe"],
        ),
        CargoAction::PythonLint => (TestRunnerKind::Pytest, &["ruff", "ruff.exe"]),
        CargoAction::GoBuild | CargoAction::GoVet => (TestRunnerKind::GoTest, &["go", "go.exe"]),
        CargoAction::JavaScriptSyntax
        | CargoAction::JavaScriptLint
        | CargoAction::TypeScriptSyntax
        | CargoAction::TypeScriptTypecheck => (TestRunnerKind::Vitest, &["node", "node.exe"]),
        CargoAction::PhpLint => (TestRunnerKind::PhpUnit, &["php", "php.exe"]),
    };
    let valid_targets = if action.is_cargo() {
        targets == ["Cargo.toml", "Cargo.lock"]
    } else {
        !targets.is_empty()
            && targets.len() <= 32
            && targets.iter().all(|target| {
                !target.starts_with('-')
                    && !target.contains(':')
                    && !target.contains('\\')
                    && !target.contains('\0')
                    && (action.matches_source(target)
                        || (action.extension() == Some("go") && target == "go.mod")
                        || (action == CargoAction::TypeScriptTypecheck
                            && target == "tsconfig.json"))
            })
            && targets.iter().any(|target| action.matches_source(target))
            && (action.extension() != Some("go") || targets.iter().any(|target| target == "go.mod"))
            && (action != CargoAction::TypeScriptTypecheck
                || targets.iter().any(|target| target == "tsconfig.json"))
    };
    if !valid_targets {
        return Err(PlanError::InvalidPolicy(
            "Validation requires exact supported source targets and root manifest".into(),
        ));
    }
    let request = TestExecutionRequest {
        runner,
        targets,
        discovery_run_id: None,
    };
    validate_request(&request, &toolchain, &policy)?;
    let executable = Path::new(&toolchain.executable_path);
    let valid_name = executable
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| names.iter().any(|name| n.eq_ignore_ascii_case(name)));
    if !valid_name
        || !strict_execution_policy(&policy)
        || toolchain
            .sha256
            .as_deref()
            .is_none_or(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(PlanError::InvalidPolicy(
            "Validation requires a hash-pinned allowlisted executable and strict sandbox policy"
                .into(),
        ));
    }
    let blocking_reasons = missing_capabilities(&policy, &capabilities);
    let status = if blocking_reasons.is_empty() {
        ExecutionPlanStatus::Planned
    } else {
        ExecutionPlanStatus::Blocked
    };
    let command = ExecutionCommand {
        program: toolchain.executable_path.clone(),
        args: action.args(&request.targets),
        uses_shell: false,
    };
    let sandbox = TestExecutionPlan {
        status,
        blocking_reasons,
        request,
        toolchain,
        policy,
        capabilities,
        command,
        approved_project_manifest_sha256: None,
        approved_external_read_surface: None,
    };
    Ok(CargoValidationPlan { action, sandbox })
}

pub fn execute_cargo_action(
    plan: &CargoValidationPlan,
    project_root: &Path,
    snapshots: &[ExecutionInputSnapshot],
    cancelled: &AtomicBool,
) -> Result<CargoValidationOutcome, BackendExecutionError> {
    let backend = current_backend_info();
    let rebuilt = plan_repair_action(
        plan.action,
        plan.sandbox.request.targets.clone(),
        plan.sandbox.toolchain.clone(),
        plan.sandbox.policy.clone(),
        backend.capabilities.clone(),
    )
    .map_err(|e| BackendExecutionError::InvalidToolchain(e.to_string()))?;
    if plan.sandbox.status != ExecutionPlanStatus::Approved
        || !backend.execution_available
        || rebuilt.sandbox.status != ExecutionPlanStatus::Planned
        || !plan.sandbox.blocking_reasons.is_empty()
        || plan.sandbox.capabilities != SandboxCapabilities::fully_enforced()
        || rebuilt.sandbox.command != plan.sandbox.command
        || rebuilt.sandbox.request != plan.sandbox.request
        || rebuilt.sandbox.capabilities != plan.sandbox.capabilities
        || plan.sandbox.approved_project_manifest_sha256.is_none()
        || plan.sandbox.approved_external_read_surface.is_none()
    {
        return Err(BackendExecutionError::PlanBlocked);
    }
    crate::verify_execution_inputs(project_root, &plan.sandbox.request.targets, snapshots)?;
    #[cfg(windows)]
    let raw = crate::windows_project_mirror::execute_approved_plan(
        &plan.sandbox,
        project_root,
        snapshots,
        cancelled,
    )?;
    #[cfg(not(windows))]
    let raw =
        crate::backend::execute_approved_plan(&plan.sandbox, project_root, snapshots, cancelled)?;
    let mut outcome = command_outcome(plan.action, raw);
    // Older PHP versions can silently lint only the first file. Require an
    // exact success line for every requested target, otherwise no pass.
    if plan.action == CargoAction::PhpLint && outcome.command_passed == Some(true) {
        let complete = php_lint_complete(&outcome.stdout, &plan.sandbox.request.targets);
        if !complete {
            outcome.command_passed = None;
        }
    }
    Ok(outcome)
}

fn php_lint_complete(output: &crate::BoundedOutput, targets: &[String]) -> bool {
    !output.truncated
        && !targets.is_empty()
        && targets.iter().all(|target| {
            let expected = format!("No syntax errors detected in {target}");
            output
                .text
                .lines()
                .any(|line| line.trim_end_matches('\r') == expected)
        })
}

fn command_outcome(action: CargoAction, raw: RawExecutionOutcome) -> CargoValidationOutcome {
    let command_passed = if raw.status == ExecutionRunStatus::Completed {
        raw.exit_code.map(|code| code == 0)
    } else {
        None
    };
    CargoValidationOutcome {
        action,
        status: raw.status,
        exit_code: raw.exit_code,
        command_passed,
        stdout: raw.stdout,
        stderr: raw.stderr,
        duration_ms: raw.duration_ms,
        backend: raw.backend,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cargo() -> TrustedToolchain {
        TrustedToolchain {
            runner: TestRunnerKind::RustCargoTest,
            executable_path: if cfg!(windows) {
                "C:/trusted/cargo.exe".into()
            } else {
                "/trusted/cargo".into()
            },
            version: "fixture".into(),
            sha256: Some("a".repeat(64)),
            trusted_by_user: true,
            declared_external_read_roots: Vec::new(),
        }
    }

    #[test]
    fn cargo_actions_are_fixed_offline_and_never_shell() {
        for action in [CargoAction::Build, CargoAction::Lint] {
            let plan = plan_cargo_action(
                action,
                cargo(),
                SandboxPolicy::default(),
                SandboxCapabilities::fully_enforced(),
            )
            .unwrap();
            assert_eq!(plan.sandbox.status, ExecutionPlanStatus::Planned);
            assert!(!plan.sandbox.command.uses_shell);
            assert_eq!(
                plan.sandbox.command.args,
                action.args(&plan.sandbox.request.targets)
            );
            assert_eq!(plan.sandbox.request.targets, ["Cargo.toml", "Cargo.lock"]);
        }
    }

    #[test]
    fn rejects_untrusted_or_relaxed_policy_and_blocks_missing_backend() {
        let mut untrusted = cargo();
        untrusted.trusted_by_user = false;
        assert!(plan_cargo_action(
            CargoAction::Build,
            untrusted,
            SandboxPolicy::default(),
            SandboxCapabilities::fully_enforced()
        )
        .is_err());
        let policy = SandboxPolicy {
            require_network_isolation: false,
            ..SandboxPolicy::default()
        };
        assert!(plan_cargo_action(
            CargoAction::Build,
            cargo(),
            policy,
            SandboxCapabilities::fully_enforced()
        )
        .is_err());
        let plan = plan_cargo_action(
            CargoAction::Lint,
            cargo(),
            SandboxPolicy::default(),
            SandboxCapabilities::planning_only(),
        )
        .unwrap();
        assert_eq!(plan.sandbox.status, ExecutionPlanStatus::Blocked);
    }

    #[test]
    fn source_actions_are_typed_and_reject_argument_injection() {
        let cases = [
            (
                CargoAction::PythonSyntax,
                TestRunnerKind::Pytest,
                "python",
                vec!["src/app.py"],
            ),
            (
                CargoAction::PythonLint,
                TestRunnerKind::Pytest,
                "ruff",
                vec!["src/app.py"],
            ),
            (
                CargoAction::GoBuild,
                TestRunnerKind::GoTest,
                "go",
                vec!["go.mod", "main.go"],
            ),
            (
                CargoAction::GoVet,
                TestRunnerKind::GoTest,
                "go",
                vec!["go.mod", "main.go"],
            ),
            (
                CargoAction::JavaScriptSyntax,
                TestRunnerKind::Vitest,
                "node",
                vec!["src/app.mjs", "src/util.cjs"],
            ),
            (
                CargoAction::JavaScriptLint,
                TestRunnerKind::Vitest,
                "node",
                vec!["src/app.js"],
            ),
            (
                CargoAction::TypeScriptSyntax,
                TestRunnerKind::Vitest,
                "node",
                vec!["src/app.tsx"],
            ),
            (
                CargoAction::TypeScriptTypecheck,
                TestRunnerKind::Vitest,
                "node",
                vec!["src/app.ts", "tsconfig.json"],
            ),
            (
                CargoAction::PhpLint,
                TestRunnerKind::PhpUnit,
                "php",
                vec!["src/app.php", "src/util.php"],
            ),
        ];
        for (action, runner, name, targets) in cases {
            let mut trusted = cargo();
            trusted.runner = runner;
            trusted.executable_path = if cfg!(windows) {
                format!("C:/trusted/{name}.exe")
            } else {
                format!("/trusted/{name}")
            };
            let targets: Vec<String> = targets.into_iter().map(str::to_owned).collect();
            let plan = plan_repair_action(
                action,
                targets.clone(),
                trusted.clone(),
                SandboxPolicy::default(),
                SandboxCapabilities::fully_enforced(),
            )
            .unwrap();
            assert!(!plan.sandbox.command.uses_shell);
            assert_eq!(plan.sandbox.status, ExecutionPlanStatus::Planned);
            for invalid in [
                "../outside.py",
                "--help.py",
                "C:/outside.py",
                "src/a.py:stream",
                "../outside.js",
                "--help.ts",
                "C:/outside.php",
            ] {
                let mut bad = targets.clone();
                bad.push(invalid.into());
                assert!(plan_repair_action(
                    action,
                    bad,
                    trusted.clone(),
                    SandboxPolicy::default(),
                    SandboxCapabilities::fully_enforced()
                )
                .is_err());
            }
            trusted.executable_path = if cfg!(windows) {
                "C:/trusted/cmd.exe".into()
            } else {
                "/trusted/sh".into()
            };
            assert!(plan_repair_action(
                action,
                targets,
                trusted,
                SandboxPolicy::default(),
                SandboxCapabilities::fully_enforced()
            )
            .is_err());
        }
    }

    #[test]
    fn draft_cannot_execute() {
        let plan = plan_cargo_action(
            CargoAction::Build,
            cargo(),
            SandboxPolicy::default(),
            SandboxCapabilities::fully_enforced(),
        )
        .unwrap();
        let result = execute_cargo_action(&plan, Path::new("."), &[], &AtomicBool::new(false));
        assert!(matches!(result, Err(BackendExecutionError::PlanBlocked)));
    }
}
