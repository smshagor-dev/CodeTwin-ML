//! Verified remediation: an owner-approved patch is applied to an isolated project, the
//! project's own tests run, and the exact failing P2.3 cases are re-executed. The verdict
//! comes only from that retest evidence; generating or applying a patch is never "fixed".
use super::*;
use std::{
    io::Read as _,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const MAX_FILES: usize = 16;
const MAX_FILE_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileEdit {
    pub path: String,
    pub find: String,
    pub replace: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FilePreview {
    pub path: String,
    pub before_sha256: String,
    pub after_sha256: String,
    pub diff: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchProposal {
    pub id: String,
    pub test_ids: Vec<String>,
    pub rules: Vec<String>,
    pub edits: Vec<FileEdit>,
    pub files: Vec<FilePreview>,
    pub preview_sha256: String,
    pub created_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatchApproval {
    pub patch_id: String,
    pub preview_sha256: String,
    pub approved_by: String,
    pub approved_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppliedFile {
    pub path: String,
    pub before_sha256: String,
    pub after_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppliedPatch {
    pub patch_id: String,
    pub preview_sha256: String,
    pub applied_ms: u64,
    /// Every written file with the hashes verified on disk after the write.
    pub files: Vec<AppliedFile>,
    #[serde(skip)]
    backups: Vec<(PathBuf, Vec<u8>)>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProjectTestRun {
    pub command: Vec<String>,
    pub exit_code: Option<i32>,
    pub passed: bool,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub output_tail: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemediationOutcome {
    pub patch_id: String,
    pub preview_sha256: String,
    pub approved_by: String,
    pub project_tests: Option<ProjectTestRun>,
    pub retest: Report,
    pub cases: Vec<RetestOutcome>,
    /// fixed | not_fixed | inconclusive — derived only from the retest.
    pub verdict: String,
    /// True only when the retest proves the fix and the project's tests pass.
    pub accepted: bool,
    pub reasons: Vec<String>,
    pub verified_ms: u64,
}

fn confined(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if rel.is_empty()
        || rel.len() > 512
        || p.is_absolute()
        || p.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!(
            "patch path '{rel}' must be a relative path inside the project"
        ));
    }
    let root = root
        .canonicalize()
        .map_err(|_| "project root is not an existing directory".to_string())?;
    let full = root.join(p);
    let resolved = full
        .canonicalize()
        .map_err(|_| format!("patch target '{rel}' does not exist"))?;
    if !resolved.starts_with(&root) || !resolved.is_file() {
        return Err(format!("patch target '{rel}' escapes the project root"));
    }
    Ok(resolved)
}

fn read_text(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err("patch target exceeds 512 KiB".into());
    }
    String::from_utf8(bytes).map_err(|_| "patch targets must be UTF-8 text".into())
}

fn simple_diff(path: &str, before: &str, after: &str) -> String {
    let (b, a): (Vec<_>, Vec<_>) = (before.lines().collect(), after.lines().collect());
    let prefix = b.iter().zip(&a).take_while(|(x, y)| x == y).count();
    let suffix = b[prefix..]
        .iter()
        .rev()
        .zip(a[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let mut out = format!(
        "--- a/{path}\n+++ b/{path}\n@@ -{} +{} @@\n",
        prefix + 1,
        prefix + 1
    );
    for l in &b[prefix..b.len() - suffix] {
        out.push_str(&format!("-{l}\n"));
    }
    for l in &a[prefix..a.len() - suffix] {
        out.push_str(&format!("+{l}\n"));
    }
    out
}

/// Computes the resulting files without writing anything. Each `find` must occur exactly
/// once in its file, so a preview can never silently match a different location.
fn compute(root: &Path, edits: &[FileEdit]) -> Result<Vec<(PathBuf, FilePreview, String)>, String> {
    if edits.is_empty() || edits.len() > 64 {
        return Err("a patch needs 1-64 edits".into());
    }
    let mut files: BTreeMap<String, (PathBuf, String, String)> = BTreeMap::new();
    for e in edits {
        if e.find.is_empty() || e.find.len() > 16_384 || e.replace.len() > 16_384 {
            return Err("each edit needs a bounded, non-empty search text".into());
        }
        if !files.contains_key(&e.path) {
            let full = confined(root, &e.path)?;
            let text = read_text(&full)?;
            files.insert(e.path.clone(), (full, text.clone(), text));
        }
        let entry = files.get_mut(&e.path).ok_or("patch file missing")?;
        let hits = entry.2.matches(&e.find).count();
        if hits != 1 {
            return Err(format!(
                "search text must occur exactly once in '{}' (found {hits})",
                e.path
            ));
        }
        entry.2 = entry.2.replacen(&e.find, &e.replace, 1);
    }
    if files.len() > MAX_FILES {
        return Err(format!("a patch may touch at most {MAX_FILES} files"));
    }
    Ok(files
        .into_iter()
        .map(|(rel, (full, before, after))| {
            let preview = FilePreview {
                diff: simple_diff(&rel, &before, &after),
                path: rel,
                before_sha256: hash(&before),
                after_sha256: hash(&after),
            };
            (full, preview, after)
        })
        .collect())
}

fn digest(test_ids: &[String], rules: &[String], files: &[FilePreview]) -> Result<String, String> {
    let identity: Vec<_> = files
        .iter()
        .map(|f| (&f.path, &f.before_sha256, &f.after_sha256))
        .collect();
    Ok(hash(
        serde_json::to_string(&(test_ids, rules, identity)).map_err(|e| e.to_string())?,
    ))
}

pub fn preview_patch(
    root: &Path,
    test_ids: Vec<String>,
    rules: Vec<String>,
    edits: Vec<FileEdit>,
) -> Result<PatchProposal, String> {
    if test_ids.is_empty() || test_ids.len() > 200 {
        return Err("a patch must target 1-200 failing P2.3 cases".into());
    }
    let files: Vec<FilePreview> = compute(root, &edits)?
        .into_iter()
        .map(|(_, f, _)| f)
        .collect();
    if files.iter().all(|f| f.before_sha256 == f.after_sha256) {
        return Err("the patch does not change any file".into());
    }
    let preview_sha256 = digest(&test_ids, &rules, &files)?;
    Ok(PatchProposal {
        id: format!("patch-{}", &preview_sha256[..16]),
        test_ids,
        rules,
        edits,
        files,
        preview_sha256,
        created_ms: now_ms(),
    })
}

/// Applies only the exact previewed change, only with a matching human approval, and only
/// if no target file changed since the preview.
pub fn apply_patch(
    root: &Path,
    proposal: &PatchProposal,
    approval: &PatchApproval,
) -> Result<AppliedPatch, String> {
    let who = approval.approved_by.trim();
    if who.is_empty() || who.len() > 128 {
        return Err("a named human approver is required".into());
    }
    if approval.patch_id != proposal.id || approval.preview_sha256 != proposal.preview_sha256 {
        return Err("approval does not match this patch preview".into());
    }
    let computed = compute(root, &proposal.edits)?;
    let files: Vec<FilePreview> = computed.iter().map(|(_, f, _)| f.clone()).collect();
    if digest(&proposal.test_ids, &proposal.rules, &files)? != proposal.preview_sha256 {
        return Err("project files changed since the preview; re-preview and re-approve".into());
    }
    let mut backups = Vec::new();
    for (full, _, _) in &computed {
        backups.push((
            full.clone(),
            std::fs::read(full).map_err(|e| e.to_string())?,
        ));
    }
    // All-or-nothing: any failed write or post-write hash mismatch restores every file.
    let rollback = |written: usize| {
        for (path, original) in backups.iter().take(written) {
            let _ = std::fs::write(path, original);
        }
    };
    let mut files = Vec::new();
    for (i, (full, preview, after)) in computed.iter().enumerate() {
        if let Err(e) = std::fs::write(full, after) {
            rollback(i + 1);
            return Err(format!("patch write failed and was rolled back: {e}"));
        }
        let on_disk = std::fs::read(full).map(hash).unwrap_or_default();
        if on_disk != preview.after_sha256 {
            rollback(i + 1);
            return Err(format!(
                "'{}' did not match the reviewed content after writing; the patch was rolled back",
                preview.path
            ));
        }
        files.push(AppliedFile {
            path: preview.path.clone(),
            before_sha256: preview.before_sha256.clone(),
            after_sha256: on_disk,
        });
    }
    Ok(AppliedPatch {
        patch_id: proposal.id.clone(),
        preview_sha256: proposal.preview_sha256.clone(),
        applied_ms: now_ms(),
        files,
        backups,
    })
}

/// Restores the exact pre-patch bytes.
pub fn revert_patch(applied: &AppliedPatch) -> Result<(), String> {
    for (path, original) in &applied.backups {
        std::fs::write(path, original).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Runs the project's own test command (no shell) inside the root, bounded in time and output.
pub fn run_project_tests(
    root: &Path,
    command: &[String],
    timeout: Duration,
) -> Result<ProjectTestRun, String> {
    let (program, args) = command.split_first().ok_or("test command is empty")?;
    if command.len() > 32 || command.iter().any(|a| a.len() > 512 || a.contains('\0')) {
        return Err("test command exceeds bounds".into());
    }
    let started = Instant::now();
    let mut child = Command::new(program)
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("test command could not start: {e}"))?;
    let mut streams: Vec<_> = [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    ]
    .into_iter()
    .flatten()
    .map(|mut s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = s.by_ref().take(1 << 20).read_to_end(&mut buf);
            buf
        })
    })
    .collect();
    let (status, timed_out) = loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            break (Some(s), false);
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            break (None, true);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut output = Vec::new();
    for h in streams.drain(..) {
        output.extend(h.join().unwrap_or_default());
    }
    let text = String::from_utf8_lossy(&output);
    let tail: String = text
        .chars()
        .rev()
        .take(4000)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    Ok(ProjectTestRun {
        command: command.to_vec(),
        exit_code: status.and_then(|s| s.code()),
        passed: status.is_some_and(|s| s.success()),
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        output_tail: tail,
    })
}

/// Re-executes the patch's exact failing cases in a fresh synthetic namespace and derives
/// the verdict from that evidence only.
#[allow(clippy::too_many_arguments)]
pub fn verify_remediation(
    a: &Assessment,
    plan: &Plan,
    approval: &Approval,
    baseline: &Report,
    proposal: &PatchProposal,
    patch_approval: &PatchApproval,
    project_tests: Option<ProjectTestRun>,
    session_id: &str,
    cancelled: Arc<AtomicBool>,
) -> Result<RemediationOutcome, String> {
    let failing = failed_cases(baseline);
    if proposal.test_ids.iter().any(|t| !failing.contains(t)) {
        return Err("a patch may only target cases that failed in the baseline".into());
    }
    let ids: BTreeSet<String> = proposal.test_ids.iter().cloned().collect();
    let retest = execute_selected(a, plan, approval, session_id, cancelled, &ids)?;
    let mut scoped = baseline.clone();
    scoped.results.retain(|r| ids.contains(&r.test_id));
    let cases = compare_retest(&scoped, &retest);
    let mut reasons = Vec::new();
    let verdict = if cases.iter().any(|c| c.outcome == "still_vulnerable") {
        reasons.push("at least one targeted case still violates the policy or invariant".into());
        "not_fixed"
    } else if !cases.is_empty() && cases.iter().all(|c| c.outcome == "fixed") {
        "fixed"
    } else {
        reasons.push("retest did not produce passing evidence for every targeted case".into());
        "inconclusive"
    };
    match &project_tests {
        Some(t) if !t.passed => reasons.push(if t.timed_out {
            "project tests timed out".into()
        } else {
            format!("project tests failed (exit {:?})", t.exit_code)
        }),
        None => reasons.push("project tests were not run".into()),
        _ => {}
    }
    let accepted = verdict == "fixed" && project_tests.as_ref().is_some_and(|t| t.passed);
    Ok(RemediationOutcome {
        patch_id: proposal.id.clone(),
        preview_sha256: proposal.preview_sha256.clone(),
        approved_by: patch_approval.approved_by.trim().to_string(),
        project_tests,
        retest,
        cases,
        verdict: verdict.into(),
        accepted,
        reasons,
        verified_ms: now_ms(),
    })
}
