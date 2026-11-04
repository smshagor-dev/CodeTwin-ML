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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LineEndings {
    /// No line break at all.
    None,
    Lf,
    Crlf,
    Mixed,
}

fn line_endings(text: &str) -> LineEndings {
    let crlf = text.matches("\r\n").count();
    let lf = text.matches('\n').count() - crlf;
    match (lf, crlf) {
        (0, 0) => LineEndings::None,
        (_, 0) => LineEndings::Lf,
        (0, _) => LineEndings::Crlf,
        _ => LineEndings::Mixed,
    }
}

/// An edit's search and replacement in the file's own line-ending convention, so a patch
/// written with LF applies to a CRLF checkout (and back) without changing the file's
/// formatting. Only uniform files are converted; the result must still match exactly once,
/// and the preview digest binds the exact original and resulting bytes either way.
fn in_file_convention(e: &FileEdit, file: LineEndings) -> Result<(String, String), String> {
    let lf = |s: &str| s.replace("\r\n", "\n");
    let mixed = |s: &str| line_endings(s) == LineEndings::Mixed;
    let convert = matches!(file, LineEndings::Crlf | LineEndings::Lf);
    if convert && (mixed(&e.find) || mixed(&e.replace)) {
        return Err(format!(
            "the edit for '{}' mixes line endings; use one convention",
            e.path
        ));
    }
    Ok(match file {
        LineEndings::Crlf => (
            lf(&e.find).replace('\n', "\r\n"),
            lf(&e.replace).replace('\n', "\r\n"),
        ),
        LineEndings::Lf => (lf(&e.find), lf(&e.replace)),
        // A file without line breaks matches only single-line text; a mixed file is never
        // converted, so only its exact bytes can match.
        LineEndings::None | LineEndings::Mixed => (e.find.clone(), e.replace.clone()),
    })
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
        let style = line_endings(&entry.1);
        let (find, replace) = in_file_convention(e, style)?;
        let hits = entry.2.matches(&find).count();
        if hits == 0 && style == LineEndings::Mixed && find.contains('\n') {
            return Err(format!(
                "'{}' has mixed line endings; a multi-line search must match its exact bytes",
                e.path
            ));
        }
        if hits != 1 {
            return Err(format!(
                "search text must occur exactly once in '{}' (found {hits})",
                e.path
            ));
        }
        entry.2 = entry.2.replacen(&find, &replace, 1);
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
    // Exact bytes first: any change since the preview, line endings included, voids it.
    for f in &proposal.files {
        let current = std::fs::read(confined(root, &f.path)?).map_err(|e| e.to_string())?;
        if hash(&current) != f.before_sha256 {
            return Err(
                "project files changed since the preview; re-preview and re-approve".into(),
            );
        }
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
    let rollback = |written: usize| -> String {
        match restore(backups.iter().take(written)) {
            Ok(()) => "was rolled back".into(),
            Err(e) => format!("could not be fully rolled back ({e})"),
        }
    };
    let mut files = Vec::new();
    for (i, (full, preview, after)) in computed.iter().enumerate() {
        if let Err(e) = atomic_write(full, after.as_bytes()) {
            return Err(format!("patch write failed and {}: {e}", rollback(i)));
        }
        let on_disk = std::fs::read(full).map(hash).unwrap_or_default();
        if on_disk != preview.after_sha256 {
            return Err(format!(
                "'{}' did not match the reviewed content after writing; the patch {}",
                preview.path,
                rollback(i + 1)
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
    restore(applied.backups.iter())
}

/// Writes every original back and verifies the exact bytes; reports, never hides, a failure.
fn restore<'a>(backups: impl Iterator<Item = &'a (PathBuf, Vec<u8>)>) -> Result<(), String> {
    let mut failed = Vec::new();
    for (path, original) in backups {
        let ok = atomic_write(path, original).is_ok()
            && std::fs::read(path).is_ok_and(|b| &b == original);
        if !ok {
            failed.push(path.display().to_string());
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "original bytes not restored for {}",
            failed.join(", ")
        ))
    }
}

/// Replaces a file by writing a sibling temporary file and renaming it over the target, so
/// a crash or full disk never leaves a half-written source file. Permissions are kept.
fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    let name = path
        .file_name()
        .ok_or(std::io::ErrorKind::InvalidInput)?
        .to_string_lossy();
    let tmp = dir.join(format!(
        ".{name}.codetwin-{}-{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let result = (|| {
        let permissions = std::fs::metadata(path)?.permissions();
        if permissions.readonly() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "target is read-only",
            ));
        }
        let mut f = std::fs::File::create_new(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::set_permissions(&tmp, permissions)?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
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

#[cfg(test)]
mod line_ending_tests {
    use super::*;

    fn project(files: &[(&str, &[u8])]) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "codetwin-p26-eol-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        for (name, bytes) in files {
            std::fs::write(root.join(name), bytes).unwrap();
        }
        root
    }
    fn edit(path: &str, find: &str, replace: &str) -> FileEdit {
        FileEdit {
            path: path.into(),
            find: find.into(),
            replace: replace.into(),
        }
    }
    fn approve(p: &PatchProposal) -> PatchApproval {
        PatchApproval {
            patch_id: p.id.clone(),
            preview_sha256: p.preview_sha256.clone(),
            approved_by: "synthetic-reviewer".into(),
            approved_ms: now_ms(),
        }
    }
    fn preview(root: &Path, edits: Vec<FileEdit>) -> Result<PatchProposal, String> {
        preview_patch(root, vec!["case-1".into()], vec!["rule".into()], edits)
    }
    const GUARD_LF: &str = "def claim(order):\n    credit(order)\n";
    const FIX_LF: &str =
        "def claim(order):\n    if not order.paid:\n        raise Rejected()\n    credit(order)\n";

    #[test]
    fn lf_patches_apply_to_lf_files() {
        let root = project(&[("a.py", GUARD_LF.as_bytes())]);
        let p = preview(&root, vec![edit("a.py", GUARD_LF, FIX_LF)]).unwrap();
        apply_patch(&root, &p, &approve(&p)).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("a.py")).unwrap(), FIX_LF);
    }

    #[test]
    fn lf_patches_apply_to_crlf_files_and_keep_crlf() {
        let crlf = GUARD_LF.replace('\n', "\r\n");
        let root = project(&[("a.py", crlf.as_bytes())]);
        let p = preview(&root, vec![edit("a.py", GUARD_LF, FIX_LF)]).unwrap();
        // The digest binds the exact CRLF bytes before and after.
        assert_eq!(p.files[0].before_sha256, hash(crlf.as_bytes()));
        let applied = apply_patch(&root, &p, &approve(&p)).unwrap();
        let after = std::fs::read_to_string(root.join("a.py")).unwrap();
        assert_eq!(after, FIX_LF.replace('\n', "\r\n"));
        assert_eq!(line_endings(&after), LineEndings::Crlf);
        assert_eq!(applied.files[0].after_sha256, hash(after.as_bytes()));
        // CRLF edits apply to LF files too.
        let root = project(&[("b.py", GUARD_LF.as_bytes())]);
        let p = preview(
            &root,
            vec![edit("b.py", &crlf, &FIX_LF.replace('\n', "\r\n"))],
        )
        .unwrap();
        apply_patch(&root, &p, &approve(&p)).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("b.py")).unwrap(), FIX_LF);
    }

    #[test]
    fn mixed_files_need_exact_bytes_and_mixed_edits_are_refused() {
        let mixed = "def claim(order):\r\n    credit(order)\n";
        let root = project(&[("m.py", mixed.as_bytes())]);
        let e = preview(&root, vec![edit("m.py", GUARD_LF, FIX_LF)]).unwrap_err();
        assert!(e.contains("mixed line endings"), "{e}");
        // The exact bytes still match.
        let p = preview(&root, vec![edit("m.py", mixed, "pass\n")]).unwrap();
        apply_patch(&root, &p, &approve(&p)).unwrap();
        let root = project(&[("n.py", GUARD_LF.as_bytes())]);
        let e = preview(&root, vec![edit("n.py", "a\r\nb\nc", "x")]).unwrap_err();
        assert!(e.contains("mixes line endings"), "{e}");
    }

    #[test]
    fn changed_line_endings_after_approval_invalidate_it() {
        let root = project(&[("a.py", GUARD_LF.as_bytes())]);
        let p = preview(&root, vec![edit("a.py", GUARD_LF, FIX_LF)]).unwrap();
        // A re-checkout with CRLF still matches the edit, but not the approved bytes.
        std::fs::write(root.join("a.py"), GUARD_LF.replace('\n', "\r\n")).unwrap();
        let e = apply_patch(&root, &p, &approve(&p)).unwrap_err();
        assert!(e.contains("changed since the preview"), "{e}");
        assert_eq!(
            std::fs::read(root.join("a.py")).unwrap(),
            GUARD_LF.replace('\n', "\r\n").as_bytes()
        );
    }

    #[test]
    fn stale_and_ambiguous_searches_fail_safely() {
        let twice = format!("{GUARD_LF}{GUARD_LF}");
        let root = project(&[("a.py", twice.as_bytes())]);
        let e = preview(&root, vec![edit("a.py", "credit(order)", "x")]).unwrap_err();
        assert!(e.contains("found 2"), "{e}");
        let root = project(&[("b.py", GUARD_LF.as_bytes())]);
        let p = preview(
            &root,
            vec![edit("b.py", "credit(order)", "credit(order, once=True)")],
        )
        .unwrap();
        std::fs::write(
            root.join("b.py"),
            "def claim(order):\n    credit(order)  # edited\n",
        )
        .unwrap();
        assert!(apply_patch(&root, &p, &approve(&p))
            .unwrap_err()
            .contains("changed since the preview"));
    }

    #[test]
    fn failed_multi_file_patch_and_revert_restore_exact_bytes() {
        let crlf = GUARD_LF.replace('\n', "\r\n");
        let root = project(&[("a.py", crlf.as_bytes()), ("b.py", GUARD_LF.as_bytes())]);
        let edits = vec![
            edit("a.py", GUARD_LF, FIX_LF),
            edit("b.py", GUARD_LF, FIX_LF),
        ];
        let p = preview(&root, edits.clone()).unwrap();
        // The second write fails: the first file must be restored byte for byte.
        let mut perm = std::fs::metadata(root.join("b.py")).unwrap().permissions();
        perm.set_readonly(true);
        std::fs::set_permissions(root.join("b.py"), perm.clone()).unwrap();
        let e = apply_patch(&root, &p, &approve(&p)).unwrap_err();
        assert!(e.contains("was rolled back"), "{e}");
        assert_eq!(std::fs::read(root.join("a.py")).unwrap(), crlf.as_bytes());
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        std::fs::set_permissions(root.join("b.py"), perm).unwrap();
        // A successful patch reverts to the exact original bytes, CRLF included.
        let applied = apply_patch(&root, &p, &approve(&p)).unwrap();
        assert_eq!(applied.files.len(), 2);
        revert_patch(&applied).unwrap();
        assert_eq!(std::fs::read(root.join("a.py")).unwrap(), crlf.as_bytes());
        assert_eq!(
            std::fs::read(root.join("b.py")).unwrap(),
            GUARD_LF.as_bytes()
        );
        // No temporary files are left behind.
        assert!(std::fs::read_dir(&root).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
        let _ = std::fs::remove_dir_all(&root);
    }
}
