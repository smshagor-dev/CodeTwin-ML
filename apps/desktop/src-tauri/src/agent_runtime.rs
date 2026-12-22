//! On-device agent runtime.
//!
//! Downloads and supervises a local `llama.cpp` server on a downloaded OpenMind
//! GGUF, exposes it as a loopback OpenAI-compatible endpoint, and runs an
//! agentic file-by-file review through it. Everything is offline and
//! loopback-only: the server binds `127.0.0.1` and the model never leaves this
//! machine.
//!
//! The runtime binary is the pinned official `llama.cpp` Windows CPU build; it
//! is fetched once into the app data dir and reused. Connecting saves the
//! loopback endpoint into the `local` provider settings so the existing
//! model-gateway `ChatClient` (via `workflow_commands::local_provider`) can call
//! it with no further wiring.

use std::path::PathBuf;
#[cfg(windows)]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

use model_gateway::{ChatMessage, ChatRequest};
use serde::Serialize;
use tauri::Manager;

use crate::data_dir::DataDirExt;
use crate::AppState;

/// Pinned llama.cpp Windows CPU build, verified locally to load the OpenMind
/// GGUFs and serve `/v1/chat/completions`.
#[cfg(windows)]
const LLAMA_ZIP_URL: &str = "https://github.com/ggml-org/llama.cpp/releases/download/b12342/llama-b12342-bin-win-cpu-x64.zip";
/// Loopback port for the local model server.
const AGENT_PORT: u16 = 8091;
/// Max source lines sent to the model per file (small local models have a
/// limited context window; larger files are reviewed truncated and labelled).
const MAX_REVIEW_LINES: usize = 160;
/// Max characters of numbered source sent per file. Caps the request so even a
/// file with very long lines (minified JSON, license text) stays inside the
/// server context window; the review is labelled truncated when this trips.
const MAX_REVIEW_CHARS: usize = 14_000;
/// Context window (tokens) the local server is launched with. Must hold the
/// system prompt + the capped source payload + the model's answer.
#[cfg(windows)]
const AGENT_CONTEXT_TOKENS: u32 = 8192;
/// Max context-sized windows reviewed per file. A file larger than this is
/// still reviewed window-by-window up to this many passes — never rejected for
/// size — which bounds a single pathological file without a hard line cap.
const MAX_REVIEW_WINDOWS: usize = 24;
static AUTO_RECONNECTING: AtomicBool = AtomicBool::new(false);

fn data_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path().codetwin_data_dir().map_err(|e| e.to_string())
}
fn runtime_dir(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let dir = data_dir(app)?.join("runtime");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}
#[cfg(windows)]
fn server_binary(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(runtime_dir(app)?.join("llamacpp").join("llama-server.exe"))
}
fn pid_file(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    Ok(runtime_dir(app)?.join("llama-server.pid"))
}
/// PID of the currently running inference server, if the pid file exists and is
/// parseable. Used by the performance scheduler to re-prioritize a live model.
#[cfg(windows)]
pub(crate) fn running_pid(app: &tauri::AppHandle) -> Option<u32> {
    let path = pid_file(app).ok()?;
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
}
fn base_url() -> String {
    format!("http://127.0.0.1:{AGENT_PORT}/v1")
}

/// Lightweight retrieval over the downloaded security datasets so the agent can
/// draw on them. Scans each text dataset in `agent-datasets` for lines (or, for
/// minified/long lines, fixed char windows) that match keywords from `query`, and
/// returns a bounded, source-labelled snippet block. No embeddings — a fast,
/// offline keyword match that stays well inside the local model's context window.
fn dataset_context(app: &tauri::AppHandle, query: &str, max_chars: usize) -> String {
    use std::io::Read;
    let Ok(base) = data_dir(app) else {
        return String::new();
    };
    let dir = base.join("agent-datasets");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return String::new();
    };
    // Distinct lowercase keywords (len >= 4) from the query, bounded.
    let mut kws: Vec<String> = Vec::new();
    for w in query
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 4)
    {
        if !kws.iter().any(|k| k == w) {
            kws.push(w.to_string());
            if kws.len() >= 12 {
                break;
            }
        }
    }
    if kws.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    'files: for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".part") || name.ends_with(".pid") || name.ends_with(".zip") {
            continue;
        }
        let Ok(f) = std::fs::File::open(entry.path()) else {
            continue;
        };
        // Read at most ~4 MiB so a huge dataset can't stall the lookup.
        let mut buf = Vec::new();
        let _ = f.take(4_000_000).read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        let mut hits = 0usize;
        for line in text.lines() {
            // Long/minified lines (e.g. STIX JSON) are scanned in char windows.
            let windows: Vec<String> = if line.chars().count() > 2000 {
                line.chars()
                    .collect::<Vec<_>>()
                    .chunks(500)
                    .map(|c| c.iter().collect())
                    .collect()
            } else {
                vec![line.to_string()]
            };
            for win in windows {
                let lw = win.to_lowercase();
                if kws.iter().any(|k| lw.contains(k)) {
                    let snippet: String = win.trim().chars().take(300).collect();
                    if snippet.is_empty() {
                        continue;
                    }
                    let row = format!("[{name}] {snippet}\n");
                    if out.len() + row.len() > max_chars {
                        break 'files;
                    }
                    out.push_str(&row);
                    hits += 1;
                    if hits >= 6 {
                        break;
                    }
                }
            }
            if hits >= 6 {
                break;
            }
        }
    }
    out
}

/// Current runtime/connection state for the Setup Agent UI.
#[derive(Serialize)]
pub struct AgentStatus {
    /// The llama.cpp server binary is present and ready to launch.
    runtime_present: bool,
    /// A server process is running and answering `/health`.
    connected: bool,
    port: u16,
    /// Absolute path of the GGUF the running server loaded, if known.
    model: Option<String>,
}

/// GET `/health`; true once the model is loaded and the server is answering.
fn healthy() -> bool {
    let client = match reqwest::blocking::Client::builder()
        .timeout(Duration::from_millis(700))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    client
        .get(format!("http://127.0.0.1:{AGENT_PORT}/health"))
        .send()
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

/// The GGUF the running server loaded (from `/v1/models`), if reachable.
fn loaded_model() -> Option<String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .ok()?;
    let text = client
        .get(format!("http://127.0.0.1:{AGENT_PORT}/v1/models"))
        .send()
        .ok()?
        .text()
        .ok()?;
    let body: serde_json::Value = serde_json::from_str(&text).ok()?;
    body.get("data")
        .and_then(|d| d.get(0))
        .and_then(|m| m.get("id"))
        .and_then(|id| id.as_str())
        .map(|s| s.to_string())
}

#[tauri::command]
pub fn agent_runtime_status(app: tauri::AppHandle) -> Result<AgentStatus, String> {
    #[cfg(windows)]
    let runtime_present = server_binary(&app)?.exists();
    #[cfg(not(windows))]
    let runtime_present = {
        let _ = &app;
        false
    };
    let connected = healthy();
    // Keep the downloaded agent available across workspace navigation. The
    // frontend may be on any page when the child runtime exits or is still
    // loading; reconnect once in the background instead of waiting for Setup
    // Agent to be opened again.
    if !connected && !AUTO_RECONNECTING.swap(true, Ordering::AcqRel) {
        let reconnect_app = app.clone();
        std::thread::spawn(move || {
            if let Some(file) = preferred_model_file(&reconnect_app) {
                let _ = connect_blocking(file, reconnect_app.clone());
            }
            AUTO_RECONNECTING.store(false, Ordering::Release);
        });
    }
    Ok(AgentStatus {
        runtime_present,
        connected,
        port: AGENT_PORT,
        model: if connected { loaded_model() } else { None },
    })
}

/// Ensure the llama.cpp server binary is present, downloading and extracting the
/// pinned Windows build once if needed. Returns the binary path.
#[tauri::command]
pub fn ensure_agent_runtime(app: tauri::AppHandle) -> Result<String, String> {
    #[cfg(windows)]
    {
        ensure_windows_agent_runtime(app)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("bundled runtime is Windows-only; configure a local endpoint instead".into())
    }
}

#[cfg(windows)]
fn ensure_windows_agent_runtime(app: tauri::AppHandle) -> Result<String, String> {
    let bin = server_binary(&app)?;
    if bin.exists() {
        return Ok(bin.to_string_lossy().into_owned());
    }
    let rt = runtime_dir(&app)?;
    let zip = rt.join("llamacpp.zip");
    let out = rt.join("llamacpp");

    // Download the release zip (blocking; ~25 MB, one time).
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|e| e.to_string())?;
    let bytes = client
        .get(LLAMA_ZIP_URL)
        .send()
        .map_err(|e| format!("runtime download failed: {e}"))?
        .error_for_status()
        .map_err(|e| format!("runtime download failed: {e}"))?
        .bytes()
        .map_err(|e| e.to_string())?;
    std::fs::write(&zip, &bytes).map_err(|e| e.to_string())?;

    // Extract with PowerShell's Expand-Archive (no new crate dependency).
    {
        use std::os::windows::process::CommandExt;
        let script = format!(
            "Expand-Archive -Force -LiteralPath '{}' -DestinationPath '{}'",
            zip.display(),
            out.display()
        );
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let status = cmd.status().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err("could not extract llama.cpp runtime".into());
        }
    }
    let _ = std::fs::remove_file(&zip);
    if !bin.exists() {
        return Err("runtime extracted but llama-server.exe not found".into());
    }
    Ok(bin.to_string_lossy().into_owned())
}

/// Validate a model file name (no path separators, no traversal).
fn valid_model_file(file: &str) -> bool {
    !file.is_empty()
        && file.len() < 200
        && !file.contains("..")
        && !file.contains('/')
        && !file.contains('\\')
        && file.ends_with(".gguf")
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Choose which downloaded model to bring up automatically on startup: the
/// most recently connected one when its file is still present, otherwise the
/// first downloaded GGUF in deterministic order. `None` when nothing is
/// downloaded yet.
fn preferred_model_file(app: &tauri::AppHandle) -> Option<String> {
    let models_dir = data_dir(app).ok()?.join("models");
    // Prefer the last-connected model (stored as a full path) if it still exists.
    if let Some(last) = crate::platform_commands::last_local_model_path(app) {
        if let Some(name) = std::path::Path::new(&last)
            .file_name()
            .and_then(|n| n.to_str())
        {
            if valid_model_file(name) && models_dir.join(name).exists() {
                return Some(name.to_owned());
            }
        }
    }
    // Otherwise the first valid, downloaded GGUF (sorted for determinism).
    let mut files: Vec<String> = std::fs::read_dir(&models_dir)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| valid_model_file(n))
        .collect();
    files.sort();
    files.into_iter().next()
}

/// Bring the on-device agent up automatically at app launch so the operator
/// never has to click Connect. No-op when the server is already healthy or no
/// model has been downloaded yet. The (blocking) connect runs on a background
/// thread so startup is never delayed; failures are logged, not fatal.
pub fn auto_connect_on_startup(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        if healthy() {
            return;
        }
        let Some(file) = preferred_model_file(&app) else {
            return;
        };
        if let Err(error) = connect_blocking(file, app) {
            eprintln!("codetwin: agent auto-connect skipped: {error}");
        }
    });
}

/// Launch (or reuse) the local server on `file` and save it as the enabled
/// loopback `local` provider. Blocks until the model is loaded and healthy, so
/// it must run off the main thread.
#[tauri::command]
pub async fn agent_connect(file: String, app: tauri::AppHandle) -> Result<AgentStatus, String> {
    tauri::async_runtime::spawn_blocking(move || connect_blocking(file, app))
        .await
        .map_err(|e| e.to_string())?
}

/// Blocking implementation of [`agent_connect`], also used by the startup
/// auto-connect (which already runs on its own thread).
fn connect_blocking(file: String, app: tauri::AppHandle) -> Result<AgentStatus, String> {
    if !valid_model_file(&file) {
        return Err("invalid model file name".into());
    }
    let gguf = data_dir(&app)?.join("models").join(&file);
    if !gguf.exists() {
        return Err(format!("model not downloaded: {file}"));
    }

    // Reuse a server that is already up and serving this model.
    if healthy() {
        if loaded_model().map(|m| m.replace('\\', "/")).as_deref()
            == Some(gguf.to_string_lossy().replace('\\', "/").as_str())
        {
            save_local_provider(&app, &gguf)?;
            return agent_runtime_status(app);
        }
        // Only the Windows bundled runtime owns and can replace its child process.
        #[cfg(windows)]
        let _ = agent_disconnect(app.clone());
    }

    launch_bundled_agent(gguf, app)
}

#[cfg(not(windows))]
fn launch_bundled_agent(_gguf: PathBuf, _app: tauri::AppHandle) -> Result<AgentStatus, String> {
    Err("bundled runtime is Windows-only; configure a local endpoint instead".into())
}

#[cfg(windows)]
fn launch_bundled_agent(gguf: PathBuf, app: tauri::AppHandle) -> Result<AgentStatus, String> {
    let bin = PathBuf::from(ensure_agent_runtime(app.clone())?);
    // Inference thread count and OS process priority follow the adaptive CPU
    // scheduler's current mode. Maximum preserves the historical clamp(1, 8)
    // cores behavior exactly; Eco/Balanced use fewer threads and a lower
    // priority class so the model yields CPU to the UI and the rest of the box.
    let mode = codetwin_core::cpu_scheduler::global().mode();
    let thread_count = codetwin_core::cpu_scheduler::global()
        .budget()
        .inference_threads;
    let threads = thread_count.to_string();
    let priority_class = crate::performance_commands::inference_priority_class(mode);

    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(&bin);
        cmd.args([
            "-m",
            &gguf.to_string_lossy(),
            "--host",
            "127.0.0.1",
            "--port",
            &AGENT_PORT.to_string(),
            "-c",
            &AGENT_CONTEXT_TOKENS.to_string(),
            "-t",
            &threads,
            "--no-webui",
        ]);
        // CREATE_NO_WINDOW | mode-selected priority class.
        cmd.creation_flags(0x0800_0000 | priority_class);
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let child = cmd
            .spawn()
            .map_err(|e| format!("could not start model server: {e}"))?;
        std::fs::write(pid_file(&app)?, child.id().to_string()).ok();
    }

    // Wait for the model to load (small models seconds; large can take minutes).
    let deadline = Instant::now() + Duration::from_secs(900);
    while Instant::now() < deadline {
        if healthy() {
            // Record the thread count this server was actually launched with, so
            // the UI can distinguish it from the (possibly different) configured
            // value after a later live mode switch.
            codetwin_core::cpu_scheduler::global().set_running_inference_threads(thread_count);
            // Confine the server to the mode's CPU core budget. This is the real
            // cap (affinity), on top of the launch-time thread count, so Eco/
            // Balanced actually hold CPU below their target during inference.
            crate::performance_commands::apply_inference_affinity(&app, mode);
            save_local_provider(&app, &gguf)?;
            return agent_runtime_status(app);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = agent_disconnect(app);
    Err("model server did not become ready in time".into())
}

/// Persist the loopback endpoint as the enabled `local` provider so the shared
/// ChatClient picks it up.
fn save_local_provider(app: &tauri::AppHandle, gguf: &std::path::Path) -> Result<(), String> {
    crate::platform_commands::save_local_model_settings(
        base_url(),
        true,
        Some(gguf.to_string_lossy().into_owned()),
        None,
        app.clone(),
    )
    .map(|_| ())
}

/// Stop the local model server and disable the loopback provider.
#[tauri::command]
pub fn agent_disconnect(app: tauri::AppHandle) -> Result<(), String> {
    let pidf = pid_file(&app)?;
    #[cfg(windows)]
    if let Ok(pid) = std::fs::read_to_string(&pidf) {
        if let Ok(pid) = pid.trim().parse::<u32>() {
            use std::os::windows::process::CommandExt;
            let mut kill = Command::new("taskkill");
            kill.args(["/F", "/T", "/PID", &pid.to_string()]);
            kill.creation_flags(0x0800_0000);
            kill.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            let _ = kill.status();
        }
    }
    let _ = std::fs::remove_file(&pidf);
    // No inference server is running now; clear its recorded thread count.
    codetwin_core::cpu_scheduler::global().set_running_inference_threads(0);
    // Disable the provider so nothing tries to use a dead endpoint.
    let _ = crate::platform_commands::save_local_model_settings(base_url(), false, None, None, app);
    Ok(())
}

/// Send a short prompt to the connected model and return its reply — a live
/// proof that the agent is actually answering.
#[tauri::command]
pub async fn agent_probe(prompt: String, app: tauri::AppHandle) -> Result<String, String> {
    // Off the main thread so the probe never freezes the UI.
    tauri::async_runtime::spawn_blocking(move || {
        let provider =
            crate::workflow_commands::local_provider(&app)?.ok_or("agent is not connected")?;
        let prompt = prompt.chars().take(2000).collect::<String>();
        let request = ChatRequest {
            model: provider.model.clone(),
            messages: vec![ChatMessage::user(if prompt.trim().is_empty() {
                "Reply with a single short sentence confirming you are online.".into()
            } else {
                prompt
            })],
            tools: Vec::new(),
            max_tokens: Some(256),
            temperature: Some(0.2),
            response_format: None,
        };
        let cancel = AtomicBool::new(false);
        let (result, _audit) = provider.client.chat(&request, None, &cancel);
        let response = result.map_err(|e| e.to_string())?;
        Ok(response.content.unwrap_or_default())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// One model-found issue in a reviewed file.
#[derive(Serialize)]
pub struct AgentFinding {
    line: i64,
    severity: String,
    cwe: String,
    title: String,
    fix: String,
}

/// Result of reviewing one file: the findings plus the file's line count, so the
/// Workspace stats bar can total lines reviewed without a second read.
#[derive(Serialize)]
pub struct AgentReview {
    findings: Vec<AgentFinding>,
    line_count: i64,
}

/// Agentic review of ONE file through the connected local model. Reads the
/// source, sends it numbered, and asks the model to reason then list issues in a
/// lenient pipe-delimited form (strict JSON breaks small models). Returns the
/// parsed findings.
#[tauri::command]
pub async fn agent_review_file(
    project_id: String,
    relative_path: String,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<AgentReview, String> {
    // Run the blocking model inference on the blocking thread pool so the main
    // (UI) thread never freezes while a file is being reviewed. A fresh database
    // handle is opened inside the worker because the shared State (and its
    // connection) cannot cross the thread boundary.
    let database_path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
    // The llama server can survive a page/navigation or app restart while the
    // persisted local-provider row is missing/stale. In that case the Setup
    // Agent page reports a healthy endpoint, but reviews see no provider. Heal
    // the settings from the live server before giving up.
    let provider = match crate::workflow_commands::local_provider(&app)? {
        Some(provider) => provider,
        None => {
            let model = loaded_model().ok_or("agent is not connected")?;
            save_local_provider(&app, std::path::Path::new(&model))?;
            crate::workflow_commands::local_provider(&app)?.ok_or("agent is not connected")?
        }
    };

    // Read the source within the project root (path-escape guarded).
    let database = codetwin_core::Database::open(&database_path).map_err(|e| e.to_string())?;
    let source = (|| -> Result<String, String> {
        let root: String = database
            .connection()
            .query_row(
                "SELECT root_path FROM projects WHERE id = ?1",
                [&project_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("unknown project: {e}"))?;
        let root = std::path::Path::new(&root)
            .canonicalize()
            .map_err(|e| format!("project root unavailable: {e}"))?;
        let resolved = root
            .join(&relative_path)
            .canonicalize()
            .map_err(|e| format!("file unavailable: {e}"))?;
        if !resolved.starts_with(&root) {
            return Err("path escapes the project root".into());
        }
        let bytes = std::fs::read(&resolved).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    })()?;

    let lines: Vec<&str> = source.lines().collect();
    let line_count = lines.len() as i64;
    if lines.iter().all(|l| l.trim().is_empty()) {
        return Ok(AgentReview {
            findings: Vec::new(),
            line_count,
        });
    }

    let mut system = "You are a security code reviewer. Think about what the code does, \
        then report real security vulnerabilities only (injection, unsafe deserialization, \
        path traversal, hardcoded secrets, missing authz, unsafe eval, SSRF, weak crypto). \
        Do not invent issues. After your reasoning, output a section that starts with the \
        line FINDINGS: and then ONE issue per line in exactly this pipe format:\n\
        <line_number> | <high|medium|low> | <CWE-id or -> | <short title> | <concrete fix>\n\
        If there are no real vulnerabilities, write FINDINGS: then a single line: NONE"
        .to_string();
    // Ground the review in the operator's downloaded security datasets, if any.
    let sample: String = source.chars().take(1500).collect();
    let refs = dataset_context(&app, &sample, 700);
    if !refs.is_empty() {
        system.push_str("\n\nReference notes from the installed security datasets (may be partial — use only if relevant):\n");
        system.push_str(&refs);
    }

    // Review the WHOLE file in context-sized windows, so no file is skipped or
    // rejected for being too large; findings from every window are aggregated.
    // Each request stays under the character budget so it always fits the server
    // context window, and the local client runs with no practical time limit —
    // a slow review keeps going rather than being cut off.
    let total = lines.len();
    let mut findings: Vec<AgentFinding> = Vec::new();
    let mut idx = 0usize;
    let mut windows = 0usize;
    while idx < total && windows < MAX_REVIEW_WINDOWS && findings.len() < 50 {
        let start = idx;
        let mut numbered = String::new();
        while idx < total {
            // Keep each line short so a hostile long line can't blow the window.
            let line: String = lines[idx].chars().take(400).collect();
            let row = format!("{}: {}\n", idx + 1, line);
            // Always take at least one line, then stop before the char budget so
            // the request fits the context window.
            if !numbered.is_empty() && numbered.len() + row.len() > MAX_REVIEW_CHARS {
                break;
            }
            numbered.push_str(&row);
            idx += 1;
            if idx - start >= MAX_REVIEW_LINES {
                break;
            }
        }
        windows += 1;
        if numbered.trim().is_empty() {
            continue;
        }
        // Label the window range when the file spans more than this one window.
        let header = if start > 0 || idx < total {
            format!(" (lines {}-{} of {total})", start + 1, idx)
        } else {
            String::new()
        };
        let user = format!("File: {relative_path}{header}\n\n{numbered}");
        let request = ChatRequest {
            model: provider.model.clone(),
            messages: vec![ChatMessage::system(system.clone()), ChatMessage::user(user)],
            tools: Vec::new(),
            max_tokens: Some(700),
            temperature: Some(0.1),
            response_format: None,
        };
        let cancel = AtomicBool::new(false);
        let (result, _audit) = provider.client.chat(&request, None, &cancel);
        match result {
            Ok(response) => findings.extend(parse_findings(&response.content.unwrap_or_default())),
            // Surface an error only if nothing has been reviewed yet; once there
            // are partial results, stop gracefully rather than discard them.
            Err(e) => {
                if findings.is_empty() {
                    return Err(e.to_string());
                }
                break;
            }
        }
    }
    findings.truncate(50);
    Ok(AgentReview {
        findings,
        line_count,
    })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// One turn in the project chat.
#[derive(serde::Deserialize)]
pub struct ChatTurn {
    role: String,
    content: String,
}

/// Assemble a compact, authoritative project summary from the local database so
/// the chat is fully grounded in THIS project (metadata, web targets, scan
/// results, and the operator's organization profile). Every section is
/// best-effort: a missing table or column simply omits that line.
fn build_project_summary(
    database: &codetwin_core::Database,
    project_id: &str,
    name: &str,
    file_sample_count: usize,
) -> String {
    let conn = database.connection();
    let mut out = String::new();
    out.push_str(&format!("Project name: {name}\n"));

    if let Ok((root, git, created, indexed)) = conn.query_row(
        "SELECT root_path, COALESCE(git_remote,''), COALESCE(created_at,''), \
         COALESCE(last_indexed_at,'') FROM projects WHERE id=?1",
        [project_id],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        },
    ) {
        out.push_str(&format!("Location: {root}\n"));
        if !git.is_empty() {
            out.push_str(&format!("Git remote: {git}\n"));
        }
        if !created.is_empty() {
            out.push_str(&format!("Created: {created}\n"));
        }
        out.push_str(&format!(
            "Last indexed: {}\n",
            if indexed.is_empty() {
                "never"
            } else {
                &indexed
            }
        ));
    }
    out.push_str(&format!(
        "Indexed source files: {file_sample_count}+ (a sample is listed below)\n"
    ));

    let mut websites: Vec<String> = Vec::new();
    if let Ok(mut stmt) =
        conn.prepare("SELECT url FROM websites WHERE project_id=?1 ORDER BY rowid DESC LIMIT 20")
    {
        if let Ok(rows) = stmt.query_map([project_id], |r| r.get::<_, String>(0)) {
            for r in rows.flatten() {
                websites.push(r);
            }
        }
    }
    if !websites.is_empty() {
        out.push_str(&format!(
            "Web targets ({}): {}\n",
            websites.len(),
            websites.join(", ")
        ));
    }

    if let Ok((scans, findings)) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(findings_count),0) FROM web_security_scans WHERE project_id=?1",
        [project_id],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
    ) {
        if scans > 0 {
            out.push_str(&format!(
                "Web security scans run: {scans}; total findings recorded: {findings}\n"
            ));
        }
    }
    if let Ok(mut stmt) = conn.prepare(
        "SELECT f.severity, COUNT(*) FROM web_security_findings f \
         JOIN web_security_scans s ON s.id=f.scan_id WHERE s.project_id=?1 \
         GROUP BY f.severity ORDER BY COUNT(*) DESC",
    ) {
        if let Ok(rows) = stmt.query_map([project_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        }) {
            let sev: Vec<String> = rows.flatten().map(|(s, c)| format!("{s}={c}")).collect();
            if !sev.is_empty() {
                out.push_str(&format!("Findings by severity: {}\n", sev.join(", ")));
            }
        }
    }

    if let Ok(json) = conn.query_row(
        "SELECT value_json FROM settings WHERE scope='organization' AND key='profile'",
        [],
        |r| r.get::<_, String>(0),
    ) {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&json) {
            let field = |k: &str| {
                value
                    .get(k)
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string()
            };
            let org_name = field("name");
            if !org_name.is_empty() {
                out.push_str(&format!("Organization: {org_name}\n"));
                for (label, key) in [
                    ("Address", "address"),
                    ("Email", "email"),
                    ("Phone", "phone"),
                    ("Website", "website"),
                    ("Notes", "notes"),
                ] {
                    let val = field(key);
                    if !val.is_empty() {
                        out.push_str(&format!("  {label}: {val}\n"));
                    }
                }
            }
        }
    }

    out
}

/// Project-scoped chat with the connected on-device model. Grounds the model on
/// an authoritative project summary and a bounded sample of its file paths, then
/// answers the operator's questions. Fully offline — nothing about the project
/// leaves the machine.
#[tauri::command]
pub async fn agent_chat(
    project_id: String,
    messages: Vec<ChatTurn>,
    context: Option<String>,
    state: tauri::State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<String, String> {
    // Blocking inference runs off the main thread so the chat never freezes the
    // UI; a fresh database handle is opened inside the worker.
    let database_path = state.database_path.clone();
    tauri::async_runtime::spawn_blocking(move || {
    let provider =
        crate::workflow_commands::local_provider(&app)?.ok_or("agent is not connected")?;

    let database = codetwin_core::Database::open(&database_path).map_err(|e| e.to_string())?;
    let (name, files, project_summary) = (|| -> Result<(String, Vec<String>, String), String> {
        let name: String = database
            .connection()
            .query_row(
                "SELECT display_name FROM projects WHERE id = ?1",
                [&project_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("unknown project: {e}"))?;
        let files = codetwin_core::ProjectQueryService::new(&database)
            .list_files(&project_id, None, 60)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|f| f.relative_path)
            .collect::<Vec<_>>();
        let summary = build_project_summary(&database, &project_id, &name, files.len());
        Ok((name, files, summary))
    })()?;

    let mut system = format!(
        "You are an on-device AI assistant dedicated to the software project \"{name}\". \
         Everything you say must be about THIS project and grounded in the project summary and \
         context below — do not answer as a generic assistant and do not discuss unrelated topics. \
         Answer questions about this project — its code, structure, security, scans, tests and \
         organization — concisely and accurately. If something cannot be determined from what you \
         know here, say so rather than inventing details. \
         Always reply in the same language the user writes in (for example English or Bengali/বাংলা); \
         if the user mixes languages, reply in their main language. Use clear, simple wording and \
         short paragraphs or bullet points so the answer is easy to understand.\
         \n\n=== PROJECT SUMMARY (authoritative) ===\n{project_summary}\
         \n\nA sample of the project's files:\n{}",
        files.join("\n"),
    );

    // Ground the chat in the current on-device scan / AI-review results so the
    // agent can actually answer "what is the scan result?" instead of asking for
    // more context. The caller passes a compact, already-bounded summary.
    if let Some(ctx) = context.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        let ctx: String = ctx.chars().take(12_000).collect();
        system.push_str(
            "\n\nThe latest on-device scan / AI security review of THIS project produced the \
             results below. Treat them as authoritative when the user asks about the scan, the \
             findings, the report, severities, or a specific file. Summarize and explain them in \
             the user's language; do not say you lack information when it is present here:\n",
        );
        system.push_str(&ctx);
    }

    // Ground the answer in the operator's downloaded security datasets, retrieved
    // by keywords from the most recent user message.
    let last_user = messages
        .iter()
        .rev()
        .find(|m| m.role != "assistant")
        .map(|m| m.content.as_str())
        .unwrap_or("");
    let refs = dataset_context(&app, last_user, 2500);
    if !refs.is_empty() {
        system.push_str("\n\nReference snippets from the installed security datasets (CWE, ATT&CK, CAPEC, Exploit-DB, SecLists — may be partial; cite only if relevant):\n");
        system.push_str(&refs);
    }

    let mut chat: Vec<ChatMessage> = Vec::with_capacity(messages.len() + 1);
    chat.push(ChatMessage::system(system));
    // Keep only the last 16 turns so the prompt stays inside the local context window.
    let start = messages.len().saturating_sub(16);
    for turn in &messages[start..] {
        let content: String = turn.content.chars().take(4000).collect();
        if content.trim().is_empty() {
            continue;
        }
        if turn.role == "assistant" {
            chat.push(ChatMessage {
                role: "assistant".into(),
                content: Some(content),
                tool_calls: Vec::new(),
                tool_call_id: None,
            });
        } else {
            chat.push(ChatMessage::user(content));
        }
    }
    if chat.len() == 1 {
        return Err("send a message first".into());
    }

    let request = ChatRequest {
        model: provider.model.clone(),
        messages: chat,
        tools: Vec::new(),
        max_tokens: Some(800),
        temperature: Some(0.3),
        response_format: None,
    };
    let cancel = AtomicBool::new(false);
    let (result, _audit) = provider.client.chat(&request, None, &cancel);
    let response = result.map_err(|e| e.to_string())?;
    Ok(response.content.unwrap_or_default())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Parse the model's pipe-delimited FINDINGS section leniently.
fn parse_findings(content: &str) -> Vec<AgentFinding> {
    let after = match content.split_once("FINDINGS:") {
        Some((_, rest)) => rest,
        None => content, // tolerate models that skip the header
    };
    let mut findings = Vec::new();
    for raw in after.lines() {
        // The model sometimes repeats the `FINDINGS:` header on each row and
        // leads rows with bullets; strip both before parsing.
        let line = raw.trim().trim_start_matches(['-', '*', '•', ' ']).trim();
        let line = line
            .strip_prefix("FINDINGS:")
            .map(str::trim)
            .unwrap_or(line);
        if line.is_empty() || line.eq_ignore_ascii_case("NONE") {
            continue;
        }
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        if parts.len() < 4 {
            continue;
        }
        let line_no = parts[0]
            .trim_start_matches(['L', 'l', ':', '#', ' '])
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<i64>()
            .unwrap_or(0);
        let severity = match parts[1].to_ascii_lowercase() {
            s if s.contains("high") || s.contains("crit") => "high",
            s if s.contains("med") => "medium",
            s if s.contains("low") => "low",
            _ => "medium",
        }
        .to_string();
        // Keep a CWE id only when the model actually gave one; it often writes
        // placeholders like `-` or `->`, or a non-CWE word.
        let cwe = extract_cwe(parts[2]);
        findings.push(AgentFinding {
            line: line_no,
            severity,
            cwe,
            title: parts[3].chars().take(200).collect(),
            fix: parts
                .get(4)
                .map(|s| s.chars().take(300).collect())
                .unwrap_or_default(),
        });
        if findings.len() >= 50 {
            break;
        }
    }
    findings
}

/// Extract a `CWE-<n>` id from a field, case-insensitive; empty when absent.
fn extract_cwe(field: &str) -> String {
    let lower = field.to_ascii_lowercase();
    let Some(pos) = lower.find("cwe-") else {
        return String::new();
    };
    let digits: String = field[pos + 4..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        String::new()
    } else {
        format!("CWE-{digits}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_model_file_guards_paths() {
        assert!(valid_model_file("qwen2.5-coder-1.5b-instruct-q4_k_m.gguf"));
        assert!(!valid_model_file("../evil.gguf"));
        assert!(!valid_model_file("sub/dir.gguf"));
        assert!(!valid_model_file("notamodel.txt"));
        assert!(!valid_model_file(""));
    }

    #[test]
    fn parse_findings_reads_pipe_rows() {
        let out = "The code concatenates user input into a shell command.\n\
                   FINDINGS:\n\
                   4 | high | CWE-78 | Command injection via os.system | Use subprocess with a list and shlex.quote\n\
                   - 7 | low | - | Missing timeout | Add a timeout argument";
        let f = parse_findings(out);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].line, 4);
        assert_eq!(f[0].severity, "high");
        assert_eq!(f[0].cwe, "CWE-78");
        assert_eq!(f[1].line, 7);
        assert_eq!(f[1].cwe, "");
    }

    #[test]
    fn parse_findings_handles_none() {
        assert!(parse_findings("Looks fine.\nFINDINGS:\nNONE").is_empty());
        assert!(parse_findings("no header at all").is_empty());
    }

    #[test]
    fn extract_cwe_only_real_ids() {
        assert_eq!(extract_cwe("CWE-78"), "CWE-78");
        assert_eq!(extract_cwe(" cwe-502 "), "CWE-502");
        assert_eq!(extract_cwe("->"), "");
        assert_eq!(extract_cwe("-"), "");
        assert_eq!(extract_cwe("os.system"), "");
    }

    #[test]
    fn parse_findings_tolerates_real_small_model_output() {
        // Exactly the shape the 1.5B model produced on a live run: repeated
        // `FINDINGS:` headers and `->` placeholders instead of a CWE id.
        let out =
            "FINDINGS: 3 | medium | -> | os.system | Executes user input as a shell command\n\
                   FINDINGS: 7 | medium | -> | pickle.loads | Deserializes untrusted input";
        let f = parse_findings(out);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].line, 3);
        assert_eq!(f[0].cwe, "");
        assert_eq!(f[1].line, 7);
        assert_eq!(f[1].title, "pickle.loads");
    }
}
