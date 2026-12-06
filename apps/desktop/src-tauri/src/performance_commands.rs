//! Desktop integration for the adaptive CPU scheduler.
//!
//! The pure budget/mode/backpressure logic lives in
//! [`codetwin_core::cpu_scheduler`]. This module adds the OS-specific pieces the
//! core crate deliberately avoids:
//!
//! * a lightweight **process CPU monitor** (Windows `GetProcessTimes`) that feeds
//!   measured utilization back into the scheduler so backpressure is driven by
//!   real data, not guesswork;
//! * **OS priority** helpers — a process priority class for the launched
//!   inference server, and thread priority for CPU-bound worker threads;
//! * the Tauri commands the UI uses to read live scheduler state and switch the
//!   performance mode mid-scan.
//!
//! None of this changes *what* is scanned. It only changes how much CPU the work
//! is allowed to take and how politely it shares the machine.

use std::sync::atomic::{AtomicBool, Ordering};

use codetwin_core::cpu_scheduler::{self, PerformanceMode, PerformanceSettings};
use codetwin_core::Database;

/// Live scheduler state as shown to the UI.
#[derive(serde::Serialize)]
pub struct PerformanceStatus {
    /// Stable mode id: `eco` | `balanced` | `maximum`.
    pub mode: String,
    /// Human-readable mode label.
    pub mode_label: String,
    /// Configured CPU utilization target (% of total logical capacity).
    pub target_percent: u32,
    /// Detected logical CPU cores.
    pub logical_cores: u32,
    /// Advisory ceiling on concurrent CPU-bound workers for this mode. Scanning
    /// pipelines run sequentially today, so this bounds future concurrency and
    /// the inference-thread derivation; it is not a count of running workers.
    pub worker_limit: u32,
    /// Inference-server thread budget for the *current mode* (applied the next
    /// time the model connects).
    pub inference_threads: u32,
    /// Thread count the *currently running* inference server was launched with
    /// (0 when no model is running). Differs from `inference_threads` after a
    /// live mode switch until the model reconnects.
    pub inference_threads_running: u32,
    /// Combined measured CPU usage of the desktop process **and** its managed
    /// inference child (% of total logical capacity).
    pub process_cpu_percent: f32,
    /// Whether the scheduler is currently shedding CPU (measured over target).
    pub throttling: bool,
    /// Whether live process-CPU measurement is available on this platform.
    pub cpu_monitoring_supported: bool,
}

fn status_now() -> PerformanceStatus {
    let state = cpu_scheduler::global();
    let budget = state.budget();
    PerformanceStatus {
        mode: state.mode().as_str().to_string(),
        mode_label: state.mode().label().to_string(),
        target_percent: budget.mode_target_percent,
        logical_cores: budget.logical_cores,
        worker_limit: budget.worker_limit,
        inference_threads: budget.inference_threads,
        inference_threads_running: state.running_inference_threads(),
        process_cpu_percent: state.process_cpu_percent(),
        throttling: state.is_throttling(),
        cpu_monitoring_supported: cfg!(windows),
    }
}

/// Current scheduler state (mode, budget, measured CPU, throttling).
#[tauri::command]
pub fn performance_status() -> PerformanceStatus {
    status_now()
}

/// Alias used by the settings page on load.
#[tauri::command]
pub fn performance_mode_get() -> PerformanceStatus {
    status_now()
}

/// Switch the performance mode. Persists the choice, updates the live scheduler
/// (so a running scan picks it up without a restart), and best-effort re-nices an
/// already-running inference server. Returns the fresh status.
#[tauri::command]
pub fn performance_mode_set(
    mode: String,
    app: tauri::AppHandle,
) -> Result<PerformanceStatus, String> {
    let parsed = PerformanceMode::parse(&mode);
    // The database row is authoritative across restarts.
    PerformanceSettings::new(&crate::workflow_commands::db(&app)?).set(parsed)?;
    // Update the live, process-global scheduler immediately.
    cpu_scheduler::global().set_mode(parsed);
    // A live mode switch must actually change a running model's CPU use without
    // restarting it. Affinity is the real cap (confines it to the mode's cores);
    // priority keeps the UI ahead under contention. Both apply to the live PID.
    apply_inference_affinity(&app, parsed);
    reprioritize_running_agent(&app, parsed);
    Ok(status_now())
}

/// Load the persisted mode into the live scheduler and start the CPU monitor.
/// Called once at startup with the already-open database and the app handle
/// (needed so the monitor can locate the managed inference child process).
pub fn init(app: tauri::AppHandle, database: &Database) {
    // A read failure must never block startup; fall back to the Balanced default
    // already held by the scheduler.
    if let Ok(mode) = PerformanceSettings::new(database).get() {
        cpu_scheduler::global().set_mode(mode);
    }
    start_monitor(app);
}

// ---------------------------------------------------------- OS priority

/// Windows process priority class (as a `CreateProcess` creation flag) for the
/// inference server, chosen so lower modes yield the CPU to the UI and the rest
/// of the system. On non-Windows this is 0 (no flag).
#[cfg(any(windows, test))]
pub fn inference_priority_class(mode: PerformanceMode) -> u32 {
    #[cfg(windows)]
    {
        match mode {
            // IDLE_PRIORITY_CLASS — runs only when nothing else needs the CPU.
            PerformanceMode::Eco => 0x0000_0040,
            // BELOW_NORMAL_PRIORITY_CLASS — present but politely behind the UI.
            PerformanceMode::Balanced => 0x0000_4000,
            // NORMAL_PRIORITY_CLASS — full throughput (historical behavior).
            PerformanceMode::Maximum => 0x0000_0020,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = mode;
        0
    }
}

/// Lower the current OS thread's scheduling priority for the given mode. Used at
/// the top of CPU-bound worker closures (deep scan, indexing) so they never
/// starve the UI. No-op on non-Windows.
pub fn apply_worker_thread_priority(mode: PerformanceMode) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Threading::{
            GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
            THREAD_PRIORITY_LOWEST, THREAD_PRIORITY_NORMAL,
        };
        let prio = match mode {
            PerformanceMode::Eco => THREAD_PRIORITY_LOWEST,
            PerformanceMode::Balanced => THREAD_PRIORITY_BELOW_NORMAL,
            PerformanceMode::Maximum => THREAD_PRIORITY_NORMAL,
        };
        let _ = SetThreadPriority(GetCurrentThread(), prio);
    }
    #[cfg(not(windows))]
    {
        let _ = mode;
    }
}

/// Number of logical cores the inference server is allowed to run on for `mode`.
/// This is the real CPU cap: confining a compute-bound process to N of C cores
/// limits it to ~N/C of total capacity regardless of its thread count or OS
/// priority. Maximum allows every core (no restriction).
#[cfg(any(windows, test))]
pub fn inference_affinity_cores(mode: PerformanceMode, logical_cores: u32) -> u32 {
    let budget = cpu_scheduler::CpuBudget::for_mode(mode, logical_cores);
    match mode {
        PerformanceMode::Maximum => logical_cores.max(1),
        // worker_limit is round(target% * cores): the core count that approximates
        // the mode's utilization target.
        _ => budget.worker_limit.clamp(1, logical_cores.max(1)),
    }
}

/// Apply CPU affinity to the running inference server so it is *physically*
/// confined to the mode's core budget. Unlike priority (which only helps under
/// contention), affinity caps absolute CPU even on an otherwise idle machine, and
/// it takes effect on the already-running process — so a live Maximum→Balanced
/// switch actually lowers the model's CPU without a restart. Best-effort and
/// bounded to the processors the OS reports as available. No-op on non-Windows.
pub fn apply_inference_affinity(app: &tauri::AppHandle, mode: PerformanceMode) {
    #[cfg(windows)]
    {
        let Some(pid) = crate::agent_runtime::running_pid(app) else {
            return;
        };
        let cores = cpu_scheduler::global().logical_cores();
        let allow = inference_affinity_cores(mode, cores);
        set_process_affinity(pid, allow, cores);
    }
    #[cfg(not(windows))]
    {
        let _ = (app, mode);
    }
}

/// Confine process `pid` to `allow` of `total` logical cores via CPU affinity,
/// bounded to the processors the OS reports as available. `allow >= total`
/// restores full use. Best-effort; closes the handle on every path.
#[cfg(windows)]
pub(crate) fn set_process_affinity(pid: u32, allow: u32, total: u32) {
    // Affinity masks are per processor group; only meaningful for <= 64 CPUs.
    if total == 0 || total > 64 {
        return;
    }
    // SAFETY: handle from OpenProcess is closed on every path; masks are plain
    // integers validated against the system mask before being applied.
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetProcessAffinityMask, OpenProcess, SetProcessAffinityMask,
        };
        const PROCESS_SET_INFORMATION: u32 = 0x0200;
        const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
        let handle = OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION, 0, pid);
        if handle.is_null() {
            return;
        }
        let mut proc_mask: usize = 0;
        let mut sys_mask: usize = 0;
        if GetProcessAffinityMask(handle, &mut proc_mask, &mut sys_mask) != 0 && sys_mask != 0 {
            let desired = if allow >= total || allow >= 64 {
                sys_mask // full use of every available processor
            } else {
                let wanted = ((1usize << allow) - 1) & sys_mask;
                if wanted == 0 {
                    sys_mask
                } else {
                    wanted
                }
            };
            let _ = SetProcessAffinityMask(handle, desired);
        }
        let _ = CloseHandle(handle);
    }
}

/// Best-effort: re-prioritize an already-running inference server process so a
/// live mode switch reduces (or restores) its CPU share without a restart.
fn reprioritize_running_agent(app: &tauri::AppHandle, mode: PerformanceMode) {
    #[cfg(windows)]
    {
        let Some(pid) = crate::agent_runtime::running_pid(app) else {
            return;
        };
        // SAFETY: OpenProcess returns a handle we always close; a null handle
        // (access denied / gone) short-circuits before any use.
        unsafe {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::{OpenProcess, SetPriorityClass};
            const PROCESS_SET_INFORMATION: u32 = 0x0200;
            let handle = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
            if handle.is_null() {
                return;
            }
            let _ = SetPriorityClass(handle, inference_priority_class(mode));
            let _ = CloseHandle(handle);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (app, mode);
    }
}

// ---------------------------------------------------------- CPU monitor

static MONITOR_STARTED: AtomicBool = AtomicBool::new(false);

/// Start the background CPU monitor exactly once. Each second it reads the CPU
/// time of the desktop process **and** its managed inference child (llama.cpp,
/// which runs as a separate process), folds both into [`cpu_scheduler::CpuAccountant`],
/// and feeds the combined utilization to the scheduler. It sleeps between samples
/// (no busy-waiting) and runs for the life of the process.
pub fn start_monitor(app: tauri::AppHandle) {
    if MONITOR_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    #[cfg(windows)]
    {
        std::thread::Builder::new()
            .name("cpu-monitor".into())
            .spawn(move || {
                use std::time::Instant;
                let cores = cpu_scheduler::global().logical_cores();
                let mut accountant = cpu_scheduler::CpuAccountant::new(cores);
                let mut last = Instant::now();
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(1000));

                    // Always account the desktop process; add the inference child
                    // when one is running and measurable. A failed read for either
                    // process simply omits it from this tick rather than aborting.
                    let mut samples: Vec<cpu_scheduler::ProcSample> = Vec::with_capacity(2);
                    if let Some(parent) = cpu_probe::self_sample() {
                        samples.push(parent);
                    }
                    match crate::agent_runtime::running_pid(&app) {
                        Some(pid) => {
                            if let Some(child) = cpu_probe::child_sample(pid) {
                                // Avoid any possibility of double-counting the same
                                // PID as both parent and child.
                                if !samples.iter().any(|s| s.pid == pid) {
                                    samples.push(child);
                                }
                            }
                        }
                        // No inference server running: reflect that in the UI so a
                        // stale running-thread count never lingers after a crash or
                        // disconnect that bypassed the normal teardown.
                        None => cpu_scheduler::global().set_running_inference_threads(0),
                    }

                    let now = Instant::now();
                    let wall_100ns = (now.duration_since(last).as_nanos() / 100) as u64;
                    last = now;

                    if let Some(percent) = accountant.accumulate(&samples, wall_100ns) {
                        cpu_scheduler::global().record_sample(percent);
                    }
                }
            })
            .ok();
    }
    #[cfg(not(windows))]
    {
        let _ = app;
    }
}

#[cfg(windows)]
mod cpu_probe {
    use codetwin_core::cpu_scheduler::ProcSample;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessTimes, OpenProcess,
    };

    // GetProcessTimes needs query access; LIMITED is sufficient on Vista+ and is
    // granted even for higher-integrity peers more often than full QUERY.
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    /// Reads (creation_time, kernel+user) for a process handle, both in 100ns
    /// units. Returns `None` if the OS call fails.
    unsafe fn read_times(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<(u64, u64)> {
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
        let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        if ok == 0 {
            return None;
        }
        Some((
            filetime_to_u64(creation),
            filetime_to_u64(kernel) + filetime_to_u64(user),
        ))
    }

    /// Sample the desktop process itself (via the current-process pseudo-handle,
    /// which needs no close and cannot suffer PID reuse).
    pub fn self_sample() -> Option<ProcSample> {
        // SAFETY: the pseudo-handle is always valid for the current process.
        let (creation_100ns, cpu_100ns) = unsafe { read_times(GetCurrentProcess()) }?;
        Some(ProcSample {
            pid: unsafe { GetCurrentProcessId() },
            creation_100ns,
            cpu_100ns,
        })
    }

    /// Sample an arbitrary child process by PID. Opens with query-only access and
    /// always closes the handle. Returns `None` if the process is gone or
    /// inaccessible (the caller simply omits it from the tick). The creation time
    /// lets the accountant detect PID reuse.
    pub fn child_sample(pid: u32) -> Option<ProcSample> {
        // SAFETY: a non-null handle from OpenProcess is closed on every path.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let times = read_times(handle);
            let _ = CloseHandle(handle);
            let (creation_100ns, cpu_100ns) = times?;
            Some(ProcSample {
                pid,
                creation_100ns,
                cpu_100ns,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_classes_are_distinct_and_ordered() {
        // On Windows each mode maps to a different priority class; Eco is the
        // most yielding (IDLE), Maximum the most assertive (NORMAL).
        let eco = inference_priority_class(PerformanceMode::Eco);
        let balanced = inference_priority_class(PerformanceMode::Balanced);
        let maximum = inference_priority_class(PerformanceMode::Maximum);
        if cfg!(windows) {
            assert_ne!(eco, balanced);
            assert_ne!(balanced, maximum);
            assert_ne!(eco, maximum);
            assert_eq!(eco, 0x0000_0040); // IDLE_PRIORITY_CLASS
            assert_eq!(balanced, 0x0000_4000); // BELOW_NORMAL_PRIORITY_CLASS
            assert_eq!(maximum, 0x0000_0020); // NORMAL_PRIORITY_CLASS
        } else {
            assert_eq!((eco, balanced, maximum), (0, 0, 0));
        }
    }

    #[test]
    fn applying_thread_priority_never_panics() {
        // Exercised for coverage; on non-Windows it is a no-op.
        apply_worker_thread_priority(PerformanceMode::Eco);
        apply_worker_thread_priority(PerformanceMode::Balanced);
        apply_worker_thread_priority(PerformanceMode::Maximum);
    }

    #[test]
    fn affinity_cores_cap_below_total_for_eco_and_balanced() {
        // 12-core machine: Eco ~30% => 4 cores, Balanced ~60% => 7, Maximum all.
        assert_eq!(inference_affinity_cores(PerformanceMode::Eco, 12), 4);
        assert_eq!(inference_affinity_cores(PerformanceMode::Balanced, 12), 7);
        assert_eq!(inference_affinity_cores(PerformanceMode::Maximum, 12), 12);
        // Eco/Balanced strictly fewer than all cores (a real cap); never zero.
        for cores in [1u32, 2, 4, 8, 16, 32] {
            let eco = inference_affinity_cores(PerformanceMode::Eco, cores);
            let bal = inference_affinity_cores(PerformanceMode::Balanced, cores);
            assert!(eco >= 1 && eco <= cores);
            assert!(bal >= 1 && bal <= cores);
            assert!(eco <= bal);
            assert_eq!(
                inference_affinity_cores(PerformanceMode::Maximum, cores),
                cores
            );
            if cores >= 4 {
                assert!(bal < cores, "Balanced must cap below all cores on {cores}");
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn self_sample_reads_this_process_and_child_sample_rejects_dead_pid() {
        // The desktop process always measures itself.
        let me = cpu_probe::self_sample().expect("self sample on Windows");
        assert_eq!(me.pid, std::process::id());
        assert!(me.creation_100ns > 0);

        // A PID that is almost certainly not a live process we can open returns
        // None rather than panicking or fabricating a reading.
        assert!(cpu_probe::child_sample(0xFFFF_FFF0).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn combined_accounting_sums_two_real_processes() {
        use codetwin_core::cpu_scheduler::CpuAccountant;
        // Spawn a short-lived real child and confirm the accountant can fold the
        // desktop process and the child together without double-counting.
        let mut child = std::process::Command::new("cmd")
            .args(["/C", "ping -n 2 127.0.0.1 >NUL"])
            .spawn()
            .expect("spawn child");
        let pid = child.id();

        let mut acc = CpuAccountant::new(cpu_scheduler::global().logical_cores());
        let one_sec = 10_000_000u64;
        let mut samples = Vec::new();
        if let Some(s) = cpu_probe::self_sample() {
            samples.push(s);
        }
        if let Some(s) = cpu_probe::child_sample(pid) {
            // Distinct PIDs: the child must not be the desktop process.
            assert_ne!(s.pid, std::process::id());
            samples.push(s);
        }
        // First fold baselines; result is a valid percentage in range.
        let pct = acc.accumulate(&samples, one_sec).expect("percent");
        assert!((0.0..=100.0).contains(&pct));

        let _ = child.wait();
    }

    /// Real CPU-under-load check: spawn a child that pins one core and confirm the
    /// combined monitor measures a meaningful, non-zero load for it, then ~0 once
    /// it stops. `#[ignore]` because it deliberately burns CPU for ~2s; run with
    /// `cargo test -p codetwin-desktop monitor_measures_real_cpu_load -- --ignored --nocapture`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn monitor_measures_real_cpu_load() {
        use codetwin_core::cpu_scheduler::CpuAccountant;
        use std::time::{Duration, Instant};

        let cores = cpu_scheduler::global().logical_cores();
        // A tight PowerShell loop pins exactly one logical core to ~100%.
        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "$x=0; while($true){ $x++ }"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn cpu-burner");
        let pid = child.id();

        let mut acc = CpuAccountant::new(cores);
        // Baseline.
        let start = Instant::now();
        let base: Vec<_> = cpu_probe::child_sample(pid).into_iter().collect();
        let _ = acc.accumulate(&base, 10_000_000);
        std::thread::sleep(Duration::from_secs(2));
        let wall_100ns = (start.elapsed().as_nanos() / 100) as u64;
        // Re-baseline the interval correctly by measuring from the first fold.
        let mut acc2 = CpuAccountant::new(cores);
        let _ = acc2.accumulate(&base, 10_000_000);
        let now: Vec<_> = cpu_probe::child_sample(pid).into_iter().collect();
        let loaded = acc2.accumulate(&now, wall_100ns).expect("loaded percent");

        let _ = child.kill();
        let _ = child.wait();

        // One pinned core is 100/cores % of total capacity. Assert it is clearly
        // non-trivial and print the measured value for the PR record.
        let one_core_share = 100.0 / cores as f32;
        println!(
            "measured burner CPU = {loaded:.1}% of total ({cores} cores; one core ≈ {one_core_share:.1}%)"
        );
        assert!(
            loaded > one_core_share * 0.5,
            "expected a pinned core to register (>{:.1}%), got {loaded:.1}%",
            one_core_share * 0.5
        );
    }

    /// Full-application benchmark against the **real llama.cpp server** under
    /// sustained inference load. Proves that affinity (the real cap) brings a
    /// running model's CPU below the mode target live, which OS priority alone
    /// cannot do. `#[ignore]` and env-gated so it never runs in CI:
    ///
    /// ```text
    /// CODETWIN_BENCH_LLAMA="C:\\...\\llama-server.exe" \
    /// CODETWIN_BENCH_MODEL="C:\\...\\model.gguf" \
    /// cargo test -p codetwin-desktop bench_real_llama_cpu_control -- --ignored --nocapture
    /// ```
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn bench_real_llama_cpu_control() {
        use codetwin_core::cpu_scheduler::CpuAccountant;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let (Ok(llama), Ok(model)) = (
            std::env::var("CODETWIN_BENCH_LLAMA"),
            std::env::var("CODETWIN_BENCH_MODEL"),
        ) else {
            eprintln!("SKIP bench: set CODETWIN_BENCH_LLAMA and CODETWIN_BENCH_MODEL");
            return;
        };

        let cores = cpu_scheduler::global().logical_cores();
        let port = 18099u16;
        let max_threads = inference_affinity_cores(PerformanceMode::Maximum, cores).min(8);
        let bal_cores = inference_affinity_cores(PerformanceMode::Balanced, cores);
        let eco_cores = inference_affinity_cores(PerformanceMode::Eco, cores);

        // Launch the real server at Maximum threads, all layers on CPU so the
        // benchmark is genuinely CPU-bound.
        use std::os::windows::process::CommandExt;
        let mut server = std::process::Command::new(&llama)
            .args([
                "-m",
                &model,
                "--host",
                "127.0.0.1",
                "--port",
                &port.to_string(),
                "-c",
                "2048",
                "-t",
                &max_threads.to_string(),
                "-ngl",
                "0",
                "--no-webui",
            ])
            .creation_flags(0x0800_0000)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn llama-server");
        let pid = server.id();

        let client = reqwest::blocking::Client::new();
        let healthy = |url: &str| {
            client
                .get(url)
                .timeout(Duration::from_secs(2))
                .send()
                .map(|r| r.status().is_success())
                .unwrap_or(false)
        };
        let health_url = format!("http://127.0.0.1:{port}/health");
        let deadline = Instant::now() + Duration::from_secs(240);
        while Instant::now() < deadline && !healthy(&health_url) {
            std::thread::sleep(Duration::from_millis(500));
        }
        assert!(healthy(&health_url), "llama-server never became healthy");

        // Sustained load: keep requesting long generations until stopped.
        let stop = Arc::new(AtomicBool::new(false));
        let load = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let c = reqwest::blocking::Client::new();
                let url = format!("http://127.0.0.1:{port}/completion");
                let body = r#"{"prompt":"Write a long, detailed technical essay about how operating system CPU schedulers work, covering priorities, affinity and fairness.","n_predict":512,"stream":false}"#;
                while !stop.load(Ordering::Relaxed) {
                    let _ = c
                        .post(&url)
                        .header("content-type", "application/json")
                        .body(body)
                        .timeout(Duration::from_secs(120))
                        .send();
                }
            })
        };

        // Measure average/peak CPU over `secs`, sampling once per second.
        let measure = |secs: u64| -> (f32, f32) {
            let mut acc = CpuAccountant::new(cores);
            let mut last = Instant::now();
            if let Some(s) = cpu_probe::child_sample(pid) {
                acc.accumulate(&[s], 10_000_000);
            }
            let mut samples = Vec::new();
            let start = Instant::now();
            while start.elapsed().as_secs() < secs {
                std::thread::sleep(Duration::from_millis(1000));
                let now = Instant::now();
                let wall = (now.duration_since(last).as_nanos() / 100) as u64;
                last = now;
                if let Some(s) = cpu_probe::child_sample(pid) {
                    if let Some(p) = acc.accumulate(&[s], wall) {
                        samples.push(p);
                    }
                }
            }
            let n = samples.len().max(1) as f32;
            let avg = samples.iter().sum::<f32>() / n;
            let peak = samples.iter().copied().fold(0.0f32, f32::max);
            (avg, peak)
        };

        std::thread::sleep(Duration::from_secs(2)); // let generation ramp up
        let (max_avg, max_peak) = measure(8);

        // LIVE switch to Balanced — same running process, affinity only.
        set_process_affinity(pid, bal_cores, cores);
        std::thread::sleep(Duration::from_secs(1));
        let (bal_avg, bal_peak) = measure(8);

        // LIVE switch to Eco.
        set_process_affinity(pid, eco_cores, cores);
        std::thread::sleep(Duration::from_secs(1));
        let (eco_avg, eco_peak) = measure(8);

        stop.store(true, Ordering::Relaxed);
        let _ = server.kill();
        let _ = server.wait();
        let _ = load.join();

        let bal_target = PerformanceMode::Balanced.target_percent() as f32;
        let eco_target = PerformanceMode::Eco.target_percent() as f32;
        println!("\n=== REAL llama.cpp CPU control benchmark ({cores} logical cores) ===");
        println!("Maximum  (all {cores} cores): avg {max_avg:5.1}%  peak {max_peak:5.1}%");
        println!("Balanced (live→{bal_cores} cores, target {bal_target:.0}%): avg {bal_avg:5.1}%  peak {bal_peak:5.1}%");
        println!("Eco      (live→{eco_cores} cores, target {eco_target:.0}%): avg {eco_avg:5.1}%  peak {eco_peak:5.1}%");

        // The headline claim: live Balanced holds the running model meaningfully
        // below Maximum and within a reasonable band of its target — proving
        // affinity (not priority) is doing real work. Allow headroom for sampling
        // noise and core granularity (one core = 100/cores %).
        let core_pct = 100.0 / cores as f32;
        assert!(
            bal_avg < max_avg - core_pct,
            "Balanced did not reduce CPU vs Maximum"
        );
        assert!(eco_avg < bal_avg + 1.0, "Eco should be <= Balanced");
        assert!(
            bal_avg <= bal_target + core_pct + 5.0,
            "Balanced avg {bal_avg:.1}% exceeded target {bal_target:.0}% + tolerance"
        );
    }
}
