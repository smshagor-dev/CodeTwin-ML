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
    /// Concurrent CPU-bound worker budget for this mode.
    pub worker_limit: u32,
    /// Inference-server thread budget for this mode (applied at next connect).
    pub inference_threads: u32,
    /// Last measured process CPU usage (% of total logical capacity).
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
    // A live mode switch should actually lighten a running model's CPU share.
    reprioritize_running_agent(&app, parsed);
    Ok(status_now())
}

/// Load the persisted mode into the live scheduler and start the CPU monitor.
/// Called once at startup with the already-open database.
pub fn init(database: &Database) {
    // A read failure must never block startup; fall back to the Balanced default
    // already held by the scheduler.
    if let Ok(mode) = PerformanceSettings::new(database).get() {
        cpu_scheduler::global().set_mode(mode);
    }
    start_monitor();
}

// ---------------------------------------------------------- OS priority

/// Windows process priority class (as a `CreateProcess` creation flag) for the
/// inference server, chosen so lower modes yield the CPU to the UI and the rest
/// of the system. On non-Windows this is 0 (no flag).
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

/// Start the background process-CPU monitor exactly once. It samples at a modest
/// interval (1s) and feeds the measurement into the scheduler. It sleeps between
/// samples (no busy-waiting) and runs for the life of the process.
pub fn start_monitor() {
    if MONITOR_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    #[cfg(windows)]
    {
        std::thread::Builder::new()
            .name("cpu-monitor".into())
            .spawn(|| {
                let cores = cpu_scheduler::global().logical_cores();
                let Some(mut probe) = cpu_probe::ProcessCpuProbe::new(cores) else {
                    return;
                };
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(1000));
                    if let Some(percent) = probe.sample() {
                        cpu_scheduler::global().record_sample(percent);
                    }
                }
            })
            .ok();
    }
}

#[cfg(windows)]
mod cpu_probe {
    use std::time::Instant;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    /// Reads this process's combined kernel+user CPU time, in 100ns units.
    fn process_cpu_100ns() -> Option<u64> {
        let zero = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut creation, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
        // SAFETY: all four FILETIME out-params are valid, writable locals; the
        // current-process pseudo-handle needs no close.
        let ok = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            return None;
        }
        Some(filetime_to_u64(kernel) + filetime_to_u64(user))
    }

    /// Samples process CPU usage as a percentage of total logical capacity.
    pub struct ProcessCpuProbe {
        last_cpu_100ns: u64,
        last_instant: Instant,
        cores: f64,
    }

    impl ProcessCpuProbe {
        pub fn new(cores: u32) -> Option<Self> {
            let cpu = process_cpu_100ns()?;
            Some(Self {
                last_cpu_100ns: cpu,
                last_instant: Instant::now(),
                cores: cores.max(1) as f64,
            })
        }

        /// CPU used since the previous call, as % of the machine's total logical
        /// capacity (so 100 means every core fully busy). `None` if the interval
        /// is degenerate or the OS call fails.
        pub fn sample(&mut self) -> Option<f32> {
            let now_cpu = process_cpu_100ns()?;
            let now = Instant::now();
            let dt = now.duration_since(self.last_instant).as_secs_f64();
            self.last_instant = now;
            let delta_cpu = now_cpu.saturating_sub(self.last_cpu_100ns) as f64;
            self.last_cpu_100ns = now_cpu;
            if dt <= 0.0 {
                return None;
            }
            // 1 second == 1e7 units of 100ns. Full capacity over `dt` seconds is
            // `dt * 1e7 * cores` units; the fraction used is CPU delta over that.
            let percent = (delta_cpu / (dt * 1e7 * self.cores)) * 100.0;
            Some(percent.clamp(0.0, 100.0) as f32)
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
}
