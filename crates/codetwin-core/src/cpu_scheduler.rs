//! Adaptive CPU resource management for CodeTwin-ML scanning workloads.
//!
//! This module is the single, centralized place that decides *how much CPU*
//! scanning is allowed to consume. It does three things and nothing else:
//!
//! 1. Defines the three operator-selectable [`PerformanceMode`]s (Eco /
//!    Balanced / Maximum) and the [`CpuBudget`] each one derives from the
//!    machine's logical CPU count.
//! 2. Persists the chosen mode ([`PerformanceSettings`]) so it survives
//!    restarts. The setting is new, so existing installs read the Balanced
//!    default — no prior configuration is ever overwritten.
//! 3. Holds a process-global [`SchedulerState`] that CPU-bound workers consult
//!    for the current budget and for an adaptive, *measured* backpressure
//!    signal ([`cooperative_backoff`](SchedulerState::cooperative_backoff)).
//!
//! It is deliberately dependency-free and side-effect-free apart from the SQLite
//! row: the OS-specific pieces (process CPU sampling, priority classes, and
//! llama.cpp thread counts) live in the desktop layer, which drives this state.
//!
//! ## What this does *not* do
//!
//! It never limits the number of files, directories, lines, endpoints, chunks,
//! or the total scan duration. It changes *concurrency and scheduling*, not
//! *coverage*. A worker that asks the scheduler to back off still processes
//! every unit of work it was given; it only yields CPU time slices while the
//! process is measured to be over its configured target.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use rusqlite::{params, OptionalExtension};

use crate::Database;

/// Operator-selectable CPU performance mode.
///
/// The percentages are *initial utilization targets against the machine's total
/// logical CPU capacity*, not guaranteed hard limits — limiting worker/thread
/// count alone cannot pin a process to an exact CPU fraction, so the scheduler
/// combines thread budgets, OS priority, and measured backpressure to approach
/// the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PerformanceMode {
    /// Lowest resource consumption. Targets ~30% of total CPU capacity.
    Eco,
    /// Recommended default for new installations. Targets ~60% of total CPU.
    #[default]
    Balanced,
    /// Highest throughput. Uses up to the available capacity.
    Maximum,
}

impl PerformanceMode {
    /// Stable lowercase identifier stored in the database and sent to the UI.
    pub fn as_str(self) -> &'static str {
        match self {
            PerformanceMode::Eco => "eco",
            PerformanceMode::Balanced => "balanced",
            PerformanceMode::Maximum => "maximum",
        }
    }

    /// Parse an identifier, falling back to [`PerformanceMode::Balanced`] for
    /// anything unrecognized so a corrupt stored value never breaks startup.
    pub fn parse(value: &str) -> PerformanceMode {
        match value.trim().to_ascii_lowercase().as_str() {
            "eco" => PerformanceMode::Eco,
            "maximum" | "max" => PerformanceMode::Maximum,
            _ => PerformanceMode::Balanced,
        }
    }

    /// Human-readable label for the UI.
    pub fn label(self) -> &'static str {
        match self {
            PerformanceMode::Eco => "Eco",
            PerformanceMode::Balanced => "Balanced",
            PerformanceMode::Maximum => "Maximum",
        }
    }

    /// Initial CPU utilization target as a percentage of total logical capacity.
    /// Maximum reports 100 (up to available capacity).
    pub fn target_percent(self) -> u32 {
        match self {
            PerformanceMode::Eco => 30,
            PerformanceMode::Balanced => 60,
            PerformanceMode::Maximum => 100,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            PerformanceMode::Eco => 0,
            PerformanceMode::Balanced => 1,
            PerformanceMode::Maximum => 2,
        }
    }

    fn from_u8(value: u8) -> PerformanceMode {
        match value {
            0 => PerformanceMode::Eco,
            2 => PerformanceMode::Maximum,
            _ => PerformanceMode::Balanced,
        }
    }
}

/// The concrete, machine-specific CPU budget derived from a mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuBudget {
    pub mode_target_percent: u32,
    pub logical_cores: u32,
    /// Maximum number of concurrent CPU-bound workers the app should run.
    pub worker_limit: u32,
    /// Thread count to pass to the local inference server (llama.cpp `-t`).
    /// Capped at 8 regardless of mode to match the long-standing default and to
    /// avoid diminishing returns / memory-bandwidth saturation on big boxes.
    pub inference_threads: u32,
}

/// Upper bound on inference threads, preserved from the original launcher.
const INFERENCE_THREAD_CAP: u32 = 8;

impl CpuBudget {
    /// Derive the budget for `mode` on a machine with `logical_cores` cores.
    pub fn for_mode(mode: PerformanceMode, logical_cores: u32) -> CpuBudget {
        let cores = logical_cores.max(1);
        let (worker_limit, inference_threads) = match mode {
            PerformanceMode::Eco => {
                let frac = fraction_of(cores, 30);
                (frac, frac.min(INFERENCE_THREAD_CAP))
            }
            PerformanceMode::Balanced => {
                let frac = fraction_of(cores, 60);
                (frac, frac.min(INFERENCE_THREAD_CAP))
            }
            PerformanceMode::Maximum => {
                // Preserve the historical launcher behavior exactly: use all
                // cores, clamped to [1, 8] for the inference server.
                (cores, cores.clamp(1, INFERENCE_THREAD_CAP))
            }
        };
        CpuBudget {
            mode_target_percent: mode.target_percent(),
            logical_cores: cores,
            worker_limit: worker_limit.max(1),
            inference_threads: inference_threads.max(1),
        }
    }
}

/// `percent` of `cores`, rounded to nearest, never below 1.
fn fraction_of(cores: u32, percent: u32) -> u32 {
    // Round to nearest to avoid systematically under-targeting on small boxes.
    let scaled = cores as u64 * percent as u64;
    let rounded = (scaled + 50) / 100;
    (rounded as u32).max(1)
}

/// Detect the number of logical CPU cores, defaulting to 4 if unavailable.
pub fn detect_logical_cores() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4)
        .max(1)
}

/// Process-global, lock-free scheduler state shared by every CPU-bound worker.
///
/// Mode and the measured CPU-pressure flag are atomics so the UI thread can
/// change the mode, and the monitor thread can update pressure, while scanning
/// is in flight — no scan restart required.
pub struct SchedulerState {
    mode: AtomicU8,
    logical_cores: u32,
    /// Set by the process-CPU monitor when measured usage is over target.
    over_target: AtomicBool,
    /// Last measured process CPU usage, in milli-percent (percent * 1000) of
    /// total logical capacity. Stored by the desktop monitor; read by the UI.
    process_cpu_millipercent: AtomicU32,
}

impl SchedulerState {
    fn new(mode: PerformanceMode, logical_cores: u32) -> SchedulerState {
        SchedulerState {
            mode: AtomicU8::new(mode.to_u8()),
            logical_cores: logical_cores.max(1),
            over_target: AtomicBool::new(false),
            process_cpu_millipercent: AtomicU32::new(0),
        }
    }

    /// Current performance mode.
    pub fn mode(&self) -> PerformanceMode {
        PerformanceMode::from_u8(self.mode.load(Ordering::Relaxed))
    }

    /// Switch the mode live. Clearing `over_target` lets any backed-off worker
    /// resume immediately; the monitor re-asserts pressure on its next sample if
    /// the new mode is still over target.
    pub fn set_mode(&self, mode: PerformanceMode) {
        self.mode.store(mode.to_u8(), Ordering::Relaxed);
        self.over_target.store(false, Ordering::Relaxed);
    }

    /// Logical core count this state was built for.
    pub fn logical_cores(&self) -> u32 {
        self.logical_cores
    }

    /// Concrete CPU budget for the current mode.
    pub fn budget(&self) -> CpuBudget {
        CpuBudget::for_mode(self.mode(), self.logical_cores)
    }

    /// Record the latest measured process CPU usage (percent of total capacity)
    /// and whether it is over the current mode's target. Called by the desktop
    /// monitor; safe to call from any thread.
    pub fn record_sample(&self, process_cpu_percent: f32) {
        let clamped = process_cpu_percent.clamp(0.0, 100.0);
        self.process_cpu_millipercent
            .store((clamped * 1000.0) as u32, Ordering::Relaxed);
        let target = self.mode().target_percent() as f32;
        // Maximum never asserts pressure (target is "up to capacity"). A small
        // hysteresis margin avoids flapping around the threshold.
        let over = self.mode() != PerformanceMode::Maximum && clamped > target + 2.0;
        self.over_target.store(over, Ordering::Relaxed);
    }

    /// Last measured process CPU usage as a percentage of total logical capacity.
    pub fn process_cpu_percent(&self) -> f32 {
        self.process_cpu_millipercent.load(Ordering::Relaxed) as f32 / 1000.0
    }

    /// Whether the process is currently measured to be over the mode's target.
    pub fn is_throttling(&self) -> bool {
        self.over_target.load(Ordering::Relaxed)
    }

    /// Cooperative, adaptive backoff for a CPU-bound worker between units of work.
    ///
    /// Returns **immediately** when the mode is Maximum or when the process is
    /// *not* measured to be over target — so there is no fixed per-unit delay and
    /// no artificial bottleneck in the common case. Only when measured CPU is
    /// over the configured target does it cede short, bounded time slices back to
    /// the OS (checking `cancel` between each) so the UI and the rest of the
    /// system stay responsive. This is pressure-driven, not a sleep-after-every-
    /// file strategy.
    ///
    /// Returns the total time spent yielding, for observability/tests.
    pub fn cooperative_backoff(&self, cancel: &AtomicBool) -> Duration {
        if !self.over_target.load(Ordering::Relaxed) {
            return Duration::ZERO;
        }
        let mode = self.mode();
        if mode == PerformanceMode::Maximum {
            return Duration::ZERO;
        }
        // Eco cedes a little more than Balanced. Bounded total so a worker can
        // never be starved: at most `slice * max_iters` per call, re-evaluated
        // on the next call against a fresh measurement.
        let slice = match mode {
            PerformanceMode::Eco => Duration::from_millis(4),
            _ => Duration::from_millis(2),
        };
        let max_iters = 5u32;
        let start = Instant::now();
        for _ in 0..max_iters {
            if cancel.load(Ordering::SeqCst) || !self.over_target.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(slice);
        }
        start.elapsed()
    }
}

static GLOBAL: OnceLock<SchedulerState> = OnceLock::new();

/// The process-global scheduler, lazily initialized to the Balanced default on
/// the detected core count. The desktop replaces the mode with the persisted
/// value at startup via [`SchedulerState::set_mode`].
pub fn global() -> &'static SchedulerState {
    GLOBAL.get_or_init(|| SchedulerState::new(PerformanceMode::default(), detect_logical_cores()))
}

// ----------------------------------------------------------- persistence

/// Reads and writes the single persisted performance-mode row.
pub struct PerformanceSettings<'a> {
    db: &'a Database,
}

impl<'a> PerformanceSettings<'a> {
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// The stored mode, or [`PerformanceMode::Balanced`] when nothing has been
    /// saved yet (new installs and upgrades from before this feature).
    pub fn get(&self) -> Result<PerformanceMode, String> {
        let stored: Option<String> = self
            .db
            .connection()
            .query_row(
                "SELECT mode FROM performance_settings WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(stored
            .map(|m| PerformanceMode::parse(&m))
            .unwrap_or_default())
    }

    /// Persist `mode`. Validated by the enum, so only the three known values can
    /// be written.
    pub fn set(&self, mode: PerformanceMode) -> Result<PerformanceMode, String> {
        self.db
            .connection()
            .execute(
                "INSERT INTO performance_settings(id, mode, updated_ms)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET mode = ?1, updated_ms = ?2",
                params![mode.as_str(), crate::collaboration::now_ms()],
            )
            .map_err(|e| e.to_string())?;
        Ok(mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_roundtrips_through_string_and_u8() {
        for mode in [
            PerformanceMode::Eco,
            PerformanceMode::Balanced,
            PerformanceMode::Maximum,
        ] {
            assert_eq!(PerformanceMode::parse(mode.as_str()), mode);
            assert_eq!(PerformanceMode::from_u8(mode.to_u8()), mode);
        }
        // Unknown values fall back to Balanced, never panic.
        assert_eq!(PerformanceMode::parse("garbage"), PerformanceMode::Balanced);
        assert_eq!(PerformanceMode::parse(""), PerformanceMode::Balanced);
        assert_eq!(PerformanceMode::parse("MAX"), PerformanceMode::Maximum);
        assert_eq!(PerformanceMode::default(), PerformanceMode::Balanced);
    }

    #[test]
    fn budget_scales_with_mode_and_cores() {
        // 8-core machine.
        let eco = CpuBudget::for_mode(PerformanceMode::Eco, 8);
        let bal = CpuBudget::for_mode(PerformanceMode::Balanced, 8);
        let max = CpuBudget::for_mode(PerformanceMode::Maximum, 8);

        // ~30% / ~60% / 100% of 8 cores for worker budget.
        assert_eq!(eco.worker_limit, 2); // round(2.4) = 2
        assert_eq!(bal.worker_limit, 5); // round(4.8) = 5
        assert_eq!(max.worker_limit, 8);

        // Eco uses strictly fewer inference threads than Maximum.
        assert!(eco.inference_threads < max.inference_threads);
        assert!(bal.inference_threads <= max.inference_threads);

        // Maximum preserves the historical clamp(1, 8) behavior.
        assert_eq!(max.inference_threads, 8);
        assert_eq!(
            CpuBudget::for_mode(PerformanceMode::Maximum, 32).inference_threads,
            8
        );
        assert_eq!(
            CpuBudget::for_mode(PerformanceMode::Maximum, 2).inference_threads,
            2
        );

        // Targets are reported for the UI.
        assert_eq!(eco.mode_target_percent, 30);
        assert_eq!(bal.mode_target_percent, 60);
        assert_eq!(max.mode_target_percent, 100);
    }

    #[test]
    fn budget_never_drops_below_one_on_single_core() {
        for mode in [
            PerformanceMode::Eco,
            PerformanceMode::Balanced,
            PerformanceMode::Maximum,
        ] {
            let b = CpuBudget::for_mode(mode, 1);
            assert_eq!(b.worker_limit, 1);
            assert_eq!(b.inference_threads, 1);
        }
        // Zero cores reported (should never happen) is treated as 1.
        assert_eq!(
            CpuBudget::for_mode(PerformanceMode::Balanced, 0).worker_limit,
            1
        );
    }

    #[test]
    fn backoff_is_a_noop_without_measured_pressure() {
        let state = SchedulerState::new(PerformanceMode::Eco, 8);
        let cancel = AtomicBool::new(false);
        // No sample recorded => not over target => returns immediately.
        assert_eq!(state.cooperative_backoff(&cancel), Duration::ZERO);
    }

    #[test]
    fn backoff_engages_under_pressure_and_respects_cancel() {
        let state = SchedulerState::new(PerformanceMode::Eco, 8);
        // Measured 90% while Eco targets 30% => over target.
        state.record_sample(90.0);
        assert!(state.is_throttling());

        let cancel = AtomicBool::new(false);
        let waited = state.cooperative_backoff(&cancel);
        assert!(waited > Duration::ZERO, "should cede time under pressure");

        // A pre-set cancel flag returns essentially immediately.
        let cancel2 = AtomicBool::new(true);
        let waited2 = state.cooperative_backoff(&cancel2);
        assert!(waited2 < Duration::from_millis(4));
    }

    #[test]
    fn maximum_mode_never_throttles() {
        let state = SchedulerState::new(PerformanceMode::Maximum, 8);
        state.record_sample(100.0);
        assert!(!state.is_throttling());
        let cancel = AtomicBool::new(false);
        assert_eq!(state.cooperative_backoff(&cancel), Duration::ZERO);
    }

    #[test]
    fn set_mode_clears_pressure_so_workers_resume() {
        let state = SchedulerState::new(PerformanceMode::Eco, 8);
        state.record_sample(90.0);
        assert!(state.is_throttling());
        state.set_mode(PerformanceMode::Maximum);
        assert!(!state.is_throttling());
        assert_eq!(state.mode(), PerformanceMode::Maximum);
    }

    #[test]
    fn settings_default_balanced_then_persist_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("p.sqlite3")).unwrap();
        let settings = PerformanceSettings::new(&db);

        // New install: no row yet => Balanced default.
        assert_eq!(settings.get().unwrap(), PerformanceMode::Balanced);

        settings.set(PerformanceMode::Eco).unwrap();
        assert_eq!(settings.get().unwrap(), PerformanceMode::Eco);

        // Overwrite is an upsert, not a second row.
        settings.set(PerformanceMode::Maximum).unwrap();
        assert_eq!(settings.get().unwrap(), PerformanceMode::Maximum);

        let count: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM performance_settings", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
}
