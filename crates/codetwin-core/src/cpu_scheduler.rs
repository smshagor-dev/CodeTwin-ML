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
    /// Thread count the *currently running* inference server was actually
    /// launched with (0 when no server is running). This can differ from the
    /// current mode's configured `inference_threads` after a live mode switch,
    /// because an already-running model keeps its launch-time thread count until
    /// it is next (re)connected. The desktop sets this at launch and clears it on
    /// disconnect.
    running_inference_threads: AtomicU32,
}

impl SchedulerState {
    fn new(mode: PerformanceMode, logical_cores: u32) -> SchedulerState {
        SchedulerState {
            mode: AtomicU8::new(mode.to_u8()),
            logical_cores: logical_cores.max(1),
            over_target: AtomicBool::new(false),
            process_cpu_millipercent: AtomicU32::new(0),
            running_inference_threads: AtomicU32::new(0),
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

    /// Record the thread count the inference server was actually launched with
    /// (0 clears it when the server stops). Set by the desktop at launch.
    pub fn set_running_inference_threads(&self, threads: u32) {
        self.running_inference_threads
            .store(threads, Ordering::Relaxed);
    }

    /// Thread count the currently running inference server was launched with, or
    /// 0 if no server is running. May differ from `budget().inference_threads`
    /// after a live mode switch (the configured value) until the model reconnects.
    pub fn running_inference_threads(&self) -> u32 {
        self.running_inference_threads.load(Ordering::Relaxed)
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

// --------------------------------------------------- combined CPU accounting

/// One process's CPU reading for a single monitor tick.
///
/// `creation_100ns` is the process creation time (100ns units) used to detect
/// **PID reuse**: if a PID's creation time changes between ticks, it is a
/// different process and its counter must be re-baselined rather than diffed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcSample {
    pub pid: u32,
    pub creation_100ns: u64,
    /// Combined kernel+user CPU time so far, in 100ns units.
    pub cpu_100ns: u64,
}

/// Accumulates CPU usage across a *set* of processes (the desktop app **and** its
/// managed inference child) into a single percentage of total logical capacity.
///
/// This is the tricky, correctness-sensitive part, kept pure and OS-independent
/// so it is fully unit-testable. It handles:
///
/// * **Parent + child** — deltas from every supplied process are summed.
/// * **Process termination** — a PID that disappears from the sample set has its
///   baseline dropped, so it stops contributing and memory does not grow.
/// * **PID reuse** — a PID whose creation time changed is re-baselined and
///   contributes 0 for that tick (never a spurious spike from another process's
///   lifetime CPU).
/// * **First sighting** — a newly seen PID is baselined (contributes 0), so the
///   model's entire pre-existing CPU time is never counted as one tick's usage.
/// * **No double-counting** — state is keyed by PID; each PID contributes once.
#[derive(Debug, Default)]
pub struct CpuAccountant {
    cores: f64,
    last: std::collections::HashMap<u32, (u64, u64)>, // pid -> (creation, cpu)
}

impl CpuAccountant {
    pub fn new(logical_cores: u32) -> CpuAccountant {
        CpuAccountant {
            cores: logical_cores.max(1) as f64,
            last: std::collections::HashMap::new(),
        }
    }

    /// Fold in the current set of live processes over `wall_100ns` elapsed wall
    /// time (100ns units). Returns the combined CPU usage as a percentage of
    /// total logical capacity (0..=100), or `None` for a degenerate interval.
    pub fn accumulate(&mut self, samples: &[ProcSample], wall_100ns: u64) -> Option<f32> {
        if wall_100ns == 0 {
            return None;
        }
        let mut delta_sum: u64 = 0;
        let mut seen: std::collections::HashSet<u32> =
            std::collections::HashSet::with_capacity(samples.len());
        for sample in samples {
            // Guard against a caller accidentally passing the same PID twice: only
            // the first occurrence per tick is accounted.
            if !seen.insert(sample.pid) {
                continue;
            }
            match self.last.get(&sample.pid) {
                // Same process still alive: count the forward progress only.
                Some(&(creation, last_cpu)) if creation == sample.creation_100ns => {
                    delta_sum = delta_sum.saturating_add(sample.cpu_100ns.saturating_sub(last_cpu));
                }
                // New PID, or PID reused by a different process: re-baseline and
                // contribute nothing this tick.
                _ => {}
            }
            self.last
                .insert(sample.pid, (sample.creation_100ns, sample.cpu_100ns));
        }
        // Forget processes that vanished (terminated) so a later PID reuse starts
        // from a fresh baseline and the map stays bounded.
        self.last.retain(|pid, _| seen.contains(pid));

        let capacity = wall_100ns as f64 * self.cores;
        let percent = (delta_sum as f64 / capacity) * 100.0;
        Some(percent.clamp(0.0, 100.0) as f32)
    }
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
            .query_row("SELECT COUNT(*) FROM performance_settings", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn running_inference_threads_track_and_clear() {
        let state = SchedulerState::new(PerformanceMode::Balanced, 8);
        assert_eq!(state.running_inference_threads(), 0);
        state.set_running_inference_threads(5);
        assert_eq!(state.running_inference_threads(), 5);
        // A live mode switch changes the *configured* budget but NOT the running
        // thread count (the model keeps its launch-time threads until reconnect).
        state.set_mode(PerformanceMode::Eco);
        assert_eq!(state.budget().inference_threads, 2);
        assert_eq!(state.running_inference_threads(), 5);
        state.set_running_inference_threads(0);
        assert_eq!(state.running_inference_threads(), 0);
    }

    // 1 second of wall time == 1e7 units of 100ns.
    const ONE_SEC_100NS: u64 = 10_000_000;

    #[test]
    fn accountant_first_tick_baselines_to_zero() {
        let mut acc = CpuAccountant::new(4);
        // A process that has already used lots of CPU before we first see it must
        // not be counted as one tick's worth of usage.
        let pct = acc
            .accumulate(
                &[ProcSample {
                    pid: 100,
                    creation_100ns: 1,
                    cpu_100ns: 50_000_000,
                }],
                ONE_SEC_100NS,
            )
            .unwrap();
        assert_eq!(pct, 0.0);
    }

    #[test]
    fn accountant_sums_parent_and_child_deltas() {
        let mut acc = CpuAccountant::new(4); // 4 cores
        let parent0 = ProcSample {
            pid: 1,
            creation_100ns: 10,
            cpu_100ns: 0,
        };
        let child0 = ProcSample {
            pid: 2,
            creation_100ns: 20,
            cpu_100ns: 0,
        };
        assert_eq!(
            acc.accumulate(&[parent0, child0], ONE_SEC_100NS).unwrap(),
            0.0
        );

        // Over the next second: parent used 0.2s of CPU, child used 2.0s (fully
        // busy across ~2 cores). Combined = 2.2 core-seconds out of 4 available
        // core-seconds = 55%.
        let parent1 = ProcSample {
            pid: 1,
            creation_100ns: 10,
            cpu_100ns: 2_000_000,
        };
        let child1 = ProcSample {
            pid: 2,
            creation_100ns: 20,
            cpu_100ns: 20_000_000,
        };
        let pct = acc.accumulate(&[parent1, child1], ONE_SEC_100NS).unwrap();
        assert!((pct - 55.0).abs() < 0.5, "expected ~55%, got {pct}");
    }

    #[test]
    fn accountant_handles_pid_reuse_without_spiking() {
        let mut acc = CpuAccountant::new(4);
        acc.accumulate(
            &[ProcSample {
                pid: 7,
                creation_100ns: 100,
                cpu_100ns: 5_000_000,
            }],
            ONE_SEC_100NS,
        );
        // Same PID, but a *different* creation time => different process. Its large
        // lifetime CPU must be re-baselined, not diffed against the old process.
        let pct = acc
            .accumulate(
                &[ProcSample {
                    pid: 7,
                    creation_100ns: 999,
                    cpu_100ns: 80_000_000,
                }],
                ONE_SEC_100NS,
            )
            .unwrap();
        assert_eq!(pct, 0.0, "PID reuse must not produce a spurious spike");
    }

    #[test]
    fn accountant_drops_terminated_process_and_rebaselines_on_return() {
        let mut acc = CpuAccountant::new(4);
        acc.accumulate(
            &[ProcSample {
                pid: 9,
                creation_100ns: 1,
                cpu_100ns: 1_000_000,
            }],
            ONE_SEC_100NS,
        );
        // Child terminates: absent from the sample set this tick.
        let pct_gone = acc.accumulate(&[], ONE_SEC_100NS).unwrap();
        assert_eq!(pct_gone, 0.0);
        // A new child appears reusing the same PID with the same creation time but
        // a *lower* cumulative CPU; because we dropped the old baseline, saturating
        // subtraction keeps this at 0 rather than wrapping.
        let pct_new = acc
            .accumulate(
                &[ProcSample {
                    pid: 9,
                    creation_100ns: 1,
                    cpu_100ns: 500_000,
                }],
                ONE_SEC_100NS,
            )
            .unwrap();
        assert_eq!(pct_new, 0.0);
    }

    #[test]
    fn accountant_degenerate_interval_returns_none() {
        let mut acc = CpuAccountant::new(4);
        assert!(acc
            .accumulate(
                &[ProcSample {
                    pid: 1,
                    creation_100ns: 1,
                    cpu_100ns: 0
                }],
                0
            )
            .is_none());
    }

    #[test]
    fn accountant_ignores_duplicate_pid_in_one_tick() {
        let mut acc = CpuAccountant::new(1);
        acc.accumulate(
            &[ProcSample {
                pid: 3,
                creation_100ns: 5,
                cpu_100ns: 0,
            }],
            ONE_SEC_100NS,
        );
        // Same PID listed twice in one tick must be counted once.
        let dup = ProcSample {
            pid: 3,
            creation_100ns: 5,
            cpu_100ns: 5_000_000,
        };
        let pct = acc.accumulate(&[dup, dup], ONE_SEC_100NS).unwrap();
        assert!((pct - 50.0).abs() < 0.5, "expected ~50% once, got {pct}");
    }
}
