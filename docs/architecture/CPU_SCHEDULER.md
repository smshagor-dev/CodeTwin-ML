# Adaptive CPU Scheduler

CodeTwin-ML scans projects of unbounded size on the operator's own machine.
Before this feature, the on-device AI review could saturate every CPU core for
the duration of a scan, making the rest of the machine (and CodeTwin's own UI)
feel unresponsive. The adaptive CPU scheduler lets the operator choose how much
CPU scanning may consume **without ever reducing what is scanned**.

> **Non-destructive by design.** The scheduler changes *concurrency, thread
> counts, OS priority and backpressure* — never coverage. It cannot skip a file,
> drop a finding, shorten a scan, or mark unfinished work complete.

## Where the CPU actually goes

An audit of the real scanning execution paths found that the only genuine
*multi-core* CPU consumer during a scan is the **local inference server**
(`llama.cpp`, launched with `-t <threads>`). The other heavy paths — source
indexing (SHA-256 hashing + tree-sitter parsing), the deep-scan queue (SAST /
secret / quality workers), and the agent review loop — are **single-threaded and
sequential**. They each pin at most one core.

This shapes the design: the highest-leverage, measurable control is the
inference server's thread count and OS priority; the sequential paths are kept
polite with thread priority and pressure-driven cooperative backoff.

## Performance modes

| Mode | CPU target¹ | Inference threads² | Worker budget² | Process priority (server) | Worker thread priority |
|------|-------------|--------------------|----------------|---------------------------|------------------------|
| Eco | ~30% | `round(0.30 × cores)`, 1–8 | `round(0.30 × cores)` | `IDLE_PRIORITY_CLASS` | `THREAD_PRIORITY_LOWEST` |
| **Balanced** (default) | ~60% | `round(0.60 × cores)`, 1–8 | `round(0.60 × cores)` | `BELOW_NORMAL_PRIORITY_CLASS` | `THREAD_PRIORITY_BELOW_NORMAL` |
| Maximum | up to capacity | `min(cores, 8)` | `cores` | `NORMAL_PRIORITY_CLASS` | `THREAD_PRIORITY_NORMAL` |

¹ Targets are **utilization goals against total logical CPU capacity**, not hard
caps. Limiting thread/worker count alone cannot pin a process to an exact CPU
fraction, so the scheduler combines thread budgets, OS priority, and measured
backpressure to approach the target.

² All budgets are clamped to a minimum of 1 so a single-core machine still runs.
`Maximum` preserves the **exact** historical launcher behavior (`clamp(1, 8)`
cores for the inference server), so upgrading changes nothing for operators who
pick Maximum.

**Balanced is the default for new installations.** The setting is brand new, so
existing installs (and upgrades predating this feature) have no stored value and
read the Balanced default — no prior configuration is overwritten.

## Components

```
codetwin-core::cpu_scheduler            (pure, dependency-free, unit-tested)
 ├─ PerformanceMode                      Eco | Balanced | Maximum
 ├─ CpuBudget::for_mode(mode, cores)     worker_limit + inference_threads
 ├─ SchedulerState (process-global)      live mode + measured CPU + pressure flag
 │   └─ cooperative_backoff(cancel)      adaptive, pressure-driven yield
 └─ PerformanceSettings (SQLite row)     persisted mode, Balanced default

codetwin-desktop::performance_commands  (OS-specific glue)
 ├─ ProcessCpuProbe (GetProcessTimes)    measures this process's CPU %
 ├─ start_monitor()                      1s sampler → SchedulerState.record_sample
 ├─ inference_priority_class(mode)       Windows priority-class launch flag
 ├─ apply_worker_thread_priority(mode)   SetThreadPriority on worker threads
 └─ performance_{status,mode_get,mode_set}  Tauri commands for the UI
```

### Data flow

1. **Startup** — `performance_commands::init(&db)` loads the persisted mode into
   the process-global `SchedulerState` and starts the CPU monitor thread.
2. **Monitor** — every second, `ProcessCpuProbe` measures process CPU as a
   percentage of total logical capacity (kernel+user `FILETIME` delta ÷ wall ×
   cores) and calls `SchedulerState::record_sample`, which sets the `over_target`
   pressure flag when the measurement exceeds the mode's target (with a small
   hysteresis margin; `Maximum` never asserts pressure).
3. **Inference launch** — `agent_connect` reads `budget().inference_threads` for
   `-t` and OR-s `inference_priority_class(mode)` into the process creation
   flags.
4. **Sequential workers** — the index and deep-scan `spawn_blocking` closures
   call `apply_worker_thread_priority(mode)`; the deep-scan queue calls
   `cooperative_backoff` between chunks.
5. **Live mode switch** — `performance_mode_set` persists the choice, updates the
   global `SchedulerState` (so a running scan picks it up with no restart), and
   best-effort re-nices an already-running inference server by PID. The inference
   **thread count** only changes at the next model connect; priority and
   backpressure change immediately.

### Cooperative backoff (not a per-file sleep)

`SchedulerState::cooperative_backoff` returns **immediately** unless the process
is *measured* to be over target (and never in `Maximum`). Only under real,
measured pressure does it cede short, bounded time slices (2 ms Balanced / 4 ms
Eco, ≤5 iterations per call, cancel-checked) back to the OS. There is no fixed
delay after every file and no artificial bottleneck — the yield is driven by
live measurement, so a machine that is not actually over target pays nothing.

## UI

* **Settings → Performance & CPU usage** — full panel: Eco/Balanced/Maximum
  picker, live process-CPU meter with the mode's target marker, and the mode,
  target, cores, worker budget, inference threads, and throttling state.
* **Scan toolbar (Assessment workspace)** — a compact chip showing live CPU %,
  the current mode (switchable inline, mid-scan), and a throttling indicator.

Both poll `performance_status` every 2 s and reflect the real scheduler state.

## Guarantees preserved

* No project-wide limits on files, directories, lines, endpoints, size, duration
  or resumable chunks were added. Existing per-operation safety bounds (parse
  size cap, request budgets, etc.) are untouched.
* Cancellation, pause/resume, crash recovery and resumable execution are
  unchanged — backoff is bounded and the run loops re-check status each cycle.
* Security detection logic, sandbox restrictions, web-testing rate limits,
  findings and evidence are all untouched.
* Database change: one additive, backward-compatible migration (`0084`) adding a
  single-row `performance_settings` table. No existing row is modified.

## Measurement & limitations

* **Unit-tested** (`cargo test -p codetwin-core cpu_scheduler`, 8 tests): budget
  math per mode and core count, Maximum preserving `clamp(1,8)`, single-core
  floors, Balanced default + persistence round-trip, and backoff behavior
  (no-op without pressure, engages under pressure, respects cancel, never in
  Maximum). Desktop tests assert distinct priority classes per mode.
* **Process CPU measurement is Windows-only** (`GetProcessTimes`). On other
  platforms the scheduler still selects thread budgets and worker priority is a
  no-op; the UI reports `cpu_monitoring_supported: false` and backpressure stays
  idle rather than guessing. The desktop app itself is Windows-only today.
* **Not independently hardware-benchmarked in CI.** No before/after CPU-under-
  load numbers across single/dual/multi-core hardware are claimed here, because
  that measurement was not performed in this environment. The mechanism is in
  place and unit-verified; real-world CPU-reduction figures should be captured on
  representative hardware before quoting any specific percentage. CPU targets are
  goals, not proven caps.
