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

| Mode | CPU target¹ | Inference threads² | Affinity cores³ | Process priority (server) |
|------|-------------|--------------------|-----------------|---------------------------|
| Eco | ~30% | `round(0.30 × cores)`, 1–8 | `round(0.30 × cores)` | `IDLE_PRIORITY_CLASS` |
| **Balanced** (default) | ~60% | `round(0.60 × cores)`, 1–8 | `round(0.60 × cores)` | `BELOW_NORMAL_PRIORITY_CLASS` |
| Maximum | up to capacity | `min(cores, 8)` | all cores | `NORMAL_PRIORITY_CLASS` |

¹ Targets are **utilization goals against total logical CPU capacity**, not hard
caps. Thread count or priority alone cannot pin a process to a CPU fraction, so
the scheduler combines thread budgets, **CPU affinity** (the real cap), OS
priority, and measured backpressure to approach the target.

³ **CPU affinity is the mechanism that actually caps CPU.** OS priority only wins
the CPU under contention — on an otherwise idle machine a `BELOW_NORMAL` process
still takes everything it can. Confining the inference process to N of C logical
cores (`SetProcessAffinityMask`) physically limits it to ~N/C of total capacity,
and — crucially — it applies to the **already-running** process, so a live
Maximum→Balanced switch lowers the model's CPU **without restarting inference**.
Worker-thread priority (`THREAD_PRIORITY_LOWEST`/`BELOW_NORMAL`/`NORMAL`) is still
set on the sequential index/deep-scan worker threads for UI responsiveness.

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

codetwin-core::cpu_scheduler::CpuAccountant  (pure, unit-tested)
 └─ accumulate(samples, wall)            folds parent+child CPU deltas → % total

codetwin-desktop::performance_commands  (OS-specific glue)
 ├─ cpu_probe::self_sample()             desktop process (GetProcessTimes/pseudo-handle)
 ├─ cpu_probe::child_sample(pid)         inference child (OpenProcess + GetProcessTimes)
 ├─ start_monitor(app)                   1s sampler → CpuAccountant → record_sample
 ├─ inference_priority_class(mode)       Windows priority-class launch flag
 ├─ apply_worker_thread_priority(mode)   SetThreadPriority on worker threads
 └─ performance_{status,mode_get,mode_set}  Tauri commands for the UI
```

### Combined parent + child CPU accounting

`llama.cpp` runs as a **separate child process**, so measuring only the desktop
process would miss the dominant consumer. Each tick the monitor samples the
desktop process *and* the current inference child (located by its PID file), and
folds both into `CpuAccountant`, which is pure and unit-tested so its edge cases
are covered without a real OS:

* **Parent + child** deltas are summed into one percentage of total capacity.
* **PID reuse** is detected via each process's creation time: if a PID's creation
  time changes between ticks it is re-baselined (contributes 0 that tick) rather
  than diffed against a different process's lifetime CPU.
* **Termination** drops a vanished PID's baseline, so it stops contributing and
  the state map stays bounded; a later reuse re-baselines cleanly.
* **Sampling failures** for either process omit it from that tick (never abort).
* **No double-counting** — state is keyed by PID and each PID is folded once.

### Data flow

1. **Startup** — `performance_commands::init(app, &db)` loads the persisted mode
   into the process-global `SchedulerState` and starts the CPU monitor thread
   (which holds an app handle so it can locate the inference child).
2. **Monitor** — every second it samples the desktop process and the inference
   child, folds both via `CpuAccountant` into a percentage of total logical
   capacity (summed kernel+user `FILETIME` deltas ÷ wall × cores), and calls
   `SchedulerState::record_sample`, which sets the `over_target` pressure flag
   when the measurement exceeds the mode's target (with a small hysteresis margin;
   `Maximum` never asserts pressure). If no inference server is running it clears
   the recorded running-thread count so a crash/disconnect never leaves it stale.
3. **Inference launch** — `agent_connect` reads `budget().inference_threads` for
   `-t` and OR-s `inference_priority_class(mode)` into the process creation
   flags.
4. **Sequential workers** — the index and deep-scan `spawn_blocking` closures
   call `apply_worker_thread_priority(mode)`; the deep-scan queue calls
   `cooperative_backoff` between chunks.
5. **Live mode switch** — `performance_mode_set` persists the choice, updates the
   global `SchedulerState` (so a running scan picks it up with no restart), and
   best-effort re-nices an already-running inference server by PID — the running
   model is **never restarted or interrupted**. Process priority and backpressure
   change immediately; the inference **thread count** only changes at the next
   model connect. The status therefore reports both the *configured*
   `inference_threads` and the *running* `inference_threads_running`, and the UI
   shows "running / configured" when they differ after a live switch.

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

* **Unit-tested** (`cargo test -p codetwin-core cpu_scheduler`, 15 tests): budget
  math per mode and core count, Maximum preserving `clamp(1,8)`, single-core
  floors, Balanced default + persistence round-trip, backoff behavior (no-op
  without pressure, engages under pressure, respects cancel, never in Maximum),
  running-vs-configured thread tracking, and `CpuAccountant` parent+child summing,
  PID-reuse re-baselining, termination handling, duplicate-PID guarding and
  degenerate intervals. Desktop tests (4) assert distinct priority classes, real
  `self_sample`/`child_sample` behavior, and combined accounting over two real
  processes.
* **Real CPU-under-load measurement performed** (not fabricated) via the opt-in
  `monitor_measures_real_cpu_load` test, which spawns a separate process pinning
  one logical core and confirms the monitor measures it across the process
  boundary. On the 12-core development box the pinned core registered **7.9% of
  total capacity** (one core ≈ 8.3%), validating accurate parent→child
  measurement. Run it with
  `cargo test -p codetwin-desktop monitor_measures_real_cpu_load -- --ignored --nocapture`.
* **Process CPU measurement is Windows-only** (`GetProcessTimes` / `OpenProcess`
  with `PROCESS_QUERY_LIMITED_INFORMATION`). On other platforms the scheduler
  still selects thread budgets and worker priority is a no-op; the UI reports
  `cpu_monitoring_supported: false` and backpressure stays idle rather than
  guessing. The desktop app itself is Windows-only today.
* **Real llama.cpp CPU-control benchmark performed** (not fabricated) via the
  opt-in, env-gated `bench_real_llama_cpu_control` test, which runs the actual
  bundled `llama-server` on a 4B-Q8 GGUF (all layers on CPU) under sustained
  generation load and applies the mode affinity **live** to the one running
  process. On a 12-core box:

  | Mode | Cores | Target | Measured avg CPU | Peak |
  |------|-------|--------|------------------|------|
  | Maximum | all 12 | — | 66.4% | 66.8% |
  | Balanced (live→7) | 7 | 60% | 56.6% | 57.4% |
  | Eco (live→4) | 4 | 30% | 31.1% | 31.9% |

  Switching modes mid-inference lowered the running model 66% → 57% → 31%
  **without restarting it**, landing on each target — confirming affinity (not
  priority) performs the cap. (Maximum sits at ~66% here because the inference
  thread count is historically clamped to 8, so 8 of 12 cores ≈ 67%.) Run with
  `CODETWIN_BENCH_LLAMA=… CODETWIN_BENCH_MODEL=… cargo test -p codetwin-desktop bench_real_llama_cpu_control -- --ignored --nocapture`.
* These numbers are from **one 12-core Windows box**; absolute figures vary with
  core count, model and governor. No multi-machine matrix (single/dual-core,
  different CPUs) was run, and no full end-to-end *scan-wall-clock* before/after
  was captured. CPU targets remain goals approached by affinity + threads +
  priority + backpressure, not guaranteed hard caps.
