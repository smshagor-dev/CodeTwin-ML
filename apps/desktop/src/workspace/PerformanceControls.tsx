import { useCallback, useEffect, useRef, useState } from "react";

import { workspaceApi, type PerformanceMode, type PerformanceStatus } from "./api";

const MODES: { id: PerformanceMode; label: string; blurb: string }[] = [
  { id: "eco", label: "Eco", blurb: "Lightest footprint · targets ~30% CPU" },
  { id: "balanced", label: "Balanced", blurb: "Recommended · targets ~60% CPU" },
  { id: "maximum", label: "Maximum", blurb: "Fastest · uses available CPU" },
];

/**
 * Live adaptive-CPU controls. `full` renders the settings panel (mode picker +
 * every live metric); `compact` renders an inline status chip with a mode
 * dropdown for the scanning interface. Both read the same backend scheduler
 * state and can switch modes mid-scan.
 */
export function PerformanceControls({ variant = "full" }: { variant?: "full" | "compact" }) {
  const [status, setStatus] = useState<PerformanceStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);

  const refresh = useCallback(async () => {
    try {
      const next = await workspaceApi.performanceStatus();
      if (mounted.current) setStatus(next);
    } catch (e) {
      if (mounted.current) setError(String(e));
    }
  }, []);

  useEffect(() => {
    mounted.current = true;
    void refresh();
    // Poll live CPU usage while mounted. 2s keeps the reading current without
    // itself becoming a CPU cost.
    const timer = window.setInterval(() => void refresh(), 2000);
    return () => {
      mounted.current = false;
      window.clearInterval(timer);
    };
  }, [refresh]);

  const applyMode = useCallback(async (mode: PerformanceMode) => {
    setBusy(true);
    setError(null);
    try {
      const next = await workspaceApi.performanceModeSet(mode);
      if (mounted.current) setStatus(next);
    } catch (e) {
      if (mounted.current) setError(String(e));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }, []);

  if (!status) {
    return <p className="ws-perf-loading">Loading CPU scheduler…</p>;
  }

  const cpu = status.process_cpu_percent;
  const cpuLabel = status.cpu_monitoring_supported ? `${cpu.toFixed(0)}%` : "n/a";
  // Bar is scaled against total capacity; the target marker shows the mode goal.
  const barPct = Math.max(0, Math.min(100, cpu));
  const targetPct = Math.max(0, Math.min(100, status.target_percent));

  if (variant === "compact") {
    return (
      <div className="ws-perf-chip" title="Adaptive CPU scheduler">
        <span className="ws-perf-chip-dot" data-throttling={status.throttling} />
        <span className="ws-perf-chip-cpu">CPU {cpuLabel}</span>
        <select
          className="ws-perf-chip-select"
          value={status.mode}
          disabled={busy}
          onChange={(e) => void applyMode(e.target.value as PerformanceMode)}
          aria-label="CPU performance mode"
        >
          {MODES.map((m) => (
            <option key={m.id} value={m.id}>
              {m.label}
            </option>
          ))}
        </select>
        {status.throttling && <span className="ws-perf-chip-throttle">throttling</span>}
      </div>
    );
  }

  return (
    <div className="ws-perf">
      <div className="ws-perf-modes" role="radiogroup" aria-label="CPU performance mode">
        {MODES.map((m) => (
          <button
            key={m.id}
            type="button"
            role="radio"
            aria-checked={status.mode === m.id}
            className={`ws-perf-mode${status.mode === m.id ? " active" : ""}`}
            disabled={busy}
            onClick={() => void applyMode(m.id)}
          >
            <strong>{m.label}</strong>
            <small>{m.blurb}</small>
          </button>
        ))}
      </div>

      <div className="ws-perf-meter">
        <div className="ws-perf-meter-head">
          <span>Process CPU usage</span>
          <span className="ws-perf-meter-value">{cpuLabel}</span>
        </div>
        <div className="ws-perf-bar">
          <div
            className="ws-perf-bar-fill"
            data-throttling={status.throttling}
            style={{ width: `${barPct}%` }}
          />
          {status.mode !== "maximum" && (
            <div
              className="ws-perf-bar-target"
              style={{ left: `${targetPct}%` }}
              title={`Target ${status.target_percent}%`}
            />
          )}
        </div>
        <small className="ws-perf-meter-foot">
          % of total CPU capacity across {status.logical_cores} logical core(s).
          {!status.cpu_monitoring_supported && " Live measurement unavailable on this platform."}
        </small>
      </div>

      <dl className="ws-perf-stats">
        <div>
          <dt>Mode</dt>
          <dd>{status.mode_label}</dd>
        </div>
        <div>
          <dt>CPU target</dt>
          <dd>{status.mode === "maximum" ? "Up to capacity" : `${status.target_percent}%`}</dd>
        </div>
        <div>
          <dt>Logical cores</dt>
          <dd>{status.logical_cores}</dd>
        </div>
        <div>
          <dt>CPU worker ceiling</dt>
          <dd>{status.worker_limit}</dd>
        </div>
        <div>
          <dt>Inference threads</dt>
          <dd>
            {status.inference_threads_running > 0 &&
            status.inference_threads_running !== status.inference_threads
              ? `${status.inference_threads_running} running / ${status.inference_threads} configured`
              : status.inference_threads_running > 0
                ? `${status.inference_threads_running} running`
                : `${status.inference_threads} configured`}
          </dd>
        </div>
        <div>
          <dt>Resource status</dt>
          <dd data-throttling={status.throttling}>
            {status.throttling ? "Throttling (over target)" : "Within target"}
          </dd>
        </div>
      </dl>

      <small className="ws-perf-note">
        Targets are utilization goals, not hard caps — scanning coverage, findings and
        evidence are never reduced to hit a number. Scans run sequentially today, so the
        worker ceiling bounds future concurrency rather than counting running workers. A new
        inference-thread count takes effect the next time the on-device model connects (shown
        as “running / configured” after a live switch); CPU affinity (the real cap), OS
        priority and backpressure apply immediately to the running model, even mid-scan — it
        is never restarted.
      </small>
      {error && <p className="ws-perf-error">{error}</p>}
    </div>
  );
}
