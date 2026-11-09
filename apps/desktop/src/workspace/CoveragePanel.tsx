import { useEffect, useRef, useState } from "react";
import { workspaceApi } from "./api";
import {
  assessmentApi,
  formatCoverageValue,
  type CoverageMetric,
  type StoredCoverageSnapshot,
} from "./assessmentApi";
import type { AssessmentJob } from "./types";
import { EmptyState, LoadingState, Panel, formatDate } from "./ui";

/** The seven coverage dimensions in presentation order. */
const DIMENSION_ORDER = [
  "file_inventory",
  "source_line_accounting",
  "analyzer_execution",
  "semantic_analysis",
  "route_discovery",
  "route_security_analysis",
  "vulnerability_verification",
];

function orderMetrics(metrics: CoverageMetric[]): CoverageMetric[] {
  const rank = new Map(DIMENSION_ORDER.map((id, i) => [id, i]));
  return [...metrics].sort(
    (a, b) => (rank.get(a.id) ?? 99) - (rank.get(b.id) ?? 99),
  );
}

function stateClass(metric: CoverageMetric): string {
  return `ws-cov-${metric.value.state}`;
}

/**
 * Historical, immutable coverage for a selected assessment. Reads each
 * assessment's own persisted snapshot (never recomputed, never the latest
 * project state), so switching assessments shows exactly what that run found.
 */
export function CoveragePanel({ projectId }: { projectId: string }) {
  const [jobs, setJobs] = useState<AssessmentJob[]>([]);
  const completed = jobs.filter((job) => job.status === "completed");
  const [selected, setSelected] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<StoredCoverageSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // Load (and periodically refresh) this project's assessments for selection.
  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function load() {
      try {
        const records = await workspaceApi.assessmentJobs(projectId);
        if (!cancelled && mounted.current) setJobs(records);
      } catch (e) {
        if (!cancelled && mounted.current) setError(String(e));
      }
      if (!cancelled) timer = setTimeout(() => void load(), 3000);
    }
    void load();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [projectId]);

  // Default to the most recent completed assessment.
  useEffect(() => {
    if (selected === null && completed.length) setSelected(completed[0].id);
  }, [completed, selected]);

  useEffect(() => {
    if (!selected) {
      setSnapshot(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    assessmentApi
      .coverageSnapshot(selected)
      .then((result) => {
        if (cancelled || !mounted.current) return;
        setSnapshot(result);
      })
      .catch((e) => {
        if (!cancelled && mounted.current) setError(String(e));
      })
      .finally(() => {
        if (!cancelled && mounted.current) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selected]);

  if (!completed.length) {
    return (
      <Panel title="Coverage">
        <EmptyState title="No completed assessment yet" description="Run an assessment to produce an immutable coverage snapshot." />
      </Panel>
    );
  }

  const metrics = snapshot ? orderMetrics(snapshot.metrics.metrics) : [];

  return (
    <Panel title="Coverage (7 dimensions)">
      <label className="ws-form-row">
        <span>Assessment</span>
        <select value={selected ?? ""} onChange={(e) => setSelected(e.target.value || null)}>
          {completed.map((job) => (
            <option key={job.id} value={job.id}>
              {formatDate(job.finished_at)} · rev {job.scope_revision} · {job.id.slice(0, 10)}
            </option>
          ))}
        </select>
      </label>

      {error && <p className="ws-error">{error}</p>}
      {loading && <LoadingState label="Loading coverage snapshot…" />}

      {!loading && !error && snapshot === null && (
        <EmptyState
          title="Coverage unavailable"
          description="This assessment has no persisted coverage snapshot."
        />
      )}

      {!loading && snapshot && (
        <>
          <p className="ws-form-help">
            Immutable snapshot · index run <code>{snapshot.index_run_id.slice(0, 12)}</code> · source hash{" "}
            <code>{snapshot.source_snapshot_hash.slice(0, 12)}</code> · captured {formatDate(snapshot.created_at)}
          </p>
          <table className="ws-cov-table">
            <thead>
              <tr>
                <th>Dimension</th>
                <th>Value</th>
                <th>Scope</th>
                <th>Unresolved</th>
              </tr>
            </thead>
            <tbody>
              {metrics.map((metric) => (
                <tr key={metric.id} className={stateClass(metric)}>
                  <td>
                    <strong>{metric.name}</strong>
                    <div className="ws-cov-notes">{metric.notes}</div>
                  </td>
                  <td className="ws-cov-value">{formatCoverageValue(metric.value)}</td>
                  <td>{metric.scope}</td>
                  <td>{metric.unresolved}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="ws-form-help">
            Ratio uses a trustworthy denominator; count-only has no knowable total; unmeasured dimensions are not
            tracked — never shown as 0% or 100%.
          </p>
        </>
      )}
    </Panel>
  );
}
