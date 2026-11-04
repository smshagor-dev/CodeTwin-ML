import { useState } from "react";
import type { Contract, Session } from "../adversarialApi";
import {
  accessApi,
  type AccessPlan,
  type AccessReport,
  type AccessRun,
  type CoverageCell,
  type Decision,
} from "../accessApi";
import { DESKTOP_BACKEND } from "../WorkspaceContext";

export const ACCESS_VIEW = "Relationship authorization" as const;
const time = (ms: number) => new Date(ms).toLocaleString();
const DECISION_LABEL: Record<Decision, string> = {
  allow: "allow",
  deny: "deny",
  unknown: "undecidable",
};

/** Resources with their owners, parent and every grant or deny that targets them, read
 * from the plan's graph (the backend's own model). */
export function ResourceRelationships({ plan }: { plan: AccessPlan }) {
  const resources = plan.graph.nodes.filter((n) => n.kind === "resource");
  if (resources.length === 0)
    return <p role="status">No resources declared.</p>;
  const into = (id: string, kinds: string[]) =>
    plan.graph.edges.filter((e) => e.to === id && kinds.includes(e.kind));
  const label = (id: string) =>
    plan.graph.nodes.find((n) => n.id === id)?.label ?? id;
  const delegator = (grant: string) =>
    plan.graph.edges
      .find((e) => e.to === grant && e.kind === "delegates")
      ?.from.replace(/^identity:/, "");
  return (
    <table className="p2-table" aria-label="Resource relationships">
      <thead>
        <tr>
          <th>Resource</th>
          <th>Owners</th>
          <th>Parent</th>
          <th>Grants</th>
          <th>Denies</th>
        </tr>
      </thead>
      <tbody>
        {resources.map((r) => {
          const owners = into(r.id, ["owns"]).map((e) =>
            e.from.replace(/^identity:/, ""),
          );
          const parent = into(r.id, ["parent_of"]).map((e) =>
            e.from.replace(/^resource:/, ""),
          );
          const grants = into(r.id, ["grants", "grants_inherited"]);
          const denies = into(r.id, ["denies", "denies_inherited"]);
          return (
            <tr key={r.id}>
              <td>{r.label}</td>
              <td>
                {owners.join(", ") || "none"}
                {owners.length > 1 && <span className="p2-tag"> co-owned</span>}
              </td>
              <td>{parent.join(", ") || "—"}</td>
              <td>
                {grants.length === 0
                  ? "—"
                  : grants.map((g) => (
                      <div key={g.from}>
                        {label(g.from)}
                        {g.kind === "grants_inherited" && (
                          <span className="p2-tag"> inherited by children</span>
                        )}
                        {delegator(g.from) && (
                          <span className="p2-tag">
                            {" "}
                            delegated by {delegator(g.from)}
                          </span>
                        )}
                      </div>
                    ))}
              </td>
              <td>
                {denies.length === 0
                  ? "—"
                  : denies.map((d) => <div key={d.from}>{label(d.from)}</div>)}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** Identity × (resource, action) effective-permission matrix with the deciding basis. */
export function PermissionMatrix({ plan }: { plan: AccessPlan }) {
  const identities = [...new Set(plan.permissions.map((p) => p.identity))];
  const columns = [
    ...new Set(plan.permissions.map((p) => `${p.resource}#${p.action}`)),
  ];
  if (columns.length === 0) return null;
  const at = (i: string, c: string) =>
    plan.permissions.find(
      (p) => p.identity === i && `${p.resource}#${p.action}` === c,
    );
  return (
    <details open>
      <summary>
        Effective permissions ({identities.length} identities × {columns.length}{" "}
        resource actions)
      </summary>
      <table className="p2-table" aria-label="Effective permissions">
        <thead>
          <tr>
            <th>Identity</th>
            {columns.map((c) => (
              <th key={c}>{c.replace("#", " · ")}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {identities.map((i) => (
            <tr key={i}>
              <th scope="row">{i}</th>
              {columns.map((c) => {
                const p = at(i, c);
                const why = p
                  ? [...p.basis, p.reason ?? ""].filter(Boolean).join(" → ")
                  : "";
                return (
                  <td key={c} title={why}>
                    {p
                      ? `${DECISION_LABEL[p.decision]} (${p.relation.replaceAll("_", " ")})`
                      : "—"}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}

const DIMENSIONS = [
  "identity",
  "role",
  "tenant",
  "relation",
  "resource",
  "action",
  "lifecycle",
];
export function AccessCoverageView({ report }: { report: AccessReport }) {
  const dims = DIMENSIONS.filter((d) => report.coverage.dimensions[d]);
  const reasons = Object.entries(report.coverage.reasons);
  return (
    <div>
      {dims.map((d) => (
        <details key={d} open={d === "relation"}>
          <summary>Coverage by {d}</summary>
          <table className="p2-table" aria-label={`Coverage by ${d}`}>
            <thead>
              <tr>
                <th>{d}</th>
                <th>Planned</th>
                <th>Tested</th>
                <th>Passed</th>
                <th>Failed</th>
                <th>Inconclusive</th>
                <th>Skipped</th>
                <th>Unsupported</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(report.coverage.dimensions[d]).map(
                ([k, c]: [string, CoverageCell]) => (
                  <tr key={k}>
                    <td>{k.replaceAll("_", " ") || "—"}</td>
                    <td>{c.planned}</td>
                    <td>{c.tested}</td>
                    <td>{c.passed}</td>
                    <td>{c.failed}</td>
                    <td>{c.inconclusive}</td>
                    <td>{c.skipped}</td>
                    <td>{c.unsupported}</td>
                  </tr>
                ),
              )}
            </tbody>
          </table>
        </details>
      ))}
      {reasons.length > 0 && (
        <>
          <h4>Why cases were not decided</h4>
          <ul className="p2-limitations" aria-label="Untested reasons">
            {reasons.map(([r, n]) => (
              <li key={r}>
                {n} × {r}
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

export function AccessReportView({ run }: { run: AccessRun }) {
  const { report } = run;
  if (!report)
    return (
      <p className="p2-error" role="alert">
        Run {run.id} failed: {run.error}
      </p>
    );
  const lifecycle = report.results.filter((r) => r.kind === "lifecycle");
  const matrix = report.results.filter((r) => r.kind !== "lifecycle");
  const unattested = report.attestations.filter(
    (a) => a.status !== "attested" && a.status !== "undeclared",
  );
  return (
    <div>
      <p>
        Run {run.id}: <strong>{report.status}</strong>, {report.results.length}{" "}
        results, {report.findings.length} observed finding(s),{" "}
        {report.requests_used} requests, {time(report.started_ms)} –{" "}
        {time(report.finished_ms)}.
      </p>
      {unattested.length > 0 && (
        <ul className="p2-limitations" aria-label="Unattested resources">
          {unattested.map((a) => (
            <li key={a.resource}>
              {a.resource}: {a.status} — {a.detail}
            </li>
          ))}
        </ul>
      )}
      {report.findings.length > 0 && (
        <table className="p2-table" aria-label="Access findings">
          <thead>
            <tr>
              <th>Rule</th>
              <th>Case</th>
              <th>Impact</th>
              <th>Expected</th>
              <th>Observed</th>
            </tr>
          </thead>
          <tbody>
            {report.findings.map((f) => (
              <tr key={f.id}>
                <td>
                  {f.rule.replaceAll("_", " ")}{" "}
                  <span className="p2-tag">{f.confidence}</span>
                </td>
                <td>{f.test_id}</td>
                <td>{f.impact}</td>
                <td>{f.expected}</td>
                <td>{f.actual}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {lifecycle.length > 0 && (
        <details open>
          <summary>
            Delegation, revocation and ownership changes ({lifecycle.length}{" "}
            probes)
          </summary>
          <table className="p2-table" aria-label="Lifecycle probes">
            <thead>
              <tr>
                <th>Change</th>
                <th>Phase</th>
                <th>Identity</th>
                <th>Resource</th>
                <th>Expected</th>
                <th>HTTP</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {lifecycle.map((r) => (
                <tr key={r.case_id}>
                  <td>{r.change}</td>
                  <td>{r.phase}</td>
                  <td>{r.identity_id}</td>
                  <td>{r.resource}</td>
                  <td>{DECISION_LABEL[r.expected]}</td>
                  <td>{r.response_status ?? "—"}</td>
                  <td title={r.reason ?? ""}>{r.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
      <details>
        <summary>Policy cases ({matrix.length})</summary>
        <table className="p2-table" aria-label="Policy cases">
          <thead>
            <tr>
              <th>Case</th>
              <th>Identity</th>
              <th>Relation</th>
              <th>Resource · action</th>
              <th>Expected</th>
              <th>HTTP</th>
              <th>Status</th>
              <th>Reason</th>
            </tr>
          </thead>
          <tbody>
            {matrix.map((r) => (
              <tr key={r.case_id}>
                <td>{r.case_id}</td>
                <td>{r.identity_id}</td>
                <td>{r.relation.replaceAll("_", " ")}</td>
                <td>
                  {r.resource} · {r.action}
                </td>
                <td>{DECISION_LABEL[r.expected]}</td>
                <td>{r.response_status ?? "—"}</td>
                <td>{r.status}</td>
                <td>{r.reason ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
      <AccessCoverageView report={report} />
    </div>
  );
}

export function AccessPlanView({ plan }: { plan: AccessPlan }) {
  return (
    <div>
      <p>
        {plan.cases.length} policy cases and {plan.lifecycle.length} lifecycle
        changes, evaluated {time(plan.evaluated_ms)}.
      </p>
      {plan.uncertainty.length > 0 && (
        <ul className="p2-limitations" aria-label="Plan uncertainty">
          {plan.uncertainty.map((u) => (
            <li key={u}>{u}</li>
          ))}
        </ul>
      )}
      <ResourceRelationships plan={plan} />
      <PermissionMatrix plan={plan} />
    </div>
  );
}

/** P2.7 relationship authorization for a prepared session: plan, approve, run, and show
 * persisted runs. Every value shown comes from the backend's plan and report. */
export function AccessPolicyPanel({
  session,
  contract,
}: {
  session: Session;
  contract: Contract | null;
}) {
  const [plan, setPlan] = useState<AccessPlan | null>(null);
  const [runs, setRuns] = useState<AccessRun[]>([]);
  const [selected, setSelected] = useState(0);
  const [approved, setApproved] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const declared = Boolean(contract?.access);
  async function act(label: string, f: () => Promise<void>) {
    setBusy(label);
    setError(null);
    try {
      await f();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }
  const ready = DESKTOP_BACKEND && contract !== null && busy === null;
  const run = runs[selected] ?? null;
  return (
    <div aria-label="Relationship authorization">
      {error && (
        <p className="p2-error" role="alert">
          {error}
        </p>
      )}
      {!declared && (
        <p role="status">
          This contract declares no <code>access</code> policy (organizations,
          shared resources, grants). Add one to test multi-owner, delegated and
          revoked permissions.
        </p>
      )}
      <button
        className="ws-button"
        disabled={!ready || !declared}
        onClick={() =>
          void act("plan", async () => {
            setPlan(await accessApi.plan(session.id, contract as Contract));
            setApproved(false);
          })
        }
      >
        {busy === "plan" ? "Planning…" : "Plan relationship checks"}
      </button>{" "}
      <button
        className="ws-button"
        disabled={!ready}
        onClick={() =>
          void act("runs", async () => {
            setRuns(await accessApi.runs(session.id));
            setSelected(0);
          })
        }
      >
        {busy === "runs" ? "Loading…" : "Load saved runs"}
      </button>
      {plan && (
        <>
          <AccessPlanView plan={plan} />
          <label>
            <input
              type="checkbox"
              checked={approved}
              onChange={(e) => setApproved(e.target.checked)}
            />{" "}
            I approve these synthetic state changes (reset, lifecycle changes)
            on the sandbox for plan {plan.digest.slice(0, 12)}
          </label>{" "}
          <button
            className="ws-button"
            disabled={!ready || !approved}
            onClick={() =>
              void act("run", async () => {
                const r = await accessApi.run(
                  session.id,
                  contract as Contract,
                  plan,
                );
                setRuns((xs) => [r, ...xs]);
                setSelected(0);
                setApproved(false);
              })
            }
          >
            {busy === "run" ? "Running…" : "Run approved checks"}
          </button>
        </>
      )}
      {runs.length > 0 && (
        <>
          <label>
            Saved run{" "}
            <select
              value={selected}
              onChange={(e) => setSelected(Number(e.target.value))}
            >
              {runs.map((r, i) => (
                <option key={r.id} value={i}>
                  {r.id} · {r.status} · {r.findings} finding(s)
                </option>
              ))}
            </select>
          </label>
          {run && <AccessReportView run={run} />}
        </>
      )}
    </div>
  );
}
