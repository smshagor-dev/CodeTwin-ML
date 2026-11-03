import { useCallback, useEffect, useRef, useState } from "react";
import {
  adversarialApi,
  type AdversarialEvent,
  type Contract,
  type P23View,
  type Session,
  type Verdict,
} from "../adversarialApi";
import { DESKTOP_BACKEND } from "../WorkspaceContext";

const VIEWS = [
  "Routes & APIs",
  "Authorization graph",
  "Workflow graph",
  "Business invariants",
  "Live execution",
  "Verified findings",
  "Evidence & impact",
  "Remediation & retest",
] as const;
type View = (typeof VIEWS)[number];
const VERDICTS: Verdict[] = [
  "confirmed",
  "potential",
  "passed",
  "skipped",
  "inconclusive",
];

export function AdversarialIntelligence({
  session,
  contract,
  authorized,
}: {
  session: Session;
  contract: Contract | null;
  authorized: boolean;
}) {
  const [view, setView] = useState<View>("Live execution");
  const [data, setData] = useState<P23View | null>(null);
  const [events, setEvents] = useState<AdversarialEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [mutations, setMutations] = useState(false);
  const [concurrent, setConcurrent] = useState({
    workflow_id: "",
    transition_id: "",
    workers: 2,
    rounds: 3,
  });
  const lastEvent = useRef(0);
  const sessionId = session.id;
  useEffect(() => {
    lastEvent.current = 0;
    setEvents([]);
    setData(null);
  }, [sessionId]);
  const poll = useCallback(async () => {
    if (!DESKTOP_BACKEND) return;
    try {
      const [view, next] = await Promise.all([
        adversarialApi.intelligence(sessionId),
        adversarialApi.events(sessionId, lastEvent.current),
      ]);
      setData(view);
      if (next.length) {
        lastEvent.current = next[next.length - 1].id;
        setEvents((e) => [...e, ...next].slice(-500));
      }
    } catch (e) {
      setError(String(e));
    }
  }, [sessionId]);
  useEffect(() => {
    void poll();
    const t = setInterval(() => void poll(), 1500);
    return () => clearInterval(t);
  }, [poll]);

  const intel = data?.intelligence ?? null;
  const report = session.report;
  const executable =
    DESKTOP_BACKEND && authorized && contract !== null && busy === null;
  const workflow = contract?.workflows.find(
    (w) => w.id === concurrent.workflow_id,
  );
  const ceiling = Math.min(
    8,
    Number((contract?.scope as { concurrency?: number })?.concurrency ?? 1),
  );

  async function act(label: string, f: () => Promise<unknown>) {
    setBusy(label);
    setError(null);
    try {
      await f();
      await poll();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <section className="p2-card" aria-label="P2.3 security intelligence">
      <h2>Security intelligence · P2.3</h2>
      {error && (
        <p className="p2-error" role="alert">
          {error}
        </p>
      )}
      <div className="p2-metrics">
        {VERDICTS.map((v) => (
          <div key={v}>
            <strong>{intel?.verdicts[v] ?? 0}</strong> {v}
          </div>
        ))}
        <div>
          <strong>{report?.requests_used ?? 0}</strong> requests ·{" "}
          {session.plan.tests.length - (report?.results.length ?? 0)} cases
          remaining
        </div>
      </div>
      <p>
        Session {session.status}.{" "}
        {intel
          ? `Analysis generated ${new Date(intel.generated_ms).toLocaleString()}.`
          : "Not yet verified."}
      </p>
      <button
        className="ws-button"
        disabled={
          !executable || !["completed", "partial"].includes(session.status)
        }
        onClick={() =>
          void act("verify", () =>
            adversarialApi.verify(
              session.id,
              contract as Contract,
              session.plan_digest,
              mutations,
            ),
          )
        }
      >
        {busy === "verify"
          ? "Reproducing failed cases…"
          : "Independently reproduce & analyze"}
      </button>{" "}
      <label>
        <input
          type="checkbox"
          checked={mutations}
          onChange={(e) => setMutations(e.target.checked)}
        />{" "}
        Approve synthetic state changes for reproduction and concurrency
        checks in this sandbox
      </label>
      {!contract && (
        <p>
          Reload the owner contract and prepare this session to verify or run
          concurrency checks; credentials are never persisted.
        </p>
      )}
      <nav className="p2-tabs" aria-label="Intelligence views">
        {VIEWS.map((v) => (
          <button
            key={v}
            type="button"
            className="ws-button"
            aria-pressed={view === v}
            onClick={() => setView(v)}
          >
            {v}
          </button>
        ))}
      </nav>

      {view === "Routes & APIs" && (
        <div className="p2-scroll">
          {!intel && <p>Run analysis to classify routes.</p>}
          <table>
            <thead>
              <tr>
                <th>Route</th>
                <th>Provenance</th>
                <th>Classification</th>
                <th>Tests</th>
              </tr>
            </thead>
            <tbody>
              {intel?.routes.map((r) => (
                <tr key={`${r.method} ${r.url}`}>
                  <td>
                    {r.method} {r.url}
                  </td>
                  <td>{r.sources.join(", ")}</td>
                  <td>{r.classifications.join(", ")}</td>
                  <td>{r.tests}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <h3>Ranked hypotheses</h3>
          <ol>
            {intel?.hypotheses.map((h) => (
              <li key={h.id}>
                [{h.score}] {h.statement} · <em>{h.status}</em> · {h.origin}
              </li>
            ))}
          </ol>
        </div>
      )}

      {view === "Authorization graph" && intel && (
        <div className="p2-scroll">
          <p>
            {intel.authorization.nodes.length} nodes ·{" "}
            {intel.authorization.edges.length} edges (identity → role → tenant
            → resource → route → action → permission)
          </p>
          {intel.authorization.inconsistencies.map((i) => (
            <p key={i} role="alert">
              {i}
            </p>
          ))}
          <table>
            <thead>
              <tr>
                <th>Identity</th>
                <th>Route</th>
                <th>Permission</th>
                <th>Expected</th>
                <th>Observed</th>
                <th>Boundary</th>
              </tr>
            </thead>
            <tbody>
              {intel.authorization.decisions.map((d) => (
                <tr
                  key={d.test_id}
                  className={d.consistent === false ? "p2-violation" : ""}
                >
                  <td>
                    {d.identity_id} ({d.role}
                    {d.tenant ? `, ${d.tenant}` : ""})
                  </td>
                  <td>
                    {d.method} {d.path}
                  </td>
                  <td>{d.permission}</td>
                  <td>{d.expected}</td>
                  <td>
                    {d.observed ?? "not executed"}
                    {d.response_status ? ` (HTTP ${d.response_status})` : ""}
                  </td>
                  <td>{d.category}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {view === "Workflow graph" &&
        intel?.workflows.map((w) => (
          <div key={w.id}>
            <h3>
              {w.id} · actor {w.actor_id} · tenant {w.owner_tenant}
            </h3>
            <p>
              States: {w.states.join(" → ")} · oracle {w.state_oracle}
            </p>
            <ul>
              {w.transitions.map((t) => (
                <li key={t.id}>
                  {t.from} → {t.to} via {t.method} {t.path} · roles{" "}
                  {t.allowed_roles.join(", ")} · requires{" "}
                  {t.prerequisites.join(", ") || "nothing"}
                </li>
              ))}
            </ul>
          </div>
        ))}

      {view === "Business invariants" &&
        intel?.workflows.map((w) => (
          <div key={w.id}>
            <h3>{w.id}</h3>
            <ul>
              {w.invariants.map((i) => (
                <li key={i.id}>
                  <strong>{i.provenance === "inferred" ? "Inferred" : "Owner"}</strong>{" "}
                  · {i.description} · {i.status} · {i.evaluation}
                  {i.evidence.length ? ` · ${i.evidence.join(", ")}` : ""}
                </li>
              ))}
            </ul>
          </div>
        ))}

      {view === "Live execution" && (
        <div>
          <p>
            Current:{" "}
            {report?.results.length
              ? `${report.results[report.results.length - 1].test_id} · ${report.results[report.results.length - 1].identity_id} · ${report.results[report.results.length - 1].url}`
              : "no case executed yet"}
          </p>
          <pre className="p2-log" aria-live="polite">
            {[
              ...(report?.results ?? []).map(
                (r) =>
                  `[${new Date(r.timestamp_ms).toLocaleTimeString()}] EXECUTE  ${r.test_id} ${r.identity_id} ${r.method} ${r.url} -> ${r.status}${r.response_status ? ` HTTP ${r.response_status}` : ""}${r.reason ? ` (${r.reason})` : ""}`,
              ),
              ...events.map(
                (e) =>
                  `[${new Date(e.created_ms).toLocaleTimeString()}] ${e.stage.toUpperCase().padEnd(8)} ${e.message}`,
              ),
            ].join("\n") || "No persisted events."}
          </pre>
          <h3>Bounded concurrency verification</h3>
          <p>
            Fires a few identical synthetic requests at once (max {ceiling}{" "}
            workers, 3 rounds) and checks owner invariants against backend
            state. Not a load test.
          </p>
          <label>
            Workflow{" "}
            <select
              value={concurrent.workflow_id}
              onChange={(e) =>
                setConcurrent({
                  ...concurrent,
                  workflow_id: e.target.value,
                  transition_id: "",
                })
              }
            >
              <option value="">Select</option>
              {contract?.workflows.map((w) => (
                <option key={w.id}>{w.id}</option>
              ))}
            </select>
          </label>{" "}
          <label>
            Transition{" "}
            <select
              value={concurrent.transition_id}
              onChange={(e) =>
                setConcurrent({ ...concurrent, transition_id: e.target.value })
              }
            >
              <option value="">Select</option>
              {workflow?.transitions.map((t) => (
                <option key={t.id}>{t.id}</option>
              ))}
            </select>
          </label>{" "}
          <label>
            Workers{" "}
            <input
              type="number"
              min={2}
              max={ceiling}
              value={concurrent.workers}
              onChange={(e) =>
                setConcurrent({ ...concurrent, workers: Number(e.target.value) })
              }
            />
          </label>{" "}
          <label>
            Rounds{" "}
            <input
              type="number"
              min={1}
              max={3}
              value={concurrent.rounds}
              onChange={(e) =>
                setConcurrent({ ...concurrent, rounds: Number(e.target.value) })
              }
            />
          </label>{" "}
          <button
            className="ws-button"
            disabled={
              !executable ||
              !mutations ||
              ceiling < 2 ||
              !concurrent.transition_id
            }
            onClick={() =>
              void act("concurrency", () =>
                adversarialApi.concurrency(
                  session.id,
                  contract as Contract,
                  session.plan_digest,
                  concurrent,
                ),
              )
            }
          >
            {busy === "concurrency" ? "Running…" : "Run concurrency check"}
          </button>
          {busy && (
            <button
              className="ws-button"
              onClick={() =>
                void adversarialApi
                  .cancel(session.id)
                  .catch((e) => setError(String(e)))
              }
            >
              Cancel
            </button>
          )}
          {data?.concurrency.map((c) => (
            <details key={`${c.test_id}-${c.started_ms}`}>
              <summary>
                {new Date(c.started_ms).toLocaleString()} · {c.workflow_id}/
                {c.transition_id} · {c.workers} workers · <strong>{c.verdict}</strong>{" "}
                · {c.requests_used} requests
              </summary>
              <ul>
                {c.rounds.map((r) => (
                  <li key={r.round}>
                    Round {r.round}: {r.accepted} accepted, {r.rejected}{" "}
                    rejected, {r.errors} errors · {r.status}
                    {r.violations.length ? ` · violated ${r.violations.join(", ")}` : ""}
                    {r.reason ? ` · ${r.reason}` : ""}
                  </li>
                ))}
              </ul>
              {c.limitations.map((l) => (
                <p key={l}>{l}</p>
              ))}
            </details>
          ))}
        </div>
      )}

      {view === "Verified findings" && (
        <div>
          {!intel?.records.some((r) =>
            ["confirmed", "potential"].includes(r.verdict),
          ) && <p>No confirmed or potential findings in the analyzed records.</p>}
          {intel?.records
            .filter((r) => ["confirmed", "potential"].includes(r.verdict))
            .map((r) => (
              <article key={r.test_id} className="p2-finding">
                <h3>
                  {r.verdict.toUpperCase()} · {r.rules.join(", ")}
                </h3>
                <p>{r.business_impact}</p>
                <dl>
                  <dt>Route / identity</dt>
                  <dd>
                    {r.method} {r.route} · {r.identity_id} ({r.role}) ·{" "}
                    {r.permission_context}
                  </dd>
                  <dt>Expected</dt>
                  <dd>{r.expected_state}</dd>
                  <dt>Observed</dt>
                  <dd>{r.actual_state}</dd>
                  <dt>Reproduction</dt>
                  <dd>{r.retest_status}</dd>
                </dl>
              </article>
            ))}
        </div>
      )}

      {view === "Evidence & impact" && (
        <div className="p2-scroll">
          <table>
            <thead>
              <tr>
                <th>Case</th>
                <th>Verdict</th>
                <th>Kind / identity</th>
                <th>Evidence</th>
                <th>Limitations</th>
              </tr>
            </thead>
            <tbody>
              {intel?.records.map((r) => (
                <tr key={r.test_id}>
                  <td>
                    {r.test_id} · v{r.version}
                    <br />
                    {new Date(r.timestamp_ms).toLocaleString()}
                  </td>
                  <td>{r.verdict}</td>
                  <td>
                    {r.kind} · {r.identity_id}
                  </td>
                  <td>{r.evidence.join(" ")}</td>
                  <td>{r.limitations.join("; ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {intel?.limitations.map((l) => (
            <p key={l}>{l}</p>
          ))}
        </div>
      )}

      {view === "Remediation & retest" && (
        <div>
          <p>
            Suggestions are derived from verified evidence and require human
            approval. A fix counts only after an independent retest passes:
            prepare and run a new session against the patched sandbox.
          </p>
          {intel?.remediation.map((r) => (
            <article key={`${r.test_id}-${r.finding_rule}`} className="p2-finding">
              <h3>
                {r.finding_rule} · {r.test_id}
              </h3>
              <ol>
                {r.trace.map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ol>
              <p>
                <strong>Likely root cause:</strong> {r.root_cause}
              </p>
              <p>
                <strong>Minimal defensive change:</strong> {r.suggested_change}
              </p>
              <details>
                <summary>Regression test specification</summary>
                <pre>{JSON.stringify(r.regression_test, null, 2)}</pre>
              </details>
            </article>
          ))}
          {!intel?.remediation.length && <p>No verified findings to remediate.</p>}
        </div>
      )}
    </section>
  );
}
