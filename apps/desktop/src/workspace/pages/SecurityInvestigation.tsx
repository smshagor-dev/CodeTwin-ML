import { useState } from "react";
import type { AdversarialEvent, Contract, Session } from "../adversarialApi";
import {
  investigationApi,
  type Assurance,
  type Investigation,
  type LedgerRoute,
  type PathVerdict,
  type RemediationPlan,
  type RootCause,
  type RouteTrace,
} from "../investigationApi";
import { DESKTOP_BACKEND } from "../WorkspaceContext";
import { ACCESS_VIEW, AccessPolicyPanel } from "./AccessPolicyPanel";

export const P24_VIEWS = [
  "Security trace",
  "Authorization intelligence",
  "Business impact",
  "Root causes",
  "Live investigation",
] as const;
export type P24ViewName = (typeof P24_VIEWS)[number];

const pct = (x: number) => `${Math.round(x * 100)}%`;
const time = (ms: number) => new Date(ms).toLocaleString();

/** Sinks whose path hypothesis a confirmed runtime finding was traced to. Only these may be
 * shown as runtime verified; every other verdict stays a static classification. */
export function runtimeVerifiedSinks(data: Investigation): Set<string> {
  const out = new Set<string>();
  for (const c of data.root_causes) {
    const h = c.hypothesis;
    if (
      c.runtime_status === "confirmed" &&
      c.status === "candidate_root_cause" &&
      h?.kind === "unguarded_alternative_path" &&
      h.sink
    )
      out.add(`${c.route ?? ""}|${h.sink}`);
  }
  return out;
}

const PATH_LABEL: Record<PathVerdict["status"], string> = {
  statically_protected: "statically protected",
  potentially_unprotected: "potentially unprotected",
  ambiguous: "ambiguous",
  unsupported: "unsupported",
};

export function PathVerdictsView({
  verdicts,
  route,
  runtimeVerified,
}: {
  verdicts: PathVerdict[];
  route: string;
  runtimeVerified: Set<string>;
}) {
  if (verdicts.length === 0) return null;
  return (
    <details open={verdicts.some((v) => v.status !== "statically_protected")}>
      <summary>Path-sensitive verdicts ({verdicts.length})</summary>
      <table className="p2-table" aria-label="Path-sensitive verdicts">
        <thead>
          <tr>
            <th>Operation</th>
            <th>Requirement</th>
            <th>Verdict</th>
            <th>Paths</th>
            <th>Evidence</th>
          </tr>
        </thead>
        <tbody>
          {verdicts.map((v) => {
            const verified =
              v.status === "potentially_unprotected" &&
              runtimeVerified.has(`${route}|${v.sink}`);
            return (
              <tr key={v.requirement + v.sink_location}>
                <td>
                  {v.sink}
                  <br />
                  <code>{v.sink_location}</code>
                </td>
                <td>{v.requirement.replaceAll("_", " ")}</td>
                <td>
                  <strong>
                    {verified ? "runtime verified" : PATH_LABEL[v.status]}
                  </strong>
                  {v.decided_in && (
                    <>
                      <br />
                      <small>decided in {v.decided_in}</small>
                    </>
                  )}
                </td>
                <td>
                  {v.unguarded_paths} of {v.paths} unguarded
                  {v.pruned_paths > 0 && (
                    <>
                      <br />
                      <small>{v.pruned_paths} infeasible pruned</small>
                    </>
                  )}
                </td>
                <td>
                  <small>{v.reason}</small>
                  {v.dominating_guards.length > 0 && (
                    <div>
                      Guards on every path: {v.dominating_guards.join(", ")}
                    </div>
                  )}
                  {v.unguarded_path.length > 0 && (
                    <div>
                      Unguarded path:{" "}
                      <code>{v.unguarded_path.join(" ∧ ")}</code>
                    </div>
                  )}
                  {v.input_hints.length > 0 && (
                    <div>
                      Runtime test hypothesis: send as a non-owner with{" "}
                      <code>{v.input_hints.join(", ")}</code> set
                    </div>
                  )}
                  {v.non_controlling.map((n) => (
                    <div key={n}>
                      <em>Not a guard:</em> <code>{n}</code>
                    </div>
                  ))}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </details>
  );
}

export function TraceView({
  trace,
  runtimeVerified = new Set(),
}: {
  trace: RouteTrace;
  runtimeVerified?: Set<string>;
}) {
  const unresolved = trace.edges.filter((e) => e.status === "unresolved");
  return (
    <article aria-label={`${trace.route.method} ${trace.route.path_template}`}>
      <h4>
        {trace.route.method} {trace.route.path_template}{" "}
        <small>
          {trace.route.framework} · <code>{trace.route.location}</code>
        </small>
      </h4>
      {trace.middleware.length > 0 && (
        <p>
          Middleware:{" "}
          {trace.middleware.map((m) => (
            <span key={m.label + m.location} title={m.location}>
              <code>{m.label}</code>
              {m.resolved && <> → {m.resolved}</>} ({m.kind}
              {m.scope !== "route" && `, ${m.scope}`}){" "}
            </span>
          ))}
        </p>
      )}
      {trace.checks.length > 0 && (
        <details>
          <summary>Recognised guards ({trace.checks.length})</summary>
          <ul aria-label="Guards">
            {trace.checks.map((c) => (
              <li key={c.kind + c.location}>
                {c.kind.replaceAll("_", " ")} <code>{c.location}</code> ·{" "}
                {c.control === "encloses"
                  ? "governs only code inside its branch"
                  : c.control.replaceAll("_", " ")}
                {c.qualifier && (
                  <>
                    {" "}
                    · applies only when <code>{c.qualifier}</code>
                  </>
                )}
              </li>
            ))}
          </ul>
        </details>
      )}
      <PathVerdictsView
        verdicts={trace.path_verdicts}
        route={`${trace.route.method} ${trace.route.path_template}`}
        runtimeVerified={runtimeVerified}
      />
      <ol aria-label="Call path">
        {trace.nodes.map((n) => (
          <li key={n.symbol_id} style={{ marginLeft: `${n.depth * 1.25}rem` }}>
            <strong>{n.label}</strong> <span className="p2-tag">{n.layer}</span>{" "}
            <code>{n.location}</code> · path confidence {pct(n.path_confidence)}
            {n.via_candidate && <em> · via candidate implementation</em>}
            <ul>
              {trace.data_operations
                .filter((o) => o.function === n.label)
                .map((o) => (
                  <li key={o.id}>
                    {o.label} <code>{o.location}</code> · {o.provenance} ·
                    candidate ({pct(o.confidence)})
                    {o.schema_location && (
                      <>
                        {" "}
                        · schema <code>{o.schema_location}</code>
                      </>
                    )}
                    {o.financial && <span className="p2-tag"> financial</span>}
                  </li>
                ))}
            </ul>
          </li>
        ))}
      </ol>
      {unresolved.length > 0 && (
        <div>
          <h5>Unresolved calls (not followed)</h5>
          <ul>
            {unresolved.map((e) => (
              <li key={e.id}>
                <code>{e.callee_label}</code> at{" "}
                <code>{`${e.path}:${e.line}`}</code> — {e.resolution}
                {e.candidates.length > 0 && (
                  <> · possible targets: {e.candidates.join(", ")}</>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
      {trace.hypotheses.length > 0 && (
        <div>
          <h5>Source hypotheses (potential until runtime evidence confirms)</h5>
          <ul>
            {trace.hypotheses.map((h) => (
              <li key={h.id}>
                <strong>{h.title}</strong> · {h.severity} · {pct(h.confidence)}{" "}
                · guard belongs in <code>{h.decision_function}</code> at{" "}
                <code>{h.decision_point}</code>
              </li>
            ))}
          </ul>
        </div>
      )}
      {trace.limitations.length > 0 && (
        <ul className="p2-limitations" aria-label="Limitations">
          {trace.limitations.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      )}
    </article>
  );
}

export function RootCauseView({
  cause,
  onPlan,
  planning,
}: {
  cause: RootCause;
  onPlan?: (findingId: string) => void;
  planning?: boolean;
}) {
  const h = cause.hypothesis;
  return (
    <article aria-label={`Root cause for ${cause.rule}`}>
      <h4>
        {cause.rule}{" "}
        <span className="p2-tag">runtime {cause.runtime_status}</span>{" "}
        <span className="p2-tag">{cause.status.replaceAll("_", " ")}</span>
      </h4>
      <p>{cause.explanation}</p>
      {h && (
        <dl>
          <dt>Likely location</dt>
          <dd>
            <code>{h.decision_function}</code> · <code>{h.decision_point}</code>{" "}
            (source confidence {pct(h.confidence)}
            {h.via_candidate && ", reached through a candidate implementation"})
          </dd>
          {h.sink && (
            <>
              <dt>Affected operation</dt>
              <dd>
                <code>{h.sink}</code>
              </dd>
            </>
          )}
          <dt>Call path</dt>
          <dd>{h.call_path.join(" → ")}</dd>
          <dt>Evidence</dt>
          <dd>
            <ul>
              {h.evidence.map((e) => (
                <li key={e}>
                  <code>{e}</code>
                </li>
              ))}
            </ul>
          </dd>
        </dl>
      )}
      <p>
        <strong>Recommended defensive change:</strong> {cause.recommendation}
      </p>
      <ul aria-label="Additional verification">
        {cause.additional_verification.map((v) => (
          <li key={v}>{v}</li>
        ))}
      </ul>
      {cause.unresolved_calls.length > 0 && (
        <p>Unresolved on this route: {cause.unresolved_calls.join("; ")}</p>
      )}
      {onPlan && h && (
        <button
          className="ws-button"
          disabled={planning}
          onClick={() => onPlan(cause.finding_id)}
        >
          {planning ? "Planning…" : "Plan multi-file remediation"}
        </button>
      )}
    </article>
  );
}

export function InvestigationPanel({
  view,
  data,
  session,
  events,
  busy,
  onPlan,
}: {
  view: P24ViewName;
  data: Investigation | null;
  session: Session;
  events: AdversarialEvent[];
  busy: string | null;
  onPlan?: (findingId: string) => void;
}) {
  if (view === "Live investigation") {
    return (
      <div>
        <p role="status">{busy ? `Running: ${busy}` : "Idle"}</p>
        {data?.run && (
          <p>
            Last source refresh {data.run.status} · started{" "}
            {time(data.run.started_ms)}
            {data.run.finished_ms !== null && (
              <> · finished {time(data.run.finished_ms)}</>
            )}
            {data.run.diagnostics.length > 0 && (
              <> · {data.run.diagnostics.length} diagnostic(s)</>
            )}
          </p>
        )}
        {events.length === 0 ? (
          <p>No recorded actions for this session yet.</p>
        ) : (
          <ol className="p2-log" aria-label="Investigation events">
            {events.map((e) => (
              <li key={e.id}>
                {time(e.created_ms)} · {e.stage} · {e.message}
              </li>
            ))}
          </ol>
        )}
      </div>
    );
  }
  if (!data)
    return <p>Run the investigation to link runtime findings to source.</p>;
  const limitations = data.limitations.length > 0 && (
    <ul className="p2-limitations" aria-label="Investigation limitations">
      {data.limitations.map((l) => (
        <li key={l}>{l}</li>
      ))}
    </ul>
  );
  if (view === "Security trace") {
    return (
      <div>
        {data.graph && (
          <p>
            Call graph: {data.graph.functions} functions · {data.graph.resolved}{" "}
            resolved · {data.graph.candidate} candidate ·{" "}
            {data.graph.unresolved} unresolved edges
          </p>
        )}
        {limitations}
        {data.traces.length === 0 ? (
          <p>No source route was traced.</p>
        ) : (
          data.traces.map((t) => (
            <TraceView
              key={t.route.id}
              trace={t}
              runtimeVerified={runtimeVerifiedSinks(data)}
            />
          ))
        )}
      </div>
    );
  }
  if (view === "Authorization intelligence") {
    if (data.authorization.length === 0)
      return <p>No traced routes to assess.</p>;
    return (
      <table className="p2-table">
        <thead>
          <tr>
            <th>Route</th>
            <th>Status</th>
            <th>Proposed requirements (basis → enforcement found)</th>
            <th>Data effects</th>
          </tr>
        </thead>
        <tbody>
          {data.authorization.map((r) => (
            <tr key={r.method + r.path}>
              <td>
                {r.method} <code>{r.path}</code>
                {r.handler && (
                  <>
                    <br />
                    <small>{r.handler}</small>
                  </>
                )}
              </td>
              <td>
                <strong>{r.status}</strong>
                <br />
                <small>{r.basis}</small>
              </td>
              <td>
                <ul>
                  {r.requirements.map((q) => (
                    <li key={q.requirement}>
                      <code>{q.requirement}</code> (proposed) —{" "}
                      {q.basis.join("; ")} →{" "}
                      {q.enforcement.length ? (
                        q.enforcement.join("; ")
                      ) : (
                        <em>no enforcement found</em>
                      )}
                    </li>
                  ))}
                </ul>
              </td>
              <td>
                {r.data_effects.length
                  ? r.data_effects.join("; ")
                  : "none recognised"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    );
  }
  if (view === "Business impact") {
    const findings = session.report?.findings ?? [];
    const financial = data.traces.flatMap((t) =>
      t.data_operations
        .filter((o) => o.financial)
        .map((o) => ({
          route: `${t.route.method} ${t.route.path_template}`,
          o,
        })),
    );
    return (
      <div>
        <h4>Confirmed business-rule violations (runtime)</h4>
        {findings.length === 0 ? (
          <p>No runtime findings in this session.</p>
        ) : (
          <ul>
            {findings.map((f) => (
              <li key={f.id}>
                <strong>{f.rule}</strong>: {f.impact} — expected {f.expected},
                observed {f.actual}
              </li>
            ))}
          </ul>
        )}
        <h4>Financial operations on traced routes (static candidates)</h4>
        {financial.length === 0 ? (
          <p>None recognised.</p>
        ) : (
          <ul>
            {financial.map(({ route, o }) => (
              <li key={route + o.id}>
                {route}: {o.label} in <code>{o.function}</code> at{" "}
                <code>{o.location}</code>
              </li>
            ))}
          </ul>
        )}
      </div>
    );
  }
  return (
    <div>
      {limitations}
      {data.root_causes.length === 0 ? (
        <p>No confirmed runtime findings to explain.</p>
      ) : (
        data.root_causes.map((c) => (
          <RootCauseView
            key={c.finding_id}
            cause={c}
            onPlan={onPlan}
            planning={busy === "plan"}
          />
        ))
      )}
    </div>
  );
}

export const ASSURANCE_VIEW = "Coverage & runtime evidence" as const;
const EVIDENCE_LABEL: Record<string, string> = {
  runtime_observed: "executed (runtime trace)",
  statically_resolved: "statically resolved",
  candidate: "candidate (not proven)",
  ambiguous: "ambiguous",
  unresolved: "unresolved",
};

/** What was actually tested, and which source relationships the runtime confirmed. */
/** Which identity, in which relation to whose object, was tested on one route, and how. */
export function IdentityMatrix({ route }: { route: LedgerRoute }) {
  return (
    <details>
      <summary>
        {route.method} <code>{route.path}</code> · {route.authorization.length}{" "}
        identity case(s)
      </summary>
      <table
        className="p2-table"
        aria-label={`Identity matrix ${route.method} ${route.path}`}
      >
        <thead>
          <tr>
            <th>Identity</th>
            <th>Relation</th>
            <th>Object</th>
            <th>Expected</th>
            <th>Result</th>
          </tr>
        </thead>
        <tbody>
          {route.authorization.map((c) => (
            <tr key={c.test_id}>
              <td>
                {c.identity} <small>({c.role})</small>
                {c.transition && (
                  <>
                    <br />
                    <small>transition {c.transition}</small>
                  </>
                )}
              </td>
              <td>{c.relation ? c.relation.replaceAll("_", " ") : "—"}</td>
              <td>
                {c.resource ?? "—"}
                {c.owner && <small> · owner {c.owner}</small>}
                {c.object_prepared && <small> · prepared</small>}
              </td>
              <td>{c.expected}</td>
              <td>
                <strong>{c.status}</strong>
                {c.response_status !== null && (
                  <small> · HTTP {c.response_status}</small>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}

export function AssurancePanel({ data }: { data: Assurance | null }) {
  if (!data)
    return (
      <p>Build the coverage ledger to see what this session actually tested.</p>
    );
  const { ledger, runtime } = data;
  const metric = (k: string) => ledger.metrics[k];
  const notes = [...data.limitations, ...data.runtime_diagnostics];
  return (
    <div>
      {notes.length > 0 && (
        <ul className="p2-limitations" aria-label="Assurance limitations">
          {notes.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      )}
      <table className="p2-table" aria-label="Coverage metrics">
        <thead>
          <tr>
            <th>Measure</th>
            <th>Covered</th>
            <th>Basis</th>
          </tr>
        </thead>
        <tbody>
          {Object.keys(ledger.metrics)
            .sort()
            .map((k) => (
              <tr key={k}>
                <td>{k.replaceAll("_", " ")}</td>
                <td>
                  {metric(k).covered} / {metric(k).total}
                </td>
                <td>
                  <small>{metric(k).basis}</small>
                </td>
              </tr>
            ))}
        </tbody>
      </table>
      <p>Not measured: {ledger.not_measured.join("; ")}.</p>
      <h4>Routes</h4>
      <table className="p2-table" aria-label="Route coverage">
        <thead>
          <tr>
            <th>Route</th>
            <th>State</th>
            <th>Roles tested</th>
            <th>Confirmed</th>
            <th>Potential (source only)</th>
          </tr>
        </thead>
        <tbody>
          {ledger.routes.map((r) => (
            <tr key={r.method + r.path}>
              <td>
                {r.method} <code>{r.path}</code>
                <br />
                <small>{r.sources.join(", ")}</small>
              </td>
              <td>
                <strong>{r.state.replaceAll("_", " ")}</strong>
                {r.gap_class && (
                  <span className="p2-tag">
                    {" "}
                    {r.gap_class.replaceAll("_", " ")}
                  </span>
                )}
                {r.reason && (
                  <>
                    <br />
                    <small>{r.reason}</small>
                  </>
                )}
              </td>
              <td>{r.roles_tested.join(", ") || "—"}</td>
              <td>{r.confirmed.join(", ") || "—"}</td>
              <td>{r.potential.join(", ") || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {ledger.relations.length > 0 && (
        <>
          <h4>Identity-to-object relations</h4>
          <table className="p2-table" aria-label="Relation coverage">
            <thead>
              <tr>
                <th>Relation</th>
                <th>Cases</th>
                <th>Definitive</th>
                <th>Violations</th>
              </tr>
            </thead>
            <tbody>
              {ledger.relations.map((r) => (
                <tr key={r.relation}>
                  <td>{r.relation.replaceAll("_", " ")}</td>
                  <td>{r.cases}</td>
                  <td>{r.definitive}</td>
                  <td>{r.failed}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {ledger.routes.some((r) => r.authorization.length > 0) && (
        <>
          <h4>Identity &amp; resource matrix</h4>
          {ledger.routes
            .filter((r) => r.authorization.length > 0)
            .map((r) => (
              <IdentityMatrix key={r.method + r.path} route={r} />
            ))}
        </>
      )}
      {ledger.gaps.length > 0 && (
        <>
          <h4>Coverage gaps</h4>
          <ul aria-label="Coverage gaps">
            {ledger.gaps.map((g) => (
              <li key={g}>{g}</li>
            ))}
          </ul>
        </>
      )}
      {ledger.recommendations.length > 0 && (
        <>
          <h4>Recommendations</h4>
          <ul>
            {ledger.recommendations.map((g) => (
              <li key={g}>{g}</li>
            ))}
          </ul>
        </>
      )}
      <h4>Runtime evidence</h4>
      {!runtime ? (
        <p>
          No runtime trace was read; every source relationship below is static
          only.
        </p>
      ) : (
        <>
          <p>
            {runtime.records} recorded request(s) ·{" "}
            {runtime.unmatched_requests.length} not explained by a traced route
          </p>
          {runtime.routes.map((r) => (
            <article
              key={r.method + r.path_template}
              aria-label={`Runtime ${r.method} ${r.path_template}`}
            >
              <h5>
                {r.method} {r.path_template} · {r.requests} request(s)
                {r.handler_confirmed !== null &&
                  (r.handler_confirmed
                    ? " · handler confirmed"
                    : " · handler differs")}
              </h5>
              <ul>
                {r.edges.map((e) => (
                  <li key={e.caller + e.callee + e.call_site}>
                    {e.caller} → {e.callee} at <code>{e.call_site}</code> ·{" "}
                    {e.status.replaceAll("_", " ")} (static: {e.static_status})
                  </li>
                ))}
                {r.operations.map((o) => (
                  <li key={o.operation + o.table + (o.site ?? "")}>
                    {o.operation} {o.table} in{" "}
                    {o.function ?? "unknown function"}
                    {o.static_location ? (
                      <>
                        {" "}
                        · matches static operation{" "}
                        <code>{o.static_location}</code>
                      </>
                    ) : (
                      <> · no matching static operation</>
                    )}
                  </li>
                ))}
              </ul>
              <details>
                <summary>Edge evidence</summary>
                <ul>
                  {r.edge_evidence.map((e) => (
                    <li key={e.caller + e.callee + e.location}>
                      {e.caller} → {e.callee} <code>{e.location}</code> ·{" "}
                      {EVIDENCE_LABEL[e.class]}
                    </li>
                  ))}
                </ul>
              </details>
            </article>
          ))}
        </>
      )}
    </div>
  );
}

export function SecurityInvestigation({
  session,
  contract,
  events,
  onPlan,
}: {
  session: Session;
  contract: Contract | null;
  events: AdversarialEvent[];
  onPlan: (plan: RemediationPlan) => void;
}) {
  const [view, setView] = useState<
    P24ViewName | typeof ASSURANCE_VIEW | typeof ACCESS_VIEW
  >("Root causes");
  const [data, setData] = useState<Investigation | null>(null);
  const [assurance, setAssurance] = useState<Assurance | null>(null);
  const [traceFile, setTraceFile] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const projectId = contract?.project_id ?? null;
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
  return (
    <section className="p2-card" aria-label="P2.4 security investigation">
      <h2>Deep security investigation · P2.4</h2>
      <p>
        Links confirmed runtime findings to the route, call path and data
        operation most likely responsible. Source results are candidates; only
        the runtime retest decides whether something is fixed.
      </p>
      {error && (
        <p className="p2-error" role="alert">
          {error}
        </p>
      )}
      {!projectId && (
        <p role="status">
          No indexed project is linked to this contract; only runtime evidence
          is available.
        </p>
      )}
      <button
        className="ws-button"
        disabled={!ready || !projectId}
        onClick={() =>
          void act("source refresh", async () => {
            await investigationApi.refreshTrace(projectId as string);
            setData(
              await investigationApi.investigate(
                session.id,
                contract as Contract,
              ),
            );
          })
        }
      >
        {busy === "source refresh"
          ? "Refreshing source facts…"
          : "Refresh source trace"}
      </button>{" "}
      {busy === "source refresh" && projectId && (
        <button
          className="ws-button"
          onClick={() => void investigationApi.cancelTrace(projectId)}
        >
          Cancel
        </button>
      )}{" "}
      <button
        className="ws-button"
        disabled={!ready}
        onClick={() =>
          void act("investigation", async () => {
            setData(
              await investigationApi.investigate(
                session.id,
                contract as Contract,
              ),
            );
          })
        }
      >
        {busy === "investigation" ? "Investigating…" : "Investigate findings"}
      </button>
      {data && <p>Investigation generated {time(data.generated_ms)}.</p>}
      <nav className="p2-tabs" aria-label="Investigation views">
        {[...P24_VIEWS, ASSURANCE_VIEW, ACCESS_VIEW].map((v) => (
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
      {view === ACCESS_VIEW ? (
        <AccessPolicyPanel session={session} contract={contract} />
      ) : view === ASSURANCE_VIEW ? (
        <div>
          <label>
            Runtime trace in the project (optional, .jsonl){" "}
            <input
              value={traceFile}
              placeholder="storage/framework/codetwin-runtime-trace.jsonl"
              onChange={(e) => setTraceFile(e.target.value)}
            />
          </label>{" "}
          <button
            className="ws-button"
            disabled={!ready}
            onClick={() =>
              void act("coverage ledger", async () => {
                setAssurance(
                  await investigationApi.assurance(
                    session.id,
                    contract as Contract,
                    traceFile.trim() || null,
                  ),
                );
              })
            }
          >
            {busy === "coverage ledger" ? "Building…" : "Build coverage ledger"}
          </button>
          <AssurancePanel data={assurance} />
        </div>
      ) : (
        <InvestigationPanel
          view={view}
          data={data}
          session={session}
          events={events}
          busy={busy}
          onPlan={(findingId) =>
            void act("plan", async () => {
              onPlan(
                await investigationApi.remediationPlan(
                  session.id,
                  contract as Contract,
                  findingId,
                ),
              );
            })
          }
        />
      )}
    </section>
  );
}
