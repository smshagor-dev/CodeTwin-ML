import {
  Component,
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  adversarialApi,
  COVERAGE_STATES,
  type AdversarialEvent,
  type BrowserSessionChoice,
  type Contract,
  type CoverageReport,
  type CoverageState,
  type EvidenceLink,
  type FileEdit,
  type Intelligence,
  type P23View,
  type PatchProposal,
  type RemediationRecord,
  type RemediationVerdict,
  type Report,
  type RoutePolicy,
  type Session,
  type Verdict,
} from "../adversarialApi";
import { DESKTOP_BACKEND } from "../WorkspaceContext";
import { investigationApi, type AuditEvent, type RemediationPlan } from "../investigationApi";
import { SecurityInvestigation } from "./SecurityInvestigation";

export const P23_VIEWS = [
  "Routes & APIs",
  "Authorization graph",
  "Workflow graph",
  "Business invariants",
  "Live execution",
  "Verified findings",
  "Evidence & impact",
  "Remediation & retest",
  "Authorization coverage",
] as const;
export type P23ViewName = (typeof P23_VIEWS)[number];
const VERDICTS: Verdict[] = [
  "confirmed",
  "potential",
  "passed",
  "skipped",
  "inconclusive",
];

/** Contains a failing optional view so the rest of the workspace keeps working. */
export class P23Boundary extends Component<
  { label: string; children: ReactNode },
  { error: string | null }
> {
  state = { error: null as string | null };
  static getDerivedStateFromError(e: unknown) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
  render() {
    if (this.state.error)
      return (
        <p className="p2-error" role="alert">
          The {this.props.label} view could not be displayed:{" "}
          {this.state.error}. No assessment result is shown for it.
        </p>
      );
    return this.props.children;
  }
}

const TRAIL_LABEL: Record<EvidenceLink["kind"], string> = {
  browser_action: "Browser",
  api_route: "Route",
  handler: "Handler",
  data_operation: "Data operation (candidate)",
  table_definition: "Table definition",
};

export function EvidenceTrailView({
  remediation,
}: {
  remediation: Intelligence["remediation"][number];
}) {
  return (
    <article className="p2-finding">
      <h4>
        {remediation.finding_rule} · {remediation.test_id}
      </h4>
      {!remediation.evidence.length && (
        <p role="status">No source-index evidence was attached to this finding.</p>
      )}
      <ol>
        {remediation.evidence.map((l, i) => (
          <li key={`${l.kind}-${i}`}>
            <strong>{TRAIL_LABEL[l.kind]}</strong>: {l.label}
            {l.location ? ` · ${l.location}` : ""} · {l.provenance} · confidence{" "}
            {Math.round(l.confidence * 100)}%
          </li>
        ))}
      </ol>
      {remediation.evidence_limitations.map((l) => (
        <p key={l}>{l}</p>
      ))}
    </article>
  );
}

const NOT_ANALYZED =
  "Not analyzed yet. Run “Independently reproduce & analyze” after the session completes.";

export function P23Panel({
  view,
  data,
  loadError,
  events,
  report,
  controls,
  coverageSlot,
  remediationSlot,
}: {
  view: P23ViewName;
  data: P23View | null;
  loadError: string | null;
  events: AdversarialEvent[];
  report: Report | null;
  controls?: ReactNode;
  coverageSlot?: ReactNode;
  remediationSlot?: ReactNode;
}) {
  if (loadError)
    return (
      <p className="p2-error" role="alert">
        P2.3 results unavailable: {loadError}. No verdicts are shown until the
        backend returns valid data.
      </p>
    );
  const intel = data?.intelligence ?? null;
  const concurrency = data?.concurrency ?? [];
  const empty = (text = NOT_ANALYZED) => <p role="status">{text}</p>;
  switch (view) {
    case "Authorization coverage":
      return coverageSlot ?? empty();
    case "Routes & APIs":
      if (!intel) return empty();
      return (
        <div className="p2-scroll">
          {!intel.routes.length && empty("No in-scope routes were classified.")}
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
              {intel.routes.map((r) => (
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
          {!intel.hypotheses.length && empty("No hypotheses generated.")}
          <ol>
            {intel.hypotheses.map((h) => (
              <li key={h.id}>
                [{h.score}] {h.statement} · <em>{h.status}</em> · {h.origin}
              </li>
            ))}
          </ol>
        </div>
      );
    case "Authorization graph":
      if (!intel) return empty();
      return (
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
          {!intel.authorization.decisions.length &&
            empty("No authorization decisions were planned for this contract.")}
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
      );
    case "Workflow graph":
      if (!intel) return empty();
      if (!intel.workflows.length) return empty("The contract declares no workflows.");
      return (
        <>
          {intel.workflows.map((w) => (
            <div key={w.id}>
              <h3>
                {w.id} · actor {w.actor_id} · tenant {w.owner_tenant}
              </h3>
              <p>
                States: {w.states.join(" → ") || "none"} · oracle{" "}
                {w.state_oracle}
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
        </>
      );
    case "Business invariants":
      if (!intel) return empty();
      if (!intel.workflows.length) return empty("The contract declares no workflows.");
      return (
        <>
          {intel.workflows.map((w) => (
            <div key={w.id}>
              <h3>{w.id}</h3>
              {!w.invariants.length && empty("No invariants for this workflow.")}
              <ul>
                {w.invariants.map((i) => (
                  <li key={i.id}>
                    <strong>
                      {i.provenance === "inferred" ? "Inferred" : "Owner"}
                    </strong>{" "}
                    · {i.description} · {i.status} · {i.evaluation}
                    {i.evidence.length ? ` · ${i.evidence.join(", ")}` : ""}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </>
      );
    case "Live execution": {
      const results = report?.results ?? [];
      const last = results[results.length - 1];
      const lines = [
        ...results.map(
          (r) =>
            `[${new Date(r.timestamp_ms).toLocaleTimeString()}] EXECUTE  ${r.test_id} ${r.identity_id} ${r.method} ${r.url} -> ${r.status}${r.response_status ? ` HTTP ${r.response_status}` : ""}${r.reason ? ` (${r.reason})` : ""}`,
        ),
        ...events.map(
          (e) =>
            `[${new Date(e.created_ms).toLocaleTimeString()}] ${e.stage.toUpperCase().padEnd(8)} ${e.message}`,
        ),
      ];
      return (
        <div>
          <p>
            Current:{" "}
            {last
              ? `${last.test_id} · ${last.identity_id} · ${last.url}`
              : "no case executed yet"}
          </p>
          <pre className="p2-log" aria-live="polite">
            {lines.join("\n") || "No persisted events."}
          </pre>
          {controls}
          {!concurrency.length && empty("No concurrency runs yet.")}
          {concurrency.map((c) => (
            <details key={`${c.test_id}-${c.started_ms}`}>
              <summary>
                {new Date(c.started_ms).toLocaleString()} · {c.workflow_id}/
                {c.transition_id} · {c.workers} workers ·{" "}
                <strong>{c.verdict}</strong> · {c.requests_used} requests
              </summary>
              <ul>
                {c.rounds.map((r) => (
                  <li key={r.round}>
                    Round {r.round}: {r.accepted} accepted, {r.rejected}{" "}
                    rejected, {r.errors} errors · {r.status}
                    {r.violations.length
                      ? ` · violated ${r.violations.join(", ")}`
                      : ""}
                    {r.reason ? ` · ${r.reason}` : ""}
                    <br />
                    <small aria-label={`Round ${r.round} parallelism`}>
                      {r.parallelism
                        ? r.parallelism.status === "verified"
                          ? `Parallel execution verified: ${r.parallelism.server_max_overlap} overlapping server executions on ${r.parallelism.server_workers} worker(s), ${r.parallelism.attested_requests} attested`
                          : r.parallelism.status === "serialized"
                            ? `Serialized: the target executed the ${r.parallelism.attested_requests} attested requests one at a time`
                            : `Parallelism unverified: no execution window was attested (${r.parallelism.client_max_in_flight} in flight on the client)`
                        : "No parallelism evidence recorded"}
                    </small>
                  </li>
                ))}
              </ul>
              {c.limitations.map((l) => (
                <p key={l}>{l}</p>
              ))}
            </details>
          ))}
        </div>
      );
    }
    case "Verified findings": {
      if (!intel) return empty();
      const hits = intel.records.filter((r) =>
        ["confirmed", "potential"].includes(r.verdict),
      );
      if (!hits.length)
        return empty(
          "No confirmed or potential findings in the analyzed records. Review skipped and inconclusive cases before relying on this.",
        );
      return (
        <div>
          {hits.map((r) => (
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
      );
    }
    case "Evidence & impact":
      if (!intel) return empty();
      return (
        <div className="p2-scroll">
          {!intel.records.length && empty("No test records were analyzed.")}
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
              {intel.records.map((r) => (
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
          <h3>Source evidence trails</h3>
          {!intel.remediation.length &&
            empty("No findings to trace through the source index.")}
          {intel.remediation.map((r) => (
            <EvidenceTrailView key={`${r.test_id}-${r.finding_rule}`} remediation={r} />
          ))}
          {intel.limitations.map((l) => (
            <p key={l}>{l}</p>
          ))}
        </div>
      );
    case "Remediation & retest":
      if (!intel)
        return (
          <>
            {empty()}
            {remediationSlot}
          </>
        );
      return (
        <div>
          <p>
            Suggestions are derived from verified evidence and require human
            approval. A fix counts only after the targeted cases are re-run and
            pass.
          </p>
          {!intel.remediation.length && empty("No verified findings to remediate.")}
          {intel.remediation.map((r) => (
            <article
              key={`${r.test_id}-${r.finding_rule}`}
              className="p2-finding"
            >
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
          {remediationSlot}
        </div>
      );
  }
}

const CELL_MARK: Record<CoverageState, string> = {
  passing: "pass",
  failing: "FAIL",
  inconclusive: "inconclusive",
  skipped: "skipped",
  planned: "planned",
  observed_only: "observed",
  untested: "untested",
};

export function CoverageView({
  coverage,
  error,
  confirmed,
  onToggle,
}: {
  coverage: CoverageReport | null;
  error: string | null;
  confirmed: Set<string>;
  onToggle?: (key: string) => void;
}) {
  if (error)
    return (
      <p className="p2-error" role="alert">
        Coverage unavailable: {error}. No coverage state is shown.
      </p>
    );
  if (!coverage)
    return (
      <p role="status">
        Coverage not computed yet. Optionally pick a P2.2 browser session of
        this origin to include observed per-identity responses.
      </p>
    );
  const identities = [
    ...new Set(coverage.routes.flatMap((r) => r.cells.map((c) => c.identity_id))),
  ];
  return (
    <div className="p2-scroll">
      <p>
        {COVERAGE_STATES.map((s) => `${coverage.totals[s] ?? 0} ${s}`).join(" · ")}
      </p>
      {coverage.review.map((r) => (
        <p key={r} role="alert">
          {r}
        </p>
      ))}
      <h3>Route × identity matrix</h3>
      {!coverage.routes.length && <p role="status">No routes in scope.</p>}
      <table>
        <thead>
          <tr>
            <th>Route</th>
            <th>Permission</th>
            {identities.map((i) => (
              <th key={i}>{i}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {coverage.routes.map((r) => (
            <tr key={`${r.method} ${r.path}`} className={r.state === "failing" ? "p2-violation" : ""}>
              <td>
                {r.method} {r.path}
                {r.in_contract ? "" : " (no owner policy)"}
              </td>
              <td>{r.permission}</td>
              {identities.map((i) => {
                const c = r.cells.find((x) => x.identity_id === i);
                return (
                  <td
                    key={i}
                    title={
                      c
                        ? `expected ${c.expected ?? "unknown"} · observed ${c.observed_status ?? "—"} · tests ${c.tests.join(", ") || "none"}`
                        : ""
                    }
                  >
                    {c ? CELL_MARK[c.state] : "—"}
                    {c?.observed_status ? ` (${c.observed_status})` : ""}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      <h3>Per permission</h3>
      <ul>
        {coverage.permissions.map((p) => (
          <li key={p.permission}>
            <strong>{p.permission}</strong>:{" "}
            {COVERAGE_STATES.filter((s) => p.counts[s])
              .map((s) => `${p.counts[s]} ${s}`)
              .join(", ")}{" "}
            · {p.routes.join(", ")}
          </li>
        ))}
      </ul>
      <h3>Workflow check coverage</h3>
      <ul>
        {coverage.transitions.map((t) => (
          <li key={`${t.workflow_id}/${t.transition_id}`}>
            {t.workflow_id}/{t.transition_id}:{" "}
            {Object.entries(t.checks)
              .map(([k, v]) => `${k} ${v}`)
              .join(", ") || "no checks"}
            {t.missing.length ? ` · missing ${t.missing.join(", ")}` : ""}
          </li>
        ))}
      </ul>
      <h3>Policies proposed from observed responses</h3>
      {!coverage.proposals.length && (
        <p role="status">No role differences observed on routes without an owner policy.</p>
      )}
      {coverage.proposals.map((p) => {
        const key = `${p.policy.method} ${p.policy.path}`;
        return (
          <label key={key}>
            <input
              type="checkbox"
              checked={confirmed.has(key)}
              onChange={() => onToggle?.(key)}
            />{" "}
            I confirm {key} should allow only {p.policy.allowed_roles.join(", ")}{" "}
            (unconfirmed proposal; based on {p.basis.join("; ")})
          </label>
        );
      })}
      {coverage.limitations.map((l) => (
        <p key={l}>{l}</p>
      ))}
    </div>
  );
}

export function BrowserSessionPicker({
  choices,
  error,
  value,
  onChange,
}: {
  choices: BrowserSessionChoice[] | null;
  error: string | null;
  value: string;
  onChange: (id: string) => void;
}) {
  if (error)
    return (
      <p className="p2-error" role="alert">
        Browser sessions unavailable: {error}. Coverage can still be computed without
        browser evidence.
      </p>
    );
  return (
    <label>
      Browser evidence (P2.2 session, same origin){" "}
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">None — contract and test evidence only</option>
        {(choices ?? []).map((c) => (
          <option key={c.id} value={c.id}>
            {new Date(c.created_ms).toLocaleString()} · {c.status} · {c.observations}{" "}
            observations · {c.identities.join(", ") || "no identities"}
          </option>
        ))}
      </select>
      {choices && !choices.length && (
        <span role="status">
          {" "}
          No P2.2 browser session of this origin has recorded observations yet.
        </span>
      )}
    </label>
  );
}

function CoverageSection({
  session,
  contract,
  onAdopt,
}: {
  session: Session;
  contract: Contract | null;
  onAdopt?: (policies: RoutePolicy[]) => void;
}) {
  const [coverage, setCoverage] = useState<CoverageReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [browserSession, setBrowserSession] = useState("");
  const [choices, setChoices] = useState<BrowserSessionChoice[] | null>(null);
  const [choicesError, setChoicesError] = useState<string | null>(null);
  const [confirmed, setConfirmed] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!DESKTOP_BACKEND) return;
    let live = true;
    setBrowserSession("");
    adversarialApi
      .browserSessions(session.id)
      .then((c) => {
        if (live) {
          setChoices(c);
          setChoicesError(null);
        }
      })
      .catch((e) => {
        if (live) {
          setChoices(null);
          setChoicesError(e instanceof Error ? e.message : String(e));
        }
      });
    return () => {
      live = false;
    };
  }, [session.id]);
  async function compute() {
    if (!contract) return;
    setBusy(true);
    try {
      setCoverage(
        await adversarialApi.coverage(session.id, contract, browserSession || null),
      );
      setError(null);
      setConfirmed(new Set());
    } catch (e) {
      setCoverage(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const chosen =
    coverage?.proposals
      .filter((p) => confirmed.has(`${p.policy.method} ${p.policy.path}`))
      .map((p) => p.policy) ?? [];
  return (
    <div>
      <BrowserSessionPicker
        choices={choices}
        error={choicesError}
        value={browserSession}
        onChange={setBrowserSession}
      />
      <button
        className="ws-button"
        disabled={!DESKTOP_BACKEND || !contract || busy}
        onClick={() => void compute()}
      >
        {busy ? "Computing…" : "Compute authorization coverage"}
      </button>
      <CoverageView
        coverage={coverage}
        error={error}
        confirmed={confirmed}
        onToggle={(key) =>
          setConfirmed((s) => {
            const next = new Set(s);
            if (!next.delete(key)) next.add(key);
            return next;
          })
        }
      />
      {coverage && coverage.proposals.length > 0 && (
        <button
          className="ws-button"
          disabled={!chosen.length || !onAdopt}
          onClick={() => onAdopt?.(chosen)}
        >
          Add {chosen.length} confirmed polic{chosen.length === 1 ? "y" : "ies"} to
          the contract
        </button>
      )}
    </div>
  );
}

const VERDICT_TEXT: Record<RemediationVerdict, string> = {
  fixed: "FIXED — retest of every targeted case passed",
  not_fixed: "NOT FIXED — the retest still reproduces the violation",
  inconclusive: "INCONCLUSIVE — the retest produced no passing evidence",
};

export function RemediationHistory({
  records,
  error,
  sessionId,
}: {
  records: RemediationRecord[] | null;
  error: string | null;
  sessionId?: string;
}) {
  if (error)
    return (
      <p className="p2-error" role="alert">
        Remediation history unavailable: {error}. No remediation result is shown.
      </p>
    );
  if (!records?.length)
    return <p role="status">No patches have been previewed for this session.</p>;
  return (
    <ul>
      {records.map((r) => (
        <li key={r.patch_id}>
          <strong>{r.patch_id}</strong> · {r.status} · preview{" "}
          <code>{r.preview_sha256.slice(0, 16)}…</code>
          {r.approved_by ? ` · approved by ${r.approved_by}` : " · not approved"}
          {r.outcome ? (
            <>
              <p>
                <strong>{VERDICT_TEXT[r.outcome.verdict]}</strong>
                {r.outcome.accepted
                  ? " · accepted (project tests passed)"
                  : " · not accepted"}
              </p>
              <ul>
                {r.outcome.cases.map((c) => (
                  <li key={c.test_id}>
                    {c.test_id} ({c.rules.join(", ") || "no rule"}): {c.outcome}
                  </li>
                ))}
              </ul>
              {r.outcome.project_tests && (
                <p>
                  Project tests {r.outcome.project_tests.passed ? "passed" : "failed"}
                  {r.outcome.project_tests.timed_out ? " (timed out)" : ""} ·{" "}
                  {r.outcome.project_tests.command.join(" ")}
                </p>
              )}
              {r.outcome.reasons.map((x) => (
                <p key={x}>{x}</p>
              ))}
            </>
          ) : (
            <p>
              {r.status === "failed"
                ? `Not verified: ${r.error ?? "unknown error"}`
                : "Not verified — a patch counts as fixed only after its retest passes."}
            </p>
          )}
          {sessionId && r.status !== "previewed" && <AuditTrail id={sessionId} patchId={r.patch_id} />}
        </li>
      ))}
    </ul>
  );
}

export function AuditTrail({ id, patchId }: { id: string; patchId: string }) {
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  if (!DESKTOP_BACKEND) return null;
  if (events === null)
    return (
      <>
        {error && <span role="alert"> {error}</span>}
        <button
          className="ws-button"
          onClick={() =>
            investigationApi.audit(id, patchId).then(setEvents, (e) => setError(e instanceof Error ? e.message : String(e)))
          }
        >
          Show audit trail
        </button>
      </>
    );
  return events.length === 0 ? (
    <p>No audit events recorded for this patch.</p>
  ) : (
    <ol className="p2-log" aria-label={`Audit trail for ${patchId}`}>
      {events.map((e, i) => (
        <li key={i}>
          {new Date(e.created_ms).toLocaleString()} · {e.event}
          {e.actor && <> · {e.actor}</>}
          {e.file_path && (
            <>
              {" "}
              · <code>{e.file_path}</code> {e.before_sha256?.slice(0, 12)}→{e.after_sha256?.slice(0, 12)}
            </>
          )}
          {e.detail && <> · {e.detail}</>}
        </li>
      ))}
    </ol>
  );
}

const EMPTY_EDIT: FileEdit = { path: "", find: "", replace: "" };

export function RemediationPlanView({ plan }: { plan: RemediationPlan }) {
  return (
    <div aria-label="Remediation plan">
      <h4>Plan for {plan.rule}</h4>
      <p>{plan.recommendation}</p>
      <p>
        Project root from the index: <code>{plan.project_root}</code>
      </p>
      <ul>
        {plan.files.map((f) => (
          <li key={f.path}>
            <code>{f.path}</code> ({f.role}) · {f.symbol} · <code>{f.location}</code>
            {f.sha256 && <> · sha256 {f.sha256.slice(0, 12)}…</>}
          </li>
        ))}
      </ul>
      <p>Affected call path: {plan.call_path.join(" → ") || "none"}</p>
      <p>
        Regression tests:{" "}
        {plan.regression_tests.length
          ? plan.regression_tests.map((t) => `${t.path} (${t.references.join(", ")})`).join("; ")
          : "none found"}
      </p>
      <h5>Accepted as fixed only when</h5>
      <ol>
        {plan.acceptance.map((a) => (
          <li key={a}>{a}</li>
        ))}
      </ol>
      {plan.limitations.length > 0 && (
        <ul className="p2-limitations">
          {plan.limitations.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

function RemediationSection({
  session,
  contract,
  plan,
}: {
  session: Session;
  contract: Contract | null;
  plan: RemediationPlan | null;
}) {
  const failing = (session.report?.results ?? [])
    .filter((r) => r.status === "failed")
    .map((r) => r.test_id);
  const linked = Boolean(contract?.project_id);
  const [root, setRoot] = useState("");
  const [edits, setEdits] = useState<FileEdit[]>([EMPTY_EDIT]);
  const [targets, setTargets] = useState<string[]>([]);
  const [command, setCommand] = useState("");
  // A new plan pre-selects its failing cases, files and suggested test command for review.
  useEffect(() => {
    if (!plan) return;
    const ruleCases = (session.report?.findings ?? []).filter((f) => f.rule === plan.rule).map((f) => f.test_id);
    setTargets(failing.filter((t) => ruleCases.includes(t)));
    setEdits(plan.files.map((f) => ({ path: f.path, find: "", replace: "" })));
    if (plan.suggested_test_commands[0]) setCommand(plan.suggested_test_commands[0].join(" "));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [plan]);
  const [proposal, setProposal] = useState<PatchProposal | null>(null);
  const [approver, setApprover] = useState("");
  const usable = edits.filter((e) => e.path && e.find);
  const setEdit = (i: number, e: FileEdit) => setEdits((xs) => xs.map((x, j) => (j === i ? e : x)));
  const [approved, setApproved] = useState(false);
  const [records, setRecords] = useState<RemediationRecord[] | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    if (!DESKTOP_BACKEND) return;
    try {
      setRecords(await adversarialApi.remediations(session.id));
      setHistoryError(null);
    } catch (e) {
      setRecords(null);
      setHistoryError(e instanceof Error ? e.message : String(e));
    }
  }, [session.id]);
  useEffect(() => {
    void load();
  }, [load]);
  async function act(f: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await f();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
      await load();
    }
  }
  const ready = DESKTOP_BACKEND && contract !== null && !busy;
  return (
    <div>
      <h3>Apply and verify a patch</h3>
      <p>
        Patches are applied only to the indexed project linked to this contract (or, for an unlinked
        session, the directory you name), only after a named approval of the exact previewed change
        set, all-or-nothing across files, and are judged only by re-running the failing cases.
      </p>
      {plan && <RemediationPlanView plan={plan} />}
      {error && (
        <p className="p2-error" role="alert">
          {error}
        </p>
      )}
      {!failing.length && <p role="status">This session has no failing cases to remediate.</p>}
      <fieldset>
        <legend>Failing cases this patch should fix</legend>
        {failing.map((t) => (
          <label key={t}>
            <input
              type="checkbox"
              checked={targets.includes(t)}
              onChange={() =>
                setTargets((s) => (s.includes(t) ? s.filter((x) => x !== t) : [...s, t]))
              }
            />{" "}
            {t}
          </label>
        ))}
      </fieldset>
      {linked ? (
        <p role="status">Project root is resolved from the indexed project linked to this contract.</p>
      ) : (
        <label>
          Project root (absolute path){" "}
          <input value={root} onChange={(e) => setRoot(e.target.value)} />
        </label>
      )}
      {edits.map((edit, i) => (
        <fieldset key={i}>
          <legend>Edit {i + 1}</legend>
          <label>
            File (relative to root){" "}
            <input value={edit.path} onChange={(e) => setEdit(i, { ...edit, path: e.target.value })} />
          </label>
          <label>
            Exact text to replace
            <textarea value={edit.find} onChange={(e) => setEdit(i, { ...edit, find: e.target.value })} />
          </label>
          <label>
            Replacement
            <textarea value={edit.replace} onChange={(e) => setEdit(i, { ...edit, replace: e.target.value })} />
          </label>
          {edits.length > 1 && (
            <button type="button" className="ws-button" onClick={() => setEdits((xs) => xs.filter((_, j) => j !== i))}>
              Remove edit
            </button>
          )}
        </fieldset>
      ))}
      <button type="button" className="ws-button" disabled={edits.length >= 64} onClick={() => setEdits((xs) => [...xs, EMPTY_EDIT])}>
        Add another edit
      </button>{" "}
      <button
        className="ws-button"
        disabled={!ready || !targets.length || (!linked && !root) || usable.length === 0}
        onClick={() =>
          void act(async () => {
            setApproved(false);
            setProposal(
              await adversarialApi.previewPatch(
                session.id,
                contract as Contract,
                linked ? null : root,
                targets,
                usable,
              ),
            );
          })
        }
      >
        Preview patch
      </button>
      {proposal && (
        <div>
          <p>
            Preview <code>{proposal.preview_sha256}</code> for {proposal.test_ids.join(", ")} ·{" "}
            {proposal.files.length} file(s)
          </p>
          {proposal.files.map((f) => (
            <pre key={f.path} className="p2-log">
              {f.diff}
            </pre>
          ))}
          <label>
            Test command (no shell; space separated){" "}
            <input value={command} onChange={(e) => setCommand(e.target.value)} placeholder="python -m unittest" />
          </label>
          <label>
            Approver name <input value={approver} onChange={(e) => setApprover(e.target.value)} />
          </label>
          <label>
            <input type="checkbox" checked={approved} onChange={(e) => setApproved(e.target.checked)} />{" "}
            I approve applying exactly this change (preview {proposal.preview_sha256.slice(0, 16)}…) to
            this project.
          </label>
          <button
            className="ws-button"
            disabled={!ready || !approved || !approver.trim()}
            onClick={() =>
              void act(async () => {
                await adversarialApi.applyAndVerify(
                  session.id,
                  contract as Contract,
                  session.plan_digest,
                  linked ? null : root,
                  proposal,
                  approver,
                  command.trim() ? command.trim().split(/\s+/) : [],
                );
                setProposal(null);
                setApproved(false);
              })
            }
          >
            {busy ? "Applying and retesting…" : "Apply approved patch and verify"}
          </button>
        </div>
      )}
      <h3>Remediation history</h3>
      <RemediationHistory records={records} error={historyError} sessionId={session.id} />
    </div>
  );
}

export function P23Summary({
  data,
  loadError,
}: {
  data: P23View | null;
  loadError: string | null;
}) {
  const intel = data?.intelligence;
  // Never show verdict counts for missing or malformed analysis.
  if (loadError || !intel) return null;
  return (
    <div className="p2-metrics">
      {VERDICTS.map((v) => (
        <div key={v}>
          <strong>{intel.verdicts[v] ?? 0}</strong> {v}
        </div>
      ))}
    </div>
  );
}

export function AdversarialIntelligence({
  session,
  contract,
  authorized,
  onAdopt,
}: {
  session: Session;
  contract: Contract | null;
  authorized: boolean;
  onAdopt?: (policies: RoutePolicy[]) => void;
}) {
  const [view, setView] = useState<P23ViewName>("Live execution");
  const [data, setData] = useState<P23View | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [events, setEvents] = useState<AdversarialEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [mutations, setMutations] = useState(false);
  const [remediationPlan, setRemediationPlan] = useState<RemediationPlan | null>(null);
  const [concurrent, setConcurrent] = useState({
    workflow_id: "",
    transition_id: "",
    workers: 2,
    rounds: 3,
    // Without a target-attested execution window, a clean round stays inconclusive.
    timing_header: "",
  });
  const lastEvent = useRef(0);
  const sessionId = session.id;
  useEffect(() => {
    lastEvent.current = 0;
    setEvents([]);
    setData(null);
    setLoadError(null);
  }, [sessionId]);
  const poll = useCallback(async () => {
    if (!DESKTOP_BACKEND) return;
    try {
      const [next, more] = await Promise.all([
        adversarialApi.intelligence(sessionId),
        adversarialApi.events(sessionId, lastEvent.current),
      ]);
      setData(next);
      setLoadError(null);
      if (more.length) {
        lastEvent.current = more[more.length - 1].id;
        setEvents((e) => [...e, ...more].slice(-500));
      }
    } catch (e) {
      // Stale results must not remain on screen beside an error.
      setData(null);
      setLoadError(e instanceof Error ? e.message : String(e));
    }
  }, [sessionId]);
  useEffect(() => {
    void poll();
    const t = setInterval(() => void poll(), 1500);
    return () => clearInterval(t);
  }, [poll]);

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

  async function act(f: () => Promise<unknown>, label: string) {
    setBusy(label);
    setError(null);
    try {
      await f();
      await poll();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const controls = (
    <>
      <h3>Bounded concurrency verification</h3>
      <p>
        Fires a few identical synthetic requests at once (max {ceiling} workers,
        3 rounds) and checks owner invariants against backend state. Not a load
        test.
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
      <label title="Response header in which the isolated target reports each request's execution window as start_us;end_us;worker">
        Timing header{" "}
        <input
          placeholder="e.g. X-Lab-Execution"
          maxLength={64}
          value={concurrent.timing_header}
          onChange={(e) =>
            setConcurrent({ ...concurrent, timing_header: e.target.value.trim() })
          }
        />
      </label>{" "}
      <button
        className="ws-button"
        disabled={
          !executable || !mutations || ceiling < 2 || !concurrent.transition_id
        }
        onClick={() =>
          void act(
            () =>
              adversarialApi.concurrency(
                session.id,
                contract as Contract,
                session.plan_digest,
                {
                  ...concurrent,
                  timing_header: concurrent.timing_header || null,
                },
              ),
            "concurrency",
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
    </>
  );

  return (
    <>
    <section className="p2-card" aria-label="P2.3 security intelligence">
      <h2>Security intelligence · P2.3</h2>
      {error && (
        <p className="p2-error" role="alert">
          {error}
        </p>
      )}
      <P23Summary data={data} loadError={loadError} />
      <p>
        Session {session.status} · {report?.requests_used ?? 0} requests ·{" "}
        {session.plan.tests.length - (report?.results.length ?? 0)} cases
        remaining.{" "}
        {data?.intelligence
          ? `Analysis generated ${new Date(data.intelligence.generated_ms).toLocaleString()}.`
          : "Not yet verified."}
      </p>
      <button
        className="ws-button"
        disabled={
          !executable || !["completed", "partial"].includes(session.status)
        }
        onClick={() =>
          void act(
            () =>
              adversarialApi.verify(
                session.id,
                contract as Contract,
                session.plan_digest,
                mutations,
              ),
            "verify",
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
        Approve synthetic state changes for reproduction and concurrency checks
        in this sandbox
      </label>
      {!contract && (
        <p>
          Reload the owner contract and prepare this session to verify or run
          concurrency checks; credentials are never persisted.
        </p>
      )}
      <nav className="p2-tabs" aria-label="Intelligence views">
        {P23_VIEWS.map((v) => (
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
      <P23Boundary key={view} label={view}>
        <P23Panel
          view={view}
          data={data}
          loadError={loadError}
          events={events}
          report={report}
          controls={controls}
          coverageSlot={
            <CoverageSection session={session} contract={contract} onAdopt={onAdopt} />
          }
          remediationSlot={<RemediationSection session={session} contract={contract} plan={remediationPlan} />}
        />
      </P23Boundary>
    </section>
    <P23Boundary label="P2.4 investigation">
      <SecurityInvestigation
        session={session}
        contract={contract}
        events={events}
        onPlan={(p) => {
          // The plan pre-fills the multi-file remediation form for review.
          setRemediationPlan(p);
          setView("Remediation & retest");
        }}
      />
    </P23Boundary>
    </>
  );
}
