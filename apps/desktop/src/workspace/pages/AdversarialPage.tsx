import { useCallback, useEffect, useId, useRef, useState } from "react";
import {
  adoptPolicies,
  adversarialApi,
  parseContract,
  type Contract,
  type Session,
  type Workflow,
} from "../adversarialApi";
import { DESKTOP_BACKEND, useWorkspace } from "../WorkspaceContext";
import { PageHeader } from "../ui";
import { AdversarialIntelligence, P23Boundary } from "./AdversarialIntelligence";
import "../adversarial.css";

export function Graph({ workflow }: { workflow: Workflow }) {
  const marker = useId().replace(/:/g, "");
  const states = [
    ...new Set(workflow.transitions.flatMap((t) => [t.from, t.to])),
  ];
  const y = (s: string) => 32 + states.indexOf(s) * 64;
  return (
    <div className="p2-graph">
      <svg
        viewBox={`0 0 460 ${Math.max(90, states.length * 64)}`}
        role="img"
        aria-label={`${workflow.id} expected state graph`}
      >
        <defs>
          <marker
            id={marker}
            viewBox="0 0 10 10"
            refX="9"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M0 0 L10 5 L0 10 Z" fill="currentColor" />
          </marker>
        </defs>
        {workflow.transitions.map((t) => (
          <path
            key={t.id}
            d={`M275 ${y(t.from)} C420 ${y(t.from)},420 ${y(t.to)},275 ${y(t.to)}`}
            fill="none"
            stroke="currentColor"
            markerEnd={`url(#${marker})`}
          >
            <title>
              {t.id}: {t.method} {t.path}
            </title>
          </path>
        ))}
        {states.map((s) => (
          <g key={s}>
            <rect x="15" y={y(s) - 19} width="260" height="38" rx="8" />
            <text x="145" y={y(s) + 5} textAnchor="middle">
              {s.slice(0, 32)}
            </text>
            <title>{s}</title>
          </g>
        ))}
      </svg>
    </div>
  );
}

export function AdversarialPage() {
  const { activeProjectId } = useWorkspace();
  const [contract, setContract] = useState<Contract | null>(null);
  const [sessions, setSessions] = useState<
    Pick<
      Session,
      "id" | "target_origin" | "status" | "created_ms" | "updated_ms"
    >[]
  >([]);
  const [detail, setDetail] = useState<Session | null>(null);
  const selected = useRef<string | null>(null);
  const [pollError, setPollError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [stateChanges, setStateChanges] = useState(false);
  const preparedContract = useRef<Contract | null>(null);
  const preparedId = useRef<string | null>(null);
  const loadSequence = useRef(0);
  const mounted = useRef(true);
  const refreshBusy = useRef(false);
  const refresh = useCallback(async () => {
    if (refreshBusy.current) return;
    refreshBusy.current = true;
    try {
      const rows = await adversarialApi.sessions();
      if (mounted.current) {
        setSessions(rows);
        setPollError(null);
      }
      const id = selected.current ?? rows[0]?.id;
      if (id) {
        const session = await adversarialApi.session(id);
        if (
          mounted.current &&
          (selected.current === id || selected.current === null)
        )
          setDetail(session);
      }
    } catch (e) {
      if (mounted.current) setPollError(String(e));
    } finally {
      refreshBusy.current = false;
    }
  }, []);
  useEffect(() => {
    mounted.current = true;
    if (DESKTOP_BACKEND) void refresh();
    const timer = setInterval(() => {
      if (DESKTOP_BACKEND) void refresh();
    }, 1500);
    return () => {
      mounted.current = false;
      clearInterval(timer);
    };
  }, [refresh]);
  const session = detail;
  async function load(file: File | undefined) {
    if (!file) return;
    const version = ++loadSequence.current;
    preparedContract.current = null;
    preparedId.current = null;
    setContract(null);
    setAuthorized(false);
    setStateChanges(false);
    setError(null);
    try {
      if (file.size > 262144)
        throw new Error("Test contract must be at most 256 KiB.");
      const next = parseContract(await file.text());
      if (version === loadSequence.current) setContract(next);
    } catch (e) {
      if (version === loadSequence.current) setError(String(e));
    }
  }
  async function prepare() {
    if (!contract || !authorized) return;
    const version = loadSequence.current;
    setBusy(true);
    setError(null);
    try {
      const assessment = {
        ...contract,
        project_id: contract.project_id ?? activeProjectId,
        scope: { ...contract.scope, authorization_confirmed: true },
      };
      const prepared = await adversarialApi.prepare(assessment);
      if (version !== loadSequence.current) return;
      preparedContract.current = {
        ...assessment,
        source_seeds: prepared.effective_source_seeds,
      };
      preparedId.current = prepared.session.id;
      selected.current = prepared.session.id;
      setDetail(prepared.session);
      setStateChanges(false);
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function run() {
    if (
      !authorized ||
      !session ||
      !preparedContract.current ||
      preparedId.current !== session.id
    )
      return;
    setBusy(true);
    setError(null);
    try {
      await adversarialApi.run(
        session.id,
        preparedContract.current,
        session.plan_digest,
        stateChanges,
      );
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  const report = session?.report;
  return (
    <div className="p2-page">
      <PageHeader
        title="Adversarial Web Security · P2"
        description="Discover hidden routes, verify backend authorization and test synthetic business workflows inside an approved sandbox."
      />
      {!DESKTOP_BACKEND && (
        <p role="status">
          Open the native CodeTwin desktop to discover routes and execute tests.
          Browser preview has no scan backend.
        </p>
      )}
      {error && (
        <p className="p2-error" role="alert">
          {error}
        </p>
      )}
      {notice && <p role="status">{notice}</p>}
      {pollError && (
        <p className="p2-error" role="alert">
          {pollError}
        </p>
      )}
      <section className="p2-card" aria-label="Approved target contract">
        <h2>Owner test contract</h2>
        <p>
          Load the synthetic identities, expected permissions, workflow graph
          and invariants supplied by the system owner. Credentials remain in
          memory and are not saved with sessions.
        </p>
        <label>
          Load JSON contract{" "}
          <input
            type="file"
            disabled={busy}
            accept="application/json,.json"
            onChange={(e) => void load(e.target.files?.[0])}
          />
        </label>
        {contract && (
          <>
            <p>
              <strong>Target:</strong> {contract.sandbox_origin} ·{" "}
              {contract.environment} sandbox · {contract.identities.length}{" "}
              identities · {contract.workflows.length} workflows
            </p>
            <p>
              Linked source project:{" "}
              {contract.project_id ?? activeProjectId ?? "none"}
            </p>
            <ul>
              {contract.identities.map((i) => (
                <li key={i.id}>
                  {i.id} · {i.role} · {i.tenant || "anonymous"}
                </li>
              ))}
            </ul>
          </>
        )}
        <label>
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
          />{" "}
          I own or am explicitly authorized to test this target.
        </label>
        <button
          className="ws-button"
          disabled={!DESKTOP_BACKEND || !contract || !authorized || busy}
          onClick={() => void prepare()}
        >
          {busy ? "Working…" : "Discover routes & prepare plan"}
        </button>
      </section>
      <section className="p2-card">
        <h2>Persisted sessions</h2>
        <label>
          Session{" "}
          <select
            value={session?.id ?? ""}
            onChange={(e) => {
              selected.current = e.target.value;
              setDetail(null);
              setStateChanges(false);
              void refresh();
            }}
          >
            <option value="" disabled>
              Select a session
            </option>
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                {new Date(s.created_ms).toLocaleString()} · {s.target_origin} ·{" "}
                {s.status}
              </option>
            ))}
          </select>
        </label>
        {!sessions.length && <p>No P2 sessions have been prepared.</p>}
      </section>
      {session && (
        <>
          <div className="p2-metrics">
            <div>
              <strong>{session.plan.routes.length}</strong> discovered routes
            </div>
            <div>
              <strong>
                {report?.results.length ?? 0}/{session.plan.tests.length}
              </strong>{" "}
              recorded cases
            </div>
            <div>
              <strong>{report?.findings.length ?? 0}</strong> findings
            </div>
            <div>
              <strong>{report?.requests_used ?? 0}</strong> HTTP requests
            </div>
          </div>
          <section className="p2-card">
            <h2>Session: {session.status}</h2>
            <p>
              {session.id} · updated{" "}
              {new Date(session.updated_ms).toLocaleString()}
            </p>
            {session.error && <p role="alert">{session.error}</p>}
            {session.status === "prepared" && (
              <>
                <label>
                  <input
                    type="checkbox"
                    checked={stateChanges}
                    onChange={(e) => setStateChanges(e.target.checked)}
                  />{" "}
                  I approve this plan's state-changing tests using synthetic
                  data in this exact sandbox.
                </label>
                <p>
                  Without this approval, state-changing cases are skipped and
                  recorded.
                </p>
                <button
                  className="ws-button"
                  disabled={
                    !authorized ||
                    busy ||
                    !preparedContract.current ||
                    preparedId.current !== session.id ||
                    session.plan_digest === ""
                  }
                  onClick={() => void run()}
                >
                  Run approved plan
                </button>
                {!preparedContract.current && (
                  <p>
                    Reload the owner contract and prepare a new plan to execute;
                    stored sessions contain no credentials.
                  </p>
                )}
              </>
            )}
            {session.status === "running" && (
              <button
                className="ws-button"
                onClick={() =>
                  void adversarialApi
                    .cancel(session.id)
                    .then(refresh)
                    .catch((e) => setError(String(e)))
                }
              >
                Cancel remaining tests
              </button>
            )}
          </section>
          <section className="p2-card">
            <h2>Discovery inventory & coverage</h2>
            <ul>
              {Object.entries(session.plan.coverage).map(([source, count]) => (
                <li key={source}>
                  {source}: {count}
                </li>
              ))}
            </ul>
            {session.plan.uncertainty.map((u) => (
              <p key={u}>{u}</p>
            ))}
            <div className="p2-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Method / route</th>
                    <th>Evidence</th>
                    <th>Classification</th>
                  </tr>
                </thead>
                <tbody>
                  {session.plan.routes.map((r, i) => (
                    <tr key={i}>
                      <td>
                        {r.method} {r.url}
                      </td>
                      <td>{r.sources.join(", ")}</td>
                      <td>{r.classifications.join(", ") || "observed"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
          {session.plan.workflows.map((w) => (
            <section className="p2-card" key={w.id}>
              <h2>{w.id} · expected workflow</h2>
              <Graph workflow={w} />
              <ul>
                {w.transitions.map((t) => (
                  <li key={t.id}>
                    <strong>{t.id}</strong>: {t.from} → {t.to} · {t.method}{" "}
                    {t.path} · roles {t.allowed_roles.join(", ")} ·
                    prerequisites {t.prerequisites.join(", ") || "none"}
                  </li>
                ))}
              </ul>
              <h3>Business invariants</h3>
              <ul>
                {w.invariants.map((r) => (
                  <li key={r.id}>
                    {r.description} · {r.impact}
                  </li>
                ))}
              </ul>
            </section>
          ))}
          <section className="p2-card">
            <h2>Authorization matrix & adversarial plan</h2>
            <div className="p2-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Identity</th>
                    <th>Test</th>
                    <th>Target</th>
                    <th>Expected</th>
                  </tr>
                </thead>
                <tbody>
                  {session.plan.tests.map((t) => (
                    <tr key={t.id}>
                      <td>{t.identity_id}</td>
                      <td>{t.kind}</td>
                      <td>
                        {t.method} {t.path}
                      </td>
                      <td>
                        {t.expected_allowed
                          ? "allow, invariants enforced"
                          : "deny"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
          <P23Boundary key={session.id} label="P2.3 intelligence">
            <AdversarialIntelligence
              session={session}
              authorized={authorized}
              contract={
                preparedId.current === session.id
                  ? preparedContract.current
                  : null
              }
              onAdopt={(policies) => {
                // Adopted policies change the contract: a fresh plan and approval are required.
                setContract((c) => (c ? adoptPolicies(c, policies) : c));
                preparedContract.current = null;
                preparedId.current = null;
                setNotice(
                  `${policies.length} owner-confirmed polic${policies.length === 1 ? "y was" : "ies were"} added to the contract. Prepare a new plan to test them.`,
                );
              }}
            />
          </P23Boundary>
          <section className="p2-card">
            <h2>Verified findings</h2>
            {!report?.findings.length && (
              <p>
                No verified findings recorded. Review coverage, skipped and
                inconclusive cases before interpreting this result.
              </p>
            )}
            {report?.findings.map((f) => (
              <article key={f.id} className="p2-finding">
                <h3>{f.rule}</h3>
                <p>{f.impact}</p>
                <dl>
                  <dt>Expected</dt>
                  <dd>{f.expected}</dd>
                  <dt>Observed</dt>
                  <dd>{f.actual}</dd>
                  <dt>Evidence</dt>
                  <dd>
                    {f.confidence} · {f.test_id} ·{" "}
                    {new Date(f.timestamp_ms).toLocaleString()}
                  </dd>
                </dl>
              </article>
            ))}
          </section>
          <section className="p2-card">
            <h2>Reproducible test evidence</h2>
            {report?.results.map((r) => (
              <details key={r.test_id}>
                <summary>
                  {r.test_id} · {r.identity_id} · {r.status} · HTTP{" "}
                  {r.response_status ?? "—"}
                </summary>
                <p>
                  {r.method} {r.url}
                </p>
                <p>{r.reason}</p>
                <p>{new Date(r.timestamp_ms).toLocaleString()}</p>
                <dl>
                  <dt>Response SHA-256</dt>
                  <dd>{r.response_sha256 ?? "not observed"}</dd>
                  <dt>Before-state SHA-256</dt>
                  <dd>{r.state_before_sha256 ?? "not available"}</dd>
                  <dt>After-state SHA-256</dt>
                  <dd>{r.state_after_sha256 ?? "not available"}</dd>
                </dl>
              </details>
            ))}
          </section>
        </>
      )}
    </div>
  );
}
