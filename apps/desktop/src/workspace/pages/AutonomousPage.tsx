import { useEffect, useRef, useState, useCallback, useMemo } from "react";
import { listen } from "@tauri-apps/api/event";
import { save } from "@tauri-apps/plugin-dialog";
import {
  autonomousApi,
  type AutonomousSession,
  type AutonomousEvent,
} from "../autonomousApi";
import { parseContract, type Contract, type Workflow } from "../adversarialApi";
import { workspaceApi } from "../api";
import type { WebDiscoveryStatus } from "../types";
import { DESKTOP_BACKEND, useWorkspace } from "../WorkspaceContext";
import { PageHeader } from "../ui";
import { Graph } from "./AdversarialPage";
import "../adversarial.css";
export function AutonomousPage() {
  const { activeProjectId } = useWorkspace();
  const [url, setUrl] = useState("http://127.0.0.1:9087/");
  const [environment, setEnvironment] = useState("local");
  const [authorized, setAuthorized] = useState(false),
    [mutation, setMutation] = useState(false),
    [headless, setHeadless] = useState(false),
    [durableHandoff, setDurableHandoff] = useState(false);
  const [contract, setContract] = useState<Contract | null>(null),
    [identity, setIdentity] = useState("anonymous"),
    [budget, setBudget] = useState(900);
  const [sessions, setSessions] = useState<AutonomousSession[]>([]),
    [detail, setDetail] = useState<AutonomousSession | null>(null),
    [events, setEvents] = useState<AutonomousEvent[]>([]),
    [handoffProgress, setHandoffProgress] = useState<WebDiscoveryStatus | null>(null);
  const [error, setError] = useState<string | null>(null),
    [pollError, setPollError] = useState<string | null>(null),
    [busy, setBusy] = useState(false),
    [clock, setClock] = useState(Date.now());
  const selected = useRef<string | null>(null),
    cursor = useRef(0),
    refreshing = useRef(false),
    mounted = useRef(true),
    generation = useRef(0),
    terminal = useRef<HTMLPreElement>(null);
  const select = useCallback((id: string) => {
    selected.current = id;
    cursor.current = 0;
    setEvents([]);
    setDetail(null);
    setHandoffProgress(null);
    setMutation(false);
  }, []);
  const refresh = useCallback(async () => {
    if (refreshing.current || !DESKTOP_BACKEND) return;
    refreshing.current = true;
    try {
      const rows = await autonomousApi.list();
      if (!mounted.current) return;
      setSessions(rows);
      if (!selected.current && rows[0]) select(rows[0].id);
      const id = selected.current;
      if (!id) return;
      const [session, newEvents] = await Promise.all([
        autonomousApi.session(id),
        autonomousApi.events(id, cursor.current),
      ]);
      if (!mounted.current || selected.current !== id) return;
      setDetail(session);
      const queuedScanId = session.report?.http_handoff?.scan_id;
      if (queuedScanId) {
        const live = await workspaceApi.getResumableWebDiscovery(queuedScanId);
        if (!mounted.current || selected.current !== id) return;
        setHandoffProgress(live);
      } else {
        setHandoffProgress(null);
      }
      setPollError(null);
      if (newEvents.length) {
        cursor.current = Math.max(
          cursor.current,
          ...newEvents.map((e) => e.seq),
        );
        setEvents((old) => {
          const map = new Map(old.map((e) => [e.seq, e]));
          for (const e of newEvents) map.set(e.seq, e);
          return [...map.values()].sort((a, b) => a.seq - b.seq).slice(-5000);
        });
      }
    } catch (e) {
      if (mounted.current) setPollError(String(e));
    } finally {
      refreshing.current = false;
    }
  }, [select]);
  useEffect(() => {
    mounted.current = true;
    void refresh();
    const interval = setInterval(() => {
      setClock(Date.now());
      void refresh();
    }, 1000);
    let unlisten: (() => void) | undefined;
    if (DESKTOP_BACKEND)
      void listen<AutonomousEvent>("p22-event", (e) => {
        if (e.payload.session_id === selected.current) void refresh();
      })
        .then((f) => {
          if (mounted.current) unlisten = f;
          else f();
        })
        .catch(() => {});
    return () => {
      mounted.current = false;
      clearInterval(interval);
      unlisten?.();
    };
    // A stable cursor-based poll recovers durable events missed while the view was closed.
  }, [refresh]);
  useEffect(() => {
    terminal.current?.scrollTo({ top: terminal.current.scrollHeight });
  }, [events.length]);
  async function upload(file: File) {
    const token = ++generation.current;
    setContract(null);
    setAuthorized(false);
    setDurableHandoff(false);
    setMutation(false);
    setError(null);
    try {
      const c = parseContract(await file.text());
      if (token !== generation.current) return;
      setContract(c);
      setUrl(c.scope.target_url);
      setEnvironment(c.environment);
      setBudget(Number(c.scope.max_requests ?? 900));
      setIdentity(
        c.identities.find((i) => i.role === "user")?.id ??
          c.identities[0]?.id ??
          "anonymous",
      );
    } catch (e) {
      if (token === generation.current) setError(String(e));
    }
  }
  async function start() {
    setBusy(true);
    setError(null);
    try {
      if (!authorized)
        throw new Error("Explicit owner authorization is required.");
      const target = new URL(url);
      if (
        !["http:", "https:"].includes(target.protocol) ||
        target.username ||
        target.password
      )
        throw new Error("Use an HTTP(S) target without embedded credentials.");
      if (contract && contract.scope.target_url !== url)
        throw new Error("Reload a contract matching this target.");
      if (durableHandoff && contract)
        throw new Error("Durable HTTP handoff is available only for anonymous browser exploration.");
      const scope: Contract["scope"] = contract
        ? {
            ...contract.scope,
            max_requests: budget,
            authorization_confirmed: true,
          }
        : {
            target_url: target.href,
            allowed_hostnames: [target.hostname.replace(/^\[|\]$/g, "")],
            allowed_subdomains: [],
            allowed_paths: ["/"],
            excluded_paths: [],
            max_crawl_depth: 4,
            max_requests: budget,
            concurrency: 2,
            timeout_ms: 5000,
            response_limit_bytes: 2097152,
            redirect_limit: 5,
            retry_limit: 0,
            active_testing: false,
            allow_non_idempotent_methods: false,
            allow_private_networks: environment !== "production_read_only",
            enable_timing_probes: false,
            authorization_confirmed: true,
          };
      const id = await autonomousApi.start({
        browser: {
          scope,
          identity_id: identity,
          // High ceilings, not tight budgets: the crawl stops when the link queue
          // drains, so these let an authorized scan reach every page/state instead
          // of cutting off after the first handful. Duration is a 1h safety stop.
          max_pages: 100000,
          max_states: 100000,
          duration_ms: 3600000,
          headless,
        },
        contract: contract ? { ...contract, scope } : null,
        environment,
        project_id: activeProjectId ?? null,
        durable_http_handoff: durableHandoff && !contract,
      });
      select(id);
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function approve() {
    if (!detail?.plan || !authorized) return;
    setBusy(true);
    setError(null);
    try {
      await autonomousApi.approve(detail.id, detail.plan.digest, mutation);
      await refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function cancel() {
    if (!detail) return;
    try {
      await autonomousApi.cancel(detail.id);
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  }
  async function exportReport() {
    if (!detail) return;
    try {
      const path = await save({
        defaultPath: `${detail.id}-report.json`,
        filters: [{ name: "Assessment evidence", extensions: ["json"] }],
      });
      if (path) await autonomousApi.export(detail.id, path);
    } catch (e) {
      setError(String(e));
    }
  }
  const browser = detail?.report?.browser,
    tests = detail?.report?.tests;
  const running =
    detail &&
    ["running", "testing", "awaiting_approval"].includes(detail.status);
  const last = events.at(-1);
  const currentUrl = [...events]
    .reverse()
    .find((e) => typeof e.data.url === "string")?.data.url;
  const observed = events.filter((e) => e.kind === "observation");
  const pages = events.filter((e) => e.kind === "navigation").length;
  const executed =
    tests?.results.filter((r) => r.status !== "skipped").length ??
    events.filter(
      (e) =>
        ["authorization", "workflow"].includes(e.kind) &&
        e.data.status !== "skipped",
    ).length;
  const findings =
    tests?.findings.length ??
    Number(
      [...events]
        .reverse()
        .find((e) => typeof e.data.findings_confirmed === "number")?.data
        .findings_confirmed ?? 0,
    );
  const consoleText = useMemo(
    () =>
      events
        .slice(-1000)
        .map(
          (e) =>
            `[${new Date(e.timestamp_ms).toLocaleTimeString()}] ${e.kind.toUpperCase()} ${JSON.stringify(e.data)}`,
        )
        .join("\n"),
    [events],
  );
  const observedGraph = useMemo<Workflow>(() => {
    const states = browser?.states ?? [];
    const labels = new Map(
      states.map((s) => [
        s.state_id,
        `${s.state_id.slice(0, 10)} ${s.url.replace(/^https?:\/\/[^/]+/, "")}${s.spa_route ?? ""}`,
      ]),
    );
    return {
      id: "Observed browser navigation (business semantics unverified)",
      owner_tenant: "",
      actor_id: "browser",
      state_path: "",
      invariants: [],
      transitions: states
        .filter((s) => s.previous_state && labels.has(s.previous_state))
        .map((s, i) => ({
          id: `navigation-${i}`,
          from: labels.get(s.previous_state!)!,
          to: labels.get(s.state_id)!,
          method: "BROWSER",
          path: s.url,
          body: null,
          prerequisites: [],
          allowed_roles: [],
        })),
    };
  }, [browser]);
  return (
    <div className="p2-page">
      <PageHeader
        title="Autonomous Pentest"
        description="A real isolated browser, scoped HTTP recording, and evidence-verified tests."
      />
      {!DESKTOP_BACKEND && (
        <p role="status">
          Open the native desktop to launch the bundled browser supervisor.
        </p>
      )}
      <section>
        <h2>Authorized assessment</h2>
        <label>
          Owned or authorized URL{" "}
          <input
            aria-label="Authorized target URL"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              setAuthorized(false);
            }}
            disabled={busy}
          />
        </label>
        <label>
          Environment{" "}
          <select
            value={environment}
            onChange={(e) => {
              setEnvironment(e.target.value);
              setAuthorized(false);
            }}
            disabled={!!contract || busy}
          >
            <option value="local">Isolated local</option>
            <option value="staging">Authorized staging</option>
            <option value="production_read_only">
              Owned production, read-only exploration
            </option>
          </select>
        </label>
        <label>
          Optional synthetic identity/workflow contract{" "}
          <input
            type="file"
            accept=".json"
            disabled={busy}
            onChange={(e) => {
              if (e.target.files?.[0]) void upload(e.target.files[0]);
            }}
          />
        </label>
        <label>
          Browser identity{" "}
          <select
            value={identity}
            onChange={(e) => setIdentity(e.target.value)}
          >
            {contract ? (
              contract.identities.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.id} ({i.role})
                </option>
              ))
            ) : (
              <>
                <option value="anonymous">Anonymous</option>
                <option value="logged-out">
                  Logged out, isolated fresh session
                </option>
              </>
            )}
          </select>
        </label>
        <label>
          Total request budget{" "}
          <input
            type="number"
            min={30}
            max={1500}
            value={budget}
            onChange={(e) => setBudget(Number(e.target.value))}
          />
        </label>
        <label>
          <input
            type="checkbox"
            checked={headless}
            onChange={(e) => setHeadless(e.target.checked)}
          />
          Run headless (otherwise watch the real browser)
        </label>
        {!contract && (
          <label>
            <input
              type="checkbox"
              checked={durableHandoff}
              disabled={busy}
              onChange={(e) => setDurableHandoff(e.target.checked)}
            />
            Persist safe anonymous browser GET routes and continue HTTP discovery
            with a resumable SQLite queue (no active vulnerability testing).
          </label>
        )}
        <label>
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
          />
          I own this system or have explicit authorization for this scope.
        </label>
        <button
          disabled={!DESKTOP_BACKEND || !authorized || busy}
          onClick={() => void start()}
        >
          Start Autonomous Security Assessment
        </button>
        <p>
          Source project: {activeProjectId ?? "none selected"}. No model or
          manual traffic capture is required. Observed business rules remain
          hypotheses until confirmed.
        </p>
      </section>
      {error && <p role="alert">{error}</p>}
      {pollError && <p role="alert">Live connection: {pollError}</p>}
      <section>
        <h2>Live assessment workspace</h2>
        <label>
          Session{" "}
          <select
            value={detail?.id ?? selected.current ?? ""}
            onChange={(e) => {
              select(e.target.value);
              void refresh();
            }}
          >
            <option value="">Select session</option>
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                {s.target_origin} — {s.status}
              </option>
            ))}
          </select>
        </label>
        {detail && (
          <>
            <p>
              <strong>{detail.status}</strong> ·{" "}
              {new Date(clock).toLocaleString()} · elapsed{" "}
              {Math.max(
                0,
                Math.floor(
                  ((running ? clock : detail.updated_ms) - detail.created_ms) /
                    1000,
                ),
              )}
              s
            </p>
            <p>
              Current URL: {String(currentUrl ?? detail.target_origin)} · Agent
              action: {last?.kind ?? "starting"}
            </p>
            <div className="p22-metrics">
              <span>Pages {browser?.pages_visited ?? pages}</span>
              <span>
                Routes{" "}
                {detail.plan?.routes.length ??
                  new Set(observed.map((e) => `${e.data.method} ${e.data.url}`))
                    .size}
              </span>
              <span>
                APIs{" "}
                {
                  observed.filter((e) =>
                    ["fetch", "xhr"].includes(String(e.data.initiator)),
                  ).length
                }
              </span>
              <span>Tests executed {executed}</span>
              <span>Findings {findings}</span>
              <span>
                Requests {browser?.requests_completed ?? observed.length}
              </span>
              <span>
                Skipped/inconclusive{" "}
                {tests?.results.filter((r) =>
                  ["skipped", "inconclusive"].includes(r.status),
                ).length ?? 0}
              </span>
              <span>
                Remaining phase budget{" "}
                {detail.report?.remaining_budget ?? "see audit events"}
              </span>
            </div>
            {detail.report?.http_handoff && (
              <section aria-label="Browser to durable HTTP discovery">
                <h3>Durable HTTP discovery handoff</h3>
                <p>
                  Scan ID: <code>{detail.report.http_handoff.scan_id}</code>
                  {" "}· Status: <strong>{handoffProgress?.status ?? "loading"}</strong>
                </p>
                <p>
                  Browser GET candidates: {handoffProgress?.browser_candidates ?? detail.report.http_handoff.browser_candidates}
                  {" "}· Safe observations: {handoffProgress?.browser_accepted ?? detail.report.http_handoff.browser_accepted}
                  {" "}· Withheld: {handoffProgress?.browser_rejected ?? detail.report.http_handoff.browser_rejected}
                  {" "}· Duplicates: {handoffProgress?.browser_duplicates ?? detail.report.http_handoff.browser_duplicates}
                </p>
                {handoffProgress && (
                  <p>
                    HTTP completed: {handoffProgress.completed}
                    {" "}· Queued: {handoffProgress.queued}
                    {" "}· Leased: {handoffProgress.leased}
                    {" "}· Failed: {handoffProgress.failed}
                    {" "}· Passive checks: {handoffProgress.passive_checked}
                    {" "}· Findings: {handoffProgress.findings}
                    {" "}· Evidence: {handoffProgress.evidence}
                    {" "}· URLs inserted: {handoffProgress.inserted_links}
                    {" "}· Duplicate links: {handoffProgress.duplicate_links}
                  </p>
                )}
                <p>
                  This is read-only HTTP discovery, not verified vulnerability testing.
                  Pause/resume and renewed authorization are available in Workspace Web Security.
                </p>
              </section>
            )}
            <button disabled={!running} onClick={() => void cancel()}>
              Cancel
            </button>
            <button onClick={() => void exportReport()}>Export report</button>
            <button
              onClick={() =>
                document.getElementById("p22-routes")?.scrollIntoView()
              }
            >
              View route inventory
            </button>
            <button
              onClick={() =>
                document.getElementById("p22-workflows")?.scrollIntoView()
              }
            >
              View workflow graph
            </button>
            <button
              onClick={() =>
                document.getElementById("p22-findings")?.scrollIntoView()
              }
            >
              View findings
            </button>
            {detail.error && <p role="alert">{detail.error}</p>}
            <pre
              ref={terminal}
              className="p22-terminal"
              aria-label="Live assessment terminal"
              aria-live="polite"
            >
              {consoleText || "Waiting for persisted backend events…"}
            </pre>
            {detail.status === "awaiting_approval" && (
              <div>
                <h3>Review discovered test plan</h3>
                <p>
                  {detail.plan?.tests.length} controlled cases. Digest:{" "}
                  {detail.plan?.digest}
                </p>
                <label>
                  <input
                    type="checkbox"
                    checked={mutation}
                    onChange={(e) => setMutation(e.target.checked)}
                  />
                  Approve state-changing tests using synthetic data in this
                  isolated sandbox.
                </label>
                <button
                  disabled={busy || !authorized}
                  onClick={() => void approve()}
                >
                  Run approved tests
                </button>
                <p>
                  Without mutation approval, state-changing cases are recorded
                  as skipped.
                </p>
              </div>
            )}
          </>
        )}
      </section>
      {browser && (
        <section>
          <h2>Observed routes and API evidence</h2>
          <div className="p2-table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Method</th>
                  <th>Route</th>
                  <th>Status</th>
                  <th>Initiator</th>
                  <th>Response hash</th>
                </tr>
              </thead>
              <tbody>
                {browser.observations.map((o, i) => (
                  <tr key={i}>
                    <td>{o.method}</td>
                    <td>{o.url}</td>
                    <td>{o.status}</td>
                    <td>{o.initiator}</td>
                    <td>{o.response_sha256}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {browser.contexts?.map((c) => (
            <p key={c.identity_id}>
              {c.identity_id} ({c.role}): {c.status} · {c.requests_completed}{" "}
              requests · cleanup {c.cleaned_up ? "confirmed" : "unverified"}
            </p>
          ))}
          {browser.uncertainty.map((u, i) => (
            <p key={i}>{u}</p>
          ))}
        </section>
      )}
      {browser && (
        <section id="p22-workflows">
          <h2>Observed workflow hypotheses</h2>
          <p>
            Navigation states and action categories are observations, not
            confirmed business invariants.
          </p>
          {observedGraph.transitions.length > 0 && (
            <Graph workflow={observedGraph} />
          )}
          <ol>
            {browser.states.map((s, i) => (
              <li key={s.state_id + i}>
                {s.url}
                {s.spa_route ?? ""}:{" "}
                {[...new Set(s.actions.map((a) => a.category))].join(", ")}
                <small>
                  {" "}
                  State {s.state_id.slice(0, 12)}
                  {s.previous_state
                    ? ` after ${s.previous_state.slice(0, 12)}`
                    : ""}
                </small>
              </li>
            ))}
          </ol>
          {browser.hypotheses?.map((h) => (
            <p key={h.rule}>
              {h.candidate_invariant} ·{" "}
              {h.owner_confirmed
                ? "Owner-confirmed requirement"
                : "Requires owner confirmation"}{" "}
              · observable evidence only
            </p>
          ))}
          {detail?.report?.unverified && <p>{detail.report.unverified}</p>}
        </section>
      )}
      {detail?.plan && (
        <section>
          <h2>Approved business workflow graphs</h2>
          {detail.plan.workflows.map((w) => (
            <Graph key={w.id} workflow={w} />
          ))}
        </section>
      )}
      {detail?.plan && (
        <section id="p22-routes">
          <h2>Unified route inventory</h2>
          <div className="p2-table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Method</th>
                  <th>Route</th>
                  <th>Sources</th>
                  <th>Classification</th>
                </tr>
              </thead>
              <tbody>
                {detail.plan.routes.map((r, i) => (
                  <tr key={i}>
                    <td>{r.method}</td>
                    <td>{r.url}</td>
                    <td>{r.sources.join(", ")}</td>
                    <td>{r.classifications.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
      {detail?.report?.scanner && (
        <section>
          <h2>Passive scanner findings</h2>
          {detail.report.scanner.findings.map((f, i) => (
            <article key={i}>
              <h3>{f.title}</h3>
              <p>
                {f.severity} · {f.confidence}
              </p>
              <p>{f.description}</p>
              <p>Remediation: {f.remediation}</p>
            </article>
          ))}
        </section>
      )}
      {tests && (
        <section id="p22-findings">
          <h2>Verified findings</h2>
          {tests.findings.length ? (
            tests.findings.map((f) => (
              <article key={f.id}>
                <h3>{f.rule}</h3>
                <p>
                  {f.impact} · {f.confidence} ·{" "}
                  {new Date(f.timestamp_ms).toLocaleString()}
                </p>
                <p>Expected: {f.expected}</p>
                <p>Actual: {f.actual}</p>
              </article>
            ))
          ) : (
            <p>
              No verified findings. Review skipped/inconclusive cases before
              interpreting this result.
            </p>
          )}
          <h3>Test evidence</h3>
          <ul>
            {tests.results.map((r) => (
              <li key={r.test_id}>
                {r.test_id}: {r.status} {r.reason ?? ""}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
