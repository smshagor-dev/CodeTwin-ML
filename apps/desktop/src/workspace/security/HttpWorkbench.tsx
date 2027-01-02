import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type Method = "GET" | "HEAD" | "OPTIONS";
type Accept = "*/*" | "application/json" | "text/html";
type Profile = "http" | "oidc_metadata" | "graphql_metadata" | "tls_1_2" | "tls_1_3" | "jwt_runtime";
const profileLabels: Record<Profile, string> = {
  http: "HTTP metadata",
  oidc_metadata: "OIDC discovery review",
  graphql_metadata: "GraphQL root schema review",
  tls_1_2: "TLS 1.2 negotiation",
  tls_1_3: "TLS 1.3 negotiation",
  jwt_runtime: "Synthetic JWT runtime controls",
};
type Plan = {
  id: string;
  digest: string;
  method: Method;
  url: string;
  accept: Accept;
  profile: Profile;
  expires_ms: number;
  request_limit: number;
  response_limit_bytes: number;
  credential_mode: "anonymous" | "test_bearer";
  save_history: boolean;
};
type JwtControl = { http_status: number; fixture_observed: boolean; complete: boolean };
type Response = {
  status: number;
  elapsed_ms: number;
  body_bytes: number;
  body_sha256: string | null;
  truncated: boolean;
  header_names: string[];
  redirects_followed: boolean;
  history_state: "saved" | "save_failed" | "not_requested";
  tls_version_observed: string | null;
  jwt_runtime: { status: string; valid: JwtControl; anonymous: JwtControl | null; negative: JwtControl | null } | null;
  oidc_metadata: { status: string; observations: { check: string; status: string; detail: string }[] } | null;
  graphql_metadata: { status: string; query_root_declared: boolean | null; mutation_root_declared: boolean | null; subscription_root_declared: boolean | null } | null;
};
type Result = { plan: Plan; response: Response };
type HistoryRow = {
  id: string;
  observed_ms: number;
  origin: string;
  method: Method;
  profile: Profile;
  authenticated: boolean;
  http_status: number;
  elapsed_ms: number;
  body_bytes: number;
  truncated: boolean;
  requests_used: number;
};

export function HttpWorkbench() {
  const [url, setUrl] = useState("");
  const [method, setMethod] = useState<Method>("GET");
  const [accept, setAccept] = useState<Accept>("*/*");
  const [profile, setProfile] = useState<Profile>("http");
  const [authorized, setAuthorized] = useState(false);
  const [saveHistory, setSaveHistory] = useState(false);
  const [bearer, setBearer] = useState("");
  const [negativeToken, setNegativeToken] = useState("");
  const [fixtureMarker, setFixtureMarker] = useState("");
  const [plan, setPlan] = useState<Plan | null>(null);
  const [current, setCurrent] = useState<Result | null>(null);
  const [previous, setPrevious] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [cancelRequested, setCancelRequested] = useState(false);
  const activeRequest = useRef<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<HistoryRow[]>([]);
  const [historyBusy, setHistoryBusy] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const historyVersion = useRef(0);

  const loadHistory = useCallback(async () => {
    const version = ++historyVersion.current;
    setHistoryBusy(true);
    setHistoryError(null);
    try {
      const rows = await invoke<HistoryRow[]>("list_web_workbench_history");
      if (historyVersion.current === version) setHistory(rows);
    } catch (reason) {
      if (historyVersion.current === version) setHistoryError(String(reason));
    } finally {
      if (historyVersion.current === version) setHistoryBusy(false);
    }
  }, []);

  useEffect(() => {
    void loadHistory();
    return () => { historyVersion.current++; };
  }, [loadHistory]);

  useEffect(() => () => {
    const id = activeRequest.current;
    if (id) void invoke("cancel_web_workbench_request", { id }).catch(() => undefined);
  }, []);

  function invalidate() {
    if (plan) void invoke("discard_web_workbench_request", { id: plan.id }).catch(() => undefined);
    setPlan(null);
    setError(null);
  }

  async function prepare() {
    invalidate();
    setBusy(true);
    try {
      setPlan(await invoke<Plan>("prepare_web_workbench_request", {
        request: {
          url: url.trim(), method, accept, authorization_confirmed: authorized, profile, save_history: saveHistory,
          ...(bearer ? { bearer_token: bearer } : {}),
          ...(profile === "jwt_runtime" ? { jwt_fixture: { negative_token: negativeToken, fixture_marker: fixtureMarker } } : {}),
        },
      }));
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function execute() {
    if (!plan) return;
    const reviewed = plan;
    setPlan(null); // Single-use approval, even when execution fails.
    setBearer("");
    setNegativeToken("");
    setFixtureMarker("");
    setError(null);
    setBusy(true);
    activeRequest.current = reviewed.id;
    setRunningId(reviewed.id);
    setCancelRequested(false);
    setCancelling(false);
    try {
      const response = await invoke<Response>("execute_web_workbench_request", {
        id: reviewed.id, digest: reviewed.digest, approved: true,
        ...(reviewed.credential_mode === "test_bearer" ? { bearerToken: bearer } : {}),
        ...(reviewed.profile === "jwt_runtime" ? { jwtFixture: { negative_token: negativeToken, fixture_marker: fixtureMarker } } : {}),
      });
      setPrevious(current);
      setCurrent({ plan: reviewed, response });
      if (response.history_state === "saved") void loadHistory();
    } catch (reason) {
      setError(String(reason));
    } finally {
      activeRequest.current = null;
      setRunningId(null);
      setCancelling(false);
      setCancelRequested(false);
      setBusy(false);
    }
  }

  async function cancel() {
    const id = runningId;
    if (!id || cancelling || cancelRequested) return;
    setCancelling(true);
    try {
      const accepted = await invoke<boolean>("cancel_web_workbench_request", { id });
      if (activeRequest.current === id) {
        if (accepted) setCancelRequested(true);
        else setError("Request is not active yet or has already ended.");
      }
    } catch (reason) {
      if (activeRequest.current === id) setError(String(reason));
    } finally {
      if (activeRequest.current === id) setCancelling(false);
    }
  }

  async function clearHistory() {
    if (!confirmClear || historyBusy || busy) return;
    const version = ++historyVersion.current;
    setHistoryBusy(true);
    setHistoryError(null);
    try {
      await invoke<number>("clear_web_workbench_history", { confirmed: true });
      if (historyVersion.current === version) {
        setConfirmClear(false);
        setHistory([]);
      }
    } catch (reason) {
      if (historyVersion.current === version) setHistoryError(String(reason));
    } finally {
      if (historyVersion.current === version) setHistoryBusy(false);
    }
  }

  const comparable = current && previous
    && !current.response.truncated && !previous.response.truncated
    && current.plan.method === previous.plan.method
    && current.response.body_sha256 !== null && previous.response.body_sha256 !== null;

  return (
    <div className="ws-security-tab-content">
      <div className="soc-section">
        <header><h2>HTTP Request Workbench</h2></header>
        <p className="soc-muted">Inspect a read-only request to a verified public HTTPS origin. Responses are summarized; bodies, credentials, cookies and header values are not stored or displayed.</p>
        <div className="ws-field">
          <label htmlFor="workbench-profile">Inspection profile</label>
          <select id="workbench-profile" value={profile} disabled={busy} onChange={(event) => {
            const next = event.target.value as Profile;
            setProfile(next);
            if (next !== "http") {
              const tls = next === "tls_1_2" || next === "tls_1_3";
              setMethod(tls ? "HEAD" : "GET");
              setAccept(tls ? "*/*" : "application/json");
            }
            setBearer("");
            setNegativeToken("");
            setFixtureMarker("");
            invalidate();
          }}>
            <option value="http">General HTTP metadata</option>
            <option value="oidc_metadata">OIDC discovery configuration</option>
            <option value="graphql_metadata">GraphQL root schema visibility</option>
            <option value="tls_1_2">TLS 1.2 negotiation</option>
            <option value="tls_1_3">TLS 1.3 negotiation</option>
            <option value="jwt_runtime">Synthetic JWT runtime controls</option>
          </select>
        </div>
        {profile === "oidc_metadata" && <p className="soc-muted">Supply your issuer's discovery URL ending in /.well-known/openid-configuration. No login, token or key endpoint will be contacted.</p>}
        {profile === "graphql_metadata" && <p className="soc-muted">Supply your exact query-free GraphQL API URL. One fixed shallow schema query will be sent; no mutation, subscription or arbitrary operation is supported.</p>}
        {(profile === "tls_1_2" || profile === "tls_1_3") && <p className="soc-muted">One HTTPS HEAD request, restricted to the selected TLS version. Certificate and hostname verification remain enabled. Transport failure is inconclusive; this does not enumerate cipher suites.</p>}
        {profile === "jwt_runtime" && <p className="soc-muted">Use a disposable protected fixture endpoint whose successful JSON response contains the exact test marker in the codetwin_fixture field. At most three read-only requests: valid test JWT, anonymous control, and your known-invalid test JWT. No tokens are generated or modified.</p>}
        <div className="ws-field">
          <label htmlFor="workbench-url">Request URL</label>
          <input id="workbench-url" value={url} placeholder="https://your-authorized-site.example/api/items" disabled={busy} onChange={(event) => { setUrl(event.target.value); invalidate(); }}/>
        </div>
        <div className="ws-grid">
          <div className="ws-field">
            <label htmlFor="workbench-method">Method</label>
            <select id="workbench-method" value={method} disabled={busy || profile !== "http"} onChange={(event) => { setMethod(event.target.value as Method); if (event.target.value === "OPTIONS") setBearer(""); invalidate(); }}>
              {(["GET", "HEAD", "OPTIONS"] as const).map((value) => <option key={value}>{value}</option>)}
            </select>
          </div>
          <div className="ws-field">
            <label htmlFor="workbench-accept">Accept</label>
            <select id="workbench-accept" value={accept} disabled={busy || profile !== "http"} onChange={(event) => { setAccept(event.target.value as Accept); invalidate(); }}>
              {(["*/*", "application/json", "text/html"] as const).map((value) => <option key={value}>{value}</option>)}
            </select>
          </div>
        </div>
        {(profile === "http" || profile === "jwt_runtime") && method !== "OPTIONS" && (
          <div className="ws-field">
            <label htmlFor="workbench-bearer">{profile === "jwt_runtime" ? "Valid synthetic JWT" : "Optional test bearer credential"}</label>
            <input id="workbench-bearer" type="password" autoComplete="off" maxLength={8192} value={bearer} disabled={busy} onChange={(event) => { setBearer(event.target.value); invalidate(); }}/>
            <p className="soc-muted">Use a disposable test-account token with a query-free GET or HEAD. The credential is not shown in the approval or response and is cleared from this form when sent.</p>
          </div>
        )}
        {profile === "jwt_runtime" && <>
          <div className="ws-field">
            <label htmlFor="workbench-negative">Known-invalid synthetic JWT</label>
            <input id="workbench-negative" type="password" autoComplete="off" maxLength={8192} value={negativeToken} disabled={busy} onChange={(event) => { setNegativeToken(event.target.value); invalidate(); }}/>
          </div>
          <div className="ws-field">
            <label htmlFor="workbench-marker">Synthetic response marker</label>
            <input id="workbench-marker" placeholder="codetwin-fixture-demo" maxLength={80} value={fixtureMarker} disabled={busy} onChange={(event) => { setFixtureMarker(event.target.value); invalidate(); }}/>
          </div>
        </>}
        <label className="ws-check-field">
          <input type="checkbox" checked={authorized} disabled={busy} onChange={(event) => { setAuthorized(event.target.checked); invalidate(); }}/>
          <span>I control this target and authorize this read-only request.</span>
        </label>
        <label className="ws-check-field">
          <input type="checkbox" checked={saveHistory} disabled={busy} onChange={(event) => { setSaveHistory(event.target.checked); invalidate(); }}/>
          <span>Save origin-only metadata to local history (optional).</span>
        </label>
        <div className="soc-actions">
          <button className="ws-button ws-button-primary" disabled={busy || !authorized || !url.trim() || (profile === "jwt_runtime" && (!bearer || !negativeToken || !fixtureMarker))} onClick={() => void prepare()}>Review request</button>
        </div>
        {runningId && (
          <div className="soc-actions" aria-label="Running HTTP request">
            <button className="ws-button ws-button-secondary" disabled={cancelling || cancelRequested} onClick={() => void cancel()}>
              {cancelRequested ? "Cancellation requested" : cancelling ? "Cancelling…" : "Cancel running request"}
            </button>
            <p className="soc-muted" role="status">{cancelRequested ? "Waiting for any in-flight transport to finish. Its result will be discarded." : "Executing the approved request."}</p>
          </div>
        )}
        {error && <p className="soc-error" role="alert">{error}</p>}
      </div>
      {plan && (
        <div className="soc-section" aria-label="Reviewed HTTP request">
          <header><h2>Review exact request</h2></header>
          <p className="mal-mono">{plan.method} {plan.url}</p>
          <p>Accept: {plan.accept} · {profileLabels[plan.profile]}</p>
          <p className="soc-muted">{plan.request_limit} request{plan.request_limit === 1 ? "" : "s"}, up to {plan.response_limit_bytes.toLocaleString()} response bytes. No redirects or retries. {plan.credential_mode === "test_bearer" ? "Uses the supplied test bearer credential." : "Anonymous."} Approval expires at {new Date(plan.expires_ms).toLocaleTimeString()} and is invalidated if authorization changes.</p>
          <p className="soc-muted">{plan.save_history ? "Retain only origin, inspection profile and numeric response metadata locally." : "Do not retain this request in local history."}</p>
          <div className="soc-actions">
            <button className="ws-button ws-button-primary" disabled={busy || !authorized} onClick={() => void execute()}>Approve and send</button>
            <button className="ws-button ws-button-secondary" disabled={busy} onClick={() => { invalidate(); setBearer(""); setNegativeToken(""); setFixtureMarker(""); }}>Cancel review</button>
          </div>
        </div>
      )}
      {current && (
        <div className="soc-section" aria-label="HTTP response summary">
          <header><h2>Response</h2></header>
          <p className="mal-mono">{current.plan.method} {current.plan.url}</p>
          <p>HTTP {current.response.status} · {current.response.elapsed_ms} ms · {current.response.body_bytes.toLocaleString()} bytes inspected</p>
          {current.response.truncated && <p className="soc-error">Partial response. Digest covers only the inspected prefix; do not infer equality or absence of findings.</p>}
          {current.response.body_sha256 !== null ? <>
            <p className="soc-muted">Observed body SHA-256</p>
            <code style={{ overflowWrap: "anywhere" }}>{current.response.body_sha256}</code>
          </> : <p className="soc-muted">Body fingerprint omitted for authenticated response privacy.</p>}
          {current.response.tls_version_observed && <p>Verified HTTPS negotiation: {current.response.tls_version_observed}. This does not establish full TLS configuration security.</p>}
          <p className="soc-muted">Response header names</p>
          <p>{current.response.header_names.join(", ") || "None observed"}</p>
          <p className="soc-muted">Redirects not followed. No security verdict is inferred from this response.</p>
          {current.response.history_state === "saved" && <p className="soc-muted">Redacted history saved locally.</p>}
          {current.response.history_state === "save_failed" && <p className="soc-error" role="alert">Response inspected, but local history could not be saved.</p>}
        </div>
      )}
      {current?.response.oidc_metadata && (
        <div className="soc-section" aria-label="OIDC metadata observations">
          <header><h2>OIDC discovery configuration</h2></header>
          <p className="soc-muted">Metadata only. No token, redirect, signature, login or account authorization behavior was verified.</p>
          <ul>{current.response.oidc_metadata.observations.map((observation) => (
            <li key={observation.check}><strong>{observation.check.replaceAll("_", " ")} — {observation.status}</strong>: {observation.detail}</li>
          ))}</ul>
        </div>
      )}
      {current?.response.graphql_metadata && (
        <div className="soc-section" aria-label="GraphQL schema observations">
          <header><h2>GraphQL root schema visibility</h2></header>
          {current.response.graphql_metadata.status === "metadata_observed" ? (
            <p>Query root declared: yes. Mutation root declared: {current.response.graphql_metadata.mutation_root_declared ? "yes" : "no"}. Subscription root declared: {current.response.graphql_metadata.subscription_root_declared ? "yes" : "no"}.</p>
          ) : <p className="soc-muted">No complete schema observation. Disabled introspection, authorization denial or transport failure is inconclusive.</p>}
          <p className="soc-muted">Visibility alone is not a vulnerability. No object access, authorization, mutation or subscription behavior was verified.</p>
        </div>
      )}
      {current?.response.jwt_runtime && (
        <div className="soc-section" aria-label="Synthetic JWT runtime evidence">
          <header><h2>JWT fixture controls</h2></header>
          <p>Result: {current.response.jwt_runtime.status.replaceAll("_", " ")}</p>
          <ul>
            {(["valid", "anonymous", "negative"] as const).map((label) => {
              const control = current.response.jwt_runtime?.[label];
              return <li key={label}>{label}: {control ? `HTTP ${control.http_status}; fixture marker ${control.fixture_observed ? "observed" : "not observed"}; ${control.complete ? "complete" : "partial"} response` : "not observed"}</li>;
            })}
          </ul>
          <p className="soc-muted">Only this declared test fixture was checked. The invalid token's reason for rejection, token signature policy, issuer and audience enforcement are not independently established.</p>
        </div>
      )}
      {current && previous && (
        <div className="soc-section" aria-label="Response comparison">
          <header><h2>Compare with previous approved request</h2></header>
          <p className="mal-mono">{previous.plan.method} {previous.plan.url}</p>
          <p>Previous status: {previous.response.status}; current status: {current.response.status}</p>
          <p>{comparable ? (current.response.body_sha256 === previous.response.body_sha256 ? "Complete inspected bodies match." : "Complete inspected bodies differ.") : "Body comparison unavailable for differing methods, partial or authenticated responses."}</p>
          <p className="soc-muted">A changed or identical response does not itself establish a vulnerability.</p>
        </div>
      )}
      <div className="soc-section" aria-label="Local redacted request history">
        <header><h2>Request history</h2></header>
        <p className="soc-muted">Latest 100 opted-in, completed observations. No URL paths, queries, credentials, body fingerprints or header values are retained. This is not a security verdict or a complete request audit log.</p>
        <div className="soc-actions">
          <button className="ws-button ws-button-secondary" disabled={busy || historyBusy} onClick={() => void loadHistory()}>Refresh</button>
          {!confirmClear ? (
            <button className="ws-button ws-button-secondary" disabled={busy || historyBusy || history.length === 0} onClick={() => setConfirmClear(true)}>Clear history</button>
          ) : (
            <>
              <button className="ws-button ws-button-secondary" disabled={busy || historyBusy} onClick={() => void clearHistory()}>Confirm clear</button>
              <button className="ws-button ws-button-secondary" disabled={historyBusy} onClick={() => setConfirmClear(false)}>Cancel</button>
            </>
          )}
        </div>
        {historyError && <p className="soc-error" role="alert">{historyError}</p>}
        {historyBusy && <p className="soc-muted" role="status">Loading history…</p>}
        {!historyBusy && history.length === 0 && !historyError && <p className="soc-muted">No saved requests.</p>}
        {history.length > 0 && (
          <div className="ws-table-wrap">
            <table className="ws-table">
              <thead><tr><th>Time</th><th>Origin</th><th>Inspection</th><th>Response</th><th>Requests</th></tr></thead>
              <tbody>
                {history.map((row) => (
                  <tr key={row.id}>
                    <td>{new Date(row.observed_ms).toLocaleString()}</td>
                    <td>{row.origin}</td>
                    <td>{row.method} · {profileLabels[row.profile]} · {row.authenticated ? "Test bearer" : "Anonymous"}</td>
                    <td>HTTP {row.http_status} · {row.elapsed_ms} ms · {row.body_bytes.toLocaleString()} bytes{row.truncated ? " · partial" : ""}</td>
                    <td>{row.requests_used}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="soc-muted">For multi-request profiles, response size, status and duration describe the baseline only. Clearing deletes current history rows, not existing database backups.</p>
      </div>
    </div>
  );
}
