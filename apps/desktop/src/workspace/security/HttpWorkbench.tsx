import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type Method = "GET" | "HEAD" | "OPTIONS";
type Accept = "*/*" | "application/json" | "text/html";
type Profile = "http" | "oidc_metadata" | "graphql_metadata";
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
};
type Response = {
  status: number;
  elapsed_ms: number;
  body_bytes: number;
  body_sha256: string;
  truncated: boolean;
  header_names: string[];
  redirects_followed: boolean;
  oidc_metadata: { status: string; observations: { check: string; status: string; detail: string }[] } | null;
  graphql_metadata: { status: string; query_root_declared: boolean | null; mutation_root_declared: boolean | null; subscription_root_declared: boolean | null } | null;
};
type Result = { plan: Plan; response: Response };

export function HttpWorkbench() {
  const [url, setUrl] = useState("");
  const [method, setMethod] = useState<Method>("GET");
  const [accept, setAccept] = useState<Accept>("*/*");
  const [profile, setProfile] = useState<Profile>("http");
  const [authorized, setAuthorized] = useState(false);
  const [plan, setPlan] = useState<Plan | null>(null);
  const [current, setCurrent] = useState<Result | null>(null);
  const [previous, setPrevious] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function invalidate() {
    setPlan(null);
    setError(null);
  }

  async function prepare() {
    invalidate();
    setBusy(true);
    try {
      setPlan(await invoke<Plan>("prepare_web_workbench_request", {
        request: { url: url.trim(), method, accept, authorization_confirmed: authorized, profile },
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
    setError(null);
    setBusy(true);
    try {
      const response = await invoke<Response>("execute_web_workbench_request", {
        id: reviewed.id, digest: reviewed.digest, approved: true,
      });
      setPrevious(current);
      setCurrent({ plan: reviewed, response });
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  const comparable = current && previous
    && !current.response.truncated && !previous.response.truncated
    && current.plan.method === previous.plan.method;

  return (
    <div className="ws-security-tab-content">
      <div className="soc-section">
        <header><h2>HTTP Request Workbench</h2></header>
        <p className="soc-muted">Inspect an anonymous, read-only request to a verified public HTTPS origin. Responses are summarized; bodies, cookies and header values are not stored or displayed.</p>
        <div className="ws-field">
          <label htmlFor="workbench-profile">Inspection profile</label>
          <select id="workbench-profile" value={profile} disabled={busy} onChange={(event) => {
            const next = event.target.value as Profile;
            setProfile(next);
            if (next !== "http") { setMethod("GET"); setAccept("application/json"); }
            invalidate();
          }}>
            <option value="http">General HTTP metadata</option>
            <option value="oidc_metadata">OIDC discovery configuration</option>
            <option value="graphql_metadata">GraphQL root schema visibility</option>
          </select>
        </div>
        {profile === "oidc_metadata" && <p className="soc-muted">Supply your issuer's discovery URL ending in /.well-known/openid-configuration. No login, token or key endpoint will be contacted.</p>}
        {profile === "graphql_metadata" && <p className="soc-muted">Supply your exact query-free GraphQL API URL. One fixed shallow schema query will be sent; no mutation, subscription or arbitrary operation is supported.</p>}
        <div className="ws-field">
          <label htmlFor="workbench-url">Request URL</label>
          <input id="workbench-url" value={url} placeholder="https://your-authorized-site.example/api/items" disabled={busy} onChange={(event) => { setUrl(event.target.value); invalidate(); }}/>
        </div>
        <div className="ws-grid">
          <div className="ws-field">
            <label htmlFor="workbench-method">Method</label>
            <select id="workbench-method" value={method} disabled={busy || profile !== "http"} onChange={(event) => { setMethod(event.target.value as Method); invalidate(); }}>
              {(["GET", "HEAD", "OPTIONS"] as const).map((value) => <option key={value}>{value}</option>)}
            </select>
          </div>
          <div className="ws-field">
            <label htmlFor="workbench-accept">Accept</label>
            <select id="workbench-accept" value={accept} disabled={busy || profile === "oidc_metadata"} onChange={(event) => { setAccept(event.target.value as Accept); invalidate(); }}>
              {(["*/*", "application/json", "text/html"] as const).map((value) => <option key={value}>{value}</option>)}
            </select>
          </div>
        </div>
        <label className="ws-check-field">
          <input type="checkbox" checked={authorized} disabled={busy} onChange={(event) => { setAuthorized(event.target.checked); invalidate(); }}/>
          <span>I control this target and authorize this read-only request.</span>
        </label>
        <div className="soc-actions">
          <button className="ws-button ws-button-primary" disabled={busy || !authorized || !url.trim()} onClick={() => void prepare()}>Review request</button>
        </div>
        {error && <p className="soc-error" role="alert">{error}</p>}
      </div>
      {plan && (
        <div className="soc-section" aria-label="Reviewed HTTP request">
          <header><h2>Review exact request</h2></header>
          <p className="mal-mono">{plan.method} {plan.url}</p>
          <p>Accept: {plan.accept} · {plan.profile === "oidc_metadata" ? "OIDC discovery review" : plan.profile === "graphql_metadata" ? "GraphQL root schema review" : "HTTP metadata"}</p>
          <p className="soc-muted">{plan.request_limit} request, up to {plan.response_limit_bytes.toLocaleString()} response bytes. No redirects, retries or credentials. Approval expires at {new Date(plan.expires_ms).toLocaleTimeString()}.</p>
          <div className="soc-actions">
            <button className="ws-button ws-button-primary" disabled={busy || !authorized} onClick={() => void execute()}>Approve and send</button>
            <button className="ws-button ws-button-secondary" disabled={busy} onClick={invalidate}>Cancel review</button>
          </div>
        </div>
      )}
      {current && (
        <div className="soc-section" aria-label="HTTP response summary">
          <header><h2>Response</h2></header>
          <p className="mal-mono">{current.plan.method} {current.plan.url}</p>
          <p>HTTP {current.response.status} · {current.response.elapsed_ms} ms · {current.response.body_bytes.toLocaleString()} bytes inspected</p>
          {current.response.truncated && <p className="soc-error">Partial response. Digest covers only the inspected prefix; do not infer equality or absence of findings.</p>}
          <p className="soc-muted">Observed body SHA-256</p>
          <code style={{ overflowWrap: "anywhere" }}>{current.response.body_sha256}</code>
          <p className="soc-muted">Response header names</p>
          <p>{current.response.header_names.join(", ") || "None observed"}</p>
          <p className="soc-muted">Redirects not followed. No security verdict is inferred from this response.</p>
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
      {current && previous && (
        <div className="soc-section" aria-label="Response comparison">
          <header><h2>Compare with previous approved request</h2></header>
          <p className="mal-mono">{previous.plan.method} {previous.plan.url}</p>
          <p>Previous status: {previous.response.status}; current status: {current.response.status}</p>
          <p>{comparable ? (current.response.body_sha256 === previous.response.body_sha256 ? "Complete inspected bodies match." : "Complete inspected bodies differ.") : "Body comparison is inconclusive due to differing methods or partial responses."}</p>
          <p className="soc-muted">A changed or identical response does not itself establish a vulnerability.</p>
        </div>
      )}
    </div>
  );
}
