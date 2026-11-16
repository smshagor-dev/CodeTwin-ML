import { listen } from "@tauri-apps/api/event";
import { useCallback, useEffect, useState, type ReactNode } from "react";

import { MalwarePanel } from "./MalwareAnalysisPanel";
import { ScanAuthorizationPanel } from "./ScanAuthorizationPanel";

import {
  AlertEvidence,
  AlertTable,
  CapabilityList,
  ChannelTable,
  EventInspector,
  EventTable,
  FeedStatusTable,
  IncidentHistory,
  IncidentTable,
  IncidentTimeline,
  InvestigationView,
  MonitoringBanner,
  OverviewCards,
  RealtimeStatusPanel,
  ServiceStatusLine,
  SeverityBadge,
  SeverityBreakdown,
  TaskTable,
} from "./SocViews";
import {
  errorText,
  formatMs,
  INCIDENT_TRANSITIONS,
  SEVERITIES,
  sinceFor,
  socApi,
  type AlertRecord,
  type AssetRecord,
  type AgentRecord,
  type Capability,
  type ChannelConfig,
  type ChannelRecord,
  type FeedOverview,
  type FleetDevice,
  type FimPath,
  type IncidentDetail,
  type IncidentRecord,
  type IncidentStatus,
  type InvestigationRecord,
  type NotificationRecord,
  type OverviewResponse,
  type PostureFinding,
  type RealtimeStatus,
  type ResponseRecord,
  type RuleRecord,
  type SecurityEvent,
  type ServiceStatus,
  type Severity,
  type TimeRange,
  type VulnObservation,
} from "./socApi";
import "./soc.css";

type View = "overview" | "endpoints" | "events" | "detections" | "incidents" | "malware" | "scan_auth" | "fim" | "posture" | "analyst" | "response" | "monitoring";
const VIEWS: [View, string][] = [
  ["overview", "Overview"], ["endpoints", "Endpoints & Assets"], ["events", "Live Events"], ["detections", "Detections"],
  ["incidents", "Incidents"], ["malware", "Malware Triage"], ["scan_auth", "Scan Authorization"], ["fim", "File Integrity"], ["posture", "Vulnerabilities & Posture"], ["analyst", "AI Analyst"],
  ["response", "Response & Approvals"], ["monitoring", "Reports & Monitoring"],
];

/** Shared status line for actions: errors from the backend are shown verbatim. */
function useStatus() {
  const [status, setStatus] = useState<{ kind: "error" | "ok"; text: string } | null>(null);
  const run = useCallback(async <T,>(fn: () => Promise<T>, ok?: (v: T) => string): Promise<T | undefined> => {
    try {
      const v = await fn();
      setStatus(ok ? { kind: "ok", text: ok(v) } : null);
      return v;
    } catch (e) {
      setStatus({ kind: "error", text: errorText(e) });
      return undefined;
    }
  }, []);
  const node = status ? <p className={status.kind === "error" ? "soc-error" : "soc-ok"} role={status.kind === "error" ? "alert" : "status"}>{status.text}</p> : null;
  return { run, node };
}

function Section({ title, actions, children }: { title: string; actions?: ReactNode; children: ReactNode }) {
  return <section className="soc-section"><header><h2>{title}</h2>{actions && <div className="soc-actions">{actions}</div>}</header>{children}</section>;
}

function SeveritySelect({ value, onChange, label = "Minimum severity" }: { value: Severity | ""; onChange: (v: Severity | "") => void; label?: string }) {
  return (
    <label>{label}
      <select value={value} onChange={(e) => onChange(e.target.value as Severity | "")}>
        <option value="">Any</option>
        {SEVERITIES.map((s) => <option key={s} value={s}>{s}+</option>)}
      </select>
    </label>
  );
}

function RangeSelect({ value, onChange }: { value: TimeRange; onChange: (v: TimeRange) => void }) {
  return (
    <label>Time range
      <select value={value} onChange={(e) => onChange(e.target.value as TimeRange)}>
        <option value="1h">Last hour</option><option value="24h">Last 24 hours</option><option value="7d">Last 7 days</option>
        <option value="30d">Last 30 days</option><option value="all">All retained</option>
      </select>
    </label>
  );
}

export function SocWorkspace() {
  const [view, setView] = useState<View>("overview");
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [focusIncident, setFocusIncident] = useState<string | null>(null);
  const [toasts, setToasts] = useState<NotificationRecord[]>([]);

  const refresh = useCallback(async () => {
    try {
      setOverview(await socApi.overview());
      setLoadError(null);
    } catch (e) {
      setLoadError(errorText(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 15_000);
    const unlisten = Promise.all([
      listen<NotificationRecord>("soc://notification", (e) => setToasts((t) => [e.payload, ...t].slice(0, 4))),
      listen("soc://monitor", () => void refresh()),
    ]).catch(() => []);
    return () => {
      window.clearInterval(timer);
      void unlisten.then((fns) => fns.forEach((f) => f()));
    };
  }, [refresh]);

  const openIncident = (id: string) => { setFocusIncident(id); setView("incidents"); };

  return (
    <div className="soc">
      {toasts.length > 0 && (
        <div className="soc-toasts" aria-live="assertive">
          {toasts.map((t) => (
            <div key={t.id} className="soc-toast">
              <SeverityBadge severity={t.severity}/> <strong>{t.title}</strong><p>{t.body}</p>
              <div>
                {t.incident_id && <button className="ws-button ws-button-secondary" onClick={() => openIncident(t.incident_id!)}>Open incident</button>}
                <button className="ws-button ws-button-secondary" onClick={() => setToasts((all) => all.filter((x) => x.id !== t.id))}>Dismiss</button>
              </div>
            </div>
          ))}
        </div>
      )}
      {overview && <MonitoringBanner data={overview}/>}
      {loadError && <p className="soc-error" role="alert">{loadError}</p>}
      <nav className="soc-tabs" role="tablist" aria-label="Security operations views">
        {VIEWS.map(([id, label]) => (
          <button key={id} role="tab" aria-selected={view === id} className={view === id ? "active" : ""} onClick={() => setView(id)}>
            {label}
            {id === "incidents" && overview && (overview.overview.open_incidents_by_severity.critical ?? 0) + (overview.overview.open_incidents_by_severity.high ?? 0) > 0 && <span className="soc-dot"/>}
          </button>
        ))}
      </nav>
      {view === "overview" && <OverviewView data={overview} refresh={refresh} openIncident={openIncident}/>}
      {view === "endpoints" && <EndpointsView overview={overview} refresh={refresh}/>}
      {view === "events" && <EventsView/>}
      {view === "detections" && <DetectionsView openIncident={openIncident}/>}
      {view === "incidents" && <IncidentsView focus={focusIncident} onFocus={setFocusIncident}/>}
      {view === "malware" && <MalwarePanel openIncident={openIncident}/>}
      {view === "scan_auth" && <ScanAuthorizationPanel/>}
      {view === "fim" && <FimView overview={overview}/>}
      {view === "posture" && <PostureView overview={overview}/>}
      {view === "analyst" && <AnalystView openIncident={openIncident}/>}
      {view === "response" && <ResponseView/>}
      {view === "monitoring" && <MonitoringView overview={overview} refresh={refresh}/>}
    </div>
  );
}

// ------------------------------------------------------------------ overview

function OverviewView({ data, refresh, openIncident }: { data: OverviewResponse | null; refresh: () => Promise<void>; openIncident: (id: string) => void }) {
  const { run, node } = useStatus();
  const [priority, setPriority] = useState<{ incident: IncidentRecord; priority: { score: number; basis: string } }[]>([]);
  const [notifications, setNotifications] = useState<NotificationRecord[]>([]);
  const load = useCallback(async () => {
    const [p, n] = await Promise.all([socApi.prioritize().catch(() => []), socApi.notifications(false).catch(() => [])]);
    setPriority(p);
    setNotifications(n);
  }, []);
  useEffect(() => { void load(); }, [load, data?.overview.generated_ms]);

  if (!data) return <p className="soc-muted">Loading security overview…</p>;
  if (!data.local_asset_id) {
    return (
      <Section title="Enroll this machine">
        <p>Endpoint monitoring only runs on machines that are explicitly enrolled. Enrolling <b>{data.hostname}</b> records it as a local asset;
          nothing is collected until you start monitoring or run a collector. No other device is monitored and nothing leaves this machine.</p>
        {node}
        <button className="ws-button ws-button-primary" onClick={() => void run(() => socApi.enrollLocal(), (a) => `Enrolled ${a.hostname}.`).then(refresh)}>Enroll {data.hostname}</button>
      </Section>
    );
  }
  const o = data.overview;
  return (
    <>
      <OverviewCards data={data}/>
      {node}
      <div className="soc-grid">
        <Section title="Open incidents by priority">
          {priority.length === 0 ? <p className="soc-muted">No active incidents.</p> : (
            <ol className="soc-priority">
              {priority.slice(0, 8).map((p) => (
                <li key={p.incident.id}>
                  <button className="soc-link" onClick={() => openIncident(p.incident.id)}><SeverityBadge severity={p.incident.severity}/> {p.incident.title}</button>
                  <small>score {p.priority.score} · {p.incident.status} · {formatMs(p.incident.last_ms)}</small>
                </li>
              ))}
            </ol>
          )}
        </Section>
        <Section title="Unacknowledged notifications" actions={notifications.length > 0 && <span className="soc-muted">{notifications.length}</span>}>
          {notifications.length === 0 ? <p className="soc-muted">None.</p> : (
            <ul className="soc-notifications">
              {notifications.slice(0, 8).map((n) => (
                <li key={n.id}>
                  <SeverityBadge severity={n.severity}/> <b>{n.title}</b> <small>{formatMs(n.created_ms)}</small><p>{n.body}</p>
                  <div className="soc-actions">
                    {n.incident_id && <button className="ws-button ws-button-secondary" onClick={() => openIncident(n.incident_id!)}>Open</button>}
                    <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.ackNotification(n.id)).then(load).then(refresh)}>Acknowledge</button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Section>
        <Section title="Severity"><SeverityBreakdown title="Open alerts" counts={o.open_alerts_by_severity}/><SeverityBreakdown title="Events in the last 24 hours" counts={o.events_by_severity_24h}/></Section>
        <Section title="Ingestion">
          {o.ingest.length === 0 ? <p className="soc-muted">No events ingested yet.</p> : (
            <table className="soc-table soc-compact">
              <thead><tr><th>Collector</th><th>Accepted</th><th>Duplicates</th><th>Rejected</th><th>Dropped</th><th>Last error</th></tr></thead>
              <tbody>{o.ingest.map((s) => <tr key={s.collector}><td><code>{s.collector}</code></td><td>{s.accepted}</td><td>{s.duplicates}</td><td>{s.rejected}</td><td>{s.dropped}</td><td className="soc-wrap">{s.last_error ?? "—"}</td></tr>)}</tbody>
            </table>
          )}
          {o.invalid_rules.length > 0 && <p className="soc-error">Rules skipped because they no longer validate: {o.invalid_rules.map(([id]) => id).join(", ")}</p>}
        </Section>
      </div>
    </>
  );
}

// ----------------------------------------------------------------- endpoints

function EndpointsView({ overview, refresh }: { overview: OverviewResponse | null; refresh: () => Promise<void> }) {
  const { run, node } = useStatus();
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [agents, setAgents] = useState<AgentRecord[]>([]);
  const [caps, setCaps] = useState<{ privileged: boolean; capabilities: Capability[] } | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [history, setHistory] = useState<{ events: SecurityEvent[]; alerts: AlertRecord[]; incidents: IncidentRecord[] } | null>(null);
  const [kind, setKind] = useState("process");
  const [query, setQuery] = useState("");
  const [inventory, setInventory] = useState<Record<string, unknown>[]>([]);

  const load = useCallback(async () => {
    const [a, c] = await Promise.all([socApi.assets(), socApi.capabilities()]);
    setAssets(a.assets);
    setAgents(a.agents);
    setCaps(c);
    setSelected((s) => s ?? a.assets[0]?.id ?? null);
  }, []);
  useEffect(() => { void run(load); }, [load, run]);
  useEffect(() => {
    if (!selected) return;
    void run(async () => setHistory(await socApi.assetHistory(selected)));
  }, [selected, run]);
  useEffect(() => {
    if (!selected) return;
    const t = window.setTimeout(() => void run(async () => setInventory(await socApi.inventory(selected, kind, query || null))), 200);
    return () => window.clearTimeout(t);
  }, [selected, kind, query, run]);

  const asset = assets.find((a) => a.id === selected);
  return (
    <>
      {node}
      <Section title="Enrolled assets" actions={!overview?.local_asset_id && <button className="ws-button ws-button-primary" onClick={() => void run(() => socApi.enrollLocal(), () => "Enrolled.").then(load).then(refresh)}>Enroll this machine</button>}>
        {assets.length === 0 ? <p className="soc-muted">No assets are enrolled.</p> : (
          <table className="soc-table">
            <thead><tr><th>Host</th><th>OS</th><th>Criticality</th><th>Enrolled</th><th>Last seen</th><th>Open alerts</th><th>Open incidents</th></tr></thead>
            <tbody>{assets.map((a) => (
              <tr key={a.id} className={selected === a.id ? "selected" : ""} onClick={() => setSelected(a.id)}>
                <td>{a.hostname}{a.revoked_ms ? " (revoked)" : ""}</td><td className="soc-wrap">{a.os} {a.os_version}</td>
                <td>
                  <select value={a.criticality} onClick={(e) => e.stopPropagation()} onChange={(e) => void run(() => socApi.setAssetCriticality(a.id, e.target.value)).then(load)}>
                    {["low", "normal", "high", "critical"].map((c) => <option key={c}>{c}</option>)}
                  </select>
                </td>
                <td>{formatMs(a.enrolled_ms)} by {a.enrolled_by}</td><td>{formatMs(a.last_seen_ms)}</td><td>{a.open_alerts}</td><td>{a.open_incidents}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Section>
      <Section title="Agent health">
        {agents.length === 0 ? <p className="soc-muted">No agent has run yet.</p> : (
          <table className="soc-table soc-compact">
            <thead><tr><th>Agent</th><th>Mode</th><th>Rights</th><th>State</th><th>Heartbeat</th><th>Started</th><th>Last error</th></tr></thead>
            <tbody>{agents.map((a) => (
              <tr key={a.id}>
                <td><code>{a.id}</code> v{a.version}{a.pid ? ` · pid ${a.pid}` : ""}</td><td>{a.mode}</td><td>{a.privileged ? "elevated" : "standard"}</td>
                <td><span className={"soc-state soc-state-" + (a.alive ? "resolved" : a.state === "crashed" ? "open" : "unsupported")}>{a.alive ? "running" : a.state}</span></td>
                <td>{formatMs(a.heartbeat_ms)}</td><td>{formatMs(a.started_ms)}</td><td className="soc-wrap">{a.last_error ?? "—"}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Section>
      {caps && <Section title="Collection capabilities on this machine"><CapabilityList capabilities={caps.capabilities} privileged={caps.privileged}/></Section>}
      {asset && (
        <>
          <Section title={`Inventory — ${asset.hostname}`} actions={<>
            <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Inventory kind">
              <option value="process">Processes</option><option value="service">Services</option><option value="startup">Startup entries</option><option value="package">Software</option>
            </select>
            <input placeholder="Search name or location" value={query} onChange={(e) => setQuery(e.target.value)}/>
          </>}>
            {inventory.length === 0 ? <p className="soc-muted">No {kind} inventory collected yet. Run the collector from Reports &amp; Monitoring.</p> : (
              <table className="soc-table soc-compact">
                <thead><tr><th>Name</th><th>Version</th><th>Location</th><th>Detail</th><th>First seen</th></tr></thead>
                <tbody>{inventory.slice(0, 500).map((i, n) => (
                  <tr key={n}><td>{String(i.name)}</td><td>{String(i.version ?? "")}</td><td className="soc-wrap">{String(i.location ?? "")}</td>
                    <td className="soc-wrap"><code>{JSON.stringify(i.detail).slice(0, 240)}</code></td><td>{formatMs(i.first_seen_ms as number)}</td></tr>
                ))}</tbody>
              </table>
            )}
          </Section>
          {history && (
            <Section title={`History — ${asset.hostname}`}>
              <h3>Incidents</h3><IncidentTable incidents={history.incidents}/>
              <h3>Detections</h3><AlertTable alerts={history.alerts.slice(0, 50)}/>
              <h3>Recent events</h3><EventTable events={history.events.slice(0, 50)}/>
            </Section>
          )}
        </>
      )}
      <RemoteEndpointsSection reloadAssets={() => run(load)}/>
    </>
  );
}

/** Remote agents reporting to a collector that uses this database. */
function RemoteEndpointsSection({ reloadAssets }: { reloadAssets: () => Promise<unknown> }) {
  const { run, node } = useStatus();
  const [data, setData] = useState<{ devices: FleetDevice[]; audit: { at_ms: number; actor: string; action: string; device_id: string | null; detail: string }[] } | null>(null);
  const [address, setAddress] = useState("");
  const [label, setLabel] = useState("");
  const [token, setToken] = useState<string | null>(null);
  const load = useCallback(async () => setData(await socApi.fleetDevices()), []);
  useEffect(() => { void run(load); }, [load, run]);
  return (
    <Section title="Remote endpoints">
      <p className="soc-muted">Remote machines report over TLS 1.3 to a collector started explicitly with <code>codetwin-agent fleet serve --bind HOST:PORT</code> on this database.
        Each machine enrolls once with a single-use token (it pins this collector's certificate), then signs every request with its own key; revoked devices are refused immediately.</p>
      {node}
      <div className="soc-filters">
        <label>Collector address agents will use<input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="10.0.0.5:8443"/></label>
        <label>Label<input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="web-01"/></label>
        <button className="ws-button ws-button-primary" disabled={!address.trim() || !label.trim()} onClick={() => void run(() => socApi.fleetToken(address.trim(), label.trim(), 60),
          (t) => { setToken(t.token); return "Single-use token created; it expires in 60 minutes and is shown only now."; })}>Create enrollment token</button>
      </div>
      {token && <p className="soc-wrap">Run on the remote machine: <code>codetwin-agent fleet join {token}</code> <button className="ws-button ws-button-secondary" onClick={() => setToken(null)}>Hide</button></p>}
      {!data || data.devices.length === 0 ? <p className="soc-muted">No remote devices enrolled.</p> : (
        <table className="soc-table soc-compact">
          <thead><tr><th>Device</th><th>Host</th><th>Status</th><th>Enrolled</th><th>Last seen</th><th>Events</th><th>Key rotated</th><th/></tr></thead>
          <tbody>{data.devices.map((d) => (
            <tr key={d.id}><td><code>{d.id}</code><br/><small>{d.asset_id}</small></td><td>{d.hostname} ({d.os})</td>
              <td><span className={"soc-state soc-state-" + (d.status === "active" ? "resolved" : "open")}>{d.status}</span></td>
              <td>{formatMs(d.enrolled_ms)}</td><td>{formatMs(d.last_seen_ms)}</td><td>{d.events_received}</td><td>{formatMs(d.key_rotated_ms)}</td>
              <td>{d.status === "active" && <button className="ws-button ws-button-danger-ghost" onClick={() => void run(() => socApi.fleetRevoke(d.id), () => `${d.hostname} revoked.`).then(load).then(reloadAssets)}>Revoke</button>}</td></tr>
          ))}</tbody>
        </table>
      )}
      {data && data.audit.length > 0 && (
        <details><summary>Enrollment and access audit ({data.audit.length})</summary>
          <ul>{data.audit.map((a, i) => <li key={i}>{formatMs(a.at_ms)} <b>{a.action}</b> by {a.actor}: {a.detail}</li>)}</ul>
        </details>
      )}
    </Section>
  );
}

// -------------------------------------------------------------------- events

function EventsView() {
  const { run, node } = useStatus();
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [category, setCategory] = useState("");
  const [range, setRange] = useState<TimeRange>("24h");
  const [live, setLive] = useState(true);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [importText, setImportText] = useState("");

  const load = useCallback(async () => {
    setEvents(await socApi.events({ query: query || undefined, min_severity: severity || undefined, category: category || undefined, since_ms: sinceFor(range, Date.now()), limit: 300 }));
  }, [query, severity, category, range]);
  useEffect(() => {
    const t = window.setTimeout(() => void run(load), 250);
    const timer = live ? window.setInterval(() => void load().catch(() => undefined), 10_000) : undefined;
    return () => { window.clearTimeout(t); if (timer) window.clearInterval(timer); };
  }, [load, live, run]);

  return (
    <>
      <Section title="Security events" actions={<label className="soc-check"><input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)}/> Auto-refresh</label>}>
        <div className="soc-filters">
          <label>Search<input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="summary, field value or event id"/></label>
          <SeveritySelect value={severity} onChange={setSeverity}/>
          <label>Category
            <select value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="">Any</option>{["file", "process", "service", "startup", "auth", "config", "package", "agent"].map((c) => <option key={c}>{c}</option>)}
            </select>
          </label>
          <RangeSelect value={range} onChange={setRange}/>
        </div>
        {node}
        <div className="soc-split">
          <div><EventTable events={events} onSelect={setSelected} selectedId={selected?.id}/></div>
          {selected && <div><EventInspector event={selected}/></div>}
        </div>
      </Section>
      <Section title="Import events">
        <p className="soc-muted">Paste events in CodeTwin schema v1 (JSON array or one JSON object per line) from another log source. Events are validated,
          redacted, deduplicated and evaluated by the detection rules like native events; events for unenrolled assets are rejected.</p>
        <textarea rows={5} value={importText} onChange={(e) => setImportText(e.target.value)} spellCheck={false}
          placeholder={'{"asset_id":"asset-host","source":{"kind":"application","collector":"import"},"category":"auth","action":"login_failed","timestamp":"2026-11-02T10:00:00Z","summary":"Failed logon","fields":{"user":"alice"}}'}/>
        <button className="ws-button ws-button-primary" disabled={!importText.trim()} onClick={() => void run(() => socApi.importEvents(importText),
          (r) => `Accepted ${r.accepted}, duplicates ${r.duplicates}, rejected ${r.rejected.length}${r.rejected.length ? ` (${r.rejected.slice(0, 3).map((x) => `#${x.index}: ${x.reason}`).join("; ")})` : ""}, dropped ${r.dropped}; ${r.alerts_created.length} new detection(s).`).then(load)}>
          Ingest
        </button>
      </Section>
    </>
  );
}

// ---------------------------------------------------------------- detections

function DetectionsView({ openIncident }: { openIncident: (id: string) => void }) {
  const { run, node } = useStatus();
  const [status, setStatus] = useState("active");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [range, setRange] = useState<TimeRange>("7d");
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [selected, setSelected] = useState<{ alert: AlertRecord; events: SecurityEvent[] } | null>(null);
  const [note, setNote] = useState("");
  const [suppressDays, setSuppressDays] = useState("");
  const [rules, setRules] = useState<RuleRecord[]>([]);
  const [iocs, setIocs] = useState<Record<string, unknown>[]>([]);
  const [ruleText, setRuleText] = useState("");
  const [fixtures, setFixtures] = useState("");
  const [testResult, setTestResult] = useState<string | null>(null);
  const [ioc, setIoc] = useState({ kind: "sha256", value: "", severity: "high" as Severity, description: "" });

  const loadAlerts = useCallback(async () => {
    setAlerts(await socApi.alerts({ status, min_severity: severity || undefined, since_ms: sinceFor(range, Date.now()), limit: 300 }));
  }, [status, severity, range]);
  const loadRules = useCallback(async () => {
    const r = await socApi.rules();
    setRules(r.rules);
    setIocs(r.iocs);
  }, []);
  useEffect(() => { void run(loadAlerts); }, [loadAlerts, run]);
  useEffect(() => { void run(loadRules); }, [loadRules, run]);
  const select = (a: AlertRecord) => void run(async () => { setSelected(await socApi.alert(a.id)); setNote(""); });
  const reload = async () => { await loadAlerts(); if (selected) setSelected(await socApi.alert(selected.alert.id)); };

  return (
    <>
      <Section title="Threat detections">
        <div className="soc-filters">
          <label>Status
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="active">Open or acknowledged</option><option value="open">Open</option><option value="acknowledged">Acknowledged</option>
              <option value="false_positive">False positive</option><option value="resolved">Resolved</option><option value="">All</option>
            </select>
          </label>
          <SeveritySelect value={severity} onChange={setSeverity}/>
          <RangeSelect value={range} onChange={setRange}/>
        </div>
        {node}
        <div className="soc-split">
          <div><AlertTable alerts={alerts} onSelect={select} selectedId={selected?.alert.id}/></div>
          {selected && (
            <div className="soc-inspector">
              <h3><SeverityBadge severity={selected.alert.severity}/> {selected.alert.title}</h3>
              <p className="soc-muted">First {formatMs(selected.alert.first_ms)} · last {formatMs(selected.alert.last_ms)} · {selected.alert.event_count} event(s)</p>
              <AlertEvidence alert={selected.alert}/>
              {selected.alert.incident_id && <button className="ws-button ws-button-secondary" onClick={() => openIncident(selected.alert.incident_id!)}>Open incident</button>}
              {(selected.alert.status === "open" || selected.alert.status === "acknowledged") && (
                <div className="soc-form">
                  {selected.alert.status === "open" && <button className="ws-button ws-button-primary" onClick={() => void run(() => socApi.ackAlert(selected.alert.id), () => "Acknowledged.").then(reload)}>Acknowledge</button>}
                  <label>False-positive review note<textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)}/></label>
                  <label>Suppress this rule and group for (days, optional)<input type="number" min={1} max={365} value={suppressDays} onChange={(e) => setSuppressDays(e.target.value)}/></label>
                  <button className="ws-button ws-button-secondary" disabled={!note.trim()} onClick={() => void run(() => socApi.falsePositive(selected.alert.id, note, suppressDays ? Number(suppressDays) : null), () => "Marked as false positive.").then(reload)}>Mark false positive</button>
                </div>
              )}
              <h4>Evidence events</h4>
              {selected.events.map((e) => <EventInspector key={e.id} event={e}/>)}
            </div>
          )}
        </div>
      </Section>
      <Section title="Detection rules">
        <table className="soc-table soc-compact">
          <thead><tr><th>Enabled</th><th>Rule</th><th>Severity</th><th>Type</th><th>ATT&amp;CK</th><th>Open alerts</th><th/></tr></thead>
          <tbody>{rules.map((r) => (
            <tr key={r.definition.id}>
              <td><input type="checkbox" checked={r.enabled} aria-label={`Enable ${r.definition.id}`} onChange={(e) => void run(() => socApi.setRuleEnabled(r.definition.id, e.target.checked)).then(loadRules)}/></td>
              <td><b>{r.definition.name}</b><br/><code>{r.definition.id}</code> v{r.version}{r.builtin ? " · built-in" : " · custom"}
                {r.compile_error && <p className="soc-error">{r.compile_error}</p>}</td>
              <td><SeverityBadge severity={r.definition.severity}/></td>
              <td>{r.definition.sequence ? `sequence (${r.definition.sequence.window_secs}s)` : r.definition.threshold ? `${r.definition.threshold.count} in ${r.definition.threshold.window_secs}s` : "match"}</td>
              <td>{r.definition.mitre.map((m) => m.technique).join(", ") || "—"}</td>
              <td>{r.open_alerts}</td>
              <td>{!r.builtin && <button className="ws-button ws-button-secondary" onClick={() => setRuleText(JSON.stringify(r.definition, null, 2))}>Edit</button>}
                {r.builtin && <button className="ws-button ws-button-secondary" onClick={() => setRuleText(JSON.stringify({ ...r.definition, id: "local." + r.definition.id.slice(3), version: 1 }, null, 2))}>Copy as custom</button>}</td>
            </tr>
          ))}</tbody>
        </table>
        <div className="soc-grid">
          <div className="soc-form">
            <label>Custom rule (JSON, strictly validated; rules cannot run commands)
              <textarea rows={12} spellCheck={false} value={ruleText} onChange={(e) => setRuleText(e.target.value)}
                placeholder={'{"id":"local.example","version":1,"name":"Example","severity":"medium","confidence":0.7,"match":{"all":[{"field":"category","op":"eq","value":"file"}]}}'}/>
            </label>
          </div>
          <div className="soc-form">
            <label>Synthetic test events (not stored)
              <textarea rows={12} spellCheck={false} value={fixtures} onChange={(e) => setFixtures(e.target.value)} placeholder="One schema v1 event per line"/>
            </label>
          </div>
        </div>
        <div className="soc-actions">
          <button className="ws-button ws-button-secondary" disabled={!ruleText.trim() || !fixtures.trim()} onClick={() => void run(async () => {
            const hits = await socApi.testRule(ruleText, fixtures);
            setTestResult(hits.length ? hits.map((h) => `event #${h.event_index}: ${h.fired ? "FIRES" : "matches (threshold/sequence not yet met)"} [${h.group_key}] ${h.matched_conditions.join("; ")}`).join("\n") : "No fixture event matched.");
          })}>Test against fixtures</button>
          <button className="ws-button ws-button-primary" disabled={!ruleText.trim()} onClick={() => void run(() => socApi.saveRule(ruleText), (r) => `Saved ${r.definition.id} v${r.version}.`).then(loadRules)}>Save rule</button>
        </div>
        {testResult && <pre className="soc-json">{testResult}</pre>}
      </Section>
      <Section title="Indicators of compromise (local list)">
        <div className="soc-filters">
          <label>Kind<select value={ioc.kind} onChange={(e) => setIoc({ ...ioc, kind: e.target.value })}>{["sha256", "ip", "domain", "path", "process_name"].map((k) => <option key={k}>{k}</option>)}</select></label>
          <label>Value<input value={ioc.value} onChange={(e) => setIoc({ ...ioc, value: e.target.value })}/></label>
          <label>Severity<select value={ioc.severity} onChange={(e) => setIoc({ ...ioc, severity: e.target.value as Severity })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></label>
          <label>Description<input value={ioc.description} onChange={(e) => setIoc({ ...ioc, description: e.target.value })}/></label>
          <button className="ws-button ws-button-primary" disabled={!ioc.value.trim()} onClick={() => void run(() => socApi.addIoc(ioc.kind, ioc.value, ioc.severity, ioc.description), () => "Indicator added.").then(loadRules)}>Add</button>
        </div>
        {iocs.length === 0 ? <p className="soc-muted">No indicators. Indicators are matched by the built-in IOC rules.</p> : (
          <table className="soc-table soc-compact"><thead><tr><th>Kind</th><th>Value</th><th>Severity</th><th>Source</th><th>Added</th><th/></tr></thead>
            <tbody>{iocs.map((i) => (
              <tr key={String(i.id)}><td>{String(i.kind)}</td><td><code className="soc-wrap">{String(i.value)}</code></td><td>{String(i.severity)}</td><td>{String(i.source)}</td>
                <td>{formatMs(i.added_ms as number)}</td><td><button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.removeIoc(String(i.id))).then(loadRules)}>Remove</button></td></tr>
            ))}</tbody></table>
        )}
      </Section>
    </>
  );
}

// ----------------------------------------------------------------- incidents

function IncidentsView({ focus, onFocus }: { focus: string | null; onFocus: (id: string | null) => void }) {
  const { run, node } = useStatus();
  const [status, setStatus] = useState("active");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [detail, setDetail] = useState<{ detail: IncidentDetail; investigations: InvestigationRecord[]; responses: ResponseRecord[] } | null>(null);
  const [note, setNote] = useState("");
  const [assignee, setAssignee] = useState("");

  const load = useCallback(async () => setIncidents(await socApi.incidents(status || null, severity || null)), [status, severity]);
  const loadDetail = useCallback(async (id: string) => {
    const d = await socApi.incident(id);
    setDetail(d);
    setAssignee(d.detail.incident.assignee ?? "");
  }, []);
  useEffect(() => { void run(load); }, [load, run]);
  useEffect(() => { if (focus) void run(() => loadDetail(focus)); else setDetail(null); }, [focus, loadDetail, run]);

  const inc = detail?.detail.incident;
  const transition = (to: IncidentStatus) => void run(() => socApi.setIncidentStatus(inc!.id, to, note.trim() || null), () => `Incident moved to ${to.replace("_", " ")}.`)
    .then(async (r) => { if (r) { setNote(""); await load(); await loadDetail(inc!.id); } });

  return (
    <>
      <Section title="Incidents">
        <div className="soc-filters">
          <label>Status
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="active">Open, investigating or contained</option>
              {(["open", "investigating", "contained", "resolved", "false_positive"] as const).map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
              <option value="">All</option>
            </select>
          </label>
          <SeveritySelect value={severity} onChange={setSeverity}/>
        </div>
        <IncidentTable incidents={incidents} onSelect={(i) => onFocus(i.id)} selectedId={focus}/>
      </Section>
      {node}
      {detail && inc && (
        <Section title={inc.title} actions={<>
          <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.saveIncidentReport(inc.id), (r) => r ? `Exported to ${r.path} (sha256 ${r.sha256.slice(0, 12)}…).` : "Export cancelled.")}>Export report</button>
          <button className="ws-button ws-button-secondary" onClick={() => onFocus(null)}>Close</button>
        </>}>
          <p><SeverityBadge severity={inc.severity}/> <span className={"soc-state soc-state-" + inc.status}>{inc.status.replace("_", " ")}</span> ·
            asset <code>{inc.asset_id}</code> · confidence {Math.round(inc.confidence * 100)}% · {formatMs(inc.first_ms)} → {formatMs(inc.last_ms)} · <code>{inc.id}</code></p>
          <div className="soc-form soc-inline">
            <label>Note (required to resolve or close as false positive)<textarea rows={2} value={note} onChange={(e) => setNote(e.target.value)}/></label>
            <div className="soc-actions">
              {INCIDENT_TRANSITIONS[inc.status].map((to) => <button key={to} className="ws-button ws-button-secondary" onClick={() => transition(to)}>Move to {to.replace("_", " ")}</button>)}
              <button className="ws-button ws-button-secondary" disabled={!note.trim()} onClick={() => void run(() => socApi.incidentNote(inc.id, note), () => "Note added.").then(() => { setNote(""); return loadDetail(inc.id); })}>Add note</button>
            </div>
            <label>Assignee<input value={assignee} onChange={(e) => setAssignee(e.target.value)}/></label>
            <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.assignIncident(inc.id, assignee.trim() || null), () => "Assignment saved.").then(() => loadDetail(inc.id))}>Save assignee</button>
          </div>
          <div className="soc-grid">
            <div><h3>Timeline ({detail.detail.timeline.length} events)</h3><IncidentTimeline detail={detail.detail}/></div>
            <div>
              <h3>Root-cause candidates</h3>
              <ul className="soc-claims">{detail.detail.root_causes.map((r, i) => <li key={i}><b>{r.kind}</b>: {r.value} <small>({r.basis})</small><span className="soc-refs">{r.event_ids.slice(0, 4).map((e) => <code key={e}>{e}</code>)}</span></li>)}</ul>
              <h3>Lifecycle history</h3><IncidentHistory detail={detail.detail}/>
            </div>
          </div>
          <h3>Correlated detections</h3>
          {detail.detail.alerts.map((a) => <div key={a.id} className="soc-card"><b><SeverityBadge severity={a.severity}/> {a.title}</b> <small>{a.status}</small><AlertEvidence alert={a}/></div>)}
          <h3>Responses</h3>
          {detail.responses.length === 0 ? <p className="soc-muted">No responses proposed for this incident. Use Response &amp; Approvals.</p>
            : <ul>{detail.responses.map((r) => <li key={r.id}><code>{r.action}</code> — {r.state} ({formatMs(r.updated_ms)})</li>)}</ul>}
          <h3>Latest investigation</h3>
          {detail.investigations[0] ? <InvestigationView record={detail.investigations[0]}/> : <p className="soc-muted">Not investigated yet. Use the AI Analyst view.</p>}
        </Section>
      )}
    </>
  );
}

// ----------------------------------------------------------------------- FIM

function FimView({ overview }: { overview: OverviewResponse | null }) {
  const { run, node } = useStatus();
  const [paths, setPaths] = useState<FimPath[]>([]);
  const [path, setPath] = useState("");
  const [recursive, setRecursive] = useState(true);
  const [exclusions, setExclusions] = useState("");
  const [baseline, setBaseline] = useState<{ id: string; rows: Record<string, unknown>[] } | null>(null);
  const [changes, setChanges] = useState<SecurityEvent[]>([]);
  const [realtime, setRealtime] = useState<RealtimeStatus | null>(null);

  const load = useCallback(async () => {
    const [p, e, r] = await Promise.all([socApi.fimPaths(), socApi.events({ category: "file", limit: 100 }), socApi.realtimeStatus()]);
    setPaths(p);
    setChanges(e);
    setRealtime(r);
  }, []);
  useEffect(() => { void run(load); }, [load, run]);
  const task = overview?.tasks.find((t) => t.task === "fim");

  return (
    <>
      <Section title="Monitored paths" actions={<button className="ws-button ws-button-primary" disabled={!overview?.local_asset_id || paths.length === 0}
        onClick={() => void run(() => socApi.runTask("fim"), (r) => r.ok ? "Scan completed." : `Scan failed: ${r.error}`).then(load)}>Scan now</button>}>
        <p className="soc-muted">Only the folders listed here are hashed and compared against their baseline. Whole drives are refused, symbolic links are recorded but never followed,
          and each path is limited to 20,000 files and 64 MiB per hashed file. While monitoring runs, changes are picked up in real time from the operating system
          and every path is also rescanned{task ? ` every ${task.interval_secs}s (last scan ${formatMs(task.last_success_ms)})` : ""} to reconcile anything a watcher missed.</p>
        <RealtimeStatusPanel status={realtime}/>
        {node}
        <div className="soc-filters">
          <label>Folder or file<input value={path} onChange={(e) => setPath(e.target.value)} placeholder="Absolute path"/></label>
          <button className="ws-button ws-button-secondary" onClick={() => void socApi.pickFolder().then((p) => p && setPath(p))}>Browse…</button>
          <label className="soc-check"><input type="checkbox" checked={recursive} onChange={(e) => setRecursive(e.target.checked)}/> Include subfolders</label>
          <label>Exclusions (comma separated, e.g. *.log, cache)<input value={exclusions} onChange={(e) => setExclusions(e.target.value)}/></label>
          <button className="ws-button ws-button-primary" disabled={!path.trim()} onClick={() => void run(() => socApi.fimAdd(path, recursive, exclusions.split(",").map((s) => s.trim()).filter(Boolean)),
            (p) => `Monitoring ${p.path}. The first scan records its baseline.`).then(() => { setPath(""); return load(); })}>Add</button>
        </div>
        {paths.length === 0 ? <p className="soc-muted">No paths are monitored.</p> : (
          <table className="soc-table soc-compact">
            <thead><tr><th>Enabled</th><th>Path</th><th>Subfolders</th><th>Exclusions</th><th>Files in baseline</th><th>Last scan</th><th/></tr></thead>
            <tbody>{paths.map((p) => (
              <tr key={p.id}>
                <td><input type="checkbox" checked={p.enabled} aria-label={`Enable ${p.path}`} onChange={(e) => void run(() => socApi.fimSetEnabled(p.id, e.target.checked)).then(load)}/></td>
                <td className="soc-wrap"><code>{p.path}</code></td><td>{p.recursive ? "yes" : "no"}</td><td>{p.exclusions.join(", ") || "—"}</td>
                <td>{p.last_file_count ?? "not scanned"}</td><td>{formatMs(p.last_scan_ms)}</td>
                <td className="soc-actions">
                  <button className="ws-button ws-button-secondary" onClick={() => void run(async () => setBaseline({ id: p.id, rows: await socApi.fimBaseline(p.id) }))}>Baseline</button>
                  <button className="ws-button ws-button-danger-ghost" onClick={() => void run(() => socApi.fimRemove(p.id), () => "Path removed; its baseline was deleted.").then(load)}>Remove</button>
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </Section>
      {baseline && (
        <Section title="Baseline" actions={<button className="ws-button ws-button-secondary" onClick={() => setBaseline(null)}>Close</button>}>
          <table className="soc-table soc-compact"><thead><tr><th>File</th><th>Type</th><th>SHA-256</th><th>Size</th><th>Read-only</th><th>Mode</th></tr></thead>
            <tbody>{baseline.rows.slice(0, 1000).map((b) => (
              <tr key={String(b.file_path)}><td className="soc-wrap">{String(b.file_path)}</td><td>{String(b.kind)}{b.link_target ? ` → ${String(b.link_target)}` : ""}</td>
                <td><code>{b.sha256 ? String(b.sha256).slice(0, 16) + "…" : "not hashed"}</code></td><td>{String(b.size)}</td><td>{b.readonly ? "yes" : "no"}</td><td>{b.mode == null ? "—" : Number(b.mode).toString(8)}</td></tr>
            ))}</tbody></table>
        </Section>
      )}
      <Section title="Recent file integrity events"><EventTable events={changes}/></Section>
    </>
  );
}

// ------------------------------------------------------------------- posture

function PostureView({ overview }: { overview: OverviewResponse | null }) {
  const { run, node } = useStatus();
  const asset = overview?.local_asset_id ?? null;
  const [posture, setPosture] = useState<PostureFinding[]>([]);
  const [vulns, setVulns] = useState<{ observations: VulnObservation[]; advisories: number }>({ observations: [], advisories: 0 });
  const [includeFixed, setIncludeFixed] = useState(false);
  const [feeds, setFeeds] = useState<FeedOverview | null>(null);
  const load = useCallback(async () => {
    if (!asset) return;
    const [p, v, f] = await Promise.all([socApi.posture(asset), socApi.vulnerabilities(asset, includeFixed), socApi.feedStates()]);
    setPosture(p);
    setVulns(v);
    setFeeds(f);
  }, [asset, includeFixed]);
  useEffect(() => { void run(load); }, [load, run]);
  if (!asset) return <p className="soc-muted">Enroll this machine first (Overview).</p>;
  const vulnTask = overview?.tasks.find((t) => t.task === "vulnerabilities");
  const summary = vulnTask?.last_summary as { coverage_note?: string; correlation?: { coverage_note?: string } } | null | undefined;
  const coverage = summary?.correlation?.coverage_note ?? summary?.coverage_note;
  return (
    <>
      {node}
      <Section title="Security configuration assessment" actions={<button className="ws-button ws-button-primary" onClick={() => void run(() => socApi.runTask("posture"), (r) => r.ok ? "Assessment completed." : `Failed: ${r.error}`).then(load)}>Assess now</button>}>
        {posture.length === 0 ? <p className="soc-muted">Not assessed yet.</p> : (
          <table className="soc-table soc-compact"><thead><tr><th>Status</th><th>Check</th><th>Severity</th><th>Evidence</th><th>CWE</th><th>Observed</th></tr></thead>
            <tbody>{posture.map((p) => (
              <tr key={p.check_id}><td><span className={"soc-state soc-state-" + (p.status === "pass" ? "resolved" : p.status === "fail" ? "open" : "unsupported")}>{p.status}</span></td>
                <td>{p.title}<br/><code>{p.check_id}</code></td><td><SeverityBadge severity={p.severity}/></td><td className="soc-wrap">{p.evidence}</td><td>{p.cwe ?? "—"}</td><td>{formatMs(p.observed_ms)}</td></tr>
            ))}</tbody></table>
        )}
        <p className="soc-muted">"unknown" means the check could not be evaluated with the current rights or output format; it is not a pass.</p>
      </Section>
      <Section title="Software vulnerabilities" actions={<>
        <label className="soc-check"><input type="checkbox" checked={includeFixed} onChange={(e) => setIncludeFixed(e.target.checked)}/> Show fixed</label>
        <button className="ws-button ws-button-secondary" onClick={() => void run(async () => {
          const path = await socApi.pickAdvisoryFile();
          if (!path) return "Import cancelled.";
          const r = await socApi.importAdvisories(path);
          return `Imported ${r.import.imported} advisories from ${r.import.source}${r.import.rejected.length ? `; rejected ${r.import.rejected.length}` : ""}.`;
        }, (m) => m).then(load)}>Import advisory feed…</button>
        <button className="ws-button ws-button-primary" onClick={() => void run(() => socApi.runTask("vulnerabilities"), (r) => r.ok ? "Correlation completed." : `Failed: ${r.error}`).then(load)}>Re-assess</button>
      </>}>
        <p className="soc-muted">{vulns.advisories} advisories cached. Matching is local and version-aware against the collected software inventory. {coverage ?? ""}
          {vulns.advisories === 0 && " Without advisory data, installed software is not assessed — this is not a clean result."}</p>
        {feeds && (
          <div className="soc-feed">
            <FeedStatusTable feeds={feeds}/>
            <div className="soc-filters">
              <label className="soc-check"><input type="checkbox" checked={feeds.online_updates}
                onChange={(e) => void run(() => socApi.setSetting("osv_online_updates", e.target.checked ? "true" : "false"),
                  () => e.target.checked ? "Online updates enabled: installed package names and versions will be sent to OSV.dev." : "Online updates disabled.").then(load)}/>
                {" "}Download advisories from OSV.dev (sends installed package names and versions to OSV.dev)</label>
              <button className="ws-button ws-button-secondary" disabled={!feeds.online_updates || !feeds.ecosystem}
                onClick={() => void run(() => socApi.refreshFeed(), (r) => `Queried ${r.feed.packages_queried} source packages; stored ${r.feed.advisories_stored} advisories; ${r.correlation.open_findings} open findings.`).then(load)}>Update advisories now</button>
            </div>
          </div>
        )}
        {vulns.observations.length === 0 ? <p className="soc-muted">No vulnerability observations.</p> : (
          <table className="soc-table soc-compact"><thead><tr><th>Risk</th><th>Severity</th><th>Package</th><th>Advisory</th><th>CVE / CWE</th><th>Status</th><th>Evidence</th><th/></tr></thead>
            <tbody>{vulns.observations.map((v) => (
              <tr key={v.id}><td>{v.risk_score.toFixed(1)}</td><td><SeverityBadge severity={v.severity}/></td><td>{v.package} {v.installed_version}</td>
                <td>{v.advisory_id}<br/><small>{v.summary}</small></td><td>{[...v.cve, ...v.cwe].join(", ") || "—"}</td><td>{v.status}</td>
                <td className="soc-wrap"><small>source {v.advisory_source}, imported {formatMs(v.advisory_imported_ms)}; matched {JSON.stringify(v.evidence.matched_range)}</small></td>
                <td>{v.status !== "fixed" && <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.setVulnerabilityStatus(v.id, v.status === "accepted" ? "open" : "accepted")).then(load)}>{v.status === "accepted" ? "Reopen" : "Accept risk"}</button>}</td></tr>
            ))}</tbody></table>
        )}
      </Section>
    </>
  );
}

// ------------------------------------------------------------------- analyst

function AnalystView({ openIncident }: { openIncident: (id: string) => void }) {
  const { run, node } = useStatus();
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [record, setRecord] = useState<InvestigationRecord | null>(null);
  const [model, setModel] = useState<{ available: boolean; detail: string } | null>(null);
  const [useModel, setUseModel] = useState(false);
  useEffect(() => { void run(async () => {
    setModel(await socApi.analystModelStatus());
    const list = await socApi.incidents(null, null);
    setIncidents(list);
    setSelected((s) => s || list[0]?.id || "");
  }); }, [run]);
  useEffect(() => {
    if (!selected) return;
    void run(async () => setRecord((await socApi.incident(selected)).investigations[0] ?? null));
  }, [selected, run]);
  return (
    <Section title="Evidence-aware AI cybersecurity analyst">
      <p className="soc-muted">The analyst builds every statement from persisted events, detections, posture and vulnerability records and cites their ids.
        Optionally, a model running on this machine (CODETWIN_MODEL_ENDPOINT on loopback) may add hypotheses; each must cite real evidence ids or it is rejected,
        the model has no tools, and security evidence is never sent off this machine.</p>
      {model && <p className={model.available ? "soc-ok" : "soc-muted"}>{model.available ? model.detail : `No local model: ${model.detail}`}</p>}
      <div className="soc-filters">
        <label>Incident
          <select value={selected} onChange={(e) => setSelected(e.target.value)}>
            {incidents.length === 0 && <option value="">No incidents</option>}
            {incidents.map((i) => <option key={i.id} value={i.id}>[{i.severity}] {i.title} — {i.status}</option>)}
          </select>
        </label>
        <label className="soc-check"><input type="checkbox" disabled={!model?.available} checked={useModel && Boolean(model?.available)} onChange={(e) => setUseModel(e.target.checked)}/> Add local-model hypotheses</label>
        <button className="ws-button ws-button-primary" disabled={!selected} onClick={() => void run(() => socApi.investigate(selected, useModel && Boolean(model?.available)), (r) => `Investigation ${r.id} stored${r.rejected_claims ? `; ${r.rejected_claims} unsupported model claim(s) rejected` : ""}.`).then((r) => r && setRecord(r))}>Investigate</button>
        {selected && <button className="ws-button ws-button-secondary" onClick={() => openIncident(selected)}>Open incident</button>}
      </div>
      {node}
      {record ? <InvestigationView record={record}/> : selected && <p className="soc-muted">No investigation stored for this incident yet.</p>}
    </Section>
  );
}

// ------------------------------------------------------------------ response

const ACTION_HELP: Record<string, string> = {
  quarantine_file: "Move a file inside a monitored path into CodeTwin's quarantine folder (reversible).",
  fim_rebaseline: "Accept the current state of a monitored path as its new baseline (reversible).",
  suppress_detection: "Stop alerting for one rule and group for 1-90 days (reversible).",
  add_ioc: "Add an indicator to the local list (reversible).",
};

function ResponseView() {
  const { run, node } = useStatus();
  const [data, setData] = useState<{ responses: ResponseRecord[]; refusals: { response_id: string; at_ms: number; actor: string; event: string; detail: string }[]; allowed_actions: string[] } | null>(null);
  const [action, setAction] = useState("quarantine_file");
  const [target, setTarget] = useState<Record<string, string>>({});
  const [incidentId, setIncidentId] = useState("");
  const [paths, setPaths] = useState<FimPath[]>([]);
  const [confirming, setConfirming] = useState<string | null>(null);
  const load = useCallback(async () => {
    const [d, p] = await Promise.all([socApi.responses(null), socApi.fimPaths()]);
    setData(d);
    setPaths(p);
  }, []);
  useEffect(() => { void run(load); }, [load, run]);
  const fields: Record<string, [string, string][]> = {
    quarantine_file: [["path", "File path (inside a monitored path)"]],
    fim_rebaseline: [["path_id", "Monitored path"]],
    suppress_detection: [["rule_id", "Rule id"], ["group_key", "Group key (from the alert)"], ["days", "Days (1-90)"]],
    add_ioc: [["kind", "Kind (sha256, ip, domain, path, process_name)"], ["value", "Value"], ["description", "Description"]],
  };
  const propose = () => void run(() => {
    const t: Record<string, unknown> = { ...target };
    if (t.days) t.days = Number(t.days);
    return socApi.proposeResponse(action, t, incidentId.trim() || null);
  }, (r) => `Proposed ${r.action}; review the dry-run preview below before approving.`).then((r) => { if (r) setTarget({}); return load(); });

  return (
    <>
      <Section title="Propose a response">
        <p className="soc-muted">Only allowlisted, reversible defensive actions exist. Each starts as a dry-run preview, must be explicitly approved against that exact preview,
          is re-validated before execution, verified afterwards and audited. CodeTwin has no action that kills processes, deletes data, changes accounts or blocks networks.</p>
        <div className="soc-filters">
          <label>Action<select value={action} onChange={(e) => { setAction(e.target.value); setTarget({}); }}>{(data?.allowed_actions ?? Object.keys(ACTION_HELP)).map((a) => <option key={a}>{a}</option>)}</select></label>
          {fields[action]?.map(([key, label]) => key === "path_id" ? (
            <label key={key}>{label}<select value={target[key] ?? ""} onChange={(e) => setTarget({ ...target, [key]: e.target.value })}>
              <option value="">Choose…</option>{paths.map((p) => <option key={p.id} value={p.id}>{p.path}</option>)}</select></label>
          ) : (
            <label key={key}>{label}<input value={target[key] ?? ""} onChange={(e) => setTarget({ ...target, [key]: e.target.value })}/></label>
          ))}
          <label>Incident id (optional)<input value={incidentId} onChange={(e) => setIncidentId(e.target.value)}/></label>
          <button className="ws-button ws-button-primary" onClick={propose}>Preview</button>
        </div>
        <p className="soc-muted">{ACTION_HELP[action]}</p>
        {node}
      </Section>
      <Section title="Responses and approvals">
        {!data || data.responses.length === 0 ? <p className="soc-muted">No responses.</p> : data.responses.map((r) => (
          <div key={r.id} className="soc-card">
            <p><b><code>{r.action}</code></b> <span className={"soc-state soc-state-" + r.state}>{r.state.replace("_", " ")}</span> · requested by {r.requested_by}
              {r.approved_by && <> · approved by {r.approved_by}</>} · {formatMs(r.created_ms)}{r.incident_id && <> · incident <code>{r.incident_id}</code></>}</p>
            <h4>Dry-run preview <small><code>{r.preview_sha256.slice(0, 16)}…</code></small></h4>
            <pre className="soc-json">{JSON.stringify(r.preview, null, 2)}</pre>
            {r.result && <><h4>Result</h4><pre className="soc-json">{JSON.stringify(r.result, null, 2)}</pre></>}
            <div className="soc-actions">
              {r.state === "proposed" && (confirming === r.id ? (
                <>
                  <span>Approve exactly this preview?</span>
                  <button className="ws-button ws-button-primary" onClick={() => void run(() => socApi.approveResponse(r.id, r.preview_sha256), () => "Approved.").then(() => { setConfirming(null); return load(); })}>Confirm approval</button>
                  <button className="ws-button ws-button-secondary" onClick={() => setConfirming(null)}>Back</button>
                </>
              ) : <button className="ws-button ws-button-primary" onClick={() => setConfirming(r.id)}>Approve…</button>)}
              {r.state === "proposed" && <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.rejectResponse(r.id, "rejected by analyst"), () => "Rejected.").then(load)}>Reject</button>}
              {r.state === "approved" && <button className="ws-button ws-button-primary" onClick={() => void run(() => socApi.executeResponse(r.id), (x) => x.state === "succeeded" ? "Executed and verified." : `Execution ${x.state}: ${JSON.stringify(x.result)}`).then(load)}>Execute</button>}
              {(r.state === "proposed" || r.state === "approved") && <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.cancelResponse(r.id), () => "Cancelled.").then(load)}>Cancel</button>}
              {r.state === "succeeded" && <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.rollbackResponse(r.id), () => "Rolled back and verified.").then(load)}>Roll back</button>}
            </div>
            <details><summary>Audit trail ({r.audit.length})</summary>
              <ul>{r.audit.map((a, i) => <li key={i}>{formatMs(a.at_ms)} <b>{a.event}</b> by {a.actor}: {a.detail}</li>)}</ul>
            </details>
          </div>
        ))}
      </Section>
      {data && data.refusals.length > 0 && (
        <Section title="Refused requests">
          <ul>{data.refusals.map((r, i) => <li key={i}>{formatMs(r.at_ms)} <b>{r.event}</b> by {r.actor}: {r.detail}</li>)}</ul>
        </Section>
      )}
    </>
  );
}

// ---------------------------------------------------------------- monitoring

function MonitoringView({ overview, refresh }: { overview: OverviewResponse | null; refresh: () => Promise<void> }) {
  const { run, node } = useStatus();
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [notifications, setNotifications] = useState<NotificationRecord[]>([]);
  const [edit, setEdit] = useState<Record<string, string>>({});
  const [service, setService] = useState<ServiceStatus | null>(null);
  const [channels, setChannels] = useState<ChannelRecord[]>([]);
  const load = useCallback(async () => {
    const [s, n, c, svc] = await Promise.all([socApi.settings(), socApi.notifications(true), socApi.channels(), socApi.serviceStatus()]);
    setSettings(s);
    setNotifications(n);
    setChannels(c);
    setService(svc);
  }, []);
  useEffect(() => { void run(load); }, [load, run]);
  if (!overview) return <p className="soc-muted">Loading…</p>;
  const enrolled = Boolean(overview.local_asset_id);
  return (
    <>
      <Section title="Monitoring" actions={enrolled && (overview.desktop_monitor_running
        ? <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.stopDesktopMonitor(), () => "Stopping desktop monitoring.").then(refresh)}>Stop desktop monitoring</button>
        : <button className="ws-button ws-button-primary" onClick={() => void run(() => socApi.startDesktopMonitor(), () => "Desktop monitoring started; it stops when CodeTwin closes.").then(refresh)}>Start monitoring while open</button>)}>
        <MonitoringBanner data={overview}/>
        {node}
        <ServiceStatusLine status={service}/>
        <p className="soc-muted">For monitoring that continues when this window is closed, install the background agent from an administrator prompt:
          on Windows <code>codetwin-agent service install</code> (shows the plan) then <code>codetwin-agent service install --confirm</code>;
          on Linux apply the unit printed by <code>codetwin-agent service-unit</code>. The agent never elevates itself and reports its rights here.</p>
        <TaskTable tasks={overview.tasks} actions={(task) => {
          const t = overview.tasks.find((x) => x.task === task)!;
          return (
            <span className="soc-actions">
              <input type="number" min={10} aria-label={`${task} interval seconds`} className="soc-narrow" value={edit[task] ?? String(t.interval_secs)} onChange={(e) => setEdit({ ...edit, [task]: e.target.value })}/>
              <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.configureTask(task, t.enabled, Number(edit[task] ?? t.interval_secs)), () => `Saved ${task}.`).then(refresh)}>Save</button>
              <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.configureTask(task, !t.enabled, t.interval_secs)).then(refresh)}>{t.enabled ? "Disable" : "Enable"}</button>
              <button className="ws-button ws-button-secondary" disabled={!enrolled} onClick={() => void run(() => socApi.runTask(task), (r) => r.ok ? `${task} completed.` : `${task} failed: ${r.error}`).then(refresh)}>Run now</button>
            </span>
          );
        }}/>
      </Section>
      <Section title="Retention and alerting settings">
        <div className="soc-filters">
          {[["event_retention_days", "Event retention (days)"], ["max_events", "Maximum stored events"], ["correlation_window_secs", "Incident correlation window (seconds)"]].map(([key, label]) => (
            <label key={key}>{label}<input type="number" value={edit["s:" + key] ?? settings[key] ?? ""} onChange={(e) => setEdit({ ...edit, ["s:" + key]: e.target.value })}/></label>
          ))}
          <label>Toast notifications from
            <select value={edit["s:desktop_notification_min_severity"] ?? settings.desktop_notification_min_severity ?? "high"} onChange={(e) => setEdit({ ...edit, "s:desktop_notification_min_severity": e.target.value })}>
              {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </label>
          <button className="ws-button ws-button-primary" onClick={() => void run(async () => {
            for (const [k, v] of Object.entries(edit)) if (k.startsWith("s:")) await socApi.setSetting(k.slice(2), v);
            return "Settings saved.";
          }, (m) => m).then(load)}>Save settings</button>
          <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.applyRetention(), (r) => `Retention applied: ${r.events_deleted} events, ${r.alerts_deleted} alerts, ${r.notifications_deleted} notifications removed. Events referenced by alerts are kept.`)}>Apply retention now</button>
        </div>
      </Section>
      <ChannelsSection channels={channels} reload={load}/>
      <Section title="Notification delivery history">
        <p className="soc-muted">Every incident and escalation is recorded here; each channel delivers those at or above its own severity, with up to three attempts.</p>
        {notifications.length === 0 ? <p className="soc-muted">No notifications.</p> : (
          <table className="soc-table soc-compact"><thead><tr><th>Created</th><th>Severity</th><th>Title</th><th>Deliveries</th><th>Acknowledged</th></tr></thead>
            <tbody>{notifications.map((n) => (
              <tr key={n.id}><td>{formatMs(n.created_ms)}</td><td><SeverityBadge severity={n.severity}/></td><td className="soc-wrap">{n.title}</td>
                <td className="soc-wrap">{n.deliveries.map((d) => `${d.channel} #${d.attempt} ${d.state}${d.error ? ` (${d.error})` : ""}`).join("; ")}</td>
                <td>{n.acknowledged_ms ? `${formatMs(n.acknowledged_ms)} by ${n.acknowledged_by}` : <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.ackNotification(n.id)).then(load)}>Acknowledge</button>}</td></tr>
            ))}</tbody></table>
        )}
      </Section>
    </>
  );
}

const EMPTY_CHANNEL = { name: "", kind: "webhook", severity: "high", url: "", signingKey: "", env: "", host: "", port: "587", security: "starttls", from: "", to: "", username: "", password: "" };

/** Add, test, enable and remove delivery channels. Secrets go straight to the
 *  backend, which stores them in the OS credential store; they are never shown again. */
function ChannelsSection({ channels, reload }: { channels: ChannelRecord[]; reload: () => Promise<void> }) {
  const { run, node } = useStatus();
  const [f, setF] = useState(EMPTY_CHANNEL);
  const set = (k: keyof typeof EMPTY_CHANNEL) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const add = () => {
    let config: ChannelConfig;
    let secret: { value?: string; signing_key?: string; env?: string } | null = null;
    if (f.kind === "webhook") {
      config = { kind: "webhook" };
      secret = f.env ? { env: f.env } : { value: f.url, signing_key: f.signingKey || undefined };
    } else if (f.kind === "email") {
      config = { kind: "email", host: f.host, port: Number(f.port), security: f.security as "starttls" | "tls" | "none", from: f.from,
        to: f.to.split(",").map((t) => t.trim()).filter(Boolean), username: f.username || null };
      secret = f.env ? { env: f.env } : f.password ? { value: f.password } : null;
    } else {
      config = { kind: "os" };
    }
    return socApi.addChannel(f.name, f.severity as Severity, config, secret);
  };
  return (
    <Section title="Alert delivery channels">
      <p className="soc-muted">Webhooks must use HTTPS and can be signed (HMAC-SHA256 header <code>X-CodeTwin-Signature</code>); email uses SMTP with TLS.
        Webhook URLs, signing keys and SMTP passwords are kept in the operating system's credential store (or read from a <code>CODETWIN_SOC_*</code> environment variable for a headless agent), never in the database or logs.
        Operating-system notifications are shown by this app while it is open.</p>
      {node}
      <ChannelTable channels={channels} actions={(c) => (
        <span className="soc-actions">
          <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.testChannel(c.id), (r) => r.delivered ? `Test delivered via ${c.name}.` : `Test failed: ${r.error}`).then(reload)}>Send test</button>
          <button className="ws-button ws-button-secondary" onClick={() => void run(() => socApi.updateChannel(c.id, !c.enabled, c.min_severity)).then(reload)}>{c.enabled ? "Disable" : "Enable"}</button>
          <button className="ws-button ws-button-danger-ghost" onClick={() => void run(() => socApi.removeChannel(c.id), () => `${c.name} removed with its stored secret.`).then(reload)}>Remove</button>
        </span>
      )}/>
      <div className="soc-filters">
        <label>Name<input value={f.name} onChange={set("name")}/></label>
        <label>Type<select value={f.kind} onChange={set("kind")}><option value="webhook">Webhook</option><option value="email">Email</option><option value="os">OS notification</option></select></label>
        <label>From severity<select value={f.severity} onChange={set("severity")}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></label>
        {f.kind === "webhook" && <>
          <label>HTTPS URL<input type="password" autoComplete="off" value={f.url} onChange={set("url")} placeholder="https://…"/></label>
          <label>Signing key (optional, 16+ chars)<input type="password" autoComplete="off" value={f.signingKey} onChange={set("signingKey")}/></label>
        </>}
        {f.kind === "email" && <>
          <label>SMTP host<input value={f.host} onChange={set("host")}/></label>
          <label>Port<input type="number" className="soc-narrow" value={f.port} onChange={set("port")}/></label>
          <label>Security<select value={f.security} onChange={set("security")}><option value="starttls">STARTTLS</option><option value="tls">TLS</option><option value="none">none (local relay only)</option></select></label>
          <label>From<input value={f.from} onChange={set("from")}/></label>
          <label>To (comma separated)<input value={f.to} onChange={set("to")}/></label>
          <label>Username (optional)<input value={f.username} onChange={set("username")}/></label>
          <label>Password<input type="password" autoComplete="off" value={f.password} onChange={set("password")}/></label>
        </>}
        {f.kind !== "os" && <label>…or secret from environment variable<input value={f.env} onChange={set("env")} placeholder="CODETWIN_SOC_…"/></label>}
        <button className="ws-button ws-button-primary" disabled={!f.name.trim()} onClick={() => void run(add, (c) => `Channel ${c.name} added.`).then((c) => { if (c) setF(EMPTY_CHANNEL); return reload(); })}>Add channel</button>
      </div>
    </Section>
  );
}
