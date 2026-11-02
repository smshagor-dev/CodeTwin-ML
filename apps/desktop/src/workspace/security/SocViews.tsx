import type { ReactNode } from "react";

import {
  channelTarget,
  formatAgo,
  formatMs,
  monitoringStatus,
  SEVERITIES,
  sumCounts,
  type AlertRecord,
  type Capability,
  type ChannelRecord,
  type Claim,
  type FeedOverview,
  type IncidentDetail,
  type IncidentRecord,
  type InvestigationRecord,
  type OverviewResponse,
  type RealtimeStatus,
  type SecurityEvent,
  type ServiceStatus,
  type Severity,
} from "./socApi";

/** Presentational SOC components. They render only the records they are given. */

export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={"soc-sev soc-sev-" + severity}>{severity}</span>;
}

export function MonitoringBanner({ data, now }: { data: OverviewResponse; now?: number }) {
  const status = monitoringStatus(data, now);
  return (
    <div className={"soc-monitor soc-monitor-" + status.state} role="status">
      <span className="soc-monitor-dot" aria-hidden="true"/>
      <div><strong>{status.label}</strong><small>{status.detail}</small></div>
    </div>
  );
}

function Metric({ label, value, tone }: { label: string; value: ReactNode; tone?: string }) {
  return <div className={"soc-metric" + (tone ? " soc-metric-" + tone : "")}><strong>{value}</strong><small>{label}</small></div>;
}

export function OverviewCards({ data }: { data: OverviewResponse }) {
  const o = data.overview;
  return (
    <div className="soc-metrics">
      <Metric label="Open incidents" value={sumCounts(o.open_incidents_by_severity)} tone={sumCounts(o.open_incidents_by_severity, "high") ? "critical" : undefined}/>
      <Metric label="Open alerts (high+)" value={sumCounts(o.open_alerts_by_severity, "high")} tone={sumCounts(o.open_alerts_by_severity, "high") ? "high" : undefined}/>
      <Metric label="Open alerts" value={sumCounts(o.open_alerts_by_severity)}/>
      <Metric label="Events (24h)" value={o.events_24h}/>
      <Metric label="Enrolled assets" value={o.assets}/>
      <Metric label="Monitored FIM paths" value={o.fim_paths}/>
      <Metric label="Open vulnerabilities" value={o.open_vulnerabilities}/>
      <Metric label="Failing hardening checks" value={o.failing_posture_checks}/>
    </div>
  );
}

export function SeverityBreakdown({ title, counts }: { title: string; counts: Partial<Record<Severity, number>> }) {
  const total = sumCounts(counts);
  return (
    <div className="soc-breakdown">
      <h3>{title}</h3>
      {total === 0 ? <p className="soc-muted">None recorded.</p> : (
        <ul>
          {[...SEVERITIES].reverse().map((s) => (
            <li key={s}>
              <SeverityBadge severity={s}/>
              <span className="soc-bar"><span style={{ width: `${Math.round(((counts[s] ?? 0) / total) * 100)}%` }} className={"soc-bar-" + s}/></span>
              <b>{counts[s] ?? 0}</b>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function EventTable({ events, onSelect, selectedId }: { events: SecurityEvent[]; onSelect?: (e: SecurityEvent) => void; selectedId?: string | null }) {
  if (!events.length) return <p className="soc-muted">No events match these filters.</p>;
  return (
    <table className="soc-table">
      <thead><tr><th>Time</th><th>Severity</th><th>Asset</th><th>Source</th><th>Event</th><th>Summary</th></tr></thead>
      <tbody>
        {events.map((e) => (
          <tr key={e.id} className={selectedId === e.id ? "selected" : ""} onClick={() => onSelect?.(e)} tabIndex={0}
            onKeyDown={(k) => { if (k.key === "Enter") onSelect?.(e); }}>
            <td>{formatMs(e.event_ms)}</td>
            <td><SeverityBadge severity={e.severity}/></td>
            <td>{e.asset_id}</td>
            <td>{e.source_kind}/{e.collector}</td>
            <td><code>{e.category}:{e.action}</code></td>
            <td className="soc-wrap">{e.summary}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function EventInspector({ event }: { event: SecurityEvent }) {
  return (
    <div className="soc-inspector">
      <h3>{event.summary}</h3>
      <dl className="soc-dl">
        <dt>Event id</dt><dd><code>{event.id}</code></dd>
        <dt>Observed</dt><dd>{formatMs(event.event_ms)}</dd>
        <dt>Ingested</dt><dd>{formatMs(event.ingested_ms)}</dd>
        <dt>Provenance</dt><dd>{event.source_kind} source, collector <code>{event.collector}</code>, asset <code>{event.asset_id}</code>, schema v{event.schema_version}</dd>
        <dt>Dedup key</dt><dd><code className="soc-wrap">{event.dedup_key}</code></dd>
        {event.redacted.length > 0 && <><dt>Redacted</dt><dd>{event.redacted.join(", ")} (values removed before storage)</dd></>}
      </dl>
      <pre className="soc-json">{JSON.stringify(event.fields, null, 2)}</pre>
    </div>
  );
}

export function AlertTable({ alerts, onSelect, selectedId }: { alerts: AlertRecord[]; onSelect?: (a: AlertRecord) => void; selectedId?: string | null }) {
  if (!alerts.length) return <p className="soc-muted">No detections match these filters.</p>;
  return (
    <table className="soc-table">
      <thead><tr><th>Last seen</th><th>Severity</th><th>Detection</th><th>Rule</th><th>ATT&amp;CK</th><th>Events</th><th>Status</th></tr></thead>
      <tbody>
        {alerts.map((a) => (
          <tr key={a.id} className={selectedId === a.id ? "selected" : ""} onClick={() => onSelect?.(a)} tabIndex={0}
            onKeyDown={(k) => { if (k.key === "Enter") onSelect?.(a); }}>
            <td>{formatMs(a.last_ms)}</td>
            <td><SeverityBadge severity={a.severity}/></td>
            <td className="soc-wrap">{a.title}</td>
            <td><code>{a.rule_id}</code> v{a.rule_version}</td>
            <td>{a.mitre.map((m) => m.technique).join(", ") || "—"}</td>
            <td>{a.event_count}</td>
            <td><span className={"soc-state soc-state-" + a.status}>{a.status.replace("_", " ")}</span></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function AlertEvidence({ alert }: { alert: AlertRecord }) {
  return (
    <div className="soc-evidence">
      <p><strong>Deterministic evidence</strong> — rule <code>{alert.evidence.rule_id}</code> v{alert.evidence.rule_version}
        {" "}(definition <code>{alert.evidence.rule_sha256.slice(0, 12)}…</code>), group <code>{alert.group_key}</code>, confidence {Math.round(alert.confidence * 100)}%.</p>
      <ul>{alert.evidence.matched_conditions.map((c, i) => <li key={i}><code className="soc-wrap">{c}</code></li>)}</ul>
      {alert.mitre.length > 0 && <p>ATT&amp;CK: {alert.mitre.map((m) => `${m.technique} ${m.name} (${m.tactic})`).join("; ")}</p>}
      {alert.review_note && <p>Review: {alert.review_note} — {alert.acknowledged_by}</p>}
    </div>
  );
}

export function IncidentTable({ incidents, onSelect, selectedId }: { incidents: IncidentRecord[]; onSelect?: (i: IncidentRecord) => void; selectedId?: string | null }) {
  if (!incidents.length) return <p className="soc-muted">No incidents match these filters.</p>;
  return (
    <table className="soc-table">
      <thead><tr><th>Severity</th><th>Incident</th><th>Asset</th><th>Status</th><th>Alerts</th><th>Assignee</th><th>Last activity</th></tr></thead>
      <tbody>
        {incidents.map((i) => (
          <tr key={i.id} className={selectedId === i.id ? "selected" : ""} onClick={() => onSelect?.(i)} tabIndex={0}
            onKeyDown={(k) => { if (k.key === "Enter") onSelect?.(i); }}>
            <td><SeverityBadge severity={i.severity}/></td>
            <td className="soc-wrap">{i.title}</td>
            <td>{i.asset_id}</td>
            <td><span className={"soc-state soc-state-" + i.status}>{i.status.replace("_", " ")}</span></td>
            <td>{i.alert_count}</td>
            <td>{i.assignee ?? "—"}</td>
            <td>{formatMs(i.last_ms)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function IncidentTimeline({ detail }: { detail: IncidentDetail }) {
  return (
    <ol className="soc-timeline">
      {detail.timeline.map((t) => (
        <li key={t.event.id}>
          <time>{formatMs(t.event.event_ms)}</time>
          <div>
            <SeverityBadge severity={t.event.severity}/> <code>{t.event.category}:{t.event.action}</code> {t.event.summary}
            <small>event <code>{t.event.id}</code> · rules {t.rule_ids.join(", ")}</small>
          </div>
        </li>
      ))}
      {detail.timeline_truncated && <li className="soc-muted">Timeline truncated to the first 500 events.</li>}
    </ol>
  );
}

export function IncidentHistory({ detail }: { detail: IncidentDetail }) {
  return (
    <ul className="soc-history">
      {detail.history.map((h) => (
        <li key={h.id}>
          <time>{formatMs(h.at_ms)}</time> <b>{h.kind}</b> by {h.actor}
          {h.from_value || h.to_value ? <> — {h.from_value ?? "∅"} → {h.to_value ?? "∅"}</> : null}
          {h.note && <p>{h.note}</p>}
        </li>
      ))}
    </ul>
  );
}

function ClaimList({ claims, empty }: { claims: Claim[]; empty?: string }) {
  if (!claims.length) return <p className="soc-muted">{empty ?? "Nothing recorded."}</p>;
  return (
    <ul className="soc-claims">
      {claims.map((c, i) => (
        <li key={i}>{c.text}<span className="soc-refs">{c.evidence.slice(0, 8).map((e) => <code key={e}>{e}</code>)}{c.evidence.length > 8 && <em>+{c.evidence.length - 8}</em>}</span></li>
      ))}
    </ul>
  );
}

export function InvestigationView({ record }: { record: InvestigationRecord }) {
  const r = record.report;
  return (
    <div className="soc-investigation">
      <p className="soc-muted">Generated {formatMs(record.created_ms)} by <code>{record.generator}</code> from {record.evidence_refs} evidence records. Priority score <b>{r.priority.score}</b> — {r.priority.basis}.</p>
      <h4>Summary</h4><ClaimList claims={r.summary}/>
      <h4>Why the detections fired</h4><ClaimList claims={r.why_triggered}/>
      <h4>Affected assets and objects</h4><ClaimList claims={r.affected_assets}/>
      <h4>Root-cause candidates</h4><ClaimList claims={r.root_cause_candidates}/>
      <h4>Suggested investigation steps</h4><ClaimList claims={r.investigation_steps} empty="No playbook steps for these rules."/>
      <h4>Defensive remediation</h4><ClaimList claims={r.remediation} empty="No remediation guidance for these rules."/>
      {r.changes_since_previous.length > 0 && <><h4>Changes since previous investigation</h4><ClaimList claims={r.changes_since_previous}/></>}
      <h4>Model hypotheses <small>(not facts; each cites verified evidence)</small></h4>
      <ClaimList claims={r.hypotheses} empty="No model hypotheses (deterministic report only)."/>
      {r.rejected_claims.length > 0 && (
        <details className="soc-rejected"><summary>{r.rejected_claims.length} model claim(s) rejected</summary>
          <ul>{r.rejected_claims.map((c, i) => <li key={i}>{c.text} — <em>{c.reason}</em></li>)}</ul>
        </details>
      )}
      <h4>Limitations</h4><ul>{r.limitations.map((l, i) => <li key={i}>{l}</li>)}</ul>
    </div>
  );
}

export function CapabilityList({ capabilities, privileged }: { capabilities: Capability[]; privileged: boolean }) {
  return (
    <div>
      <p className="soc-muted">Running {privileged ? "with administrator/root rights" : "without elevation (portable mode); some sources are unavailable"}.</p>
      <table className="soc-table soc-compact">
        <thead><tr><th>Capability</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody>
          {capabilities.map((c) => (
            <tr key={c.id}>
              <td>{c.name}</td>
              <td>{!c.supported ? <span className="soc-state soc-state-unsupported">not implemented</span>
                : c.available ? <span className="soc-state soc-state-resolved">available</span>
                : <span className="soc-state soc-state-open">{c.requires_privilege ? "needs elevation" : "unavailable"}</span>}</td>
              <td className="soc-wrap">{c.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function TaskTable({ tasks, now, actions }: { tasks: OverviewResponse["tasks"]; now?: number; actions?: (task: string) => ReactNode }) {
  return (
    <table className="soc-table soc-compact">
      <thead><tr><th>Collector</th><th>Enabled</th><th>Interval</th><th>Last success</th><th>Last error</th><th>Next due</th>{actions && <th/>}</tr></thead>
      <tbody>
        {tasks.map((t) => (
          <tr key={t.task}>
            <td><code>{t.task}</code>{t.running_since_ms ? " (running)" : ""}</td>
            <td>{t.enabled ? "yes" : "no"}</td>
            <td>{t.interval_secs}s</td>
            <td>{formatAgo(t.last_success_ms, now)}</td>
            <td className="soc-wrap">{t.last_error ? `${t.last_error}${t.consecutive_failures > 1 ? ` (×${t.consecutive_failures})` : ""}` : "—"}</td>
            <td>{t.next_due_ms ? formatMs(t.next_due_ms) : "now"}</td>
            {actions && <td>{actions(t.task)}</td>}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Real-time FIM watcher state, or why there is none. */
export function RealtimeStatusPanel({ status, now }: { status: RealtimeStatus | null; now?: number }) {
  if (!status) {
    return <p className="soc-muted">Real-time file monitoring has not run yet. It starts with desktop monitoring or the background agent; until then, changes are found by periodic scans.</p>;
  }
  const fresh = (now ?? Date.now()) - status.updated_ms < 5 * 60_000;
  return (
    <div className="soc-realtime" role="status">
      <p><strong>Real-time file monitoring</strong> — {fresh ? "active" : `last active ${formatAgo(status.updated_ms, now)}`} ({status.owner}).
        {" "}{status.changes} change(s) in {status.batches} batch(es); {status.overflows} overflow(s) reconciled by full scan; last change {formatAgo(status.last_change_ms, now)}.</p>
      <p className="soc-muted">Watching: {status.watching.length ? status.watching.join(", ") : "nothing"}{status.unwatchable.length ? `. Not watchable (scanned periodically instead): ${status.unwatchable.join(", ")}` : ""}.</p>
      {status.errors.length > 0 && <p className="soc-error">Watcher errors: {status.errors.slice(-3).join("; ")}</p>}
    </div>
  );
}

/** The independently installed background service, never the desktop monitor. */
export function ServiceStatusLine({ status }: { status: ServiceStatus | null }) {
  if (!status) return <p className="soc-muted">Checking background service…</p>;
  const name = status.kind === "windows_service" ? "Windows service CodeTwinEndpointAgent" : "systemd unit codetwin-agent";
  const text = status.error && !status.installed ? `could not be queried (${status.error})`
    : !status.installed ? "is not installed"
    : status.running ? `is running${status.pid ? ` (pid ${status.pid})` : ""}` : `is installed but ${status.state ?? "not running"}`;
  return <p className={status.running ? "soc-ok" : "soc-muted"} role="status">Background agent: {name} {text}.</p>;
}

export function ChannelTable({ channels, actions }: { channels: ChannelRecord[]; actions?: (c: ChannelRecord) => ReactNode }) {
  if (channels.length === 0) return <p className="soc-muted">No delivery channels. Notifications are shown in the app only.</p>;
  return (
    <table className="soc-table soc-compact">
      <thead><tr><th>Channel</th><th>Type</th><th>Delivers to</th><th>From severity</th><th>Secret</th><th>Enabled</th>{actions && <th/>}</tr></thead>
      <tbody>{channels.map((c) => (
        <tr key={c.id}>
          <td>{c.name}</td><td>{c.config.kind}</td><td className="soc-wrap">{channelTarget(c)}</td><td><SeverityBadge severity={c.min_severity}/></td>
          <td>{!c.has_secret ? "none" : c.secret_source === "os_credential_store" ? "OS credential store" : <code>{c.secret_source}</code>}</td>
          <td>{c.enabled ? "yes" : "no"}</td>
          {actions && <td>{actions(c)}</td>}
        </tr>
      ))}</tbody>
    </table>
  );
}

export function FeedStatusTable({ feeds, now }: { feeds: FeedOverview; now?: number }) {
  return (
    <div>
      <p className="soc-muted">Online advisory updates are {feeds.online_updates ? "enabled" : "disabled"}.
        {" "}{feeds.ecosystem ? `This system maps to OSV ecosystem ${feeds.ecosystem}.` : "No OSV distribution ecosystem is available for this operating system; installed software is not assessed from online feeds."}</p>
      {feeds.states.length > 0 && (
        <table className="soc-table soc-compact">
          <thead><tr><th>Source</th><th>Last success</th><th>Freshness</th><th>Packages queried</th><th>Advisories</th><th>Last error</th><th>Digest</th></tr></thead>
          <tbody>{feeds.states.map((f) => (
            <tr key={f.source}><td>{f.source}<br/><small>{f.endpoint}</small></td><td>{formatAgo(f.last_success_ms, now)}</td>
              <td>{f.stale ? <span className="soc-state soc-state-open">stale</span> : <span className="soc-state soc-state-resolved">fresh</span>}</td>
              <td>{f.packages_queried}</td><td>{f.advisories}</td><td className="soc-wrap">{f.last_error ?? "—"}</td>
              <td><code>{f.content_sha256 ? f.content_sha256.slice(0, 12) + "…" : "—"}</code></td></tr>
          ))}</tbody>
        </table>
      )}
    </div>
  );
}
