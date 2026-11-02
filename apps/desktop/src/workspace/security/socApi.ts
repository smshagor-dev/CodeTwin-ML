import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";

/** Native endpoint security (P1) desktop API. Types mirror the Rust serialization in crates/endpoint-security. */

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

export interface SecurityEvent {
  id: string;
  schema_version: number;
  dedup_key: string;
  asset_id: string;
  source_kind: "file" | "host" | "system" | "application" | "agent";
  collector: string;
  category: string;
  action: string;
  severity: Severity;
  event_ms: number;
  ingested_ms: number;
  summary: string;
  fields: Record<string, unknown>;
  redacted: string[];
}

export interface MitreRef { technique: string; tactic: string; name: string }

export interface AlertRecord {
  id: string;
  rule_id: string;
  rule_version: number;
  asset_id: string;
  group_key: string;
  title: string;
  severity: Severity;
  confidence: number;
  status: "open" | "acknowledged" | "false_positive" | "resolved";
  event_count: number;
  first_ms: number;
  last_ms: number;
  mitre: MitreRef[];
  evidence: { kind: string; rule_id: string; rule_version: number; rule_sha256: string; group_key: string; matched_conditions: string[]; trigger_event_id: string; event_ids: string[] };
  incident_id: string | null;
  acknowledged_by: string | null;
  acknowledged_ms: number | null;
  review_note: string | null;
  created_ms: number;
  updated_ms: number;
}

export type IncidentStatus = "open" | "investigating" | "contained" | "resolved" | "false_positive";

export interface IncidentRecord {
  id: string;
  title: string;
  asset_id: string;
  status: IncidentStatus;
  severity: Severity;
  confidence: number;
  assignee: string | null;
  first_ms: number;
  last_ms: number;
  created_ms: number;
  updated_ms: number;
  alert_count: number;
}

export interface HistoryEntry { id: number; at_ms: number; actor: string; kind: string; from_value: string | null; to_value: string | null; note: string | null }
export interface TimelineEntry { event: SecurityEvent; alert_ids: string[]; rule_ids: string[] }
export interface RootCauseCandidate { kind: string; value: string; basis: string; event_ids: string[] }

export interface IncidentDetail {
  incident: IncidentRecord;
  alerts: AlertRecord[];
  timeline: TimelineEntry[];
  timeline_truncated: boolean;
  history: HistoryEntry[];
  root_causes: RootCauseCandidate[];
  related_assets: string[];
}

export interface Claim { text: string; evidence: string[] }
export interface InvestigationReport {
  incident_id: string;
  generator: string;
  generated_ms: number;
  summary: Claim[];
  why_triggered: Claim[];
  affected_assets: Claim[];
  timeline: Claim[];
  root_cause_candidates: Claim[];
  investigation_steps: Claim[];
  remediation: Claim[];
  changes_since_previous: Claim[];
  priority: { score: number; basis: string };
  hypotheses: Claim[];
  rejected_claims: { text: string; reason: string }[];
  evidence_index: string[];
  limitations: string[];
}
export interface InvestigationRecord { id: string; incident_id: string; generator: string; report: InvestigationReport; evidence_refs: number; rejected_claims: number; created_ms: number }

export interface ResponseRecord {
  id: string;
  incident_id: string | null;
  action: string;
  target: Record<string, unknown>;
  state: "proposed" | "approved" | "rejected" | "executing" | "succeeded" | "failed" | "cancelled" | "rolled_back";
  preview: Record<string, unknown>;
  preview_sha256: string;
  requested_by: string;
  approved_by: string | null;
  result: Record<string, unknown> | null;
  rollback: Record<string, unknown> | null;
  created_ms: number;
  updated_ms: number;
  audit: { at_ms: number; actor: string; event: string; detail: string }[];
}

export interface AgentRecord {
  id: string;
  asset_id: string;
  mode: "desktop" | "standalone" | "service";
  privileged: boolean;
  version: string;
  pid: number | null;
  state: "running" | "stopped" | "crashed";
  capabilities: Capability[] | null;
  started_ms: number;
  heartbeat_ms: number;
  stopped_ms: number | null;
  last_error: string | null;
  alive: boolean;
}

export interface AssetRecord {
  id: string;
  hostname: string;
  os: string;
  os_version: string;
  criticality: "low" | "normal" | "high" | "critical";
  enrollment: string;
  enrolled_by: string;
  enrolled_ms: number;
  last_seen_ms: number | null;
  revoked_ms: number | null;
  open_alerts: number;
  open_incidents: number;
}

export interface IngestStat { collector: string; accepted: number; duplicates: number; rejected: number; dropped: number; last_error: string | null; updated_ms: number }

export interface Overview {
  generated_ms: number;
  events_24h: number;
  events_by_severity_24h: Partial<Record<Severity, number>>;
  open_alerts_by_severity: Partial<Record<Severity, number>>;
  open_incidents_by_severity: Partial<Record<Severity, number>>;
  assets: number;
  agents: AgentRecord[];
  background_monitoring_active: boolean;
  unacknowledged_notifications: number;
  ingest: IngestStat[];
  fim_paths: number;
  open_vulnerabilities: number;
  failing_posture_checks: number;
  invalid_rules: [string, string][];
}

export interface TaskState {
  task: string;
  enabled: boolean;
  interval_secs: number;
  running_since_ms: number | null;
  last_run_ms: number | null;
  last_success_ms: number | null;
  last_error: string | null;
  consecutive_failures: number;
  next_due_ms: number;
  last_summary: Record<string, unknown> | null;
}

export interface OverviewResponse {
  overview: Overview;
  local_asset_id: string | null;
  hostname: string;
  desktop_monitor_running: boolean;
  tasks: TaskState[];
}

export interface Capability { id: string; name: string; supported: boolean; requires_privilege: boolean; available: boolean; detail: string }

export interface RuleDefinition {
  id: string;
  version: number;
  name: string;
  description: string;
  severity: Severity;
  confidence: number;
  enabled: boolean;
  mitre: MitreRef[];
  match?: unknown;
  threshold?: { count: number; window_secs: number };
  sequence?: { steps: unknown[]; window_secs: number };
  group_by: string[];
  suppress_secs: number;
  tags: string[];
  playbook: string[];
}
export interface RuleRecord { definition: RuleDefinition; version: number; enabled: boolean; builtin: boolean; sha256: string; updated_ms: number; open_alerts: number; compile_error: string | null }

export interface FimPath { id: string; path: string; recursive: boolean; exclusions: string[]; max_files: number; max_file_bytes: number; enabled: boolean; added_by: string; added_ms: number; last_scan_ms: number | null; last_file_count: number | null }

export interface NotificationRecord {
  id: string;
  severity: Severity;
  title: string;
  body: string;
  incident_id: string | null;
  alert_id: string | null;
  created_ms: number;
  acknowledged_ms: number | null;
  acknowledged_by: string | null;
  deliveries: { channel: string; attempt: number; state: string; error: string | null; at_ms: number }[];
}

export interface PostureFinding { check_id: string; status: "pass" | "fail" | "unknown" | "unsupported"; severity: Severity; title: string; evidence: string; cwe: string | null; observed_ms: number }

export interface VulnObservation {
  id: string; asset_id: string; package: string; installed_version: string; advisory_id: string; severity: Severity;
  risk_score: number; status: "open" | "fixed" | "accepted"; evidence: Record<string, unknown>; first_ms: number; last_ms: number;
  cve: string[]; cwe: string[]; summary: string; advisory_source: string; advisory_imported_ms: number;
}

export interface EventFilter { query?: string; min_severity?: Severity; category?: string; asset_id?: string; since_ms?: number; until_ms?: number; limit?: number; offset?: number }
export interface AlertFilter { status?: string; min_severity?: Severity; asset_id?: string; since_ms?: number; limit?: number }

export interface IngestReport {
  accepted: number;
  duplicates: number;
  rejected: { index: number; reason: string }[];
  dropped: number;
  suppressed: number;
  event_ids: string[];
  alerts_created: string[];
  alerts_updated: string[];
  incidents_created: string[];
  incidents_updated: string[];
  notifications: string[];
}

/** Real-time FIM watcher status, persisted by whoever runs it. */
export interface RealtimeStatus {
  owner: string; started_ms: number; updated_ms: number; watching: string[]; unwatchable: string[];
  notifications: number; batches: number; changes: number; overflows: number; reconciliations: number;
  last_change_ms: number | null; errors: string[];
}

export type ChannelConfig =
  | { kind: "webhook"; display?: string; signed?: boolean }
  | { kind: "email"; host: string; port: number; security: "starttls" | "tls" | "none"; from: string; to: string[]; username?: string | null }
  | { kind: "os" };

/** A delivery channel. Secrets are never returned, only where they live. */
export interface ChannelRecord {
  id: string; name: string; enabled: boolean; min_severity: Severity; config: ChannelConfig;
  has_secret: boolean; secret_source: string | null; created_by: string; created_ms: number; updated_ms: number;
}

export interface ChannelSecret { value?: string; signing_key?: string; env?: string }

export interface FeedState {
  source: string; ecosystem: string; endpoint: string; last_attempt_ms: number | null; last_success_ms: number | null;
  last_error: string | null; packages_queried: number; advisories: number; content_sha256: string | null; stale: boolean;
}

export interface FeedOverview { online_updates: boolean; ecosystem: string | null; states: FeedState[] }

/** The independently installed background service (not the desktop monitor). */
export interface ServiceStatus { kind: "windows_service" | "systemd"; installed?: boolean; running?: boolean; state?: string; pid?: number | null; error?: string }

/** A remote endpoint enrolled with this collector. */
export interface FleetDevice {
  id: string; asset_id: string; hostname: string; os: string; status: "active" | "revoked";
  enrolled_ms: number; last_seen_ms: number | null; events_received: number;
  key_rotated_ms: number | null; revoked_ms: number | null; revoked_by: string | null;
}

/** Where a channel delivers, without revealing secrets. */
export function channelTarget(c: ChannelRecord): string {
  switch (c.config.kind) {
    case "webhook": return `${c.config.display || "webhook"}${c.config.signed ? " (signed)" : ""}`;
    case "email": return `${c.config.to.join(", ")} via ${c.config.host}:${c.config.port} (${c.config.security})`;
    case "os": return "Operating-system notification while CodeTwin is open";
  }
}

export const socApi = {
  overview: () => invoke<OverviewResponse>("soc_overview"),
  capabilities: () => invoke<{ privileged: boolean; os: string; capabilities: Capability[] }>("soc_capabilities"),
  enrollLocal: () => invoke<AssetRecord>("soc_enroll_local"),
  assets: () => invoke<{ assets: AssetRecord[]; agents: AgentRecord[] }>("soc_assets"),
  assetHistory: (assetId: string) =>
    invoke<{ asset: AssetRecord; events: SecurityEvent[]; alerts: AlertRecord[]; incidents: IncidentRecord[] }>("soc_asset_history", { assetId }),
  setAssetCriticality: (assetId: string, criticality: string) => invoke<void>("soc_set_asset_criticality", { assetId, criticality }),
  events: (filter: EventFilter) => invoke<SecurityEvent[]>("soc_events", { filter }),
  importEvents: (text: string) => invoke<IngestReport>("soc_import_events", { text }),
  rules: () => invoke<{ rules: RuleRecord[]; suppressions: Record<string, unknown>[]; iocs: Record<string, unknown>[] }>("soc_rules"),
  saveRule: (definition: string) => invoke<RuleRecord>("soc_save_rule", { definition }),
  setRuleEnabled: (ruleId: string, enabled: boolean) => invoke<void>("soc_set_rule_enabled", { ruleId, enabled }),
  testRule: (definition: string, events: string) =>
    invoke<{ event_index: number; fired: boolean; group_key: string; matched_conditions: string[] }[]>("soc_test_rule", { definition, events }),
  addIoc: (kind: string, value: string, severity: Severity, description: string) => invoke<string>("soc_add_ioc", { kind, value, severity, description }),
  removeIoc: (id: string) => invoke<boolean>("soc_remove_ioc", { id }),
  alerts: (filter: AlertFilter) => invoke<AlertRecord[]>("soc_alerts", { filter }),
  alert: (id: string) => invoke<{ alert: AlertRecord; events: SecurityEvent[] }>("soc_alert", { id }),
  ackAlert: (id: string) => invoke<AlertRecord>("soc_ack_alert", { id }),
  falsePositive: (id: string, note: string, suppressDays: number | null) => invoke<AlertRecord>("soc_false_positive", { id, note, suppressDays }),
  incidents: (status: string | null, minSeverity: Severity | null) => invoke<IncidentRecord[]>("soc_incidents", { status, minSeverity }),
  incident: (id: string) => invoke<{ detail: IncidentDetail; investigations: InvestigationRecord[]; responses: ResponseRecord[] }>("soc_incident", { id }),
  setIncidentStatus: (id: string, status: IncidentStatus, note: string | null) => invoke<IncidentRecord>("soc_set_incident_status", { id, status, note }),
  incidentNote: (id: string, note: string) => invoke<void>("soc_incident_note", { id, note }),
  assignIncident: (id: string, assignee: string | null) => invoke<IncidentRecord>("soc_assign_incident", { id, assignee }),
  exportIncident: (id: string) => invoke<{ sha256: string; report: unknown }>("soc_export_incident", { id }),
  async saveIncidentReport(id: string): Promise<{ path: string; sha256: string; bytes: number } | null> {
    const path = await save({ title: "Export incident report", defaultPath: `codetwin-${id}.json`, filters: [{ name: "JSON", extensions: ["json"] }] });
    return typeof path === "string" ? invoke("soc_save_incident_report", { id, path }) : null;
  },
  async pickFolder(): Promise<string | null> {
    const selected = await open({ directory: true, multiple: false, title: "Choose a folder to monitor for file integrity" });
    return typeof selected === "string" ? selected : null;
  },
  async pickAdvisoryFile(): Promise<string | null> {
    const selected = await open({ directory: false, multiple: false, title: "Choose a CodeTwin advisory feed (JSON)", filters: [{ name: "JSON", extensions: ["json"] }] });
    return typeof selected === "string" ? selected : null;
  },
  investigate: (incidentId: string, useLocalModel: boolean) => invoke<InvestigationRecord>("soc_investigate", { incidentId, useLocalModel }),
  prioritize: () => invoke<{ incident: IncidentRecord; priority: { score: number; basis: string } }[]>("soc_prioritize"),
  fimPaths: () => invoke<FimPath[]>("soc_fim_paths"),
  fimAdd: (path: string, recursive: boolean, exclusions: string[]) => invoke<FimPath>("soc_fim_add", { path, recursive, exclusions }),
  fimRemove: (id: string) => invoke<void>("soc_fim_remove", { id }),
  fimSetEnabled: (id: string, enabled: boolean) => invoke<void>("soc_fim_set_enabled", { id, enabled }),
  fimBaseline: (id: string) => invoke<Record<string, unknown>[]>("soc_fim_baseline", { id }),
  inventory: (assetId: string, kind: string, query: string | null) => invoke<Record<string, unknown>[]>("soc_inventory", { assetId, kind, query }),
  posture: (assetId: string) => invoke<PostureFinding[]>("soc_posture", { assetId }),
  vulnerabilities: (assetId: string | null, includeFixed: boolean) =>
    invoke<{ observations: VulnObservation[]; advisories: number }>("soc_vulnerabilities", { assetId, includeFixed }),
  importAdvisories: (path: string) =>
    invoke<{ import: { imported: number; rejected: string[]; source: string }; correlation: Record<string, unknown> | null }>("soc_import_advisories", { path }),
  setVulnerabilityStatus: (id: string, status: "open" | "accepted") => invoke<void>("soc_set_vulnerability_status", { id, status }),
  responses: (incidentId: string | null) =>
    invoke<{ responses: ResponseRecord[]; refusals: { response_id: string; at_ms: number; actor: string; event: string; detail: string }[]; allowed_actions: string[] }>(
      "soc_responses", { incidentId }),
  proposeResponse: (action: string, target: Record<string, unknown>, incidentId: string | null) =>
    invoke<ResponseRecord>("soc_propose_response", { action, target, incidentId }),
  approveResponse: (id: string, previewSha256: string) => invoke<ResponseRecord>("soc_approve_response", { id, previewSha256 }),
  rejectResponse: (id: string, reason: string) => invoke<ResponseRecord>("soc_reject_response", { id, reason }),
  cancelResponse: (id: string) => invoke<ResponseRecord>("soc_cancel_response", { id }),
  executeResponse: (id: string) => invoke<ResponseRecord>("soc_execute_response", { id }),
  rollbackResponse: (id: string) => invoke<ResponseRecord>("soc_rollback_response", { id }),
  notifications: (includeAcknowledged: boolean) => invoke<NotificationRecord[]>("soc_notifications", { includeAcknowledged }),
  ackNotification: (id: string) => invoke<void>("soc_ack_notification", { id }),
  configureTask: (task: string, enabled: boolean, intervalSecs: number) => invoke<void>("soc_configure_task", { task, enabled, intervalSecs }),
  runTask: (task: string) => invoke<{ task: string; ok: boolean; summary: unknown; error: string | null }>("soc_run_task", { task }),
  settings: () => invoke<Record<string, string>>("soc_settings"),
  setSetting: (key: string, value: string) => invoke<void>("soc_set_setting", { key, value }),
  applyRetention: () => invoke<Record<string, number>>("soc_apply_retention"),
  startDesktopMonitor: () => invoke<{ running: boolean; agent_id: string }>("soc_desktop_monitor_start"),
  stopDesktopMonitor: () => invoke<{ stopping: boolean }>("soc_desktop_monitor_stop"),
  analystModelStatus: () => invoke<{ available: boolean; detail: string }>("soc_analyst_model_status"),
  channels: () => invoke<ChannelRecord[]>("soc_channels"),
  addChannel: (name: string, minSeverity: Severity, config: ChannelConfig, secret: ChannelSecret | null) =>
    invoke<ChannelRecord>("soc_add_channel", { name, minSeverity, config, secret }),
  updateChannel: (id: string, enabled: boolean, minSeverity: Severity) => invoke<ChannelRecord>("soc_update_channel", { id, enabled, minSeverity }),
  removeChannel: (id: string) => invoke<void>("soc_remove_channel", { id }),
  testChannel: (id: string) => invoke<{ delivered: boolean; error: string | null }>("soc_test_channel", { id }),
  feedStates: () => invoke<FeedOverview>("soc_feed_states"),
  refreshFeed: () => invoke<{ feed: { advisories_stored: number; packages_queried: number; vulnerability_ids: number }; correlation: { open_findings: number } }>("soc_refresh_feed"),
  realtimeStatus: () => invoke<RealtimeStatus | null>("soc_realtime_status"),
  serviceStatus: () => invoke<ServiceStatus>("soc_service_status"),
  fleetDevices: () => invoke<{ devices: FleetDevice[]; audit: { at_ms: number; actor: string; action: string; device_id: string | null; detail: string }[] }>("soc_fleet_devices"),
  fleetToken: (address: string, label: string, ttlMinutes: number) => invoke<{ token: string; fingerprint: string; expires_in_minutes: number }>("soc_fleet_token", { address, label, ttlMinutes }),
  fleetRevoke: (id: string) => invoke<void>("soc_fleet_revoke", { id }),
};

export function severityRank(severity: string): number {
  const i = SEVERITIES.indexOf(severity as Severity);
  return i < 0 ? 0 : i;
}

export type TimeRange = "1h" | "24h" | "7d" | "30d" | "all";
const RANGE_MS: Record<Exclude<TimeRange, "all">, number> = { "1h": 3_600_000, "24h": 86_400_000, "7d": 7 * 86_400_000, "30d": 30 * 86_400_000 };

export function sinceFor(range: TimeRange, now: number): number | undefined {
  return range === "all" ? undefined : now - RANGE_MS[range];
}

export function sumCounts(counts: Partial<Record<Severity, number>>, atLeast: Severity = "info"): number {
  return SEVERITIES.filter((s) => severityRank(s) >= severityRank(atLeast)).reduce((n, s) => n + (counts[s] ?? 0), 0);
}

export type MonitoringState = "background" | "desktop" | "none";

/**
 * Only a live standalone/service agent counts as continuous monitoring.
 * Desktop-session monitoring stops with the window and is labelled so.
 */
export function monitoringStatus(data: Pick<OverviewResponse, "overview" | "desktop_monitor_running">, now = Date.now()): { state: MonitoringState; label: string; detail: string } {
  const live = data.overview.agents.filter((a) => a.alive);
  const background = live.find((a) => a.mode !== "desktop");
  if (data.overview.background_monitoring_active && background) {
    return {
      state: "background",
      label: "Background agent active",
      detail: `${background.mode} agent ${background.privileged ? "(elevated)" : "(unprivileged)"} — last heartbeat ${formatAgo(background.heartbeat_ms, now)}`,
    };
  }
  if (data.desktop_monitor_running || live.some((a) => a.mode === "desktop")) {
    return { state: "desktop", label: "Monitoring while CodeTwin is open", detail: "Collection stops when the app closes. Install codetwin-agent for continuous monitoring." };
  }
  const crashed = data.overview.agents.find((a) => a.state === "crashed");
  return {
    state: "none",
    label: "Not monitoring",
    detail: crashed ? `Last agent ${crashed.id} stopped unexpectedly: ${crashed.last_error ?? "heartbeat lost"}` : "No agent is running. Start desktop monitoring or install codetwin-agent.",
  };
}

export function formatMs(ms: number | null | undefined): string {
  if (!ms) return "Never";
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? String(ms) : d.toLocaleString();
}

export function formatAgo(ms: number | null | undefined, now = Date.now()): string {
  if (!ms) return "never";
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

/** Allowed incident transitions, mirroring the backend state machine. */
export const INCIDENT_TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  open: ["investigating", "contained", "resolved", "false_positive"],
  investigating: ["open", "contained", "resolved", "false_positive"],
  contained: ["investigating", "resolved", "false_positive"],
  resolved: ["open"],
  false_positive: ["open"],
};

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
