import { invoke } from "@tauri-apps/api/core";
import type { Contract, Plan, Report } from "./adversarialApi";
import type { WebDiscoveryStatus } from "./types";
export type BrowserReport = {
  status: string;
  pages_visited: number;
  requests_completed: number;
  cleaned_up: boolean;
  observations: {
    url: string;
    method: string;
    status: number | null;
    initiator: string;
    content_type: string;
    response_sha256: string;
    auth_context_id: string;
    elapsed_ms: number;
    parameter_names: string[];
  }[];
  states: {
    state_id: string;
    previous_state: string | null;
    spa_route?: string | null;
    url: string;
    actions: {
      kind: string;
      category: string;
      url: string | null;
      requires_confirmation: boolean;
    }[];
  }[];
  uncertainty: string[];
  contexts?: {
    identity_id: string;
    role: string;
    status: string;
    cleaned_up: boolean;
    requests_completed: number;
  }[];
  hypotheses: {
    rule: string;
    candidate_invariant: string;
    owner_confirmed: boolean;
    verified: boolean;
  }[];
};
export type AutonomousSession = {
  id: string;
  target_origin: string;
  status: string;
  created_ms: number;
  updated_ms: number;
  plan: Plan | null;
  report: {
    browser: BrowserReport;
    tests?: Report;
    scanner?: {
      requests_performed: number;
      findings: {
        title: string;
        description: string;
        severity: string;
        confidence: string;
        remediation: string;
      }[];
    };
    unverified?: string;
    remaining_budget?: number;
    http_handoff?: WebDiscoveryStatus;
  } | null;
  error: string | null;
};
export type AutonomousEvent = {
  seq: number;
  session_id: string;
  timestamp_ms: number;
  kind: string;
  data: Record<string, unknown>;
};
export const autonomousApi = {
  list: () => invoke<AutonomousSession[]>("p22_sessions"),
  session: (id: string) => invoke<AutonomousSession>("p22_session", { id }),
  events: (id: string, after: number) =>
    invoke<AutonomousEvent[]>("p22_events", { id, after }),
  start: (request: {
    browser: {
      scope: Contract["scope"];
      identity_id: string;
      max_pages: number;
      max_states: number;
      duration_ms: number;
      headless: boolean;
    };
    contract: Contract | null;
    environment: string;
    project_id: string | null;
    durable_http_handoff?: boolean;
  }) => invoke<string>("p22_start", { request }),
  approve: (id: string, digest: string, stateChangesApproved: boolean) =>
    invoke<void>("p22_approve", {
      id,
      approval: {
        digest,
        expires_ms: Date.now() + 300000,
        state_changes_approved: stateChangesApproved,
      },
    }),
  cancel: (id: string) => invoke<void>("p22_cancel", { id }),
  export: (id: string, path: string) =>
    invoke<void>("p22_save_report", { id, path }),
};
