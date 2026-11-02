import { invoke } from "@tauri-apps/api/core";

export type SourceSeed = {
  url: string;
  discovery_url: string | null;
  method: string;
  parameter_names: string[];
  parameter_locations: Record<string, string[]>;
  content_type: string | null;
  source_label: string;
};
export type Predicate = {
  pointer: string;
  operator: "eq" | "gt" | "lte";
  value: unknown;
};
export type Transition = {
  id: string;
  from: string;
  to: string;
  method: string;
  path: string;
  body: unknown;
  prerequisites: string[];
  allowed_roles: string[];
};
export type Workflow = {
  id: string;
  owner_tenant: string;
  actor_id: string;
  state_path: string;
  state_pointer?: string | null;
  transitions: Transition[];
  invariants: {
    id: string;
    description: string;
    when: Predicate;
    must: Predicate;
    impact: string;
  }[];
};
export type Contract = {
  environment: "local" | "staging";
  scope: Record<string, unknown> & {
    target_url: string;
    authorization_confirmed: boolean;
    active_testing: boolean;
    allow_non_idempotent_methods: boolean;
  };
  project_id: string | null;
  source_seeds: SourceSeed[];
  browser_seeds: SourceSeed[];
  identities: {
    id: string;
    role: string;
    tenant: string;
    synthetic: boolean;
    auth: {
      bearer_token: string | null;
      cookie_header: string | null;
      custom_headers: [string, string][];
    };
  }[];
  authorization: {
    method: string;
    path: string;
    allowed_roles: string[];
    tenant_isolated: boolean;
    read_only?: boolean;
    owner_tenant?: string | null;
  }[];
  workflows: Workflow[];
  sandbox_origin: string;
  synthetic_data_confirmed: boolean;
};
export type Case = {
  id: string;
  kind: string;
  identity_id: string;
  workflow_id: string | null;
  transition_id: string | null;
  method: string;
  path: string;
  expected_allowed: boolean;
  setup: string[];
  repeat: number;
  requires_mutation_approval: boolean;
};
export type Plan = {
  digest: string;
  created_ms: number;
  routes: {
    method: string;
    url: string;
    sources: string[];
    classifications: string[];
    observed_status: number | null;
  }[];
  workflows: Workflow[];
  tests: Case[];
  coverage: Record<string, number>;
  uncertainty: string[];
};
export type Finding = {
  id: string;
  rule: string;
  test_id: string;
  timestamp_ms: number;
  confidence: string;
  impact: string;
  expected: string;
  actual: string;
};
export type Result = {
  test_id: string;
  status: string;
  identity_id: string;
  method: string;
  url: string;
  timestamp_ms: number;
  response_status: number | null;
  response_sha256: string | null;
  state_before_sha256: string | null;
  state_after_sha256: string | null;
  reason: string | null;
};
export type Report = {
  results: Result[];
  findings: Finding[];
  requests_used: number;
  status?: string;
  started_ms?: number;
  finished_ms?: number;
};
export type Session = {
  id: string;
  project_id: string | null;
  target_origin: string;
  plan_digest: string;
  status: string;
  created_ms: number;
  updated_ms: number;
  plan: Plan;
  report: Report | null;
  error: string | null;
};

export function parseContract(text: string): Contract {
  if (new TextEncoder().encode(text).byteLength > 262144)
    throw new Error("Test contract must be at most 256 KiB.");
  const value: unknown = JSON.parse(text);
  if (!value || typeof value !== "object")
    throw new Error("Expected an owner-provided test contract.");
  const c = value as Partial<Contract>;
  if (!["local", "staging"].includes(c.environment ?? ""))
    throw new Error("Only isolated local or staging contracts are accepted.");
  if (
    !c.scope ||
    typeof c.scope.target_url !== "string" ||
    !Array.isArray(c.identities) ||
    !Array.isArray(c.workflows) ||
    !Array.isArray(c.authorization)
  )
    throw new Error(
      "Contract requires scope, synthetic identities, authorization and workflows.",
    );
  const origin = new URL(c.scope.target_url);
  if (
    !["http:", "https:"].includes(origin.protocol) ||
    origin.username ||
    origin.password
  )
    throw new Error("Use an HTTP(S) target without embedded credentials.");
  if (
    c.sandbox_origin !== origin.origin ||
    c.identities.some((i) => !i.synthetic)
  )
    throw new Error(
      "An exact sandbox origin and synthetic test identities are required.",
    );
  return value as Contract; // The Rust boundary performs full scope and graph validation.
}

export const adversarialApi = {
  sessions: () =>
    invoke<
      Pick<
        Session,
        "id" | "target_origin" | "status" | "created_ms" | "updated_ms"
      >[]
    >("p2_sessions"),
  session: (id: string) => invoke<Session>("p2_session", { id }),
  prepare: (assessment: Contract) =>
    invoke<{ session: Session; effective_source_seeds: SourceSeed[] }>(
      "p2_prepare",
      { assessment },
    ),
  run: (
    id: string,
    assessment: Contract,
    digest: string,
    stateChanges: boolean,
  ) =>
    invoke<void>("p2_run", {
      id,
      assessment,
      approval: {
        digest,
        expires_ms: Date.now() + 300000,
        state_changes_approved: stateChanges,
      },
    }),
  cancel: (id: string) => invoke<void>("p2_cancel", { id }),
};
