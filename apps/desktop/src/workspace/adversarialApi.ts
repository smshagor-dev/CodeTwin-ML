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
    owner_identity?: string | null;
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

export type Verdict =
  | "confirmed"
  | "potential"
  | "passed"
  | "skipped"
  | "inconclusive";
export type TestRecord = {
  test_id: string;
  version: string;
  kind: string;
  method: string;
  route: string;
  workflow_id: string | null;
  transition_id: string | null;
  timestamp_ms: number;
  identity_id: string;
  role: string;
  tenant: string;
  permission_context: string;
  expected_state: string;
  actual_state: string;
  evidence: string[];
  verdict: Verdict;
  confidence: string;
  business_impact: string;
  limitations: string[];
  retest_status: string;
  rules: string[];
};
export type AuthzDecision = {
  test_id: string;
  method: string;
  path: string;
  permission: string;
  identity_id: string;
  role: string;
  tenant: string;
  expected: "allow" | "deny";
  observed: string | null;
  response_status: number | null;
  category: string;
  consistent: boolean | null;
};
export type InvariantRecord = {
  id: string;
  workflow_id: string;
  description: string;
  provenance: "owner_confirmed" | "inferred";
  status: string;
  evaluation: string;
  evidence: string[];
};
export type Intelligence = {
  version: string;
  generated_ms: number;
  routes: {
    method: string;
    url: string;
    sources: string[];
    classifications: string[];
    tests: number;
  }[];
  authorization: {
    nodes: { id: string; kind: string; label: string }[];
    edges: { from: string; to: string; relation: string }[];
    decisions: AuthzDecision[];
    inconsistencies: string[];
  };
  workflows: (Omit<Workflow, "invariants" | "state_path" | "state_pointer"> & {
    states: string[];
    state_oracle: string;
    invariants: InvariantRecord[];
  })[];
  records: TestRecord[];
  hypotheses: {
    id: string;
    origin: string;
    kind: string;
    statement: string;
    route: string | null;
    identity_id: string | null;
    score: number;
    status: string;
    linked_tests: string[];
  }[];
  remediation: {
    finding_rule: string;
    test_id: string;
    trace: string[];
    root_cause: string;
    suggested_change: string;
    regression_test: unknown;
    requires_human_approval: boolean;
  }[];
  verdicts: Partial<Record<Verdict, number>>;
  limitations: string[];
};
export type ConcurrencyRun = {
  test_id: string;
  workflow_id: string;
  transition_id: string;
  workers: number;
  started_ms: number;
  finished_ms: number;
  verdict: Verdict;
  requests_used: number;
  findings: Finding[];
  limitations: string[];
  rounds: {
    round: number;
    accepted: number;
    rejected: number;
    errors: number;
    violations: string[];
    status: string;
    reason: string | null;
    state_before_sha256: string | null;
    state_after_sha256: string | null;
  }[];
};
export type P23View = {
  intelligence: Intelligence | null;
  verification: Report | null;
  concurrency: ConcurrencyRun[];
};
export type AdversarialEvent = {
  id: number;
  created_ms: number;
  stage: string;
  message: string;
};

function approval(digest: string, stateChanges: boolean) {
  return {
    digest,
    expires_ms: Date.now() + 300000,
    state_changes_approved: stateChanges,
  };
}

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
  intelligence: (id: string) => invoke<P23View>("p23_intelligence", { id }),
  events: (id: string, after: number) =>
    invoke<AdversarialEvent[]>("p23_events", { id, after }),
  verify: (
    id: string,
    assessment: Contract,
    digest: string,
    stateChanges: boolean,
  ) =>
    invoke<Intelligence>("p23_verify", {
      id,
      assessment,
      approval: approval(digest, stateChanges),
    }),
  concurrency: (
    id: string,
    assessment: Contract,
    digest: string,
    spec: {
      workflow_id: string;
      transition_id: string;
      workers: number;
      rounds: number;
    },
  ) =>
    invoke<ConcurrencyRun>("p23_concurrency", {
      id,
      assessment,
      // Concurrency always mutates synthetic state; the UI requires explicit approval first.
      approval: approval(digest, true),
      spec,
    }),
  modelHypotheses: (id: string, assessment: Contract, raw: string) =>
    invoke<{ accepted: number; rejected: string[] }>("p23_model_hypotheses", {
      id,
      assessment,
      raw,
    }),
};
