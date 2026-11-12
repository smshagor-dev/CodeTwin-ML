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
export const PREDICATE_OPERATORS = ["eq", "gt", "lte", "eq_field", "lte_field"] as const;
export type Predicate = {
  pointer: string;
  /** *_field operators compare against another state field named by `value`. */
  operator: (typeof PREDICATE_OPERATORS)[number];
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
  /** P2.7 relationship policy; passed through to the backend unchanged. */
  access?: Record<string, unknown> | null;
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
    evidence: EvidenceLink[];
    evidence_limitations: string[];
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
    parallelism: Parallelism | null;
  }[];
};
export const PARALLELISM = ["verified", "serialized", "unverified"] as const;
/** What actually ran in parallel in one round (P2.6), not the requested worker count. */
export type Parallelism = {
  status: (typeof PARALLELISM)[number];
  client_max_in_flight: number;
  server_max_overlap: number | null;
  server_workers: number;
  attested_requests: number;
  spread_ms: number;
};
function parallelism(v: unknown, at: string): Parallelism | null {
  if (v === undefined || v === null) return null;
  const p = obj(v, at);
  const status = str(p.status, `${at}.status`);
  if (!(PARALLELISM as readonly string[]).includes(status))
    throw new Error(`${at}.status: unknown parallelism '${status}'`);
  const overlap =
    p.server_max_overlap === null || p.server_max_overlap === undefined
      ? null
      : num(p.server_max_overlap, `${at}.server_max_overlap`);
  // "verified" must rest on at least two overlapping attested executions.
  if (status === "verified" && (overlap ?? 0) < 2)
    throw new Error(`${at}: verified parallelism without overlapping executions`);
  return {
    status: status as Parallelism["status"],
    client_max_in_flight: num(p.client_max_in_flight, `${at}.client_max_in_flight`, 0),
    server_max_overlap: overlap,
    server_workers: num(p.server_workers, `${at}.server_workers`, 0),
    attested_requests: num(p.attested_requests, `${at}.attested_requests`, 0),
    spread_ms: num(p.spread_ms, `${at}.spread_ms`, 0),
  };
}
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

/** Raised when a P2.3 backend response does not match the expected contract. */
export class P23ShapeError extends Error {
  constructor(where: string, problem: string) {
    super(`Malformed P2.3 data at ${where}: ${problem}`);
    this.name = "P23ShapeError";
  }
}
export const EVIDENCE_KINDS = [
  "browser_action",
  "api_route",
  "handler",
  "data_operation",
  "table_definition",
] as const;
export type EvidenceLink = {
  kind: (typeof EVIDENCE_KINDS)[number];
  label: string;
  location: string | null;
  provenance: string;
  confidence: number;
};
const VERDICT_SET: readonly Verdict[] = [
  "confirmed",
  "potential",
  "passed",
  "skipped",
  "inconclusive",
];
const kind = (v: unknown) =>
  v === null ? "null" : Array.isArray(v) ? "array" : typeof v;
function obj(v: unknown, where: string): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v))
    throw new P23ShapeError(where, `expected an object, received ${kind(v)}`);
  return v as Record<string, unknown>;
}
/** Optional sections may be absent/null (empty); present-but-wrong is an error. */
function list<T>(
  v: unknown,
  where: string,
  item: (x: unknown, at: string) => T,
  required = false,
): T[] {
  if (v === undefined || v === null) {
    if (required) throw new P23ShapeError(where, `required list is ${kind(v)}`);
    return [];
  }
  if (!Array.isArray(v))
    throw new P23ShapeError(where, `expected a list, received ${kind(v)}`);
  return v.map((x, i) => item(x, `${where}[${i}]`));
}
function str(v: unknown, where: string, fallback?: string): string {
  if (typeof v === "string") return v;
  if ((v === undefined || v === null) && fallback !== undefined) return fallback;
  throw new P23ShapeError(where, `expected text, received ${kind(v)}`);
}
function optStr(v: unknown, where: string): string | null {
  return v === undefined || v === null ? null : str(v, where);
}
function num(v: unknown, where: string, fallback?: number): number {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if ((v === undefined || v === null) && fallback !== undefined) return fallback;
  throw new P23ShapeError(where, `expected a number, received ${kind(v)}`);
}
function optNum(v: unknown, where: string): number | null {
  return v === undefined || v === null ? null : num(v, where);
}
function verdict(v: unknown, where: string): Verdict {
  if (VERDICT_SET.includes(v as Verdict)) return v as Verdict;
  throw new P23ShapeError(where, `unknown verdict ${JSON.stringify(v)}`);
}
const strings = (v: unknown, where: string) =>
  list(v, where, (x, at) => str(x, at));

function finding(v: unknown, at: string): Finding {
  const f = obj(v, at);
  return {
    id: str(f.id, `${at}.id`),
    rule: str(f.rule, `${at}.rule`),
    test_id: str(f.test_id, `${at}.test_id`),
    timestamp_ms: num(f.timestamp_ms, `${at}.timestamp_ms`, 0),
    confidence: str(f.confidence, `${at}.confidence`, ""),
    impact: str(f.impact, `${at}.impact`, ""),
    expected: str(f.expected, `${at}.expected`, ""),
    actual: str(f.actual, `${at}.actual`, ""),
  };
}

export function normalizeIntelligence(raw: unknown): Intelligence {
  const v = obj(raw, "intelligence");
  const auth =
    v.authorization === undefined || v.authorization === null
      ? {}
      : obj(v.authorization, "intelligence.authorization");
  const records = list(
    v.records,
    "intelligence.records",
    (x, at): TestRecord => {
      const r = obj(x, at);
      return {
        test_id: str(r.test_id, `${at}.test_id`),
        version: str(r.version, `${at}.version`, ""),
        kind: str(r.kind, `${at}.kind`),
        method: str(r.method, `${at}.method`, ""),
        route: str(r.route, `${at}.route`, ""),
        workflow_id: optStr(r.workflow_id, `${at}.workflow_id`),
        transition_id: optStr(r.transition_id, `${at}.transition_id`),
        timestamp_ms: num(r.timestamp_ms, `${at}.timestamp_ms`, 0),
        identity_id: str(r.identity_id, `${at}.identity_id`, ""),
        role: str(r.role, `${at}.role`, ""),
        tenant: str(r.tenant, `${at}.tenant`, ""),
        permission_context: str(r.permission_context, `${at}.permission_context`, ""),
        expected_state: str(r.expected_state, `${at}.expected_state`, ""),
        actual_state: str(r.actual_state, `${at}.actual_state`, ""),
        evidence: strings(r.evidence, `${at}.evidence`),
        verdict: verdict(r.verdict, `${at}.verdict`),
        confidence: str(r.confidence, `${at}.confidence`, ""),
        business_impact: str(r.business_impact, `${at}.business_impact`, ""),
        limitations: strings(r.limitations, `${at}.limitations`),
        retest_status: str(r.retest_status, `${at}.retest_status`, "not_retested"),
        rules: strings(r.rules, `${at}.rules`),
      };
    },
    true,
  );
  // Counts are derived from validated records, never trusted independently.
  const verdicts: Intelligence["verdicts"] = {};
  for (const r of records) verdicts[r.verdict] = (verdicts[r.verdict] ?? 0) + 1;
  return {
    version: str(v.version, "intelligence.version"),
    generated_ms: num(v.generated_ms, "intelligence.generated_ms"),
    routes: list(v.routes, "intelligence.routes", (x, at) => {
      const r = obj(x, at);
      return {
        method: str(r.method, `${at}.method`),
        url: str(r.url, `${at}.url`),
        sources: strings(r.sources, `${at}.sources`),
        classifications: strings(r.classifications, `${at}.classifications`),
        tests: num(r.tests, `${at}.tests`, 0),
      };
    }),
    authorization: {
      nodes: list(auth.nodes, "intelligence.authorization.nodes", (x, at) => {
        const n = obj(x, at);
        return {
          id: str(n.id, `${at}.id`),
          kind: str(n.kind, `${at}.kind`),
          label: str(n.label, `${at}.label`, ""),
        };
      }),
      edges: list(auth.edges, "intelligence.authorization.edges", (x, at) => {
        const e = obj(x, at);
        return {
          from: str(e.from, `${at}.from`),
          to: str(e.to, `${at}.to`),
          relation: str(e.relation, `${at}.relation`),
        };
      }),
      decisions: list(
        auth.decisions,
        "intelligence.authorization.decisions",
        (x, at): AuthzDecision => {
          const d = obj(x, at);
          const expected = str(d.expected, `${at}.expected`);
          if (expected !== "allow" && expected !== "deny")
            throw new P23ShapeError(`${at}.expected`, `unknown decision ${expected}`);
          if (
            d.consistent !== undefined &&
            d.consistent !== null &&
            typeof d.consistent !== "boolean"
          )
            throw new P23ShapeError(`${at}.consistent`, `expected boolean, received ${kind(d.consistent)}`);
          return {
            test_id: str(d.test_id, `${at}.test_id`),
            method: str(d.method, `${at}.method`),
            path: str(d.path, `${at}.path`),
            permission: str(d.permission, `${at}.permission`, ""),
            identity_id: str(d.identity_id, `${at}.identity_id`),
            role: str(d.role, `${at}.role`, ""),
            tenant: str(d.tenant, `${at}.tenant`, ""),
            expected,
            observed: optStr(d.observed, `${at}.observed`),
            response_status: optNum(d.response_status, `${at}.response_status`),
            category: str(d.category, `${at}.category`, ""),
            consistent: (d.consistent as boolean | undefined) ?? null,
          };
        },
      ),
      inconsistencies: strings(
        auth.inconsistencies,
        "intelligence.authorization.inconsistencies",
      ),
    },
    workflows: list(v.workflows, "intelligence.workflows", (x, at) => {
      const w = obj(x, at);
      return {
        id: str(w.id, `${at}.id`),
        owner_tenant: str(w.owner_tenant, `${at}.owner_tenant`, ""),
        actor_id: str(w.actor_id, `${at}.actor_id`, ""),
        states: strings(w.states, `${at}.states`),
        state_oracle: str(w.state_oracle, `${at}.state_oracle`, ""),
        transitions: list(w.transitions, `${at}.transitions`, (y, t) => {
          const tr = obj(y, t);
          return {
            id: str(tr.id, `${t}.id`),
            from: str(tr.from, `${t}.from`),
            to: str(tr.to, `${t}.to`),
            method: str(tr.method, `${t}.method`),
            path: str(tr.path, `${t}.path`),
            body: null,
            prerequisites: strings(tr.prerequisites, `${t}.prerequisites`),
            allowed_roles: strings(tr.allowed_roles, `${t}.allowed_roles`),
          };
        }),
        invariants: list(w.invariants, `${at}.invariants`, (y, i): InvariantRecord => {
          const inv = obj(y, i);
          const provenance = str(inv.provenance, `${i}.provenance`);
          if (provenance !== "owner_confirmed" && provenance !== "inferred")
            throw new P23ShapeError(`${i}.provenance`, `unknown provenance ${provenance}`);
          return {
            id: str(inv.id, `${i}.id`),
            workflow_id: str(inv.workflow_id, `${i}.workflow_id`, ""),
            description: str(inv.description, `${i}.description`, ""),
            provenance,
            status: str(inv.status, `${i}.status`),
            evaluation: str(inv.evaluation, `${i}.evaluation`, "not_evaluated"),
            evidence: strings(inv.evidence, `${i}.evidence`),
          };
        }),
      };
    }),
    records,
    hypotheses: list(v.hypotheses, "intelligence.hypotheses", (x, at) => {
      const h = obj(x, at);
      return {
        id: str(h.id, `${at}.id`),
        origin: str(h.origin, `${at}.origin`, ""),
        kind: str(h.kind, `${at}.kind`, ""),
        statement: str(h.statement, `${at}.statement`),
        route: optStr(h.route, `${at}.route`),
        identity_id: optStr(h.identity_id, `${at}.identity_id`),
        score: num(h.score, `${at}.score`, 0),
        status: str(h.status, `${at}.status`),
        linked_tests: strings(h.linked_tests, `${at}.linked_tests`),
      };
    }),
    remediation: list(v.remediation, "intelligence.remediation", (x, at) => {
      const r = obj(x, at);
      return {
        finding_rule: str(r.finding_rule, `${at}.finding_rule`),
        test_id: str(r.test_id, `${at}.test_id`),
        trace: strings(r.trace, `${at}.trace`),
        root_cause: str(r.root_cause, `${at}.root_cause`, ""),
        suggested_change: str(r.suggested_change, `${at}.suggested_change`, ""),
        regression_test: r.regression_test ?? null,
        // Remediation is never applied without a human, whatever the payload says.
        requires_human_approval: true,
        evidence: list(r.evidence, `${at}.evidence`, (y, e): EvidenceLink => {
          const l = obj(y, e);
          const confidence = num(l.confidence, `${e}.confidence`);
          if (confidence < 0 || confidence > 1)
            throw new P23ShapeError(`${e}.confidence`, "confidence must be between 0 and 1");
          return {
            kind: oneOf(l.kind, `${e}.kind`, EVIDENCE_KINDS),
            label: str(l.label, `${e}.label`),
            location: optStr(l.location, `${e}.location`),
            provenance: str(l.provenance, `${e}.provenance`),
            confidence,
          };
        }),
        evidence_limitations: strings(r.evidence_limitations, `${at}.evidence_limitations`),
      };
    }),
    verdicts,
    limitations: strings(v.limitations, "intelligence.limitations"),
  };
}

export function normalizeConcurrencyRun(raw: unknown, where = "concurrency"): ConcurrencyRun {
  const c = obj(raw, where);
  return {
    test_id: str(c.test_id, `${where}.test_id`),
    workflow_id: str(c.workflow_id, `${where}.workflow_id`),
    transition_id: str(c.transition_id, `${where}.transition_id`),
    workers: num(c.workers, `${where}.workers`),
    started_ms: num(c.started_ms, `${where}.started_ms`),
    finished_ms: num(c.finished_ms, `${where}.finished_ms`, 0),
    verdict: verdict(c.verdict, `${where}.verdict`),
    requests_used: num(c.requests_used, `${where}.requests_used`, 0),
    findings: list(c.findings, `${where}.findings`, finding),
    limitations: strings(c.limitations, `${where}.limitations`),
    rounds: list(
      c.rounds,
      `${where}.rounds`,
      (x, at) => {
        const r = obj(x, at);
        return {
          round: num(r.round, `${at}.round`),
          accepted: num(r.accepted, `${at}.accepted`),
          rejected: num(r.rejected, `${at}.rejected`),
          errors: num(r.errors, `${at}.errors`, 0),
          violations: strings(r.violations, `${at}.violations`),
          status: str(r.status, `${at}.status`),
          reason: optStr(r.reason, `${at}.reason`),
          state_before_sha256: optStr(r.state_before_sha256, `${at}.state_before_sha256`),
          state_after_sha256: optStr(r.state_after_sha256, `${at}.state_after_sha256`),
          parallelism: parallelism(r.parallelism, `${at}.parallelism`),
        };
      },
      true,
    ),
  };
}

export function normalizeP23View(raw: unknown): P23View {
  const v = obj(raw, "p23 view");
  let verification: Report | null = null;
  if (v.verification !== undefined && v.verification !== null) {
    const r = obj(v.verification, "verification");
    verification = {
      results: list(r.results, "verification.results", (x, at) => obj(x, at) as Result),
      findings: list(r.findings, "verification.findings", finding),
      requests_used: num(r.requests_used, "verification.requests_used", 0),
      status: optStr(r.status, "verification.status") ?? undefined,
    };
  }
  return {
    intelligence:
      v.intelligence === undefined || v.intelligence === null
        ? null
        : normalizeIntelligence(v.intelligence),
    verification,
    concurrency: list(v.concurrency, "concurrency", (x, at) =>
      normalizeConcurrencyRun(x, at),
    ),
  };
}

export function normalizeEvents(raw: unknown): AdversarialEvent[] {
  return list(
    raw,
    "events",
    (x, at) => {
      const e = obj(x, at);
      return {
        id: num(e.id, `${at}.id`),
        created_ms: num(e.created_ms, `${at}.created_ms`),
        stage: str(e.stage, `${at}.stage`),
        message: str(e.message, `${at}.message`),
      };
    },
    true,
  );
}

export const COVERAGE_STATES = [
  "failing",
  "inconclusive",
  "skipped",
  "planned",
  "untested",
  "observed_only",
  "passing",
] as const;
export type CoverageState = (typeof COVERAGE_STATES)[number];
export type RoutePolicy = Contract["authorization"][number];
export type CoverageReport = {
  version: string;
  generated_ms: number;
  routes: {
    method: string;
    path: string;
    permission: string;
    sources: string[];
    in_contract: boolean;
    state: CoverageState;
    cells: {
      identity_id: string;
      role: string;
      expected: "allow" | "deny" | null;
      observed_status: number | null;
      tests: string[];
      verdict: Verdict | null;
      state: CoverageState;
    }[];
  }[];
  permissions: {
    permission: string;
    routes: string[];
    counts: Partial<Record<CoverageState, number>>;
  }[];
  proposals: { policy: RoutePolicy; basis: string[]; status: string }[];
  transitions: {
    workflow_id: string;
    transition_id: string;
    checks: Record<string, CoverageState>;
    missing: string[];
  }[];
  totals: Partial<Record<CoverageState, number>>;
  review: string[];
  limitations: string[];
};
function coverageState(v: unknown, where: string): CoverageState {
  if (COVERAGE_STATES.includes(v as CoverageState)) return v as CoverageState;
  throw new P23ShapeError(where, `unknown coverage state ${JSON.stringify(v)}`);
}
function counts(v: unknown, where: string): Partial<Record<CoverageState, number>> {
  if (v === undefined || v === null) return {};
  const o = obj(v, where);
  const out: Partial<Record<CoverageState, number>> = {};
  for (const [k, n] of Object.entries(o))
    out[coverageState(k, `${where} key`)] = num(n, `${where}.${k}`);
  return out;
}

export function normalizeCoverage(raw: unknown): CoverageReport {
  const c = obj(raw, "coverage");
  return {
    version: str(c.version, "coverage.version"),
    generated_ms: num(c.generated_ms, "coverage.generated_ms"),
    routes: list(
      c.routes,
      "coverage.routes",
      (x, at) => {
        const r = obj(x, at);
        if (typeof r.in_contract !== "boolean")
          throw new P23ShapeError(`${at}.in_contract`, `expected boolean, received ${kind(r.in_contract)}`);
        return {
          method: str(r.method, `${at}.method`),
          path: str(r.path, `${at}.path`),
          permission: str(r.permission, `${at}.permission`),
          sources: strings(r.sources, `${at}.sources`),
          in_contract: r.in_contract,
          state: coverageState(r.state, `${at}.state`),
          cells: list(
            r.cells,
            `${at}.cells`,
            (y, ct) => {
              const cell = obj(y, ct);
              const expected = optStr(cell.expected, `${ct}.expected`);
              if (expected !== null && expected !== "allow" && expected !== "deny")
                throw new P23ShapeError(`${ct}.expected`, `unknown expectation ${expected}`);
              return {
                identity_id: str(cell.identity_id, `${ct}.identity_id`),
                role: str(cell.role, `${ct}.role`, ""),
                expected,
                observed_status: optNum(cell.observed_status, `${ct}.observed_status`),
                tests: strings(cell.tests, `${ct}.tests`),
                verdict:
                  cell.verdict === undefined || cell.verdict === null
                    ? null
                    : verdict(cell.verdict, `${ct}.verdict`),
                state: coverageState(cell.state, `${ct}.state`),
              };
            },
            true,
          ),
        };
      },
      true,
    ),
    permissions: list(c.permissions, "coverage.permissions", (x, at) => {
      const p = obj(x, at);
      return {
        permission: str(p.permission, `${at}.permission`),
        routes: strings(p.routes, `${at}.routes`),
        counts: counts(p.counts, `${at}.counts`),
      };
    }),
    proposals: list(c.proposals, "coverage.proposals", (x, at) => {
      const p = obj(x, at);
      const policy = obj(p.policy, `${at}.policy`);
      return {
        policy: {
          method: str(policy.method, `${at}.policy.method`),
          path: str(policy.path, `${at}.policy.path`),
          allowed_roles: strings(policy.allowed_roles, `${at}.policy.allowed_roles`),
          tenant_isolated: policy.tenant_isolated === true,
          read_only: policy.read_only === true,
        },
        basis: strings(p.basis, `${at}.basis`),
        // A proposal is never pre-confirmed, whatever the payload claims.
        status: "requires_owner_confirmation",
      };
    }),
    transitions: list(c.transitions, "coverage.transitions", (x, at) => {
      const t = obj(x, at);
      const checks: Record<string, CoverageState> = {};
      for (const [k, v] of Object.entries(
        t.checks === undefined || t.checks === null ? {} : obj(t.checks, `${at}.checks`),
      ))
        checks[k] = coverageState(v, `${at}.checks.${k}`);
      return {
        workflow_id: str(t.workflow_id, `${at}.workflow_id`),
        transition_id: str(t.transition_id, `${at}.transition_id`),
        checks,
        missing: strings(t.missing, `${at}.missing`),
      };
    }),
    totals: counts(c.totals, "coverage.totals"),
    review: strings(c.review, "coverage.review"),
    limitations: strings(c.limitations, "coverage.limitations"),
  };
}

export type FileEdit = { path: string; find: string; replace: string };
export type PatchProposal = {
  id: string;
  test_ids: string[];
  rules: string[];
  edits: FileEdit[];
  files: { path: string; before_sha256: string; after_sha256: string; diff: string }[];
  preview_sha256: string;
  created_ms: number;
};
export type RemediationVerdict = "fixed" | "not_fixed" | "inconclusive";
export type RemediationOutcome = {
  patch_id: string;
  preview_sha256: string;
  approved_by: string;
  project_tests: {
    command: string[];
    exit_code: number | null;
    passed: boolean;
    timed_out: boolean;
    duration_ms: number;
    output_tail: string;
  } | null;
  cases: { test_id: string; rules: string[]; outcome: string }[];
  verdict: RemediationVerdict;
  accepted: boolean;
  reasons: string[];
  verified_ms: number;
};
export type RemediationRecord = {
  patch_id: string;
  status: "previewed" | "applied" | "verified" | "failed";
  created_ms: number;
  updated_ms: number;
  preview_sha256: string;
  proposal: PatchProposal;
  approved_by: string | null;
  outcome: RemediationOutcome | null;
  verdict: RemediationVerdict | null;
  error: string | null;
};
function sha256(v: unknown, where: string): string {
  const s = str(v, where);
  if (!/^[0-9a-f]{64}$/.test(s))
    throw new P23ShapeError(where, "expected a SHA-256 hex digest");
  return s;
}
function oneOf<T extends string>(v: unknown, where: string, allowed: readonly T[]): T {
  if (allowed.includes(v as T)) return v as T;
  throw new P23ShapeError(where, `unexpected value ${JSON.stringify(v)}`);
}
function bool(v: unknown, where: string): boolean {
  if (typeof v === "boolean") return v;
  throw new P23ShapeError(where, `expected boolean, received ${kind(v)}`);
}
const VERDICTS_REM = ["fixed", "not_fixed", "inconclusive"] as const;

export function normalizePatchProposal(raw: unknown, where = "patch"): PatchProposal {
  const p = obj(raw, where);
  if (Array.isArray(p.files) && p.files.length === 0)
    throw new P23ShapeError(`${where}.files`, "a patch preview must change at least one file");
  return {
    id: str(p.id, `${where}.id`),
    test_ids: list(p.test_ids, `${where}.test_ids`, (x, at) => str(x, at), true),
    rules: strings(p.rules, `${where}.rules`),
    edits: list(p.edits, `${where}.edits`, (x, at) => {
      const e = obj(x, at);
      return {
        path: str(e.path, `${at}.path`),
        find: str(e.find, `${at}.find`),
        replace: str(e.replace, `${at}.replace`),
      };
    }),
    files: list(
      p.files,
      `${where}.files`,
      (x, at) => {
        const f = obj(x, at);
        return {
          path: str(f.path, `${at}.path`),
          before_sha256: sha256(f.before_sha256, `${at}.before_sha256`),
          after_sha256: sha256(f.after_sha256, `${at}.after_sha256`),
          diff: str(f.diff, `${at}.diff`),
        };
      },
      true,
    ),
    preview_sha256: sha256(p.preview_sha256, `${where}.preview_sha256`),
    created_ms: num(p.created_ms, `${where}.created_ms`, 0),
  };
}

export function normalizeRemediationOutcome(raw: unknown, where = "outcome"): RemediationOutcome {
  const o = obj(raw, where);
  let tests: RemediationOutcome["project_tests"] = null;
  if (o.project_tests !== undefined && o.project_tests !== null) {
    const t = obj(o.project_tests, `${where}.project_tests`);
    tests = {
      command: strings(t.command, `${where}.project_tests.command`),
      exit_code: optNum(t.exit_code, `${where}.project_tests.exit_code`),
      passed: bool(t.passed, `${where}.project_tests.passed`),
      timed_out: bool(t.timed_out, `${where}.project_tests.timed_out`),
      duration_ms: num(t.duration_ms, `${where}.project_tests.duration_ms`, 0),
      output_tail: str(t.output_tail, `${where}.project_tests.output_tail`, ""),
    };
  }
  const verdict = oneOf(o.verdict, `${where}.verdict`, VERDICTS_REM);
  const accepted = bool(o.accepted, `${where}.accepted`);
  // "Accepted" is only meaningful for a retest-proven fix with passing project tests.
  if (accepted && (verdict !== "fixed" || !tests?.passed))
    throw new P23ShapeError(`${where}.accepted`, "accepted without a fixed verdict and passing project tests");
  return {
    patch_id: str(o.patch_id, `${where}.patch_id`),
    preview_sha256: sha256(o.preview_sha256, `${where}.preview_sha256`),
    approved_by: str(o.approved_by, `${where}.approved_by`),
    project_tests: tests,
    cases: list(
      o.cases,
      `${where}.cases`,
      (x, at) => {
        const c = obj(x, at);
        return {
          test_id: str(c.test_id, `${at}.test_id`),
          rules: strings(c.rules, `${at}.rules`),
          outcome: oneOf(c.outcome, `${at}.outcome`, [
            "fixed",
            "still_vulnerable",
            "inconclusive",
            "not_retested",
          ] as const),
        };
      },
      true,
    ),
    verdict,
    accepted,
    reasons: strings(o.reasons, `${where}.reasons`),
    verified_ms: num(o.verified_ms, `${where}.verified_ms`),
  };
}

export function normalizeRemediations(raw: unknown): RemediationRecord[] {
  return list(
    raw,
    "remediations",
    (x, at) => {
      const r = obj(x, at);
      const status = oneOf(r.status, `${at}.status`, [
        "previewed",
        "applied",
        "verified",
        "failed",
      ] as const);
      const outcome =
        r.outcome === undefined || r.outcome === null
          ? null
          : normalizeRemediationOutcome(r.outcome, `${at}.outcome`);
      const verdict =
        r.verdict === undefined || r.verdict === null
          ? null
          : oneOf(r.verdict, `${at}.verdict`, VERDICTS_REM);
      if (status === "verified" && (!outcome || verdict !== outcome.verdict))
        throw new P23ShapeError(at, "verified record without a matching outcome");
      if (status !== "verified" && verdict !== null)
        throw new P23ShapeError(at, `a ${status} patch cannot carry a verdict`);
      const approval =
        r.approval === undefined || r.approval === null ? null : obj(r.approval, `${at}.approval`);
      return {
        patch_id: str(r.patch_id, `${at}.patch_id`),
        status,
        created_ms: num(r.created_ms, `${at}.created_ms`),
        updated_ms: num(r.updated_ms, `${at}.updated_ms`),
        preview_sha256: sha256(r.preview_sha256, `${at}.preview_sha256`),
        proposal: normalizePatchProposal(r.proposal, `${at}.proposal`),
        approved_by: approval ? str(approval.approved_by, `${at}.approval.approved_by`) : null,
        outcome,
        verdict,
        error: optStr(r.error, `${at}.error`),
      };
    },
    true,
  );
}

export type BrowserSessionChoice = {
  id: string;
  status: string;
  created_ms: number;
  observations: number;
  identities: string[];
};
export function normalizeBrowserSessions(raw: unknown): BrowserSessionChoice[] {
  return list(
    raw,
    "browser sessions",
    (x, at) => {
      const s = obj(x, at);
      const id = str(s.id, `${at}.id`);
      if (!/^p22-[A-Za-z0-9-]+$/.test(id))
        throw new P23ShapeError(`${at}.id`, "not a P2.2 browser session id");
      const observations = num(s.observations, `${at}.observations`);
      if (observations < 1)
        throw new P23ShapeError(`${at}.observations`, "a selectable session must carry observations");
      return {
        id,
        status: str(s.status, `${at}.status`),
        created_ms: num(s.created_ms, `${at}.created_ms`),
        observations,
        identities: strings(s.identities, `${at}.identities`),
      };
    },
    true,
  );
}

/** Adds owner-confirmed policies without overwriting an existing route policy. */
export function adoptPolicies(contract: Contract, confirmed: RoutePolicy[]): Contract {
  const has = (p: RoutePolicy) =>
    contract.authorization.some((x) => x.method === p.method && x.path === p.path);
  return {
    ...contract,
    authorization: [...contract.authorization, ...confirmed.filter((p) => !has(p))],
  };
}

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
  for (const w of c.workflows)
    for (const inv of w.invariants ?? [])
      for (const p of [inv.when, inv.must]) {
        if (!p || !PREDICATE_OPERATORS.includes(p.operator))
          throw new Error(`Invariant ${inv.id} uses an unsupported operator.`);
        if (
          p.operator.endsWith("_field") &&
          !(typeof p.value === "string" && p.value.startsWith("/"))
        )
          throw new Error(`Invariant ${inv.id} must compare against a state field such as "/seat_limit".`);
      }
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
  intelligence: (id: string) =>
    invoke<unknown>("p23_intelligence", { id }).then(normalizeP23View),
  events: (id: string, after: number) =>
    invoke<unknown>("p23_events", { id, after }).then(normalizeEvents),
  verify: (
    id: string,
    assessment: Contract,
    digest: string,
    stateChanges: boolean,
  ) =>
    invoke<unknown>("p23_verify", {
      id,
      assessment,
      approval: approval(digest, stateChanges),
    }).then(normalizeIntelligence),
  concurrency: (
    id: string,
    assessment: Contract,
    digest: string,
    spec: {
      workflow_id: string;
      transition_id: string;
      workers: number;
      rounds: number;
      /** Response header attesting each request's execution window (start;end;worker). */
      timing_header?: string | null;
    },
  ) =>
    invoke<unknown>("p23_concurrency", {
      id,
      assessment,
      // Concurrency always mutates synthetic state; the UI requires explicit approval first.
      approval: approval(digest, true),
      spec,
    }).then((r) => normalizeConcurrencyRun(r)),
  browserSessions: (id: string) =>
    invoke<unknown>("p23_browser_sessions", { id }).then(normalizeBrowserSessions),
  coverage: (id: string, assessment: Contract, browserSession: string | null) =>
    invoke<unknown>("p23_coverage", {
      id,
      assessment,
      browserSession,
    }).then(normalizeCoverage),
  previewPatch: (
    id: string,
    assessment: Contract,
    // null: the backend resolves the root from the indexed project linked to the contract.
    projectRoot: string | null,
    testIds: string[],
    edits: FileEdit[],
  ) =>
    invoke<unknown>("p23_patch_preview", {
      id,
      assessment,
      projectRoot,
      testIds,
      edits,
    }).then((r) => normalizePatchProposal(r)),
  applyAndVerify: (
    id: string,
    assessment: Contract,
    digest: string,
    projectRoot: string | null,
    patch: PatchProposal,
    approvedBy: string,
    testCommand: string[],
  ) =>
    invoke<unknown>("p23_patch_apply_verify", {
      id,
      assessment,
      // The retest replays state-changing cases in the approved synthetic sandbox.
      approval: approval(digest, true),
      projectRoot,
      patchId: patch.id,
      patchApproval: {
        patch_id: patch.id,
        preview_sha256: patch.preview_sha256,
        approved_by: approvedBy,
        approved_ms: Date.now(),
      },
      testCommand,
    }).then((r) => normalizeRemediationOutcome(r)),
  remediations: (id: string) =>
    invoke<unknown>("p23_remediations", { id }).then(normalizeRemediations),
  modelHypotheses: (id: string, assessment: Contract, raw: string) =>
    invoke<{ accepted: number; rejected: string[] }>("p23_model_hypotheses", {
      id,
      assessment,
      raw,
    }),
};
