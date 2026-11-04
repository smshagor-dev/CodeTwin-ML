import { invoke } from "@tauri-apps/api/core";
import type { Contract } from "./adversarialApi";

/** P2.7 relationship-policy payloads. Malformed data is rejected, never guessed. */
export class P27ShapeError extends Error {
  constructor(where: string, problem: string) {
    super(`Malformed P2.7 data at ${where}: ${problem}`);
    this.name = "P27ShapeError";
  }
}

const kind = (v: unknown) =>
  v === null ? "null" : Array.isArray(v) ? "array" : typeof v;
function obj(v: unknown, where: string): Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v))
    throw new P27ShapeError(where, `expected an object, received ${kind(v)}`);
  return v as Record<string, unknown>;
}
function list<T>(
  v: unknown,
  where: string,
  item: (x: unknown, at: string) => T,
): T[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v))
    throw new P27ShapeError(where, `expected a list, received ${kind(v)}`);
  return v.map((x, i) => item(x, `${where}[${i}]`));
}
function str(v: unknown, where: string): string {
  if (typeof v === "string") return v;
  throw new P27ShapeError(where, `expected text, received ${kind(v)}`);
}
const optStr = (v: unknown, where: string) =>
  v === undefined || v === null ? null : str(v, where);
const strings = (v: unknown, where: string) =>
  list(v, where, (x, at) => str(x, at));
function count(v: unknown, where: string): number {
  if (typeof v === "number" && Number.isInteger(v) && v >= 0) return v;
  throw new P27ShapeError(
    where,
    `expected a non-negative integer, received ${kind(v)}`,
  );
}
const optCount = (v: unknown, where: string) =>
  v === undefined || v === null ? null : count(v, where);
function oneOf<T extends string>(
  v: unknown,
  where: string,
  allowed: readonly T[],
): T {
  if (allowed.includes(v as T)) return v as T;
  throw new P27ShapeError(where, `unexpected value ${JSON.stringify(v)}`);
}

export const DECISIONS = ["allow", "deny", "unknown"] as const;
export type Decision = (typeof DECISIONS)[number];
export const RESULT_STATUSES = [
  "passed",
  "failed",
  "inconclusive",
  "skipped",
] as const;
export type ResultStatus = (typeof RESULT_STATUSES)[number];
export const RUN_STATUSES = [
  "completed",
  "partial",
  "cancelled",
  "failed",
] as const;
export type RunStatus = (typeof RUN_STATUSES)[number];
const ATTESTATIONS = [
  "attested",
  "mismatch",
  "unavailable",
  "undeclared",
] as const;

export type AccessNode = { id: string; kind: string; label: string };
export type AccessEdge = { from: string; to: string; kind: string };
export type Permission = {
  identity: string;
  resource: string;
  action: string;
  decision: Decision;
  basis: string[];
  relation: string;
  reason: string | null;
};
export type AccessCase = {
  id: string;
  operation: string;
  resource: string;
  identity_id: string;
  action: string;
  expected: Decision;
  relation: string;
  basis: string[];
};
export type LifecycleScenario = {
  id: string;
  change: string;
  effect: string;
  probes: {
    identity_id: string;
    resource: string;
    operation: string;
    before: Decision;
    after: Decision;
  }[];
};
export type AccessPlan = {
  digest: string;
  evaluated_ms: number;
  graph: { nodes: AccessNode[]; edges: AccessEdge[] };
  permissions: Permission[];
  cases: AccessCase[];
  lifecycle: LifecycleScenario[];
  uncertainty: string[];
};
export type AccessResult = {
  case_id: string;
  kind: string;
  identity_id: string;
  resource: string;
  action: string;
  operation: string;
  expected: Decision;
  relation: string;
  status: ResultStatus;
  response_status: number | null;
  reason: string | null;
  change: string | null;
  phase: "before" | "after" | null;
};
export type CoverageCell = {
  planned: number;
  tested: number;
  passed: number;
  failed: number;
  inconclusive: number;
  skipped: number;
  unsupported: number;
};
export type AccessFinding = {
  id: string;
  rule: string;
  test_id: string;
  confidence: string;
  impact: string;
  expected: string;
  actual: string;
};
export type Attestation = {
  resource: string;
  status: (typeof ATTESTATIONS)[number];
  detail: string | null;
};
export type AccessReport = {
  status: RunStatus;
  started_ms: number;
  finished_ms: number;
  requests_used: number;
  attestations: Attestation[];
  results: AccessResult[];
  findings: AccessFinding[];
  coverage: {
    dimensions: Record<string, Record<string, CoverageCell>>;
    reasons: Record<string, number>;
  };
};
export type AccessRun = {
  id: string;
  created_ms: number;
  status: RunStatus;
  findings: number;
  plan: AccessPlan;
  report: AccessReport | null;
  error: string | null;
};

const decision = (v: unknown, at: string) => oneOf(v, at, DECISIONS);

export function normalizeAccessPlan(raw: unknown, at = "plan"): AccessPlan {
  const p = obj(raw, at);
  const g = obj(p.graph, `${at}.graph`);
  const plan: AccessPlan = {
    digest: str(p.digest, `${at}.digest`),
    evaluated_ms: count(p.evaluated_ms, `${at}.evaluated_ms`),
    graph: {
      nodes: list(g.nodes, `${at}.graph.nodes`, (x, a) => {
        const n = obj(x, a);
        return {
          id: str(n.id, `${a}.id`),
          kind: str(n.kind, `${a}.kind`),
          label: str(n.label, `${a}.label`),
        };
      }),
      edges: list(g.edges, `${at}.graph.edges`, (x, a) => {
        const e = obj(x, a);
        return {
          from: str(e.from, `${a}.from`),
          to: str(e.to, `${a}.to`),
          kind: str(e.kind, `${a}.kind`),
        };
      }),
    },
    permissions: list(p.permissions, `${at}.permissions`, (x, a) => {
      const q = obj(x, a);
      return {
        identity: str(q.identity, `${a}.identity`),
        resource: str(q.resource, `${a}.resource`),
        action: str(q.action, `${a}.action`),
        decision: decision(q.decision, `${a}.decision`),
        basis: strings(q.basis, `${a}.basis`),
        relation: str(q.relation, `${a}.relation`),
        reason: optStr(q.reason, `${a}.reason`),
      };
    }),
    cases: list(p.cases, `${at}.cases`, (x, a) => {
      const c = obj(x, a);
      return {
        id: str(c.id, `${a}.id`),
        operation: str(c.operation, `${a}.operation`),
        resource: str(c.resource, `${a}.resource`),
        identity_id: str(c.identity_id, `${a}.identity_id`),
        action: str(c.action, `${a}.action`),
        expected: decision(c.expected, `${a}.expected`),
        relation: str(c.relation, `${a}.relation`),
        basis: strings(c.basis, `${a}.basis`),
      };
    }),
    lifecycle: list(p.lifecycle, `${at}.lifecycle`, (x, a) => {
      const s = obj(x, a);
      return {
        id: str(s.id, `${a}.id`),
        change: str(s.change, `${a}.change`),
        effect: str(s.effect, `${a}.effect`),
        probes: list(s.probes, `${a}.probes`, (y, b) => {
          const q = obj(y, b);
          return {
            identity_id: str(q.identity_id, `${b}.identity_id`),
            resource: str(q.resource, `${b}.resource`),
            operation: str(q.operation, `${b}.operation`),
            before: decision(q.before, `${b}.before`),
            after: decision(q.after, `${b}.after`),
          };
        }),
      };
    }),
    uncertainty: strings(p.uncertainty, `${at}.uncertainty`),
  };
  // Edges must join declared nodes (grant and deny subjects may name an identity or an
  // organization directly); anything else is a contradiction, not something to draw.
  const ids = new Set(plan.graph.nodes.map((n) => n.id));
  plan.graph.edges.forEach((e, i) => {
    if (!ids.has(e.from) || !ids.has(e.to))
      throw new P27ShapeError(
        `${at}.graph.edges[${i}]`,
        `edge ${e.from} → ${e.to} names an undeclared node`,
      );
  });
  return plan;
}

function cell(v: unknown, at: string): CoverageCell {
  const c = obj(v, at);
  const out = {
    planned: count(c.planned, `${at}.planned`),
    tested: count(c.tested, `${at}.tested`),
    passed: count(c.passed, `${at}.passed`),
    failed: count(c.failed, `${at}.failed`),
    inconclusive: count(c.inconclusive, `${at}.inconclusive`),
    skipped: count(c.skipped, `${at}.skipped`),
    unsupported: count(c.unsupported, `${at}.unsupported`),
  };
  // Coverage is never inflated: tested = passed + failed, and every case is accounted for.
  if (out.tested !== out.passed + out.failed)
    throw new P27ShapeError(at, "tested must equal passed + failed");
  if (
    out.planned !==
    out.tested + out.inconclusive + out.skipped + out.unsupported
  )
    throw new P27ShapeError(at, "planned cases are not all accounted for");
  return out;
}

export function normalizeAccessReport(
  raw: unknown,
  at = "report",
): AccessReport {
  const r = obj(raw, at);
  const cov = obj(r.coverage, `${at}.coverage`);
  const dims = obj(cov.dimensions, `${at}.coverage.dimensions`);
  const reasons = obj(cov.reasons ?? {}, `${at}.coverage.reasons`);
  const results = list(r.results, `${at}.results`, (x, a) => {
    const v = obj(x, a);
    const res: AccessResult = {
      case_id: str(v.case_id, `${a}.case_id`),
      kind: str(v.kind, `${a}.kind`),
      identity_id: str(v.identity_id, `${a}.identity_id`),
      resource: str(v.resource, `${a}.resource`),
      action: str(v.action, `${a}.action`),
      operation: str(v.operation, `${a}.operation`),
      expected: decision(v.expected, `${a}.expected`),
      relation: str(v.relation, `${a}.relation`),
      status: oneOf(v.status, `${a}.status`, RESULT_STATUSES),
      response_status: optCount(v.response_status, `${a}.response_status`),
      reason: optStr(v.reason, `${a}.reason`),
      change: optStr(v.change, `${a}.change`),
      phase:
        v.phase === undefined || v.phase === null
          ? null
          : oneOf(v.phase, `${a}.phase`, ["before", "after"] as const),
    };
    // A verdict needs an HTTP response; nothing undecidable can pass.
    if (
      (res.status === "passed" || res.status === "failed") &&
      res.response_status === null
    )
      throw new P27ShapeError(a, `${res.status} without an HTTP response`);
    if (res.status === "passed" && res.expected === "unknown")
      throw new P27ShapeError(a, "passed with an unknown expectation");
    return res;
  });
  return {
    status: oneOf(r.status, `${at}.status`, RUN_STATUSES),
    started_ms: count(r.started_ms, `${at}.started_ms`),
    finished_ms: count(r.finished_ms, `${at}.finished_ms`),
    requests_used: count(r.requests_used, `${at}.requests_used`),
    attestations: list(r.attestations, `${at}.attestations`, (x, a) => {
      const v = obj(x, a);
      return {
        resource: str(v.resource, `${a}.resource`),
        status: oneOf(v.status, `${a}.status`, ATTESTATIONS),
        detail: optStr(v.detail, `${a}.detail`),
      };
    }),
    results,
    findings: list(r.findings, `${at}.findings`, (x, a) => {
      const v = obj(x, a);
      const f = {
        id: str(v.id, `${a}.id`),
        rule: str(v.rule, `${a}.rule`),
        test_id: str(v.test_id, `${a}.test_id`),
        confidence: str(v.confidence, `${a}.confidence`),
        impact: str(v.impact, `${a}.impact`),
        expected: str(v.expected, `${a}.expected`),
        actual: str(v.actual, `${a}.actual`),
      };
      // Every finding must cite a failed result of this same run.
      if (
        !results.some((y) => y.case_id === f.test_id && y.status === "failed")
      )
        throw new P27ShapeError(
          a,
          `finding cites ${f.test_id}, which did not fail`,
        );
      return f;
    }),
    coverage: {
      dimensions: Object.fromEntries(
        Object.entries(dims).map(([d, cells]) => [
          d,
          Object.fromEntries(
            Object.entries(obj(cells, `${at}.coverage.dimensions.${d}`)).map(
              ([k, c]) => [k, cell(c, `${at}.coverage.dimensions.${d}.${k}`)],
            ),
          ),
        ]),
      ),
      reasons: Object.fromEntries(
        Object.entries(reasons).map(([k, n]) => [
          k,
          count(n, `${at}.coverage.reasons.${k}`),
        ]),
      ),
    },
  };
}

export function normalizeAccessRun(raw: unknown, at = "run"): AccessRun {
  const r = obj(raw, at);
  const run: AccessRun = {
    id: str(r.id, `${at}.id`),
    created_ms: optCount(r.created_ms, `${at}.created_ms`) ?? 0,
    status: oneOf(r.status, `${at}.status`, RUN_STATUSES),
    findings: count(r.findings, `${at}.findings`),
    plan: normalizeAccessPlan(r.plan, `${at}.plan`),
    report:
      r.report === undefined || r.report === null
        ? null
        : normalizeAccessReport(r.report, `${at}.report`),
    error: optStr(r.error, `${at}.error`),
  };
  if (run.status === "failed" ? run.error === null : run.report === null)
    throw new P27ShapeError(
      at,
      "a run needs a report, or an error when it failed",
    );
  if (run.report && run.report.findings.length !== run.findings)
    throw new P27ShapeError(at, "finding count disagrees with the report");
  return run;
}

function approval(digest: string) {
  return {
    digest,
    expires_ms: Date.now() + 300000,
    state_changes_approved: true,
  };
}

export const accessApi = {
  plan: (id: string, assessment: Contract) =>
    invoke<unknown>("p27_access_plan", { id, assessment }).then((p) =>
      normalizeAccessPlan(p),
    ),
  /** Resets and lifecycle changes mutate synthetic state; the UI asks for approval first. */
  run: (id: string, assessment: Contract, plan: AccessPlan) =>
    invoke<unknown>("p27_access_run", {
      id,
      assessment,
      plan,
      approval: approval(plan.digest),
    }).then((r) => normalizeAccessRun(r)),
  runs: (id: string) =>
    invoke<unknown>("p27_access_runs", { id }).then((rs) =>
      list(rs, "runs", (x, at) => normalizeAccessRun(x, at)),
    ),
};
