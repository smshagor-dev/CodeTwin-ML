import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: () => false,
}));
import { normalizeConcurrencyRun } from "./adversarialApi";
import {
  normalizeAssurance,
  normalizeInvestigation,
  normalizeTrace,
  P24ShapeError,
} from "./investigationApi";
import {
  AssurancePanel,
  runtimeVerifiedSinks,
  TraceView,
} from "./pages/SecurityInvestigation";

// Shapes and values as produced by the P2.6 Laravel lab run (p26_ownership_lab).
const cell = (identity: string, relation: string, status: string, http: number) => ({
  test_id: `case-${identity}`,
  kind: "authorization_matrix",
  identity,
  role: "user",
  relation,
  resource: "order",
  owner: "regular",
  transition: null,
  expected: relation === "owner" ? "allow" : "deny",
  status,
  response_status: http,
  object_prepared: true,
});
const ledger = {
  version: "p26-ledger-1",
  generated_ms: 1_700_000_000_000,
  routes: [
    {
      method: "PATCH",
      path: "/api/orders/{reference}/note",
      sources: ["contract", "source_index"],
      state: "tested",
      reason: null,
      identities_tested: ["regular", "peer"],
      roles_tested: ["user"],
      cases: { passed: 6, failed: 3 },
      confirmed: ["backend_authorization"],
      potential: ["ownership_check_missing"],
      runtime_requests: 0,
      inconclusive_reasons: [],
      authorization: [
        cell("regular", "owner", "passed", 200),
        cell("peer", "same_tenant_non_owner", "failed", 200),
        cell("delegate", "delegate", "failed", 200),
      ],
      path_verdicts: { potentially_unprotected: 1, statically_protected: 1 },
    },
    {
      method: "GET",
      path: "/api/lab/state/orders/{reference}",
      sources: ["source_index"],
      state: "discovered_only",
      reason:
        "the synthetic state oracle: read as evidence by every workflow case, never a target",
      identities_tested: [],
      roles_tested: [],
      cases: {},
      confirmed: [],
      potential: [],
      runtime_requests: 0,
      inconclusive_reasons: [],
      gap_class: "test_instrumentation",
    },
  ],
  workflows: [],
  metrics: {
    object_authorization_coverage: {
      covered: 103,
      total: 103,
      basis: "identity x owner-prepared object cases with definitive evidence",
    },
  },
  not_measured: [],
  gaps: [],
  recommendations: [],
  relations: [
    { relation: "same_tenant_non_owner", cases: 18, definitive: 18, failed: 4 },
    { relation: "delegate", cases: 6, definitive: 6, failed: 1 },
  ],
};
const assurance = { ledger, runtime: null, runtime_diagnostics: [], limitations: [] };

const verdict = (extra: Record<string, unknown> = {}) => ({
  route_operation: "POST /api/orders/{reference}/refunds",
  requirement: "authorization",
  status: "potentially_unprotected",
  sink: "INSERT refunds",
  sink_location: "app/Repositories/RefundRepository.php:21",
  decided_in: "RefundController.store",
  call_chain: ["RefundController.store", "RefundService.request", "RefundRepository.open"],
  paths: 2,
  unguarded_paths: 1,
  pruned_paths: 0,
  dominating_guards: [],
  guard_sites: ["app/Http/Controllers/RefundController.php:21"],
  unguarded_path: ["$request->boolean('express') = true"],
  input_hints: ["express"],
  non_controlling: [],
  reason:
    "1 of 2 paths in RefundController.store reach the operation without a authorization or ownership_check guard while other paths are guarded (alternative execution path).",
  ...extra,
});
const trace = (verdicts: unknown[]) => ({
  route: {
    id: "r",
    method: "POST",
    path_template: "/api/orders/{reference}/refunds",
    framework: "laravel",
    location: "routes/api.php:31",
    handler: "RefundController.store",
  },
  middleware: [],
  nodes: [],
  edges: [],
  data_operations: [],
  checks: [],
  hypotheses: [],
  limitations: [],
  truncated: false,
  path_verdicts: verdicts,
});

describe("P2.6 identity & resource matrix", () => {
  it("shows who was tested, in which relation to whose object, with the result", () => {
    const html = renderToStaticMarkup(
      <AssurancePanel data={normalizeAssurance(assurance)} />,
    );
    expect(html).toContain("Identity &amp; resource matrix");
    expect(html).toContain("same tenant non owner");
    expect(html).toContain("owner regular");
    expect(html).toContain("prepared");
    expect(html).toContain("HTTP 200");
    expect(html).toContain("Identity-to-object relations");
    expect(html).toContain("test instrumentation");
  });

  it("keeps P2.5 ledgers valid and rejects contradictory ledgers", () => {
    const legacy = normalizeAssurance({
      ...assurance,
      ledger: {
        ...ledger,
        relations: undefined,
        routes: [{ ...ledger.routes[1], gap_class: undefined }],
      },
    });
    expect(legacy.ledger.relations).toEqual([]);
    expect(legacy.ledger.routes[0].authorization).toEqual([]);
    const broken = (patch: (l: typeof ledger) => unknown) => () =>
      normalizeAssurance({ ...assurance, ledger: patch(structuredClone(ledger)) });
    // A tested route has no gap; relation counts cannot exceed their cases.
    expect(
      broken((l) => ({ ...l, routes: [{ ...l.routes[0], gap_class: "out_of_scope" }] })),
    ).toThrow(P24ShapeError);
    expect(
      broken((l) => ({ ...l, relations: [{ ...l.relations[0], definitive: 99 }] })),
    ).toThrow(P24ShapeError);
    expect(
      broken((l) => ({ ...l, relations: [{ ...l.relations[0], relation: "friend" }] })),
    ).toThrow(P24ShapeError);
    expect(
      broken((l) => ({
        ...l,
        routes: [
          {
            ...l.routes[0],
            authorization: [{ ...cell("peer", "same_tenant_non_owner", "failed", 200), expected: "maybe" }],
          },
        ],
      })),
    ).toThrow(P24ShapeError);
  });
});

describe("P2.6 path-sensitive trace", () => {
  it("shows the unguarded alternative path and its runtime test hypothesis", () => {
    const html = renderToStaticMarkup(
      <TraceView trace={normalizeTrace(trace([verdict()]))} />,
    );
    expect(html).toContain("potentially unprotected");
    expect(html).toContain("1 of 2 unguarded");
    expect(html).toContain("$request-&gt;boolean(&#x27;express&#x27;) = true");
    expect(html).toContain("Runtime test hypothesis");
    expect(html).not.toContain("runtime verified");
  });

  it("marks a verdict runtime verified only when a confirmed finding traces to it", () => {
    const investigation = normalizeInvestigation({
      project_id: "p",
      generated_ms: 1,
      run: null,
      graph: null,
      traces: [trace([verdict()])],
      authorization: [],
      limitations: [],
      root_causes: [
        {
          finding_id: "f",
          rule: "unauthorized_state_change",
          runtime_status: "confirmed",
          status: "candidate_root_cause",
          route: "POST /api/orders/{reference}/refunds",
          hypothesis: {
            id: "h",
            kind: "unguarded_alternative_path",
            severity: "high",
            status: "potential",
            title: "t",
            explanation: "e",
            decision_point: "d",
            decision_function: "RefundController.store",
            sink: "INSERT refunds",
            call_path: [],
            evidence: [],
            missing: [],
            confidence: 0.7,
            via_candidate: false,
          },
          explanation: "x",
          recommendation: "y",
          additional_verification: [],
          unresolved_calls: [],
        },
      ],
    });
    const html = renderToStaticMarkup(
      <TraceView
        trace={investigation.traces[0]}
        runtimeVerified={runtimeVerifiedSinks(investigation)}
      />,
    );
    expect(html).toContain("runtime verified");
  });

  it("never accepts a runtime claim or a protected verdict that hides an unguarded path", () => {
    expect(() =>
      normalizeTrace(trace([verdict({ status: "runtime_verified" })])),
    ).toThrow(P24ShapeError);
    expect(() =>
      normalizeTrace(trace([verdict({ status: "statically_protected" })])),
    ).toThrow(P24ShapeError);
    expect(() =>
      normalizeTrace(trace([verdict({ unguarded_paths: 3 })])),
    ).toThrow(P24ShapeError);
    // Pre-P2.6 traces carry no verdicts.
    expect(normalizeTrace({ ...trace([]), path_verdicts: undefined }).path_verdicts).toEqual([]);
  });
});

describe("P2.6 concurrency evidence", () => {
  const run = (parallelism: unknown) => ({
    test_id: "concurrency-commerce-cashback",
    workflow_id: "commerce",
    transition_id: "cashback",
    workers: 4,
    started_ms: 1,
    finished_ms: 2,
    verdict: "passed",
    requests_used: 12,
    findings: [],
    limitations: [],
    rounds: [
      {
        round: 1,
        accepted: 1,
        rejected: 3,
        errors: 0,
        violations: [],
        status: "passed",
        reason: null,
        state_before_sha256: "a",
        state_after_sha256: "b",
        parallelism,
      },
    ],
  });
  it("records what actually ran in parallel", () => {
    const r = normalizeConcurrencyRun(
      run({
        status: "verified",
        client_max_in_flight: 4,
        server_max_overlap: 4,
        server_workers: 4,
        attested_requests: 4,
        spread_ms: 40,
      }),
    );
    expect(r.rounds[0].parallelism?.server_max_overlap).toBe(4);
    expect(normalizeConcurrencyRun(run(undefined)).rounds[0].parallelism).toBeNull();
  });
  it("rejects verified parallelism without overlapping executions", () => {
    expect(() =>
      normalizeConcurrencyRun(
        run({ status: "verified", server_max_overlap: 1, server_workers: 1 }),
      ),
    ).toThrow(/without overlapping executions/);
    expect(() => normalizeConcurrencyRun(run({ status: "parallel" }))).toThrow(
      /unknown parallelism/,
    );
  });
});
