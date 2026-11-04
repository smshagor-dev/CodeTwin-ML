import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: () => false,
}));
import { invoke } from "@tauri-apps/api/core";
import type { Contract } from "./adversarialApi";
import {
  investigationApi,
  normalizeAssurance,
  normalizeTrace,
  P24ShapeError,
} from "./investigationApi";
import { AssurancePanel, TraceView } from "./pages/SecurityInvestigation";

const route = (
  state: string,
  cases: Record<string, number>,
  extra: Record<string, unknown> = {},
) => ({
  method: "POST",
  path: "/api/orders/{reference}/cashback",
  sources: ["contract", "runtime_observed", "source_index"],
  state,
  reason: null,
  identities_tested: ["regular"],
  roles_tested: ["user"],
  cases,
  confirmed: ["payment_before_cashback"],
  potential: ["financial_mutation_without_state_guard"],
  runtime_requests: 12,
  inconclusive_reasons: [],
  ...extra,
});
const assurance = {
  ledger: {
    version: "p25-ledger-1",
    generated_ms: 1_700_000_000_000,
    routes: [
      route("tested", { passed: 3, failed: 2 }),
      {
        ...route("discovered_only", {}),
        method: "GET",
        path: "/api/me",
        sources: ["source_index"],
        reason: "no owner contract policy or workflow exercises this route",
        confirmed: [],
        potential: [],
        runtime_requests: 0,
      },
    ],
    workflows: [
      {
        id: "commerce",
        transitions: [
          { id: "cashback", kinds: { duplicate_replay: "failed" } },
        ],
        invariants: [{ id: "reward_once", evaluated: 9, violated: 1 }],
        inconclusive: 2,
      },
    ],
    metrics: {
      route_coverage: {
        covered: 14,
        total: 20,
        basis: "in-scope discovered routes with a definitive case",
      },
    },
    not_measured: ["line and branch code coverage"],
    gaps: [
      "GET /api/me: discovered_only (no owner contract policy or workflow exercises this route)",
    ],
    recommendations: [],
  },
  runtime: {
    records: 40,
    unmatched_requests: [],
    diagnostics: [],
    routes: [
      {
        method: "POST",
        path_template: "/api/orders/{reference}/cashback",
        requests: 12,
        statuses: { "200": 12 },
        handler_confirmed: true,
        middleware_observed: ["App\\Http\\Middleware\\AuthenticateFromToken"],
        middleware_not_in_source_trace: [],
        edges: [
          {
            caller: "CashbackService.claim",
            callee: "EloquentWalletLedger.credit",
            call_site: "app/Services/CashbackService.php:33",
            status: "static_and_runtime",
            static_status: "resolved",
            static_resolution: "container_bind",
            requests: 12,
          },
        ],
        operations: [
          {
            operation: "INSERT",
            table: "wallet_entries",
            function: "EloquentWalletLedger.credit",
            site: "app/Repositories/EloquentWalletLedger.php:15",
            static_location: "app/Repositories/EloquentWalletLedger.php:15",
            requests: 12,
          },
        ],
        edge_evidence: [
          {
            caller: "PaymentController.pay",
            callee: "OrderPolicy.pay",
            location: "x.php:21",
            class: "candidate",
          },
        ],
        source_hashes: { "app/Services/CashbackService.php": "a".repeat(64) },
        limitations: [],
      },
    ],
  },
  runtime_diagnostics: ["line 7 is not a valid trace record"],
  limitations: [],
};

describe("P2.5 assurance payloads", () => {
  it("normalizes a ledger with runtime evidence and renders what was actually tested", () => {
    const data = normalizeAssurance(assurance);
    const html = renderToStaticMarkup(<AssurancePanel data={data} />);
    expect(html).toContain("14 / 20");
    expect(html).toContain("discovered only");
    expect(html).toContain(
      "no owner contract policy or workflow exercises this route",
    );
    expect(html).toContain("Not measured: line and branch code coverage");
    expect(html).toContain("static and runtime");
    expect(html).toContain("matches static operation");
    // A convention-based policy edge is never presented as executed.
    expect(html).toContain("candidate (not proven)");
    // Malformed runtime lines are surfaced, not dropped.
    expect(html).toContain("line 7 is not a valid trace record");
  });

  it("states plainly when no runtime trace was read", () => {
    const data = normalizeAssurance({
      ...assurance,
      runtime: null,
      runtime_diagnostics: [],
    });
    expect(renderToStaticMarkup(<AssurancePanel data={data} />)).toContain(
      "every source relationship below is static only",
    );
    expect(renderToStaticMarkup(<AssurancePanel data={null} />)).toContain(
      "Build the coverage ledger",
    );
  });

  it.each([
    [
      "a tested route without definitive cases",
      { routes: [route("tested", { inconclusive: 4 })] },
    ],
    ["an unknown route state", { routes: [route("covered", { passed: 1 })] }],
    [
      "a metric above its total",
      { metrics: { route_coverage: { covered: 21, total: 20, basis: "x" } } },
    ],
    [
      "a non-numeric case count",
      { routes: [route("tested", { passed: "3" as unknown as number })] },
    ],
  ])("rejects %s instead of showing a result", (_, ledger) => {
    expect(() =>
      normalizeAssurance({
        ...assurance,
        ledger: { ...assurance.ledger, ...ledger },
      }),
    ).toThrow(P24ShapeError);
  });

  it("rejects unknown runtime evidence classes and malformed responses", () => {
    const bad = structuredClone(assurance);
    bad.runtime.routes[0].edge_evidence[0].class = "proven";
    expect(() => normalizeAssurance(bad)).toThrow(P24ShapeError);
    for (const raw of [null, "ok", [], { ledger: null }]) {
      expect(() => normalizeAssurance(raw)).toThrow(P24ShapeError);
    }
  });

  it("calls the backend command with the optional runtime trace", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(assurance);
    const out = await investigationApi.assurance(
      "s1",
      {} as Contract,
      "storage/framework/trace.jsonl",
    );
    expect(invoke).toHaveBeenCalledWith("p25_assurance", {
      id: "s1",
      assessment: {},
      runtimeTrace: "storage/framework/trace.jsonl",
    });
    expect(out.ledger.routes).toHaveLength(2);
  });
});

describe("P2.5 trace details", () => {
  const base = {
    route: {
      id: "r",
      method: "POST",
      path_template: "/api/x",
      framework: "laravel",
      location: "routes/api.php:3",
      handler: null,
    },
    middleware: [
      {
        label: "AuthenticateFromToken",
        kind: "authentication",
        location: "bootstrap/app.php:9",
        scope: "group",
      },
      {
        label: "role:admin",
        kind: "authorization",
        location: "routes/api.php:3",
        scope: "route",
        resolved: "EnsureRole",
      },
    ],
    nodes: [],
    edges: [],
    data_operations: [],
    checks: [
      {
        kind: "state_check",
        function: "S.claim",
        location: "S.php:28",
        evidence: "if (paid) {",
        control: "encloses",
        scope_end_seq: 3,
      },
      {
        kind: "entitlement_check",
        function: "E.x",
        location: "E.php:9",
        evidence: "if",
        control: "early_exit",
        qualifier: "$format === 'pdf'",
      },
    ],
    hypotheses: [],
    limitations: [],
    truncated: false,
  };

  it("shows middleware scope, alias resolution and how each guard governs the code", () => {
    const html = renderToStaticMarkup(
      <TraceView trace={normalizeTrace(base)} />,
    );
    expect(html).toContain("authentication, group");
    expect(html).toContain("→ EnsureRole");
    expect(html).toContain("governs only code inside its branch");
    expect(html).toContain("applies only when");
  });

  it("keeps P2.4 payloads valid and rejects unknown control values", () => {
    const legacy = {
      ...base,
      middleware: [{ label: "auth", kind: "authentication", location: "r:1" }],
      checks: [
        { kind: "authorization", function: "f", location: "l", evidence: "e" },
      ],
    };
    const t = normalizeTrace(legacy);
    expect(t.middleware[0].scope).toBe("route");
    expect(t.checks[0].control).toBe("unknown");
    expect(() =>
      normalizeTrace({
        ...base,
        checks: [{ ...base.checks[0], control: "always" }],
      }),
    ).toThrow(P24ShapeError);
    expect(() =>
      normalizeTrace({
        ...base,
        middleware: [{ ...base.middleware[0], scope: "everywhere" }],
      }),
    ).toThrow(P24ShapeError);
  });
});
