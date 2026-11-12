import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: () => false,
}));
import { invoke } from "@tauri-apps/api/core";
import { adversarialApi, type Contract, type Session } from "./adversarialApi";
import {
  investigationApi,
  normalizeAudit,
  normalizeInvestigation,
  normalizeRemediationPlan,
  P24ShapeError,
} from "./investigationApi";
import { RemediationPlanView } from "./pages/AdversarialIntelligence";
import { InvestigationPanel, P24_VIEWS } from "./pages/SecurityInvestigation";

const hypothesis = {
  id: "p24-hypothesis:1",
  kind: "financial_mutation_without_state_guard",
  severity: "high",
  status: "potential",
  title: "UPDATE wallets runs without a prior business-state check",
  explanation: "no status comparison before the credit",
  decision_point: "services/cashback_service.py:20",
  decision_function: "CashbackService.process_claim",
  sink: "repositories/wallet_repository.py:9 (UPDATE wallets)",
  call_path: ["claim_cashback", "CashbackController.claim", "CashbackService.process_claim", "WalletRepository.credit_reward"],
  evidence: ["repositories/wallet_repository.py:9: UPDATE wallets SET credits = credits + ?"],
  missing: ["business-state validation"],
  confidence: 0.58,
  via_candidate: false,
};
const trace = {
  route: { id: "r1", method: "POST", path_template: "/cashback", framework: "fastapi", location: "app.py:14", handler: "claim_cashback" },
  middleware: [],
  nodes: [
    { symbol_id: "s1", label: "claim_cashback", layer: "handler", location: "app.py:14-16", depth: 0, path_confidence: 1, via_candidate: false, call_path: ["claim_cashback"] },
    { symbol_id: "s2", label: "WalletRepository.credit_reward", layer: "repository", location: "repositories/wallet_repository.py:8-9", depth: 3, path_confidence: 0.73, via_candidate: false, call_path: [] },
  ],
  edges: [
    { id: "e1", caller: "s1", callee: "s2", callee_label: "WalletRepository.credit_reward", path: "app.py", line: 16, column: 4, status: "resolved", resolution: "imported_instance:same_file", confidence: 0.85, candidates: [], evidence: "x" },
    { id: "e2", caller: "s1", callee: null, callee_label: "process", path: "app.py", line: 17, column: 4, status: "unresolved", resolution: "untyped_receiver_handler", confidence: 0, candidates: ["StripeWebhookHandler.process", "PaypalWebhookHandler.process"], evidence: "y" },
  ],
  data_operations: [
    { id: "o1", symbol_id: "s2", function: "WalletRepository.credit_reward", operation: "UPDATE", table: "wallets", table_basis: "sql_statement", label: "UPDATE wallets", location: "repositories/wallet_repository.py:9", evidence: "UPDATE wallets SET credits = credits + ?", provenance: "static_pattern:sql_statement", confidence: 0.58, status: "candidate", mutating: true, financial: true, tenant_predicate: false, owner_predicate: false, schema_location: "schema.sql:6", call_path: [], seq: 3 },
  ],
  checks: [],
  hypotheses: [hypothesis],
  limitations: ["1 call(s) could not be resolved to one definition"],
  truncated: false,
};
const investigation = {
  project_id: "project:1",
  generated_ms: 1_700_000_000_000,
  run: { id: "run1", project_id: "project:1", status: "completed", started_ms: 1, finished_ms: 2, stats: { files_parsed: 14 }, diagnostics: [] },
  graph: { functions: 20, resolved: 18, candidate: 1, unresolved: 1, external: 30 },
  traces: [trace],
  root_causes: [
    {
      finding_id: "f1",
      rule: "payment_before_cashback",
      runtime_status: "confirmed",
      status: "candidate_root_cause",
      route: "POST /cashback",
      hypothesis,
      explanation: "Runtime: Synthetic wallet credited without settled payment",
      recommendation: "verify the prerequisite business state before calling toward the credit",
      additional_verification: ["re-run payment_before_cashback after a fix"],
      unresolved_calls: [],
    },
    {
      finding_id: "f2",
      rule: "x",
      runtime_status: "confirmed",
      status: "route_not_traced",
      route: null,
      hypothesis: null,
      explanation: "no indexed source route matches it",
      recommendation: "index the project",
      additional_verification: [],
      unresolved_calls: [],
    },
  ],
  authorization: [
    {
      method: "POST",
      path: "/admin/refunds/{refund_id}/approve",
      handler: "approve_refund",
      requirements: [{ requirement: "role:admin", basis: ["privileged path segment"], enforcement: [], status: "proposed" }],
      data_effects: ["INSERT INTO refunds (repositories/refund_repository.py:6)"],
      source_gaps: ["privileged_route_without_authorization"],
      status: "Confirmed",
      basis: "runtime finding(s): authorization_matrix",
    },
  ],
  limitations: [],
};
const session = {
  id: "p2-1",
  report: {
    findings: [
      { id: "f1", rule: "payment_before_cashback", test_id: "t1", timestamp_ms: 1, confidence: "high", impact: "Synthetic wallet credited without settled payment", expected: "paid", actual: "unpaid" },
    ],
    results: [],
  },
} as unknown as Session;

describe("P2.4 investigation data", () => {
  it("normalizes a real investigation and keeps statuses honest", () => {
    const inv = normalizeInvestigation(investigation);
    expect(inv.traces[0].edges[1].callee).toBeNull();
    expect(inv.root_causes[0].hypothesis?.status).toBe("potential");
    expect(inv.authorization[0].status).toBe("Confirmed");
  });

  it("rejects malformed or over-claiming payloads", () => {
    const bad = (mutate: (x: typeof investigation) => void) => {
      const copy = structuredClone(investigation);
      mutate(copy);
      return () => normalizeInvestigation(copy);
    };
    // Source analysis may never call a hypothesis confirmed.
    expect(bad((x) => ((x.traces[0].hypotheses[0] as { status: string }).status = "confirmed"))).toThrow(P24ShapeError);
    // An unresolved call must not point at a definition.
    expect(bad((x) => ((x.traces[0].edges[1] as { callee: string | null }).callee = "s2"))).toThrow(/inconsistent/);
    expect(bad((x) => (x.traces[0].data_operations[0].confidence = 1.5))).toThrow(/between 0 and 1/);
    expect(bad((x) => ((x.traces[0].data_operations[0] as { status: string }).status = "observed"))).toThrow(P24ShapeError);
    expect(bad((x) => ((x.root_causes[1] as { status: string }).status = "candidate_root_cause"))).toThrow(/inconsistent/);
    expect(bad((x) => ((x.authorization[0] as { status: string }).status = "Secure"))).toThrow(P24ShapeError);
    expect(() => normalizeInvestigation(null)).toThrow(P24ShapeError);
    expect(() => normalizeAudit([{ event: "file_written" }])).toThrow(P24ShapeError);
  });
});

describe("P2.4 desktop views", () => {
  const inv = normalizeInvestigation(investigation);
  const render = (view: (typeof P24_VIEWS)[number]) =>
    renderToStaticMarkup(<InvestigationPanel view={view} data={inv} session={session} events={[]} busy={null} />);

  it("renders the call path, candidate data operation and unresolved calls", () => {
    const html = render("Security trace");
    expect(html).toContain("claim_cashback");
    expect(html).toContain("WalletRepository.credit_reward");
    expect(html).toContain("UPDATE wallets");
    expect(html).toContain("schema.sql:6");
    expect(html).toContain("Unresolved calls (not followed)");
    expect(html).toContain("StripeWebhookHandler.process");
    expect(html).toContain("18 resolved");
  });

  it("renders root causes, authorization matrix and business impact from evidence", () => {
    const causes = render("Root causes");
    expect(causes).toContain("runtime confirmed");
    expect(causes).toContain("services/cashback_service.py:20");
    expect(causes).toContain("route not traced");
    const authz = render("Authorization intelligence");
    expect(authz).toContain("Confirmed");
    expect(authz).toContain("no enforcement found");
    expect(authz).toContain("(proposed)");
    const impact = render("Business impact");
    expect(impact).toContain("Synthetic wallet credited without settled payment");
    expect(impact).toContain("UPDATE wallets");
  });

  it("shows empty and live states without inventing results", () => {
    const empty = renderToStaticMarkup(
      <InvestigationPanel view="Root causes" data={null} session={session} events={[]} busy={null} />,
    );
    expect(empty).toContain("Run the investigation");
    const live = renderToStaticMarkup(
      <InvestigationPanel
        view="Live investigation"
        data={null}
        session={session}
        events={[{ id: 1, created_ms: 1_700_000_000_000, stage: "investigate", message: "traced 4 route(s)" }]}
        busy="investigation"
      />,
    );
    expect(live).toContain("Running: investigation");
    expect(live).toContain("traced 4 route(s)");
  });

  it("renders the multi-file remediation plan with acceptance criteria", () => {
    const plan = normalizeRemediationPlan({
      project_id: "project:1",
      project_root: "E:/lab",
      finding_id: "f1",
      rule: "payment_before_cashback",
      hypothesis_kind: "financial_mutation_without_state_guard",
      files: [
        { path: "services/cashback_service.py", role: "decision_point", symbol: "CashbackService.process_claim", location: "services/cashback_service.py:20", sha256: "a".repeat(64) },
        { path: "repositories/wallet_repository.py", role: "sink", symbol: "WalletRepository.credit_reward", location: "repositories/wallet_repository.py:9", sha256: null },
      ],
      affected_symbols: [],
      call_path: ["claim_cashback", "CashbackService.process_claim"],
      regression_tests: [{ path: "tests/test_cashback.py", references: ["claim"] }],
      suggested_test_commands: [["python", "-B", "-m", "unittest", "-q"]],
      recommendation: "verify the settled payment",
      acceptance: ["the original invariant or policy violation is no longer reproducible"],
      limitations: [],
    });
    const html = renderToStaticMarkup(<RemediationPlanView plan={plan} />);
    expect(html).toContain("services/cashback_service.py");
    expect(html).toContain("decision_point");
    expect(html).toContain("tests/test_cashback.py");
    expect(html).toContain("no longer reproducible");
  });
});

describe("P2.4 commands", () => {
  it("lets the backend resolve the project root and passes exact identifiers", async () => {
    const mock = vi.mocked(invoke);
    mock.mockResolvedValueOnce(investigation);
    await investigationApi.investigate("p2-1", {} as Contract);
    expect(mock).toHaveBeenLastCalledWith("p24_investigate", { id: "p2-1", assessment: {} });
    mock.mockResolvedValueOnce({
      id: "patch-1",
      test_ids: ["t1"],
      rules: [],
      edits: [],
      files: [{ path: "a.py", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64), diff: "" }],
      preview_sha256: "c".repeat(64),
      created_ms: 1,
    });
    await adversarialApi.previewPatch("p2-1", {} as Contract, null, ["t1"], [{ path: "a.py", find: "x", replace: "y" }]);
    expect(mock).toHaveBeenLastCalledWith("p23_patch_preview", expect.objectContaining({ projectRoot: null }));
    mock.mockResolvedValueOnce([
      { event: "file_written", actor: "owner", file_path: "a.py", before_sha256: "a", after_sha256: "b", detail: null, created_ms: 3 },
    ]);
    const audit = await investigationApi.audit("p2-1", "patch-1");
    expect(audit[0].file_path).toBe("a.py");
    expect(mock).toHaveBeenLastCalledWith("p24_remediation_audit", { id: "p2-1", patchId: "patch-1" });
  });
});
