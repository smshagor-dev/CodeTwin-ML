import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: () => false,
}));
import {
  normalizeAccessPlan,
  normalizeAccessReport,
  normalizeAccessRun,
  P27ShapeError,
} from "./accessApi";
import {
  AccessPlanView,
  AccessPolicyPanel,
  AccessReportView,
} from "./pages/AccessPolicyPanel";
// Saved by `p27_access_policy::shared_resources_follow_the_declared_policy_end_to_end`
// (CODETWIN_P27_FIXTURE_OUT): the exact shape the backend persists.
import fixture from "./fixtures-p27-access-run.json";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const clone = () => JSON.parse(JSON.stringify(fixture)) as any;

describe("P2.7 relationship authorization", () => {
  it("normalizes a real persisted run", () => {
    const run = normalizeAccessRun(clone());
    expect(run.status).toBe("completed");
    expect(run.findings).toBe(0);
    expect(run.plan.lifecycle.map((l) => l.effect)).toEqual([
      "revocation",
      "ownership_transfer",
      "membership_removal",
    ]);
    expect(run.report?.results.every((r) => r.status === "passed")).toBe(true);
    // Credentials never reach the plan, report or UI.
    expect(JSON.stringify(fixture)).not.toMatch(/bearer|t-alice/i);
  });

  it("renders multi-owner, inherited, delegated and denied relationships", () => {
    const run = normalizeAccessRun(clone());
    const html = renderToStaticMarkup(<AccessPlanView plan={run.plan} />);
    expect(html).toContain("co-owned");
    expect(html).toContain("inherited by children");
    expect(html).toContain("delegated by bob");
    expect(html).toContain("identity:eve ✕ read");
    expect(html).toContain("Effective permissions");
    expect(html).toContain("deny (explicit deny)");
    expect(html).toContain("allow (delegate)");
  });

  it("renders lifecycle probes and coverage from the report", () => {
    const run = normalizeAccessRun(clone());
    const html = renderToStaticMarkup(<AccessReportView run={run} />);
    expect(html).toContain("revoke-eve");
    expect(html).toContain("Coverage by relation");
    expect(html).toContain("Coverage by lifecycle");
    expect(html).not.toContain("Access findings");
  });

  it("shows a failed run's error instead of a report", () => {
    const raw = clone();
    raw.status = "failed";
    raw.report = null;
    raw.findings = 0;
    raw.error = "access reset failed";
    const html = renderToStaticMarkup(
      <AccessReportView run={normalizeAccessRun(raw)} />,
    );
    expect(html).toContain("access reset failed");
  });

  it("rejects contradictions instead of rendering them", () => {
    const noResponse = clone();
    noResponse.report.results[0].response_status = null;
    expect(() => normalizeAccessRun(noResponse)).toThrow(P27ShapeError);
    const inflated = clone();
    const cell = Object.values(
      inflated.report.coverage.dimensions.relation,
    )[0] as Record<string, number>;
    cell.tested += 1;
    expect(() => normalizeAccessRun(inflated)).toThrow(/passed \+ failed/);
    const orphan = clone();
    orphan.findings = 1;
    orphan.report.findings = [
      {
        id: "f",
        rule: "object_authorization",
        test_id: orphan.report.results[0].case_id,
        confidence: "observed",
        impact: "x",
        expected: "deny",
        actual: "HTTP 200",
      },
    ];
    expect(() => normalizeAccessRun(orphan)).toThrow(/did not fail/);
    const edge = clone();
    edge.plan.graph.edges.push({
      from: "ghost",
      to: "resource:shared",
      kind: "owns",
    });
    expect(() => normalizeAccessPlan(edge.plan)).toThrow(/undeclared node/);
    const unknownPass = clone();
    unknownPass.report.results[0].expected = "unknown";
    expect(() => normalizeAccessReport(unknownPass.report)).toThrow(
      /unknown expectation/,
    );
    expect(() => normalizeAccessRun({ ...clone(), status: "done" })).toThrow(
      P27ShapeError,
    );
  });

  it("handles missing data without crashing", () => {
    const empty = normalizeAccessPlan({
      digest: "d",
      evaluated_ms: 0,
      graph: { nodes: [], edges: [] },
    });
    expect(renderToStaticMarkup(<AccessPlanView plan={empty} />)).toContain(
      "No resources declared",
    );
    const panel = renderToStaticMarkup(
      <AccessPolicyPanel session={{ id: "p2-1" } as never} contract={null} />,
    );
    expect(panel).toContain("declares no");
  });
});
