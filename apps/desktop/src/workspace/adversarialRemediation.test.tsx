import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: () => false,
}));
import { invoke } from "@tauri-apps/api/core";
import {
  adversarialApi,
  normalizePatchProposal,
  normalizeRemediationOutcome,
  normalizeRemediations,
  P23ShapeError,
} from "./adversarialApi";
import { RemediationHistory } from "./pages/AdversarialIntelligence";

const h = (c: string) => c.repeat(64);
const proposal = {
  id: "patch-1",
  test_ids: ["case-3"],
  rules: ["payment_before_cashback"],
  edits: [{ path: "logic.py", find: "a", replace: "b" }],
  files: [{ path: "logic.py", before_sha256: h("a"), after_sha256: h("b"), diff: "-a\n+b" }],
  preview_sha256: h("c"),
  created_ms: 1,
};
const tests = {
  command: ["python", "-m", "unittest"],
  exit_code: 0,
  passed: true,
  timed_out: false,
  duration_ms: 5,
  output_tail: "OK",
};
const outcome = (verdict: string, accepted: boolean, extra = {}) => ({
  patch_id: "patch-1",
  preview_sha256: h("c"),
  approved_by: "owner",
  project_tests: tests,
  cases: [
    {
      test_id: "case-3",
      rules: ["payment_before_cashback"],
      outcome: verdict === "fixed" ? "fixed" : "still_vulnerable",
    },
  ],
  verdict,
  accepted,
  reasons: [],
  verified_ms: 2,
  ...extra,
});
const record = (status: string, o: unknown, verdict: string | null) => ({
  patch_id: "patch-1",
  status,
  created_ms: 1,
  updated_ms: 2,
  preview_sha256: h("c"),
  proposal,
  approval: { approved_by: "owner" },
  outcome: o,
  verdict,
  error: null,
});

describe("Remediation boundary", () => {
  it("accepts a valid proposal and verified outcome", () => {
    expect(normalizePatchProposal(proposal).preview_sha256).toBe(h("c"));
    expect(normalizeRemediationOutcome(outcome("fixed", true)).accepted).toBe(true);
  });

  it("rejects claims the evidence cannot support", () => {
    const cases: [() => unknown, RegExp][] = [
      [() => normalizePatchProposal({ ...proposal, preview_sha256: "abc" }), /preview_sha256: expected a SHA-256/],
      [() => normalizePatchProposal({ ...proposal, files: [] }), /files/],
      [() => normalizeRemediationOutcome(outcome("secure", false)), /verdict: unexpected value "secure"/],
      // Accepted requires a retest-proven fix and passing project tests.
      [() => normalizeRemediationOutcome(outcome("not_fixed", true)), /accepted without a fixed verdict/],
      [() => normalizeRemediationOutcome(outcome("fixed", true, { project_tests: null })), /accepted without a fixed verdict/],
      [() => normalizeRemediations([record("verified", null, "fixed")]), /verified record without a matching outcome/],
      [() => normalizeRemediations([record("applied", null, "fixed")]), /cannot carry a verdict/],
      [() => normalizeRemediations({}), /remediations: expected a list/],
    ];
    for (const [f, message] of cases) {
      expect(f).toThrow(P23ShapeError);
      expect(f).toThrow(message);
    }
  });

  it("sends the exact previewed hash and a named approver", async () => {
    vi.mocked(invoke).mockResolvedValueOnce(outcome("not_fixed", false));
    const out = await adversarialApi.applyAndVerify("p2-x", {} as never, "digest", "/lab", normalizePatchProposal(proposal), "owner", ["python"]);
    expect(out.verdict).toBe("not_fixed");
    expect(invoke).toHaveBeenLastCalledWith(
      "p23_patch_apply_verify",
      expect.objectContaining({
        patchId: "patch-1",
        patchApproval: expect.objectContaining({ preview_sha256: h("c"), approved_by: "owner" }),
        approval: expect.objectContaining({ digest: "digest", state_changes_approved: true }),
      }),
    );
  });
});

describe("Remediation history view", () => {
  const view = (records: unknown, error: string | null = null) =>
    renderToStaticMarkup(
      <RemediationHistory records={records === null ? null : normalizeRemediations(records)} error={error} />,
    );

  it("never presents an unverified or failed patch as fixed", () => {
    for (const status of ["previewed", "applied"]) {
      const out = view([record(status, null, null)]);
      expect(out).toContain("Not verified");
      expect(out).not.toMatch(/FIXED/);
    }
    expect(view([{ ...record("failed", null, null), error: "tests could not start" }])).toContain(
      "Not verified: tests could not start",
    );
    const bad = view([record("verified", outcome("not_fixed", false), "not_fixed")]);
    expect(bad).toContain("NOT FIXED");
    expect(bad).toContain("not accepted");
    const good = view([record("verified", outcome("fixed", true), "fixed")]);
    expect(good).toContain("FIXED — retest of every targeted case passed");
    expect(good).toContain("accepted (project tests passed)");
  });

  it("shows empty and error states", () => {
    expect(view([])).toContain("No patches have been previewed");
    const err = renderToStaticMarkup(<RemediationHistory records={null} error="Malformed P2.3 data at remediations" />);
    expect(err).toContain("Remediation history unavailable");
    expect(err).not.toMatch(/FIXED/);
  });
});
