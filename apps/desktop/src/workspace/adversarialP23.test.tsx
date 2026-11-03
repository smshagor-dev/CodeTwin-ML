import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(),
  isTauri: () => false,
}));
import { invoke } from "@tauri-apps/api/core";
import {
  adversarialApi,
  normalizeConcurrencyRun,
  normalizeEvents,
  normalizeIntelligence,
  normalizeP23View,
  P23ShapeError,
} from "./adversarialApi";
import {
  P23_VIEWS,
  P23Boundary,
  P23Panel,
  P23Summary,
} from "./pages/AdversarialIntelligence";

const minimal = { version: "p2.3.1", generated_ms: 1, records: [] };
const record = {
  test_id: "case-1",
  kind: "authorization_matrix",
  verdict: "confirmed",
  rules: ["backend_authorization"],
};
const round = { round: 1, accepted: 1, rejected: 1, status: "passed" };
const run = {
  test_id: "cc",
  workflow_id: "w",
  transition_id: "t",
  workers: 2,
  started_ms: 1,
  verdict: "passed",
  rounds: [round],
};

describe("P2.3 response boundary", () => {
  it("normalizes absent optional sections to explicit empty values", () => {
    expect(normalizeP23View({})).toEqual({
      intelligence: null,
      verification: null,
      concurrency: [],
    });
    expect(
      normalizeP23View({ intelligence: null, verification: null, concurrency: null }),
    ).toEqual({ intelligence: null, verification: null, concurrency: [] });
    const intel = normalizeIntelligence(minimal);
    expect(intel.routes).toEqual([]);
    expect(intel.authorization).toEqual({
      nodes: [],
      edges: [],
      decisions: [],
      inconsistencies: [],
    });
    expect(intel.verdicts).toEqual({});
    const r = normalizeConcurrencyRun(run);
    expect(r.findings).toEqual([]);
    expect(r.rounds[0].violations).toEqual([]);
  });

  it("rejects malformed shapes with an error that names the problem", () => {
    const cases: [() => unknown, RegExp][] = [
      [() => normalizeP23View([]), /p23 view: expected an object, received array/],
      [() => normalizeP23View(null), /expected an object, received null/],
      [() => normalizeP23View({ concurrency: {} }), /concurrency: expected a list, received object/],
      [() => normalizeP23View({ concurrency: [{ ...run, rounds: undefined }] }), /concurrency\[0\]\.rounds: required list/],
      [() => normalizeIntelligence({ version: "x", generated_ms: 1 }), /intelligence\.records: required list is undefined/],
      [() => normalizeIntelligence({ ...minimal, generated_ms: "soon" }), /generated_ms: expected a number, received string/],
      [() => normalizeIntelligence({ ...minimal, records: [{ ...record, verdict: "secure" }] }), /records\[0\]\.verdict: unknown verdict "secure"/],
      [() => normalizeIntelligence({ ...minimal, records: [{ ...record, test_id: null }] }), /records\[0\]\.test_id: expected text, received null/],
      [() => normalizeIntelligence({ ...minimal, authorization: [] }), /intelligence\.authorization: expected an object, received array/],
      [() => normalizeIntelligence({ ...minimal, routes: "all" }), /intelligence\.routes: expected a list/],
      [() => normalizeConcurrencyRun({ ...run, verdict: undefined }), /concurrency\.verdict: unknown verdict undefined/],
      [() => normalizeEvents({}), /events: expected a list, received object/],
      [() => normalizeEvents([{ id: "1", created_ms: 1, stage: "x", message: "y" }]), /events\[0\]\.id: expected a number/],
    ];
    for (const [f, message] of cases) {
      expect(f).toThrow(P23ShapeError);
      expect(f).toThrow(message);
    }
  });

  it("derives verdict counts from validated records instead of trusting the payload", () => {
    const intel = normalizeIntelligence({
      ...minimal,
      verdicts: { passed: 50 },
      records: [record],
      remediation: [
        { finding_rule: "r", test_id: "case-1", trace: [], requires_human_approval: false },
      ],
    });
    expect(intel.verdicts).toEqual({ confirmed: 1 });
    expect(intel.remediation[0].requires_human_approval).toBe(true);
  });

  it("rejects malformed command responses at the API layer", async () => {
    vi.mocked(invoke).mockResolvedValueOnce([]);
    await expect(adversarialApi.intelligence("p2-x")).rejects.toThrow(P23ShapeError);
    vi.mocked(invoke).mockResolvedValueOnce({ concurrency: [] });
    await expect(adversarialApi.intelligence("p2-x")).resolves.toEqual({
      intelligence: null,
      verification: null,
      concurrency: [],
    });
    vi.mocked(invoke).mockResolvedValueOnce({ version: "x" });
    await expect(
      adversarialApi.verify("p2-x", {} as never, "d", false),
    ).rejects.toThrow(/records/);
  });
});

describe("P2.3 dashboard states", () => {
  const html = (view: (typeof P23_VIEWS)[number], data: unknown, loadError: string | null = null) =>
    renderToStaticMarkup(
      <P23Panel
        view={view}
        data={data as never}
        loadError={loadError}
        events={[]}
        report={null}
      />,
    );

  it("shows meaningful empty states for every view without analysis", () => {
    const empty = normalizeP23View({});
    for (const view of P23_VIEWS) {
      const out = html(view, empty);
      expect(out).not.toMatch(/passed|confirmed/i);
      expect(out).toMatch(/Not analyzed yet|No concurrency runs yet/);
    }
    expect(renderToStaticMarkup(<P23Summary data={empty} loadError={null} />)).toBe("");
  });

  it("shows empty sections inside a valid but sparse analysis", () => {
    const data = normalizeP23View({ intelligence: minimal });
    expect(html("Verified findings", data)).toContain("No confirmed or potential findings");
    expect(html("Workflow graph", data)).toContain("declares no workflows");
    expect(html("Remediation & retest", data)).toContain("No verified findings to remediate");
  });

  it("shows an explicit error and no verdicts when data is malformed", () => {
    let message = "";
    try {
      normalizeP23View([]);
    } catch (e) {
      message = (e as Error).message;
    }
    for (const view of P23_VIEWS) {
      const out = html(view, null, message);
      expect(out).toContain("P2.3 results unavailable");
      expect(out).toContain("expected an object, received array");
      expect(out).not.toMatch(/\bpassed\b/i);
    }
    expect(renderToStaticMarkup(<P23Summary data={null} loadError={message} />)).toBe("");
  });

  it("contains a render failure in one view", () => {
    expect(P23Boundary.getDerivedStateFromError(new Error("bad row"))).toEqual({
      error: "bad row",
    });
    const boundary = new P23Boundary({ label: "Authorization graph", children: null });
    boundary.state = { error: "bad row" };
    const out = renderToStaticMarkup(<>{boundary.render()}</>);
    expect(out).toContain("Authorization graph view could not be displayed: bad row");
    expect(out).not.toMatch(/\bpassed\b/i);
  });
});
