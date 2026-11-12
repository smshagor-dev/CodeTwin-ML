import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn(), isTauri: () => false }));
import { normalizeIntelligence, P23ShapeError } from "./adversarialApi";
import { EvidenceTrailView } from "./pages/AdversarialIntelligence";

const link = (kind: string, confidence: number, extra = {}) => ({
  kind,
  label: kind,
  location: null,
  provenance: "test",
  confidence,
  ...extra,
});
const intel = (evidence: unknown, limitations: unknown = []) => ({
  version: "p2.3.1",
  generated_ms: 1,
  records: [],
  remediation: [
    {
      finding_rule: "payment_before_cashback",
      test_id: "case-3",
      trace: [],
      evidence,
      evidence_limitations: limitations,
    },
  ],
});

describe("Source evidence trail", () => {
  it("validates links and keeps older payloads without evidence working", () => {
    const ok = normalizeIntelligence(
      intel([
        link("api_route", 1),
        link("handler", 0.98, { location: "src/server.ts:3-7", provenance: "source_index:route_correlation" }),
        link("data_operation", 0.78, { label: "UPDATE wallets", location: "src/server.ts:5" }),
        link("table_definition", 0.9, { location: "migrations/001.sql:1" }),
      ]),
    );
    expect(ok.remediation[0].evidence).toHaveLength(4);
    const legacy = normalizeIntelligence({
      ...intel(undefined),
      remediation: [{ finding_rule: "r", test_id: "case-1", trace: [] }],
    });
    expect(legacy.remediation[0].evidence).toEqual([]);
    expect(legacy.remediation[0].evidence_limitations).toEqual([]);
    for (const [bad, message] of [
      [[link("guess", 0.5)], /kind: unexpected value "guess"/],
      [[link("handler", 1.5)], /confidence must be between 0 and 1/],
      [[link("handler", Number.NaN)], /confidence: expected a number/],
      [{}, /evidence: expected a list/],
    ] as const) {
      expect(() => normalizeIntelligence(intel(bad))).toThrow(P23ShapeError);
      expect(() => normalizeIntelligence(intel(bad))).toThrow(message);
    }
  });

  it("labels static data operations as candidates and shows limitations", () => {
    const r = normalizeIntelligence(
      intel(
        [
          link("handler", 0.98, { label: "cashbackHandler", location: "src/server.ts:3-7" }),
          link("data_operation", 0.78, { label: "UPDATE wallets", location: "src/server.ts:5", provenance: "static_pattern:sql_statement" }),
        ],
        ["No indexed schema artifact defines table 'wallets'."],
      ),
    ).remediation[0];
    const out = renderToStaticMarkup(<EvidenceTrailView remediation={r} />);
    expect(out).toContain("Data operation (candidate)");
    expect(out).toContain("UPDATE wallets · src/server.ts:5 · static_pattern:sql_statement · confidence 78%");
    expect(out).toContain("No indexed schema artifact defines table");
    const none = renderToStaticMarkup(
      <EvidenceTrailView remediation={normalizeIntelligence(intel([], ["No source project is linked to this session."])).remediation[0]} />,
    );
    expect(none).toContain("No source-index evidence was attached");
    expect(none).toContain("No source project is linked");
  });
});
