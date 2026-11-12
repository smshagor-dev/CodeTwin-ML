import { describe, expect, it, vi } from "vitest";
import { adversarialApi, parseContract } from "./adversarialApi";

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async () => undefined),
}));
import { invoke } from "@tauri-apps/api/core";
const contract = {
  environment: "local",
  scope: {
    target_url: "http://127.0.0.1:9087",
    authorization_confirmed: false,
    active_testing: true,
    allow_non_idempotent_methods: true,
  },
  sandbox_origin: "http://127.0.0.1:9087",
  synthetic_data_confirmed: true,
  project_id: null,
  source_seeds: [],
  browser_seeds: [],
  identities: [
    {
      id: "test-user",
      role: "user",
      tenant: "tenant-a",
      synthetic: true,
      auth: {
        bearer_token: "synthetic-private-value",
        cookie_header: null,
        custom_headers: [],
      },
    },
  ],
  workflows: [],
  authorization: [],
};
describe("P2 owner contract boundary", () => {
  it("rejects unsafe origins, embedded credentials, real identities and oversized imports", () => {
    for (const target of [
      "javascript:alert(1)",
      "https://user:pass@example.test",
    ])
      expect(() =>
        parseContract(
          JSON.stringify({
            ...contract,
            scope: { ...contract.scope, target_url: target },
          }),
        ),
      ).toThrow();
    expect(() =>
      parseContract(
        JSON.stringify({ ...contract, sandbox_origin: "https://other.test" }),
      ),
    ).toThrow();
    expect(() =>
      parseContract(
        JSON.stringify({
          ...contract,
          identities: [{ ...contract.identities[0], synthetic: false }],
        }),
      ),
    ).toThrow();
    expect(() => parseContract(" ".repeat(262145))).toThrow();
  });
  it("accepts SaaS field comparisons and rejects malformed invariant predicates", () => {
    const withInvariant = (must: unknown) =>
      JSON.stringify({
        ...contract,
        workflows: [
          {
            id: "subscription",
            invariants: [
              {
                id: "seats_within_limit",
                when: { pointer: "/seats_used", operator: "gt", value: 0 },
                must,
              },
            ],
          },
        ],
      });
    expect(() =>
      parseContract(withInvariant({ pointer: "/seats_used", operator: "lte_field", value: "/seat_limit" })),
    ).not.toThrow();
    expect(() =>
      parseContract(withInvariant({ pointer: "/seats_used", operator: "lte_field", value: 3 })),
    ).toThrow(/compare against a state field/);
    expect(() =>
      parseContract(withInvariant({ pointer: "/seats_used", operator: "below", value: 3 })),
    ).toThrow(/unsupported operator/);
  });
  it("binds execution to the selected session and expiring digest without silently approving mutations", async () => {
    const parsed = parseContract(JSON.stringify(contract));
    await adversarialApi.run("p2-one", parsed, "reviewed-digest", false);
    expect(invoke).toHaveBeenLastCalledWith(
      "p2_run",
      expect.objectContaining({
        id: "p2-one",
        assessment: parsed,
        approval: expect.objectContaining({
          digest: "reviewed-digest",
          state_changes_approved: false,
        }),
      }),
    );
    await adversarialApi.cancel("p2-one");
    expect(invoke).toHaveBeenLastCalledWith("p2_cancel", { id: "p2-one" });
  });
  it("binds P2.3 verification, concurrency and model input to the reviewed digest", async () => {
    const parsed = parseContract(JSON.stringify(contract));
    vi.mocked(invoke).mockResolvedValueOnce({
      version: "p2.3.1",
      generated_ms: 1,
      records: [],
    });
    await adversarialApi.verify("p2-one", parsed, "reviewed-digest", false);
    expect(invoke).toHaveBeenLastCalledWith(
      "p23_verify",
      expect.objectContaining({
        id: "p2-one",
        approval: expect.objectContaining({
          digest: "reviewed-digest",
          state_changes_approved: false,
        }),
      }),
    );
    const spec = {
      workflow_id: "cashback",
      transition_id: "cashback",
      workers: 4,
      rounds: 3,
    };
    vi.mocked(invoke).mockResolvedValueOnce({
      test_id: "concurrency-cashback-cashback",
      ...spec,
      started_ms: 1,
      verdict: "passed",
      rounds: [{ round: 1, accepted: 1, rejected: 3, status: "passed" }],
    });
    await adversarialApi.concurrency("p2-one", parsed, "reviewed-digest", spec);
    expect(invoke).toHaveBeenLastCalledWith(
      "p23_concurrency",
      expect.objectContaining({
        spec,
        approval: expect.objectContaining({ digest: "reviewed-digest" }),
      }),
    );
    vi.mocked(invoke).mockResolvedValueOnce([]);
    await adversarialApi.events("p2-one", 7);
    expect(invoke).toHaveBeenLastCalledWith("p23_events", {
      id: "p2-one",
      after: 7,
    });
    await adversarialApi.modelHypotheses("p2-one", parsed, "[]");
    expect(invoke).toHaveBeenLastCalledWith(
      "p23_model_hypotheses",
      expect.objectContaining({ id: "p2-one", raw: "[]" }),
    );
  });
});
