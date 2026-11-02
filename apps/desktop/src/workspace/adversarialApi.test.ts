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
});
