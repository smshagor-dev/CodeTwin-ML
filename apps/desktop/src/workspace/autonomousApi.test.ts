import { beforeEach, expect, it, vi } from "vitest";
const invoke = vi.hoisted(() => vi.fn().mockResolvedValue(undefined));
vi.mock("@tauri-apps/api/core", () => ({ invoke }));
import { autonomousApi } from "./autonomousApi";
beforeEach(() => invoke.mockClear());
it("requires explicit approval bound to the selected plan and keeps mutations off unless selected", async () => {
  await autonomousApi.approve("p22-one", "digest-one", false);
  expect(invoke).toHaveBeenCalledWith("p22_approve", {
    id: "p22-one",
    approval: expect.objectContaining({
      digest: "digest-one",
      state_changes_approved: false,
      expires_ms: expect.any(Number),
    }),
  });
  expect(invoke).toHaveBeenCalledTimes(1);
});
it("recovers durable events from a cursor and cancels only the selected assessment", async () => {
  await autonomousApi.events("p22-two", 73);
  await autonomousApi.cancel("p22-two");
  expect(invoke).toHaveBeenNthCalledWith(1, "p22_events", {
    id: "p22-two",
    after: 73,
  });
  expect(invoke).toHaveBeenNthCalledWith(2, "p22_cancel", { id: "p22-two" });
});
