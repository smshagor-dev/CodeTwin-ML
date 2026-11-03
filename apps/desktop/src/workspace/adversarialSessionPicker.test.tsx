import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn(), isTauri: () => false }));
import { invoke } from "@tauri-apps/api/core";
import { adversarialApi, normalizeBrowserSessions, P23ShapeError } from "./adversarialApi";
import { BrowserSessionPicker } from "./pages/AdversarialIntelligence";

const choice = {
  id: "p22-1793-1",
  status: "completed",
  created_ms: 1,
  observations: 12,
  identities: ["admin", "regular"],
};

describe("P2.2 browser session picker", () => {
  it("accepts only P2.2 sessions that carry observations", () => {
    expect(normalizeBrowserSessions([choice])[0].identities).toEqual(["admin", "regular"]);
    for (const [bad, message] of [
      [[{ ...choice, id: "p2-1" }], /not a P2.2 browser session id/],
      [[{ ...choice, id: "p22-x;drop" }], /not a P2.2 browser session id/],
      [[{ ...choice, observations: 0 }], /must carry observations/],
      [[{ ...choice, identities: "admin" }], /identities: expected a list/],
      [{}, /expected a list/],
    ] as const) {
      expect(() => normalizeBrowserSessions(bad)).toThrow(P23ShapeError);
      expect(() => normalizeBrowserSessions(bad)).toThrow(message);
    }
  });

  it("asks the backend for this session's same-origin choices", async () => {
    vi.mocked(invoke).mockResolvedValueOnce([choice]);
    await expect(adversarialApi.browserSessions("p2-7")).resolves.toHaveLength(1);
    expect(invoke).toHaveBeenLastCalledWith("p23_browser_sessions", { id: "p2-7" });
  });

  it("offers a no-evidence option, lists choices and shows empty and error states", () => {
    const html = (choices: unknown, error: string | null = null) =>
      renderToStaticMarkup(
        <BrowserSessionPicker
          choices={choices as never}
          error={error}
          value=""
          onChange={() => {}}
        />,
      );
    const out = html(normalizeBrowserSessions([choice]));
    expect(out).toContain("None — contract and test evidence only");
    expect(out).toContain('value="p22-1793-1"');
    expect(out).toContain("12 observations · admin, regular");
    expect(html([])).toContain("No P2.2 browser session of this origin has recorded observations yet.");
    expect(html(null, "Malformed P2.3 data at browser sessions")).toContain(
      "Browser sessions unavailable",
    );
    expect(out).not.toContain("<input");
  });
});
