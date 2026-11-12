import { describe, expect, it } from "vitest";

import {
  appendEvents,
  isTerminal,
  phaseLabel,
  summarize,
  type ScanProgressEvent,
} from "./scanProgressApi";

function ev(seq: number, phase: string, extra: Partial<ScanProgressEvent> = {}): ScanProgressEvent {
  return {
    seq,
    phase,
    relative_path: null,
    language: null,
    disposition: null,
    detail: null,
    symbols: null,
    routes: null,
    files_processed: seq,
    bytes_processed: 0,
    created_ms: 1_700_000_000_000 + seq,
    ...extra,
  };
}

describe("scan progress helpers", () => {
  it("folds real per-file dispositions into counts, never a percentage", () => {
    const snap = summarize([
      ev(1, "discovery"),
      ev(2, "file_indexed", { relative_path: "a.ts", language: "TypeScript", routes: 2 }),
      ev(3, "file_unchanged", { relative_path: "b.ts", language: "TypeScript" }),
      ev(4, "file_unparsed", { relative_path: "c.bin" }),
      ev(5, "file_skipped", { relative_path: "big.ts", detail: "source_too_large:999" }),
      ev(6, "enumeration_error", { relative_path: "locked", detail: "permission denied" }),
    ]);
    expect(snap.state).toBe("scanning");
    expect(snap.indexed).toBe(1);
    expect(snap.unchanged).toBe(1);
    expect(snap.unparsed).toBe(1);
    expect(snap.skipped).toBe(1);
    expect(snap.enumerationErrors).toBe(1);
    expect(snap.routes).toBe(2);
    expect(snap.filesProcessed).toBe(6);
    expect(snap.currentFile).toBe("locked");
  });

  it("reports a terminal completed state", () => {
    const snap = summarize([ev(1, "discovery"), ev(2, "run_completed")]);
    expect(snap.state).toBe("completed");
  });

  it("reports a failed state and never completed", () => {
    const snap = summarize([ev(1, "discovery"), ev(2, "run_failed", { detail: "ledger write failed" })]);
    expect(snap.state).toBe("failed");
  });

  it("leaves unknown values null rather than fabricating them", () => {
    const snap = summarize([ev(1, "discovery")]);
    expect(snap.currentFile).toBeNull();
    expect(snap.currentLanguage).toBeNull();
    // No percentage field exists; callers render counts only.
    expect("percentage" in snap).toBe(false);
  });

  it("appends only newer events, deduped by seq and bounded", () => {
    const base = [ev(1, "discovery"), ev(2, "file_indexed")];
    const merged = appendEvents(base, [ev(2, "file_indexed"), ev(3, "file_unchanged")]);
    expect(merged.map((e) => e.seq)).toEqual([1, 2, 3]);
    // Nothing new → same instance.
    expect(appendEvents(merged, [ev(1, "discovery")])).toBe(merged);
    // Cap bounds memory.
    const many = Array.from({ length: 10 }, (_, i) => ev(i + 1, "file_indexed"));
    expect(appendEvents([], many, 4).map((e) => e.seq)).toEqual([7, 8, 9, 10]);
  });

  it("knows terminal phases and labels phases for humans", () => {
    expect(isTerminal("run_completed")).toBe(true);
    expect(isTerminal("run_failed")).toBe(true);
    expect(isTerminal("file_indexed")).toBe(false);
    expect(phaseLabel("file_unchanged")).toBe("Unchanged (reused)");
    expect(phaseLabel("coverage_validated")).toBe("Coverage validated");
    expect(phaseLabel("mystery")).toBe("mystery");
  });
});
