import { describe, expect, it } from "vitest";

import {
  appendEvents,
  emptyScanSnapshot,
  foldEvents,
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

  it("retains exact counters past 20,000 events while the visible log stays capped", () => {
    let snapshot = emptyScanSnapshot();
    let recent: ScanProgressEvent[] = [];
    for (let page = 0; page < 42; page += 1) {
      const batch = Array.from({ length: 500 }, (_, i) =>
        ev(page * 500 + i + 1, "file_indexed", { routes: 1 }));
      snapshot = foldEvents(snapshot, batch);
      recent = appendEvents(recent, batch, 200);
    }
    expect(snapshot.indexed).toBe(21_000);
    expect(snapshot.routes).toBe(21_000);
    expect(snapshot.filesProcessed).toBe(21_000);
    expect(snapshot.lastSeq).toBe(21_000);
    expect(recent).toHaveLength(200);
    // Replaying a page after a transient network failure cannot double count.
    snapshot = foldEvents(snapshot, [ev(20_999, "file_indexed"), ev(21_000, "file_indexed")]);
    expect(snapshot.indexed).toBe(21_000);
    snapshot = foldEvents(snapshot, [ev(21_001, "run_completed")]);
    expect(snapshot.state).toBe("completed");
  });

  it("renders only source-index percentages from a persisted real denominator", () => {
    const progress = (seq: number, phase: string, percent: number | null, total: number | null) =>
      ev(seq, phase, { detail: JSON.stringify({ percent, files_total: total, current_file: "src/app.ts" }) });
    const beforeDiscovery = summarize([progress(1, "stream_discovering", null, null)]);
    expect(beforeDiscovery.indexPercent).toBeNull();
    expect(beforeDiscovery.indexFilesTotal).toBeNull();
    const indexed = summarize([
      progress(1, "stream_discovering", null, null),
      progress(2, "stream_indexing", 80, 20_001),
      progress(3, "stream_persisting", 99, 20_001),
    ]);
    expect(indexed.indexPercent).toBe(99);
    expect(indexed.indexFilesTotal).toBe(20_001);
    expect(indexed.currentFile).toBe("src/app.ts");
    const uncommitted = foldEvents(indexed, [progress(4, "stream_persisting", 100, 20_001)]);
    expect(uncommitted.indexPercent).toBe(99);
    const complete = foldEvents(uncommitted, [progress(5, "run_completed", 100, 20_001)]);
    expect(complete.indexPercent).toBe(100);
    expect(complete.state).toBe("completed");
  });

  it("never interprets failed or malformed source-index progress as successful audit", () => {
    const skipped = summarize([ev(1, "stream_indexing", { detail: "{bad JSON", files_processed: 120 })]);
    expect(skipped.filesProcessed).toBe(120);
    expect(skipped.indexPercent).toBeNull();
    const stopped = foldEvents(skipped, [ev(2, "stream_interrupted", { detail: "cancelled" })]);
    expect(stopped.state).toBe("failed");
    expect(stopped.indexPercent).toBeNull();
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
