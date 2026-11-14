import { useEffect, useMemo, useState } from "react";

import { Modal } from "./ui";

// Always skipped by the indexer (dependency / build / cache dirs). Shown so the
// operator knows they never need to add these. Kept in sync with the built-in
// list in source-indexer `should_prune`.
const ALWAYS_SKIPPED = [
  ".git", "node_modules", "vendor", "target", ".venv", "venv",
  "dist", "build", "coverage", ".next", ".turbo", ".cache",
];

// Common extra heavy folders offered as one-tap suggestions.
const SUGGESTIONS = ["storage", "bootstrap/cache", "public/build", "__pycache__", ".gradle", "bin", "obj", "out", "tmp", "logs"];

function folderName(path: string): string {
  return path.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || path;
}

/**
 * Shown after a folder is picked for import. Lets the operator name extra folders
 * to skip at index time (on top of the always-skipped dependency dirs), so large
 * trees like a Laravel `vendor` or a JS `node_modules` are never indexed.
 */
export function ImportExcludeModal({ path, onConfirm, onCancel }: {
  path: string | null;
  onConfirm: (excludeDirs: string[]) => void;
  onCancel: () => void;
}) {
  const [extra, setExtra] = useState<string[]>([]);
  const [input, setInput] = useState("");

  // Reset whenever a new folder is picked.
  useEffect(() => { setExtra([]); setInput(""); }, [path]);

  const normalizedExtra = useMemo(
    () => extra.map((v) => v.trim().replace(/[\\/]+$/, "")).filter(Boolean),
    [extra],
  );

  function addTokens(raw: string) {
    const tokens = raw.split(/[\s,]+/).map((t) => t.trim().replace(/[\\/]+$/, "")).filter(Boolean);
    if (!tokens.length) return;
    setExtra((cur) => {
      const seen = new Set(cur.map((c) => c.toLowerCase()));
      const next = [...cur];
      for (const t of tokens) if (!seen.has(t.toLowerCase())) { next.push(t); seen.add(t.toLowerCase()); }
      return next;
    });
    setInput("");
  }
  const remove = (name: string) => setExtra((cur) => cur.filter((c) => c !== name));

  return (
    <Modal
      open={path !== null}
      onClose={onCancel}
      title="Import project — skip folders"
      description={path ? `Importing “${folderName(path)}”. Dependency and build folders are skipped automatically; add any other folders you don't want indexed.` : ""}
    >
      <div className="ie-modal">
        <div className="ie-section">
          <span className="ie-label">Always skipped</span>
          <div className="ie-chips">
            {ALWAYS_SKIPPED.map((name) => <span key={name} className="ie-chip ie-chip-locked">{name}</span>)}
          </div>
          <small className="ie-hint">Includes <code>vendor</code> (Composer) and <code>node_modules</code> (npm/yarn/pnpm).</small>
        </div>

        <div className="ie-section">
          <span className="ie-label">Also skip these folders</span>
          <div className="ie-add">
            <input
              className="ie-input"
              placeholder="Folder name(s) — e.g. storage, __pycache__"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" || e.key === ",") { e.preventDefault(); addTokens(input); } }}
            />
            <button type="button" className="ws-button ws-button-secondary" disabled={!input.trim()} onClick={() => addTokens(input)}>Add</button>
          </div>
          {normalizedExtra.length > 0 && (
            <div className="ie-chips">
              {normalizedExtra.map((name) => (
                <button key={name} type="button" className="ie-chip ie-chip-removable" onClick={() => remove(name)} title="Remove">
                  {name} <span aria-hidden="true">×</span>
                </button>
              ))}
            </div>
          )}
          <div className="ie-suggest">
            {SUGGESTIONS.filter((s) => !normalizedExtra.some((e) => e.toLowerCase() === s.toLowerCase())).map((s) => (
              <button key={s} type="button" className="ie-suggest-chip" onClick={() => addTokens(s)}>+ {s}</button>
            ))}
          </div>
          <small className="ie-hint">Matched by folder name anywhere in the tree, case-insensitive. Only names — not full paths.</small>
        </div>

        <div className="ie-actions">
          <button type="button" className="ws-button ws-button-secondary" onClick={onCancel}>Cancel</button>
          <button type="button" className="ws-button ws-button-primary" onClick={() => onConfirm(normalizedExtra)}>
            Import{normalizedExtra.length ? ` (skip ${normalizedExtra.length})` : ""}
          </button>
        </div>
      </div>
    </Modal>
  );
}
