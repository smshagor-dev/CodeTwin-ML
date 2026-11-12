import type { Operation } from "./WorkspaceContext";

/** Real backend progress only. Undefined percent means total is not known yet. */
export function ProjectImportProgress({ operation, compact = false }: {
  operation: Operation;
  compact?: boolean;
}) {
  if (operation?.kind !== "project-import") return null;
  const percent = typeof operation.percent === "number"
    ? Math.max(0, Math.min(100, operation.percent)) : null;
  const processed = operation.processed ?? 0;
  const discovered = operation.discovered ?? 0;
  const total = operation.total;
  const hasCounts = operation.importStage === "discovering"
    || operation.importStage === "indexing"
    || operation.importStage === "persisting"
    || operation.importStage === "completed";

  return (
    <section className={"ws-import-progress" + (compact ? " ws-import-progress-compact" : "")}
      role="status" aria-label="Project import status">
      <div className="ws-import-progress-heading">
        <strong>{operation.stage}</strong>
        <b>{percent === null ? "Preparing…" : percent + "%"}</b>
      </div>
      <progress max={100} value={percent ?? undefined} aria-label="Project indexing percentage"/>
      {hasCounts && (
        <div className="ws-import-progress-detail">
          <span>{total === null || total === undefined
            ? discovered.toLocaleString() + " eligible files discovered"
            : processed.toLocaleString() + " / " + total.toLocaleString() + " files processed"}</span>
          {!compact && operation.currentFile && <span title={operation.currentFile}>Current: {operation.currentFile}</span>}
          {!compact && <small>100% appears only after the source index is saved successfully. This is indexing, not an AI security audit.</small>}
        </div>
      )}
    </section>
  );
}
