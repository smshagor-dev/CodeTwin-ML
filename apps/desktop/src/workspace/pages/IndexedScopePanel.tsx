import { useEffect, useState, type FormEvent } from "react";

import { workspaceApi } from "../api";
import type { FilePage, FilePageCursor } from "../types";

/** A bounded viewport over the entire persistent index; never claims scan coverage. */
export function IndexedScopePanel({ projectId, indexedFiles }: {
  projectId: string; indexedFiles: number;
}) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("");
  const [cursor, setCursor] = useState<FilePageCursor | null>(null);
  const [history, setHistory] = useState<(FilePageCursor | null)[]>([]);
  const [page, setPage] = useState<FilePage | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    workspaceApi.listIndexedFilePage(projectId, filter || null, cursor, 100)
      .then((result) => { if (alive) setPage(result); })
      .catch((e: unknown) => { if (alive) { setPage(null); setError(String(e)); } })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [projectId, filter, cursor]);

  function next() {
    if (loading || !page?.next_cursor) return;
    setHistory((current) => [...current, cursor]);
    setCursor(page.next_cursor);
  }

  function previous() {
    if (loading || history.length === 0) return;
    setCursor(history[history.length - 1]);
    setHistory((current) => current.slice(0, -1));
  }

  function applySearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setHistory([]);
    setCursor(null);
    setFilter(search.trim());
  }

  return (
    <section className="aw-scope" aria-label="Indexed project scope">
      <div className="aw-scope-heading">
        <div>
          <strong>Project scope · {indexedFiles.toLocaleString()} indexed files</strong>
          <p>All indexed files are accessible in memory-bounded pages. Indexing is not the same as a security review.</p>
        </div>
        <form onSubmit={applySearch} className="aw-scope-search">
          <input aria-label="Search all indexed paths" value={search} onChange={(event) => setSearch(event.target.value)}
            placeholder="Search all indexed paths"/>
          <button className="aw-btn" type="submit">Find</button>
        </form>
      </div>
      <div className="aw-scope-items" aria-busy={loading}>
        {page?.files.map((file) => (
          <span key={file.id} title={file.relative_path}>
            <b>{file.relative_path}</b><small>{file.language ?? "Unknown"} · {file.parse_state ?? "not parsed"}</small>
          </span>
        ))}
        {!loading && !error && !page?.files.length && <p>No indexed files match this path filter.</p>}
        {loading && <p role="status">Loading indexed paths…</p>}
        {error && <p role="alert">Scope unavailable: {error}</p>}
      </div>
      <div className="aw-scope-footer">
        <span>Page {(history.length + 1).toLocaleString()} · {(page?.files.length ?? 0)} file(s) on this page · 100 per page</span>
        <div>
          <button type="button" className="aw-btn" disabled={loading || history.length === 0} onClick={previous}>Previous</button>
          <button type="button" className="aw-btn" disabled={loading || !page?.next_cursor} onClick={next}>Next</button>
        </div>
      </div>
    </section>
  );
}
