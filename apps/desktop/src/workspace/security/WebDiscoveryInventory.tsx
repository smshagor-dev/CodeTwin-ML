import { useEffect, useState } from "react";
import { workspaceApi } from "../api";
import type { WebDiscoveryStatus, WebInventoryPage } from "../types";
import { Panel } from "../ui";

/**
 * View one bounded SQLite keyset page at a time. Never accumulate the full
 * inventory in React or enumerate URLs in the renderer.
 */
export function WebDiscoveryInventory({
  scanId,
  discovery,
}: {
  scanId: string;
  discovery: WebDiscoveryStatus;
}) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const [pageSize, setPageSize] = useState(100);
  const [revision, setRevision] = useState(0);
  const [jumpId, setJumpId] = useState("");
  const [jumpOrigin, setJumpOrigin] = useState<number | null>(null);
  const [page, setPage] = useState<WebInventoryPage | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    void workspaceApi.listResumableWebInventory(scanId, cursor, pageSize)
      .then((next) => {
        if (active) setPage(next);
      })
      .catch((err: unknown) => {
        if (active) {
          setPage(null);
          setError(String(err));
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [scanId, cursor, pageSize, revision]);

  function first() {
    setCursor(null);
    setHistory([]);
    setJumpId("");
    setJumpOrigin(null);
    setPage(null);
    setRevision((value) => value + 1);
  }

  function next() {
    if (!page?.next_cursor || loading) return;
    setHistory((previous) => [...previous, cursor]);
    setCursor(page.next_cursor);
    setPage(null);
  }

  function previous() {
    if (loading || history.length === 0) return;
    setCursor(history[history.length - 1]);
    setHistory((previous) => previous.slice(0, -1));
    setPage(null);
  }

  function jumpToRowId() {
    if (!page || loading) return;
    const id = Number(jumpId);
    if (!Number.isSafeInteger(id) || id < 1 || id > page.snapshot_max_id) {
      setError("Enter a valid row ID within the current inventory snapshot.");
      return;
    }
    setError(null);
    setJumpOrigin(id);
    setHistory([]);
    // Keyset jumps are O(log N), unlike scrolling thousands of OFFSET pages.
    // The cursor is still bounded to this scan's existing watermark.
    setCursor(`${page.snapshot_max_id}:${id - 1}`);
    setPage(null);
  }

  const visited = discovery.completed + discovery.failed + discovery.skipped;
  const stored = discovery.queued + discovery.leased + visited;
  const percent = stored > 0 ? Math.round((visited / stored) * 100) : 0;

  return (
    <Panel title="Complete discovered URL inventory (paged)">
      <p>
        <strong>{stored.toLocaleString()} stored URLs observed</strong>
        {" "}· {discovery.omitted_links.toLocaleString()} withheld/omitted URLs
        {" "}· {discovery.queued.toLocaleString()} queued
        {" "}· {discovery.leased.toLocaleString()} in progress
      </p>
      <small>
        Ingestion: {discovery.inserted_links.toLocaleString()} inserted of
        {" "}{discovery.candidate_links.toLocaleString()} scoped link candidates;
        {" "}{discovery.duplicate_links.toLocaleString()} duplicate observations,
        {" "}{discovery.ingestion_batches.toLocaleString()} SQLite batches.
        Duplicate links do not count as omitted coverage.
      </small>
      <label className="ws-websec-inventory-progress">
        <span>Observed URL processing: {percent}%</span>
        <progress
          aria-label="Observed URL processing progress"
          value={visited}
          max={Math.max(1, stored)}
        />
      </label>
      <small>
        Progress measures currently known URLs, not the entire website.
        New links can increase the denominator. Inventory is stored in SQLite
        and rendered one page at a time; per-request safety budgets still apply.
      </small>
      <div className="ws-button-row">
        <label>
          Rows per page{" "}
          <select
            aria-label="Inventory rows per page"
            value={pageSize}
            onChange={(event) => {
              setPageSize(Number(event.target.value));
              setCursor(null);
              setHistory([]);
              setJumpOrigin(null);
              setJumpId("");
              setPage(null);
            }}
          >
            <option value={50}>50</option>
            <option value={100}>100</option>
            <option value={250}>250</option>
          </select>
        </label>
        <button className="ws-button ws-button-secondary"
          disabled={loading} onClick={() => setRevision((value) => value + 1)}>
          Refresh page
        </button>
        <button className="ws-button ws-button-secondary"
          disabled={loading} onClick={first}>
          Reset inventory snapshot
        </button>
        <label>
          Jump to row ID{" "}
          <input
            type="number"
            min={1}
            max={page?.snapshot_max_id}
            step={1}
            aria-label="Jump to inventory row ID"
            value={jumpId}
            onChange={(event) => setJumpId(event.target.value)}
          />
        </label>
        <button className="ws-button ws-button-secondary"
          disabled={loading || !page} onClick={jumpToRowId}>
          Go to ID
        </button>
      </div>
      {error && <p role="alert">Inventory page failed: {error}</p>}
      {loading && <p role="status">Loading this inventory page…</p>}
      {!loading && page && (
        <>
          <p>
            {jumpOrigin === null ? "Page" : `Window from row ${jumpOrigin}, page`}
            {" "}{history.length + 1}, showing {page.items.length} URL
            {page.items.length === 1 ? "" : "s"}.
            {" "}Snapshot watermark: {page.snapshot_max_id.toLocaleString()}.
          </p>
          <div className="ws-table-wrap ws-websec-inventory-scroll">
            <table className="ws-table ws-websec-inventory-table">
              <thead>
                <tr>
                  <th scope="col">ID</th>
                  <th scope="col">URL (redacted)</th>
                  <th scope="col">Status</th>
                  <th scope="col">Depth</th>
                  <th scope="col">Attempts</th>
                  <th scope="col">HTTP</th>
                  <th scope="col">Bytes</th>
                  <th scope="col">Provenance</th>
                </tr>
              </thead>
              <tbody>
                {page.items.map((item) => (
                  <tr key={item.id}>
                    <td>{item.id}</td>
                    <td><code>{item.display_url}</code></td>
                    <td>{item.status}</td>
                    <td>{item.depth}</td>
                    <td>{item.attempts}</td>
                    <td>{item.response_status ?? "—"}</td>
                    <td>{item.response_bytes.toLocaleString()}</td>
                    <td>{item.browser_observed ? "Chromium + HTTP" : "HTTP"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {page.items.length === 0 && <p>No URLs in this snapshot page.</p>}
          <div className="ws-button-row">
            <button className="ws-button ws-button-secondary"
              disabled={history.length === 0} onClick={previous}>
              Previous page
            </button>
            <button className="ws-button ws-button-secondary"
              disabled={!page.next_cursor} onClick={next}>
              Next page
            </button>
          </div>
          <small>
            Cursor pages are bounded to the first page's row-ID watermark.
            Reload from the first page to include newly discovered URLs.
            Execution statuses can change while a scan is running.
            Displayed URLs intentionally omit query values and mask common IDs.
          </small>
        </>
      )}
    </Panel>
  );
}
