import { useCallback, useEffect, useMemo, useState } from "react";

import { Icon } from "../Icon";
import { scanAuthApi, type ScanAuthChallenge, type ScanAuthStatus } from "../security/scanAuthApi";
import type { WebsiteRecord } from "../types";
import { ConfirmDialog, EmptyState, PageHeader, Panel, StatusBadge, formatDate, shortPath } from "../ui";
import { useWorkspace } from "../WorkspaceContext";

export function WebsitesPage() {
  const {
    websites,
    setWebsiteComposerOpen,
    checkWebsite,
    removeWebsite,
    setToast,
  } = useWorkspace();
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");
  const requestedWebsite = new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("website");
  const [selectedId, setSelectedId] = useState<string | null>(
    requestedWebsite && websites.some((website) => website.id === requestedWebsite)
      ? requestedWebsite
      : websites[0]?.id ?? null,
  );
  useEffect(() => {
    const syncSelection = () => {
      const requested = new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("website");
      if (requested && websites.some((website) => website.id === requested)) setSelectedId(requested);
    };
    syncSelection();
    window.addEventListener("hashchange", syncSelection);
    return () => window.removeEventListener("hashchange", syncSelection);
  }, [websites]);

  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<WebsiteRecord | null>(null);
  const [removing, setRemoving] = useState(false);

  const visible = useMemo(() => {
    const normalized = query.trim().toLowerCase();
    return websites.filter((website) => {
      const matchesSearch = !normalized || website.display_name.toLowerCase().includes(normalized) || website.url.toLowerCase().includes(normalized);
      const matchesStatus = status === "all" || website.status === status;
      return matchesSearch && matchesStatus;
    });
  }, [query, status, websites]);

  const selected = websites.find((website) => website.id === selectedId) ?? null;

  async function runCheck(website: WebsiteRecord) {
    setCheckingId(website.id);
    try {
      await checkWebsite(website);
    } catch {
      // Context reports the actionable error.
    } finally {
      setCheckingId(null);
    }
  }

  async function confirmRemove() {
    if (!removeTarget) return;
    setRemoving(true);
    try {
      await removeWebsite(removeTarget);
      if (selectedId === removeTarget.id) setSelectedId(null);
      setRemoveTarget(null);
    } catch (error) {
      setToast({ tone: "error", message: "Could not remove website: " + String(error) });
    } finally {
      setRemoving(false);
    }
  }

  return (
    <div>
      <PageHeader
        eyebrow="REGISTERED ENDPOINTS"
        title="Websites"
        description="Manage registered URLs and check availability. Security scans are started separately."
        actions={<button className="ws-button ws-button-primary" onClick={() => setWebsiteComposerOpen(true)}><Icon name="plus"/>Add Website Link</button>}
      />

      {!websites.length ? (
        <EmptyState
          icon="websites"
          title="No websites registered"
          description="Add an HTTP or HTTPS URL. Availability checks run only when requested."
          action={<button className="ws-button ws-button-primary" onClick={() => setWebsiteComposerOpen(true)}><Icon name="plus"/>Add Website Link</button>}
        />
      ) : (
        <div className="ws-split-layout">
          <Panel title="Website list" action={<span className="ws-count">{visible.length} websites</span>}>
            <div className="ws-filter-row">
              <label className="ws-search-field"><Icon name="search" size={18}/><input aria-label="Search websites" placeholder="Search name or URL…" value={query} onChange={(event) => setQuery(event.target.value)}/></label>
              <select aria-label="Filter website status" value={status} onChange={(event) => setStatus(event.target.value)}>
                <option value="all">All status</option>
                <option value="not_checked">Not checked</option>
                <option value="online">Online</option>
                <option value="degraded">Degraded</option>
                <option value="offline">Offline</option>
              </select>
            </div>
            <div className="ws-list-stack">
              {visible.map((website) => (
                <button key={website.id} className={"ws-website-row " + (selected?.id === website.id ? "selected" : "")} onClick={() => setSelectedId(website.id)}>
                  <span className="ws-project-icon"><Icon name="websites"/></span>
                  <span className="ws-list-main"><strong>{website.display_name}</strong><small title={website.url}>{shortPath(website.url, 62)}</small><em>{website.project_name ? "Project: " + website.project_name : "No associated project"}</em></span>
                  <StatusBadge status={website.status}/>
                </button>
              ))}
              {!visible.length && <p className="ws-inline-empty">No websites match the current filters.</p>}
            </div>
          </Panel>

          <Panel title={selected ? selected.display_name : "Website details"} className="ws-detail-panel">
            {!selected ? <p className="ws-inline-empty">Select a website to inspect its status.</p> : (
              <>
                <dl className="ws-detail-grid">
                  <dt>URL</dt><dd className="ws-mono">{selected.url}</dd>
                  <dt>Status</dt><dd><StatusBadge status={selected.status}/>{selected.http_status ? <span className="ws-http-code">HTTP {selected.http_status}</span> : null}</dd>
                  <dt>Last checked</dt><dd>{formatDate(selected.last_checked_at)}</dd>
                  <dt>Project</dt><dd>{selected.project_name ?? "Not associated"}</dd>
                  <dt>Registered</dt><dd>{formatDate(selected.created_at)}</dd>
                  <dt>Last error</dt><dd>{selected.last_error ?? "None"}</dd>
                </dl>
                <div className="ws-safe-note"><Icon name="security"/><p><strong>Safety boundary</strong><span>Availability check performs a bounded HTTP request only. Security analysis remains an explicit project workflow.</span></p></div>
                <div className="ws-button-row">
                  <button className="ws-button ws-button-primary" onClick={() => void runCheck(selected)} disabled={checkingId === selected.id}><Icon name="refresh"/>{checkingId === selected.id ? "Checking…" : "Refresh Check"}</button>
                  <button className="ws-button ws-button-secondary" onClick={() => void navigator.clipboard.writeText(selected.url).then(() => setToast({ tone: "success", message: "URL copied." })).catch((error) => setToast({ tone: "error", message: "Could not copy URL: " + String(error) }))}>Copy URL</button>
                  <button className="ws-button ws-button-danger-ghost" onClick={() => setRemoveTarget(selected)}><Icon name="trash"/>Remove</button>
                </div>
                <WebsiteAuthorization key={selected.id} url={selected.url}/>
              </>
            )}
          </Panel>
        </div>
      )}

      <ConfirmDialog
        open={removeTarget !== null}
        title="Remove website?"
        description={removeTarget ? "Remove " + removeTarget.display_name + " from the local CodeTwin website list?" : ""}
        busy={removing}
        onClose={() => setRemoveTarget(null)}
        onConfirm={() => void confirmRemove()}
      />
    </div>
  );
}

/** Per-website .well-known proof-of-control authorization (download + verify). */
function WebsiteAuthorization({ url }: { url: string }) {
  const [challenge, setChallenge] = useState<ScanAuthChallenge | null>(null);
  const [status, setStatus] = useState<ScanAuthStatus | "idle">("idle");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    scanAuthApi.isAuthorized(url).then((ok) => { if (active && ok) setStatus("verified"); }).catch(() => {});
    return () => { active = false; };
  }, [url]);

  const create = useCallback(async () => {
    setBusy(true); setMsg(null);
    try {
      const c = await scanAuthApi.create(url);
      setChallenge(c);
      setStatus(c.status);
    } catch (e) { setMsg(String(e)); } finally { setBusy(false); }
  }, [url]);

  const download = useCallback(async () => {
    if (!challenge) return;
    setMsg(null);
    try {
      const path = await scanAuthApi.pickSavePath(challenge.file_name);
      if (!path) return;
      const bytes = await scanAuthApi.saveFile(challenge.id, path);
      setMsg(`Saved ${bytes} bytes. Upload it to ${challenge.well_known_url}, then Verify.`);
    } catch (e) { setMsg(String(e)); }
  }, [challenge]);

  const verify = useCallback(async () => {
    if (!challenge) return;
    setBusy(true); setMsg(null);
    try {
      const r = await scanAuthApi.verify(challenge.id);
      setStatus(r.status);
      setMsg(`${r.host}: ${r.status} — ${r.detail}`);
    } catch (e) { setMsg(String(e)); } finally { setBusy(false); }
  }, [challenge]);

  const tone = status === "verified" ? "active" : status === "failed" ? "offline" : "configured";
  return (
    <div style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--ws-border)" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10 }}>
        <strong>Authorize for active scanning</strong>
        <span className={"ws-status ws-status-" + tone}>{status === "idle" ? "not set up" : status}</span>
      </div>
      <p className="ws-form-help">Prove you control this site: download the verification page and publish it at your site root, then verify. Required before active scanning.</p>
      {!challenge ? (
        <button className="ws-button ws-button-secondary" disabled={busy} onClick={() => void create()}>
          {busy ? "Preparing…" : (status === "verified" ? "Re-authorize" : "Set up authorization")}
        </button>
      ) : (
        <>
          <pre style={{ padding: 10, background: "var(--ws-surface)", border: "1px solid var(--ws-border)", borderRadius: 6, fontSize: 12, whiteSpace: "pre-wrap", wordBreak: "break-all", margin: "8px 0" }}>{challenge.file_content}</pre>
          <p className="ws-form-help" style={{ wordBreak: "break-all" }}>URL: {challenge.well_known_url}</p>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 6 }}>
            <button className="ws-button" onClick={() => void download()}>Download .txt file</button>
            <button className="ws-button ws-button-secondary" disabled={busy} onClick={() => void verify()}>{busy ? "Verifying…" : "Verify"}</button>
          </div>
        </>
      )}
      {msg && <p className="ws-form-help" role="status">{msg}</p>}
    </div>
  );
}
