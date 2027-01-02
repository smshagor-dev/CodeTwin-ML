import { useCallback, useEffect, useState } from "react";

import {
  scanAuthApi,
  type ScanAuthChallenge,
  type ScanAuthRow,
  type ScanAuthStatus,
} from "./scanAuthApi";

const TONE: Record<ScanAuthStatus, string> = {
  pending: "configured",
  verified: "active",
  failed: "offline",
};

function StatusBadge({ status }: { status: ScanAuthStatus }) {
  return <span className={"ws-status ws-status-" + TONE[status]}>{status}</span>;
}

export function ScanAuthorizationPanel() {
  const [target, setTarget] = useState("");
  const [challenge, setChallenge] = useState<ScanAuthChallenge | null>(null);
  const [rows, setRows] = useState<ScanAuthRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [revokeId, setRevokeId] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    scanAuthApi.list().then(setRows).catch((e) => setError(String(e)));
  }, []);
  useEffect(() => { load(); }, [load]);

  const create = useCallback(async () => {
    setError(null); setMsg(null);
    if (!target.trim()) return;
    setBusy(true);
    try {
      const c = await scanAuthApi.create(target.trim());
      setChallenge(c);
      load();
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }, [target, load]);

  const verify = useCallback(async (id: string) => {
    setError(null); setMsg(null);
    setBusy(true);
    try {
      const r = await scanAuthApi.verify(id);
      setMsg(`${r.host}: ${r.status} — ${r.detail}`);
      if (challenge && challenge.id === id) setChallenge({ ...challenge, status: r.status });
      load();
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }, [challenge, load]);

  const revoke = useCallback(async (row: ScanAuthRow) => {
    setError(null); setMsg(null); setBusy(true);
    try {
      await scanAuthApi.revoke(row.id);
      setChallenge((current) => current?.id === row.id ? null : current);
      setRevokeId(null);
      setMsg(`${row.host}: authorization revoked. Create a challenge and publish the new file before re-verifying. Stop any already-running scan separately.`);
      load();
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  }, [load]);

  const download = useCallback(async () => {
    if (!challenge) return;
    setError(null); setMsg(null);
    try {
      const path = await scanAuthApi.pickSavePath(challenge.file_name);
      if (!path) return;
      const bytes = await scanAuthApi.saveFile(challenge.id, path);
      setMsg(`Saved ${bytes} bytes to ${path}. Upload it to ${challenge.well_known_url}, then verify.`);
    } catch (e) { setError(String(e)); }
  }, [challenge]);

  return (
    <div className="mal-panel">
      <section className="soc-section">
        <header><h2>Scan Authorization</h2></header>
        <p className="soc-muted">
          Active web scanning is only allowed against hosts you control. Prove control by
          publishing the <strong>verification page</strong> at your site root, then verify it here. A
          host must have fresh proof (valid for 24 hours) before it can be actively scanned.
        </p>
        <div className="soc-actions" style={{ marginTop: 8 }}>
          <input
            className="ws-input"
            placeholder="example.com or https://example.com"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            style={{ minWidth: 280 }}
          />
          <button className="ws-button ws-button-primary" disabled={busy || !target.trim()} onClick={() => void create()}>
            Create authorization
          </button>
        </div>
        {error && <p className="soc-error" role="alert">{error}</p>}
        {msg && <p className="soc-muted" role="status">{msg}</p>}
      </section>

      {challenge && (
        <section className="soc-section">
          <header>
            <h2>Verify <code>{challenge.host}</code></h2>
            <div className="soc-actions"><StatusBadge status={challenge.status}/></div>
          </header>
          <p className="soc-muted">{challenge.instructions}</p>
          <div className="mal-block">
            <h4>1. Publish this file</h4>
            <p className="mal-mono"><b>URL:</b> {challenge.well_known_url}</p>
            <p className="mal-mono"><b>File:</b> {challenge.file_name} (Content-Type text/html) — shows a centered "You are verified with CodeTwin" page with a hidden token.</p>
            <div className="soc-actions" style={{ marginTop: 8 }}>
              <button className="ws-button ws-button-primary" disabled={busy} onClick={() => void download()}>Download HTML file</button>
            </div>
          </div>
          <div className="mal-block">
            <h4>2. Verify</h4>
            <button className="ws-button ws-button-primary" disabled={busy} onClick={() => void verify(challenge.id)}>
              {busy ? "Verifying…" : "Verify now"}
            </button>
          </div>
        </section>
      )}

      <section className="soc-section">
        <header><h2>Authorized hosts</h2>{rows.length > 0 && <span className="soc-muted">{rows.length}</span>}</header>
        {rows.length === 0 ? (
          <p className="soc-muted">No hosts authorized yet.</p>
        ) : (
          <div className="ws-table-wrap">
            <table className="ws-table">
              <thead><tr><th>Host</th><th>Status</th><th>Detail</th><th></th></tr></thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id}>
                    <td>{r.host}</td>
                    <td><StatusBadge status={r.status}/></td>
                    <td className="soc-muted">{r.detail ?? "—"}</td>
                    <td>
                      <div className="soc-actions">
                        <button className="ws-text-button" disabled={busy} onClick={() => void verify(r.id)}>re-verify</button>
                        {revokeId === r.id ? (
                          <>
                            <button className="ws-text-button" disabled={busy} onClick={() => void revoke(r)}>Confirm revoke</button>
                            <button className="ws-text-button" disabled={busy} onClick={() => setRevokeId(null)}>Cancel</button>
                            <span className="soc-muted">Invalidates the existing verification file.</span>
                          </>
                        ) : (
                          <button className="ws-text-button" disabled={busy} onClick={() => setRevokeId(r.id)}>Revoke</button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
