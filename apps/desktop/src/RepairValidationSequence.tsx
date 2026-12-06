import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type Command = { program: string; args: string[]; uses_shell: boolean };
type Preview = {
  application_id: string; qa_plan_id: string; manifest_sha256: string;
  stages: { action: string; status: string; command: Command; toolchain_sha256: string; external_sha256: string }[];
  test_command: Command; test_toolchain_sha256: string; test_external_sha256: string; digest: string;
};
type Outcome = { outcome: string; stopped_stage: string; detail: string };
type Props = {
  applicationId: string; qaPlanId: string; busy: boolean;
  onBusyChange: (value: boolean) => void; onUpdated: () => Promise<void>;
};

export function RepairValidationSequence({ applicationId, qaPlanId, busy, onBusyChange, onUpdated }: Props) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [reviewed, setReviewed] = useState(false);
  const [rollback, setRollback] = useState(false);
  const [running, setRunning] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [cancelRequested, setCancelRequested] = useState(false);

  async function load() {
    if (!qaPlanId || busy) return;
    onBusyChange(true); setPreview(null); setReviewed(false); setRollback(false); setError(""); setMessage("");
    try {
      setPreview(await invoke<Preview>("preview_repair_sequence", { applicationId, qaPlanId }));
    } catch (value) { setError(String(value)); } finally { onBusyChange(false); }
  }

  async function execute() {
    if (!preview || !reviewed || busy || preview.application_id !== applicationId || preview.qa_plan_id !== qaPlanId) return;
    const digest = preview.digest;
    setReviewed(false); setPreview(null); setRunning(true); setCancelRequested(false);
    onBusyChange(true); setError(""); setMessage("");
    try {
      const result = await invoke<Outcome>("run_reviewed_repair_sequence", {
        applicationId, qaPlanId, reviewedDigest: digest, consent: true, rollbackOnNonpass: rollback,
      });
      setMessage(result.outcome === "passed"
        ? "All required commands and sandbox tests passed. Re-index and verify separately; no final verification has been claimed."
        : "Stopped at " + result.stopped_stage + ": " + result.outcome + ". " + result.detail);
    } catch (value) { setError(String(value)); }
    finally {
      try { await onUpdated(); } catch (value) { setError(String(value)); }
      setRunning(false); setRollback(false); onBusyChange(false);
    }
  }

  return <section className="panel compact">
    <h3>Approved validation sequence</h3>
    <p>Prepare each required language plan and select an approved QA plan above. Review the complete sequence once; the agent runs only those exact stages in order, stopping at the first non-pass. Already passing stages are not repeated.</p>
    <button disabled={busy || !qaPlanId} onClick={() => void load()}>Review required sequence</button>
    {preview && <div>
      <p className="mono">Project manifest: {preview.manifest_sha256}</p>
      {preview.stages.map(stage => <div key={stage.action}>
        <strong>{stage.action} · {stage.status}</strong>
        <pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{JSON.stringify([stage.command.program, ...stage.command.args])}</pre>
        <small className="mono">Toolchain: {stage.toolchain_sha256} · Runtime: {stage.external_sha256}</small>
      </div>)}
      <strong>Final sandbox test</strong>
      <pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{JSON.stringify([preview.test_command.program, ...preview.test_command.args])}</pre>
      <small className="mono">Toolchain: {preview.test_toolchain_sha256} · Runtime: {preview.test_external_sha256}</small>
      <p className="mono">Review digest: {preview.digest}</p>
      <label><input type="checkbox" checked={reviewed} disabled={busy} onChange={e => setReviewed(e.target.checked)} /> Approve these exact commands, hashes and order for this applied repair.</label>
      <label><input type="checkbox" checked={rollback} disabled={busy} onChange={e => setRollback(e.target.checked)} /> Allow verified backup restoration on a non-pass.</label>
      <button disabled={busy || !reviewed} onClick={() => void execute()}>Run reviewed sequence</button>
    </div>}
    {running && <button disabled={cancelRequested} onClick={() => {
      setCancelRequested(true);
      void invoke<boolean>("cancel_repair_sequence").then(accepted => { if (!accepted) setMessage("No active sequence to cancel."); }).catch(value => setError(String(value)));
    }}>{cancelRequested ? "Cancellation requested" : "Cancel sequence"}</button>}
    {message && <p role="status">{message}</p>}
    {error && <p role="alert" className="error banner">{error}</p>}
  </section>;
}

type JournalRecord = {
  id: number; status: string; total_steps: number; completed_steps: number; current_stage: string;
  reviewed_digest: string; detail: string; rollback_authorized: boolean; created_at: string; finished_at: string | null;
  preview_json: string;
};

export function RepairSequenceHistory({ applicationId, busy }: { applicationId: string; busy: boolean }) {
  const [records, setRecords] = useState<JournalRecord[]>([]);
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    if (!busy) {
      invoke<JournalRecord[]>("list_repair_sequence_history", { applicationId })
        .then(rows => { if (active) { setRecords(rows); setError(""); } })
        .catch(value => { if (active) setError(String(value)); });
    }
    return () => { active = false; };
  }, [applicationId, busy]);
  return <details>
    <summary>Durable sequence history ({records.length})</summary>
    {error && <p role="alert">{error}</p>}
    {records.map(row => <div key={row.id} className="result-item static-item">
      <strong>#{row.id} · {row.status}</strong>
      <p>{row.completed_steps}/{row.total_steps} stages passed or previously passed · {row.current_stage}</p>
      <p>{row.detail}</p>
      <small>Rollback authorized: {row.rollback_authorized ? "yes" : "no"} · {row.created_at}</small>
      <small className="mono">Review SHA-256: {row.reviewed_digest}</small>
      <details><summary>Reviewed command evidence</summary><pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{row.preview_json}</pre></details>
    </div>)}
  </details>;
}
