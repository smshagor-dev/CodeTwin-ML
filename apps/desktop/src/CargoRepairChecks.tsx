import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";

type Action = "build" | "lint" | "python_syntax" | "python_lint" | "go_build" | "go_vet" | "javascript_syntax" | "javascript_lint" | "typescript_syntax" | "typescript_typecheck" | "php_lint";
const LABELS: Record<Action, string> = { build: "Cargo build", lint: "Clippy lint", python_syntax: "Python syntax", python_lint: "Ruff lint", go_build: "Go build", go_vet: "Go vet", javascript_syntax: "JavaScript syntax", javascript_lint: "ESLint (fixed rules)", typescript_syntax: "TypeScript syntax", typescript_typecheck: "TypeScript compiler check", php_lint: "PHP syntax lint" };
type CargoReceipt = {
  application_id: string;
  action: Action;
  status: "planned" | "running" | "passed" | "failed" | "inconclusive";
  manifest_sha256: string;
  detail: string;
  rollback_status: string | null;
  rollback_detail: string | null;
  plan: {
    sandbox: {
      command: { program: string; args: string[]; uses_shell: boolean };
      toolchain: { version: string; sha256: string; declared_external_read_roots: { kind: string; path: string }[] };
      approved_external_read_surface: { sha256: string } | null;
    };
  };
  result: { exit_code: number | null; duration_ms: number; command_passed: boolean | null;
    stdout: { text: string; truncated: boolean }; stderr: { text: string; truncated: boolean } } | null;
};

type Props = {
  applicationId: string; repairId: string; applied: boolean; changedPaths: string[];
  rolledBack: boolean; aiPlan: boolean; busy: boolean; onRetry: () => void;
  onBusyChange: (value: boolean) => void; onUpdated: () => Promise<void>;
};

export function CargoRepairChecks({ applicationId, repairId, applied, changedPaths, rolledBack, aiPlan, busy, onRetry, onBusyChange, onUpdated }: Props) {
  const [receipts, setReceipts] = useState<CargoReceipt[]>([]);
  const [executable, setExecutable] = useState("");
  const [version, setVersion] = useState("");
  const [roots, setRoots] = useState("");
  const [trusted, setTrusted] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [review, setReview] = useState<Action | null>(null);
  const [rollback, setRollback] = useState(false);

  useEffect(() => {
    let cancelled = false;
    invoke<CargoReceipt[]>("list_repair_cargo_validations", { repairId })
      .then(rows => { if (!cancelled) setReceipts(rows.filter(row => row.application_id === applicationId)); })
      .catch(value => { if (!cancelled) setError(String(value)); });
    return () => { cancelled = true; };
  }, [repairId, applicationId, applied, rolledBack]);

  function update(receipt: CargoReceipt) {
    setReceipts(previous => [...previous.filter(row => row.action !== receipt.action), receipt]);
    setReview(null);
  }

  async function prepare(action: Action) {
    if (!applied || !trusted || !executable.trim() || !version.trim()) return;
    const external = [...new Set(roots.split("\n").map(root => root.trim()).filter(Boolean))];
    if (!external.length) { setError("Declare the trusted Cargo runtime/toolchain roots."); return; }
    setPending(true);
    onBusyChange(true);
    setError("");
    setTrusted(false);
    try {
      update(await invoke<CargoReceipt>("prepare_repair_cargo_validation", {
        applicationId, action, consent: true,
        toolchain: {
          runner: action.startsWith("python_") ? "pytest" : action.startsWith("go_") ? "go_test" : action === "php_lint" ? "php_unit" : action.startsWith("javascript_") || action.startsWith("typescript_") ? "vitest" : "rust_cargo_test", executable_path: executable.trim(), version: version.trim(),
          sha256: null, trusted_by_user: true,
          declared_external_read_roots: external.map((path, i) => ({ kind: i === 0 ? "runtime_root" : "toolchain_support", path })),
        },
      }));
    } catch (value) { setError(String(value)); }
    finally { setPending(false); onBusyChange(false); }
  }

  async function execute(receipt: CargoReceipt) {
    if (!applied || review !== receipt.action || receipt.status !== "planned") return;
    setPending(true);
    onBusyChange(true);
    setError("");
    setReview(null);
    try {
      update(await invoke<CargoReceipt>("run_repair_cargo_validation", {
        applicationId, action: receipt.action, reviewedManifest: receipt.manifest_sha256, consent: true, rollbackOnNonpass: rollback,
      }));
      await onUpdated();
    } catch (value) {
      setError(String(value));
      try {
        const rows = await invoke<CargoReceipt[]>("list_repair_cargo_validations", { repairId });
        setReceipts(rows.filter(row => row.application_id === applicationId));
      } catch { /* Preserve the original actionable error. */ }
    } finally { setPending(false); setRollback(false); onBusyChange(false); }
  }

  const disabled = pending || busy;
  const actions: Action[] = ["build", "lint"];
  if (changedPaths.some(path => path.toLowerCase().endsWith(".py"))) actions.push("python_syntax", "python_lint");
  if (changedPaths.some(path => path.toLowerCase().endsWith(".go"))) actions.push("go_build", "go_vet");
  if (changedPaths.some(path => /\.(js|mjs|cjs)$/i.test(path))) actions.push("javascript_syntax", "javascript_lint");
  if (changedPaths.some(path => /\.(ts|tsx|mts|cts)$/i.test(path))) actions.push("typescript_syntax", "typescript_typecheck");
  if (changedPaths.some(path => /\.php$/i.test(path))) actions.push("php_lint");
  if (!applied && !receipts.length) return null;
  return (
    <details className="ws-tool-disclosure" open={applied}>
      <summary>Language-specific sandbox checks</summary>
      <p>Cargo build/Clippy (root Cargo.toml and Cargo.lock), Python syntax/Ruff (changed .py files), Go build/vet (root go.mod), JavaScript syntax/fixed ESLint rules, TypeScript syntax/compiler check (root tsconfig.json), PHP syntax lint. Provision trusted Node with sibling node_modules/typescript and eslint when required. Required checks must pass on the same manifest. No shell, network or host fallback.</p>
      {error && <p role="alert" className="error banner">{error}</p>}
      {applied && actions.some(action => !receipts.some(r => r.action === action)) && (
        <div>
          <label>Absolute executable path (Cargo, Python, Ruff, Go, Node or PHP as appropriate)<input value={executable} disabled={disabled} onChange={e => { setExecutable(e.target.value); setTrusted(false); }} /></label>
          <label>Toolchain version<input value={version} disabled={disabled} onChange={e => { setVersion(e.target.value); setTrusted(false); }} /></label>
          <label>Explicit trusted runtime/support roots, one absolute directory per line
            <textarea rows={3} value={roots} disabled={disabled} onChange={e => { setRoots(e.target.value); setTrusted(false); }} />
          </label>
          <label><input type="checkbox" checked={trusted} disabled={disabled} onChange={e => setTrusted(e.target.checked)} /> Trust these runtime files and permit a read-only sandbox plan to be prepared.</label>
          {actions.filter(action => !receipts.some(r => r.action === action)).map(action => (
            <button key={action} disabled={disabled || !trusted || !executable.trim() || !version.trim() || !roots.trim()}
              onClick={() => void prepare(action)}>Prepare {LABELS[action]} plan</button>
          ))}
        </div>
      )}
      {receipts.map(receipt => (
        <section key={receipt.action}>
          <strong>{LABELS[receipt.action]}: {receipt.status}</strong>
          <p>{receipt.detail}</p>
          {receipt.rollback_status && <p>Rollback: {receipt.rollback_status} {receipt.rollback_detail}</p>}
          <pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{JSON.stringify([receipt.plan.sandbox.command.program, ...receipt.plan.sandbox.command.args])}</pre>
          <small className="mono">Project SHA-256: {receipt.manifest_sha256}</small>
          <small className="mono">Toolchain SHA-256: {receipt.plan.sandbox.toolchain.sha256}</small>
          <small className="mono">Runtime surface SHA-256: {receipt.plan.sandbox.approved_external_read_surface?.sha256}</small>
          <details><summary>Trusted runtime roots</summary><pre>{JSON.stringify(receipt.plan.sandbox.toolchain.declared_external_read_roots, null, 2)}</pre></details>
          {applied && receipt.status === "planned" && (
            <>
              <label><input type="checkbox" checked={review === receipt.action} disabled={disabled}
                onChange={e => { setReview(e.target.checked ? receipt.action : null); setRollback(false); }} /> Approve this exact command and manifest for sandbox execution.</label>
              {review === receipt.action && <label><input type="checkbox" checked={rollback} disabled={disabled} onChange={e => setRollback(e.target.checked)} /> Permit automatic restoration of verified backups if no passing command verdict is obtained.</label>}
              <button disabled={disabled || review !== receipt.action} onClick={() => void execute(receipt)}>Run approved {receipt.action}</button>
            </>
          )}
          {receipt.result && <details>
            <summary>Bounded command evidence (exit {receipt.result.exit_code ?? "unknown"})</summary>
            <p>Duration: {receipt.result.duration_ms} ms</p>
            <pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{receipt.result.stdout.text}{receipt.result.stdout.truncated ? "\n[stdout truncated]" : ""}</pre>
            <pre style={{whiteSpace: "pre-wrap", overflowWrap: "anywhere"}}>{receipt.result.stderr.text}{receipt.result.stderr.truncated ? "\n[stderr truncated]" : ""}</pre>
          </details>}
        </section>
      ))}
      {pending && <button className="secondary" onClick={() => void invoke("cancel_qa_execution").catch(value => setError(String(value)))}>Request sandbox cancellation</button>}
      {receipts.some(row => row.status === "failed") && applied && <p>Review the diagnostics. Roll back using the verified backup action above before asking AI for another draft.</p>}
      {rolledBack && aiPlan && receipts.some(row => row.status === "failed") &&
        <button disabled={disabled} onClick={onRetry}>Generate correction from sandbox failure (re-index after rollback first)</button>}
    </details>
  );
}
