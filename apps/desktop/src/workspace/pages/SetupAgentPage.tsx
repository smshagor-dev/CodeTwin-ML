import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import { workspaceApi } from "../api";
import { Icon } from "../Icon";
import { PageHeader, Panel } from "../ui";
import { useWorkspace } from "../WorkspaceContext";

type Gpu = { name: string; vram_mb: number };
type Hardware = {
  gpus: Gpu[];
  nvidia: Gpu[];
  total_ram_mb: number;
  cpu: string;
  logical_cores: number;
  os: string;
};
type ModelFile = { file: string; bytes: number; downloading: boolean };

type Kind = "Coder" | "Reasoning" | "Instruct";
type CatalogModel = {
  id: string;
  brand: string;
  name: string;
  kind: Kind;
  params: string;
  quant: string;
  minVramGb: number;
  sizeGb: number;
  repo: string;
  file: string;
  note: string;
};

// OpenMind AI–branded offline models. Everything is a local GGUF run via the
// on-device runtime (AirLLM first, llama.cpp fallback) — no online API.
const CATALOG: CatalogModel[] = [
  { id: "om-1_5b", brand: "OpenMind AI Lite", name: "OpenMind AI 1.5B", kind: "Coder", params: "1.5B", quant: "Q4_K_M", minVramGb: 2, sizeGb: 1.1, repo: "Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF", file: "qwen2.5-coder-1.5b-instruct-q4_k_m.gguf", note: "Fast, low-VRAM coding assistant." },
  { id: "om-3b", brand: "OpenMind AI Lite", name: "OpenMind AI 3B", kind: "Coder", params: "3B", quant: "Q4_K_M", minVramGb: 4, sizeGb: 2.0, repo: "Qwen/Qwen2.5-Coder-3B-Instruct-GGUF", file: "qwen2.5-coder-3b-instruct-q4_k_m.gguf", note: "Balanced small coder." },
  { id: "om-4b", brand: "OpenMind AI Lite", name: "OpenMind AI 4B", kind: "Instruct", params: "4B", quant: "Q4_K_M", minVramGb: 4, sizeGb: 2.7, repo: "bartowski/Nemotron-Mini-4B-Instruct-GGUF", file: "Nemotron-Mini-4B-Instruct-Q4_K_M.gguf", note: "Compact general instruct model." },
  { id: "om-7b", brand: "OpenMind AI Core", name: "OpenMind AI 7B", kind: "Coder", params: "7B", quant: "Q4_K_M", minVramGb: 6, sizeGb: 4.7, repo: "Qwen/Qwen2.5-Coder-7B-Instruct-GGUF", file: "qwen2.5-coder-7b-instruct-q4_k_m.gguf", note: "Strong local coding model." },
  { id: "om-6_7b", brand: "OpenMind AI Core", name: "OpenMind AI 6.7B", kind: "Coder", params: "6.7B", quant: "Q4_K_M", minVramGb: 6, sizeGb: 4.1, repo: "TheBloke/deepseek-coder-6.7B-instruct-GGUF", file: "deepseek-coder-6.7b-instruct.Q4_K_M.gguf", note: "Code-specialist model." },
  { id: "om-7b-r", brand: "OpenMind AI Core", name: "OpenMind AI 7B R", kind: "Reasoning", params: "7B", quant: "Q4_K_M", minVramGb: 6, sizeGb: 4.7, repo: "bartowski/DeepSeek-R1-Distill-Qwen-7B-GGUF", file: "DeepSeek-R1-Distill-Qwen-7B-Q4_K_M.gguf", note: "Step-by-step reasoning model." },
  { id: "om-8b", brand: "OpenMind AI Core", name: "OpenMind AI 8B", kind: "Instruct", params: "8B", quant: "Q4_K_M", minVramGb: 7, sizeGb: 4.9, repo: "bartowski/Llama-3.1-Nemotron-Nano-8B-v1-GGUF", file: "Llama-3.1-Nemotron-Nano-8B-v1-Q4_K_M.gguf", note: "General instruct model." },
  { id: "om-14b", brand: "OpenMind AI Pro", name: "OpenMind AI 14B", kind: "Coder", params: "14B", quant: "Q4_K_M", minVramGb: 10, sizeGb: 9.0, repo: "Qwen/Qwen2.5-Coder-14B-Instruct-GGUF", file: "qwen2.5-coder-14b-instruct-q4_k_m.gguf", note: "High-accuracy coder." },
  { id: "om-14b-r", brand: "OpenMind AI Pro", name: "OpenMind AI 14B R", kind: "Reasoning", params: "14B", quant: "Q4_K_M", minVramGb: 10, sizeGb: 9.0, repo: "bartowski/DeepSeek-R1-Distill-Qwen-14B-GGUF", file: "DeepSeek-R1-Distill-Qwen-14B-Q4_K_M.gguf", note: "Deeper reasoning." },
  { id: "om-32b", brand: "OpenMind AI Pro", name: "OpenMind AI 32B", kind: "Coder", params: "32B", quant: "Q4_K_M", minVramGb: 20, sizeGb: 20.0, repo: "Qwen/Qwen2.5-Coder-32B-Instruct-GGUF", file: "qwen2.5-coder-32b-instruct-q4_k_m.gguf", note: "Top local coder; AirLLM runs it on low VRAM." },
];

// Cybersecurity knowledge datasets the on-device agent can draw on. Each is a
// single file fetched from a stable official/community source into the local
// `agent-datasets` folder (offline after download). Grouped by category.
type CatalogDataset = { id: string; name: string; category: string; url: string; file: string; sizeMb: number; note: string };
type DatasetFile = { file: string; bytes: number; downloading: boolean };

const DATASETS: CatalogDataset[] = [
  // Hugging Face — cybersecurity datasets (verified file paths)
  { id: "hf-cybernative-dpo", name: "CyberNative — Code Vulnerability (DPO)", category: "Hugging Face · security", url: "https://huggingface.co/datasets/CyberNative/Code_Vulnerability_Security_DPO/resolve/main/secure_programming_dpo.json", file: "cybernative-code-vuln-dpo.json", sizeMb: 12, note: "Secure-vs-insecure code pairs across many CWEs." },
  { id: "hf-trendyol-instruct", name: "Trendyol — Cybersecurity Instruction", category: "Hugging Face · security", url: "https://huggingface.co/datasets/Trendyol/Trendyol-Cybersecurity-Instruction-Tuning-Dataset/resolve/main/CyberSec-Dataset_escaped.jsonl", file: "trendyol-cybersec-instruct.jsonl", sizeMb: 25, note: "Cybersecurity instruction-tuning Q&A." },
  { id: "hf-uvid", name: "Unified Vulnerability Intelligence (UVID)", category: "Hugging Face · security", url: "https://huggingface.co/datasets/ismailtasdelen/unified-vulnerability-intelligence-dataset/resolve/main/uvid_v3.jsonl", file: "uvid-v3.jsonl", sizeMb: 20, note: "Aggregated CVE/CWE vulnerability intelligence." },
  { id: "hf-code-vuln-labeled", name: "Code Vulnerability (Labeled)", category: "Hugging Face · security", url: "https://huggingface.co/datasets/lemon42-ai/Code_Vulnerability_Labeled_Dataset/resolve/main/code_vul_dataset.csv", file: "code-vuln-labeled.csv", sizeMb: 8, note: "Labeled vulnerable / safe code samples." },
  { id: "hf-cyber-qa", name: "Cybersecurity Q&A", category: "Hugging Face · security", url: "https://huggingface.co/datasets/rezaduty/cybersecurity-qa-v2/resolve/main/cybersecurity_interview_qa_complete.jsonl", file: "cybersecurity-qa.jsonl", sizeMb: 6, note: "Cybersecurity interview-style Q&A." },
  { id: "hf-cyber-32k", name: "Cybersecurity 32k Instruction", category: "Hugging Face · security", url: "https://huggingface.co/datasets/Vanessasml/cybersecurity_32k_instruction_input_output/resolve/main/data/train-00000-of-00001.parquet", file: "cybersecurity-32k-instruct.parquet", sizeMb: 15, note: "32k cybersecurity instruction samples (parquet)." },
  // Reference knowledge — official taxonomies & threat intel
  // Vulnerability & weakness taxonomies
  { id: "cwe", name: "MITRE CWE — Weakness Catalog", category: "Reference · taxonomy", url: "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip", file: "cwec_latest.xml.zip", sizeMb: 2, note: "Every CWE weakness definition (XML)." },
  { id: "capec", name: "MITRE CAPEC — Attack Patterns", category: "Reference · taxonomy", url: "https://capec.mitre.org/data/xml/capec_latest.xml", file: "capec_latest.xml", sizeMb: 9, note: "Common attack-pattern enumeration (XML)." },
  // Threat intelligence — MITRE ATT&CK (STIX)
  { id: "attack-ent", name: "MITRE ATT&CK — Enterprise", category: "Threat intelligence", url: "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json", file: "attack-enterprise.json", sizeMb: 36, note: "Enterprise tactics, techniques & procedures (STIX)." },
  { id: "attack-mobile", name: "MITRE ATT&CK — Mobile", category: "Threat intelligence", url: "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json", file: "attack-mobile.json", sizeMb: 4, note: "Mobile TTPs (STIX)." },
  { id: "attack-ics", name: "MITRE ATT&CK — ICS", category: "Threat intelligence", url: "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json", file: "attack-ics.json", sizeMb: 3, note: "Industrial-control-system TTPs (STIX)." },
  // Exploits
  { id: "exploitdb", name: "Exploit-DB — Index", category: "Exploits", url: "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", file: "exploitdb-files.csv", sizeMb: 6, note: "Index of public exploits (CSV)." },
  // Payloads & wordlists (SecLists)
  { id: "seclists-sqli", name: "SecLists — SQL Injection", category: "Payloads & wordlists", url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/SQLi/Generic-SQLi.txt", file: "seclists-sqli.txt", sizeMb: 1, note: "Generic SQL injection fuzzing payloads." },
  { id: "seclists-xss", name: "SecLists — XSS", category: "Payloads & wordlists", url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/XSS/XSS-Jhaddix.txt", file: "seclists-xss.txt", sizeMb: 1, note: "Cross-site scripting payloads." },
  { id: "seclists-lfi", name: "SecLists — LFI", category: "Payloads & wordlists", url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Fuzzing/LFI/LFI-Jhaddix.txt", file: "seclists-lfi.txt", sizeMb: 1, note: "Local-file-inclusion payloads." },
  { id: "seclists-web", name: "SecLists — Web Content Discovery", category: "Payloads & wordlists", url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt", file: "seclists-web-common.txt", sizeMb: 1, note: "Common web paths for content discovery." },
  { id: "seclists-pw", name: "SecLists — Top 1000 Passwords", category: "Payloads & wordlists", url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10-million-password-list-top-1000.txt", file: "seclists-top1000-passwords.txt", sizeMb: 1, note: "1,000 most common passwords." },
];

type Fit = { label: string; tone: "ok" | "warn" | "info" | "bad" };
function fitFor(vramGb: number, ramGb: number, m: CatalogModel): Fit {
  if (vramGb >= m.minVramGb) return { label: "Runs on your GPU", tone: "ok" };
  if (vramGb >= m.minVramGb * 0.75) return { label: "Tight on VRAM", tone: "warn" };
  if (ramGb >= m.minVramGb + 4) return { label: "CPU / AirLLM", tone: "info" };
  return { label: "Needs more memory", tone: "bad" };
}

const gb = (mb: number) => mb / 1024;
const fmtGb = (n: number) => (n >= 10 ? n.toFixed(0) : n.toFixed(1));
const bytesToGb = (b: number) => b / 1073741824;
const fmtEta = (s: number) =>
  s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`
    : s >= 60 ? `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`
    : `${Math.round(s)}s`;

export function SetupAgentPage() {
  const { setToast } = useWorkspace();
  const [hw, setHw] = useState<Hardware | null>(null);
  const [hwError, setHwError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [models, setModels] = useState<ModelFile[]>([]);
  const [datasets, setDatasets] = useState<DatasetFile[]>([]);
  const [speed, setSpeed] = useState<Record<string, { mbps: number; etaSec: number }>>({});
  const sampleRef = useRef<Record<string, { bytes: number; t: number }[]>>({});

  const detect = useCallback(async () => {
    setLoading(true);
    setHwError(null);
    try {
      const raw = await workspaceApi.detectAgentHardware();
      setHw(JSON.parse(raw) as Hardware);
    } catch (e) {
      setHwError(String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  const refreshModels = useCallback(async () => {
    try {
      const next = JSON.parse(await workspaceApi.agentModelsStatus()) as ModelFile[];
      setModels(next);
      const now = Date.now();
      const nextSpeed: Record<string, { mbps: number; etaSec: number }> = {};
      for (const f of next) {
        if (!f.downloading) continue;
        const hist = (sampleRef.current[f.file] ?? []).concat({ bytes: f.bytes, t: now }).slice(-8);
        sampleRef.current[f.file] = hist;
        const first = hist[0];
        if (hist.length >= 2 && now > first.t && f.bytes >= first.bytes) {
          const mbps = ((f.bytes - first.bytes) / 1048576) / ((now - first.t) / 1000);
          const total = (CATALOG.find((c) => c.file === f.file)?.sizeGb ?? 0) * 1073741824;
          const etaSec = mbps > 0.02 && total > f.bytes ? (total - f.bytes) / (mbps * 1048576) : 0;
          nextSpeed[f.file] = { mbps, etaSec };
        }
      }
      setSpeed(nextSpeed);
    } catch { /* models dir may not exist yet */ }
  }, []);

  const refreshDatasets = useCallback(async () => {
    try {
      setDatasets(JSON.parse(await workspaceApi.agentDatasetsStatus()) as DatasetFile[]);
    } catch { /* datasets dir may not exist yet */ }
  }, []);

  useEffect(() => { void detect(); }, [detect]);
  useEffect(() => {
    void refreshModels();
    void refreshDatasets();
    const t = window.setInterval(() => { void refreshModels(); void refreshDatasets(); }, 1000);
    return () => window.clearInterval(t);
  }, [refreshModels, refreshDatasets]);

  // Best VRAM: prefer nvidia-smi's accurate value, else the CIM AdapterRAM.
  const vramMb = useMemo(() => {
    const nv = Math.max(0, ...(hw?.nvidia ?? []).map((g) => g.vram_mb));
    const other = Math.max(0, ...(hw?.gpus ?? []).map((g) => g.vram_mb));
    return nv || other;
  }, [hw]);
  const ramGb = gb(hw?.total_ram_mb ?? 0);
  const vramGb = gb(vramMb);
  const gpuName = hw?.nvidia?.[0]?.name ?? hw?.gpus?.[0]?.name ?? "Unknown GPU";
  const isNvidia = (hw?.nvidia?.length ?? 0) > 0;

  const downloaded = (file: string) => models.find((m) => m.file === file);

  async function download(m: CatalogModel) {
    try {
      await workspaceApi.downloadAgentModel(m.repo, m.file);
      setToast({ tone: "success", message: `Downloading ${m.name} (${fmtGb(m.sizeGb)} GB). Progress shows below.` });
      void refreshModels();
    } catch (e) {
      setToast({ tone: "error", message: "Download could not start: " + String(e) });
    }
  }

  async function downloadDataset(d: CatalogDataset) {
    try {
      await workspaceApi.downloadAgentDataset(d.url, d.file);
      setToast({ tone: "success", message: `Downloading ${d.name}. Progress shows below.` });
      void refreshDatasets();
    } catch (e) {
      setToast({ tone: "error", message: "Download could not start: " + String(e) });
    }
  }

  const byBrand = useMemo(() => {
    const order = ["OpenMind AI Lite", "OpenMind AI Core", "OpenMind AI Pro"];
    const groups = new Map<string, CatalogModel[]>();
    for (const m of CATALOG) {
      const list = groups.get(m.brand) ?? [];
      list.push(m);
      groups.set(m.brand, list);
    }
    return order.filter((b) => groups.has(b)).map((b) => [b, groups.get(b)!] as const);
  }, []);

  const datasetsByCategory = useMemo(() => {
    const groups = new Map<string, CatalogDataset[]>();
    for (const d of DATASETS) {
      const list = groups.get(d.category) ?? [];
      list.push(d);
      groups.set(d.category, list);
    }
    return [...groups.entries()];
  }, []);
  const datasetState = (file: string) => datasets.find((x) => x.file === file);

  return (
    <div>
      <style>{AGENT_CSS}</style>
      <PageHeader
        eyebrow="OFFLINE ON-DEVICE AGENT"
        title="Setup Agent"
        description="Download a local model that fits this PC. The agent runs fully offline — no online API."
        actions={<button className="ws-button ws-button-secondary" disabled={loading} onClick={() => void detect()}><Icon name="refresh"/>{loading ? "Detecting…" : "Re-detect hardware"}</button>}
      />

      <div className="sa-top">
        <Panel title="This PC">
          {hwError && <p className="ws-error">Hardware probe failed: {hwError}</p>}
          <dl className="sa-hw">
            <div><dt>GPU</dt><dd className="mono">{gpuName}{isNvidia ? <span className="sa-chip sa-ok">NVIDIA</span> : null}</dd></div>
            <div><dt>VRAM</dt><dd>{vramMb ? `${fmtGb(vramGb)} GB` : "—"}</dd></div>
            <div><dt>System RAM</dt><dd>{hw?.total_ram_mb ? `${fmtGb(ramGb)} GB` : "—"}</dd></div>
            <div><dt>CPU</dt><dd className="mono">{hw?.cpu ?? "—"}{hw?.logical_cores ? ` · ${hw.logical_cores} threads` : ""}</dd></div>
            <div><dt>OS</dt><dd>{hw?.os ?? "—"}</dd></div>
          </dl>
        </Panel>
        <Panel title="Runtime">
          <div className="sa-runtime">
            <div className="sa-rt-row"><span className="sa-chip sa-ok">1</span><strong>AirLLM</strong><span>primary — layer-by-layer, runs large models on limited VRAM</span></div>
            <div className="sa-rt-row"><span className="sa-chip sa-info">2</span><strong>llama.cpp</strong><span>fallback — GGUF inference</span></div>
            <div className="sa-offline"><Icon name="security" size={15}/><span><strong>Offline</strong> — models run on this PC; no online API connection.</span></div>
          </div>
        </Panel>
      </div>

      <AgentConsole
        downloaded={models.filter((m) => !m.downloading).map((m) => m.file)}
        nameFor={(file) => CATALOG.find((c) => c.file === file)?.name ?? file}
      />

      {byBrand.map(([brand, list]) => (
        <Panel key={brand} title={brand} action={<span className="ws-count">{list.length} models</span>}>
          <div className="sa-grid">
            {list.map((m) => {
              const f = fitFor(vramGb, ramGb, m);
              const d = downloaded(m.file);
              return (
                <div key={m.id} className="sa-card">
                  <div className="sa-card-head">
                    <span className="sa-fam sa-kind">{m.kind}</span>
                    <span className={`sa-chip sa-${f.tone}`}>{f.label}</span>
                  </div>
                  <strong className="sa-base">{m.name}</strong>
                  <div className="sa-meta">{m.params} · {m.quant} · ~{fmtGb(m.sizeGb)} GB · needs {m.minVramGb} GB VRAM</div>
                  <p className="sa-note">{m.note}</p>
                  <div className="sa-actions">
                    {d?.downloading ? (
                      <div className="sa-dl-live">
                        <div className="sa-bar"><span style={{ width: `${Math.min(100, (d.bytes / (m.sizeGb * 1073741824)) * 100)}%` }}/></div>
                        <div className="sa-dl-row">
                          <span>{bytesToGb(d.bytes).toFixed(2)} / {fmtGb(m.sizeGb)} GB · {Math.min(100, (d.bytes / (m.sizeGb * 1073741824)) * 100).toFixed(0)}%</span>
                          <span>{speed[m.file] ? `${speed[m.file].mbps.toFixed(1)} MB/s` : "connecting…"}{speed[m.file] && speed[m.file].etaSec > 0 ? ` · ${fmtEta(speed[m.file].etaSec)} left` : ""}</span>
                        </div>
                        <button className="ws-button ws-button-secondary" onClick={() => void workspaceApi.cancelAgentDownload(m.file).then(refreshModels).catch(() => {})}>Cancel</button>
                      </div>
                    ) : d ? (
                      <span className="sa-dl sa-ready"><Icon name="check" size={15}/>Downloaded ({bytesToGb(d.bytes).toFixed(2)} GB)</span>
                    ) : (
                      <button className="ws-button ws-button-primary" onClick={() => void download(m)}><Icon name="deploy"/>Download</button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>
      ))}

      <p className="ws-form-help">
        Models download from Hugging Face into this app's local models folder and then run offline.
        Fit badges compare each model to your detected VRAM/RAM; “CPU / AirLLM” models still run via
        AirLLM’s layer-by-layer execution when VRAM is short.
      </p>

      <div className="sa-datasets-head">
        <h2>Security datasets</h2>
        <p>Download cyber-security knowledge the agent can draw on — weakness catalogs, attack patterns, threat intel, exploits and payload lists. Stored locally and used offline.</p>
      </div>
      {datasetsByCategory.map(([cat, list]) => (
        <Panel key={cat} title={cat} action={<span className="ws-count">{list.length} sets</span>}>
          <div className="sa-grid">
            {list.map((d) => {
              const st = datasetState(d.file);
              const total = d.sizeMb * 1048576;
              const pct = st && total ? Math.min(100, (st.bytes / total) * 100) : 0;
              const mb = (b: number) => (b / 1048576).toFixed(1);
              return (
                <div key={d.id} className="sa-card">
                  <div className="sa-card-head">
                    <span className="sa-fam sa-kind">dataset</span>
                    <span className="sa-chip sa-info">~{d.sizeMb} MB</span>
                  </div>
                  <strong className="sa-base">{d.name}</strong>
                  <p className="sa-note">{d.note}</p>
                  <div className="sa-actions">
                    {st?.downloading ? (
                      <div className="sa-dl-live">
                        {total ? <div className="sa-bar"><span style={{ width: `${pct}%` }}/></div> : null}
                        <div className="sa-dl-row">
                          <span>{mb(st.bytes)} MB{total ? ` / ~${d.sizeMb} MB · ${pct.toFixed(0)}%` : " downloaded"}</span>
                        </div>
                        <button className="ws-button ws-button-secondary" onClick={() => void workspaceApi.cancelAgentDatasetDownload(d.file).then(refreshDatasets).catch(() => {})}>Cancel</button>
                      </div>
                    ) : st ? (
                      <span className="sa-dl sa-ready"><Icon name="check" size={15}/>Downloaded ({mb(st.bytes)} MB)</span>
                    ) : (
                      <button className="ws-button ws-button-primary" onClick={() => void downloadDataset(d)}><Icon name="deploy"/>Download</button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>
      ))}

      <p className="ws-form-help">
        Datasets download into this app's local <code>agent-datasets</code> folder and stay on this PC.
        Sources are official/community security references (MITRE, Exploit-DB, SecLists); a source that
        moves or rate-limits may fail to download — retry later or pick another.
      </p>
    </div>
  );
}

const AGENT_CSS = `
.sa-top{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:4px}
@media (max-width:860px){.sa-top{grid-template-columns:1fr}}
.sa-hw{display:grid;gap:8px;margin:0}
.sa-hw>div{display:grid;grid-template-columns:110px 1fr;gap:10px;align-items:baseline}
.sa-hw dt{opacity:.6;font-size:12px}
.sa-runtime{display:grid;gap:10px}
.sa-rt-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.sa-rt-row span:last-child{opacity:.7;font-size:12px}
.sa-offline{display:flex;gap:8px;align-items:center;margin-top:2px;padding:8px 10px;border-radius:8px;background:rgba(90,200,120,.1);border:1px solid rgba(90,200,120,.35)}
.sa-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px}
.sa-datasets-head{margin:22px 0 10px;border-top:1px solid rgba(128,128,128,.2);padding-top:18px}
.sa-datasets-head h2{margin:0 0 4px;font-size:16px}
.sa-datasets-head p{margin:0;opacity:.7;font-size:13px;max-width:70ch}
.sa-card{border:1px solid rgba(128,128,128,.25);border-radius:10px;padding:12px;display:flex;flex-direction:column;gap:6px;background:rgba(128,128,128,.04)}
.sa-card-head{display:flex;justify-content:space-between;align-items:center;gap:8px}
.sa-base{font-size:14px}
.sa-meta{font-size:12px;opacity:.75}
.sa-note{font-size:12px;opacity:.65;margin:2px 0 4px}
.sa-actions{display:flex;flex-direction:column;gap:6px;margin-top:auto}
.sa-repo{font-size:10.5px;opacity:.55;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.sa-dl{display:inline-flex;align-items:center;gap:7px;font-size:12px;opacity:.85}
.sa-dl-live{display:flex;flex-direction:column;gap:5px}
.sa-bar{height:7px;border-radius:999px;background:rgba(128,128,128,.2);overflow:hidden}
.sa-bar>span{display:block;height:100%;background:linear-gradient(90deg,#6ea8ff,#9a8cff);transition:width .4s}
.sa-dl-row{display:flex;justify-content:space-between;gap:8px;font-size:11.5px;opacity:.8}
.sa-dl.sa-ready{color:#5ac878}
.sa-fam{font-size:11px;padding:1px 8px;border-radius:999px;border:1px solid transparent}
.sa-kind{background:rgba(120,110,255,.16);border-color:rgba(120,110,255,.45);color:#9a8cff}
.sa-chip{font-size:11px;padding:1px 8px;border-radius:999px;border:1px solid transparent}
.sa-ok{background:rgba(90,200,120,.16);border-color:rgba(90,200,120,.45);color:#5ac878}
.sa-warn{background:rgba(255,170,0,.16);border-color:rgba(255,170,0,.45);color:#f0a500}
.sa-info{background:rgba(90,150,255,.16);border-color:rgba(90,150,255,.45);color:#6ea8ff}
.sa-bad{background:rgba(255,80,80,.14);border-color:rgba(255,80,80,.4);color:#ff6b6b}
.sa-status{display:inline-flex;align-items:center;gap:6px}
.sa-dot{width:8px;height:8px;border-radius:999px;background:currentColor;opacity:.55}
.sa-dot-on{background:#34c759;opacity:1;box-shadow:0 0 0 3px rgba(52,199,89,.22);animation:sa-pulse 1.8s ease-in-out infinite}
@keyframes sa-pulse{0%,100%{box-shadow:0 0 0 2px rgba(52,199,89,.28)}50%{box-shadow:0 0 0 5px rgba(52,199,89,.08)}}
`;

type RtStatus = { runtime_present: boolean; connected: boolean; port: number; model: string | null };
type LogLine = { kind: "info" | "file" | "finding" | "done" | "error"; text: string; severity?: string };

/**
 * Live console for the on-device agent: connect a downloaded model (spawns the
 * local llama.cpp server), prove it answers, and run a file-by-file agentic
 * security review of the active project — all streamed into the panel.
 */
function AgentConsole({ downloaded, nameFor }: { downloaded: string[]; nameFor: (f: string) => string }) {
  const { activeProjectId, activeProject, setToast } = useWorkspace();
  const [status, setStatus] = useState<RtStatus | null>(null);
  const [selected, setSelected] = useState("");
  const [busy, setBusy] = useState<"connecting" | "scanning" | null>(null);
  const [probe, setProbe] = useState("");
  const [probeReply, setProbeReply] = useState<string | null>(null);
  const [log, setLog] = useState<LogLine[]>([]);
  const cancelRef = useRef(false);
  const logEndRef = useRef<HTMLDivElement | null>(null);

  const refresh = useCallback(async () => {
    try { setStatus(await workspaceApi.agentRuntimeStatus()); } catch { /* backend starting */ }
  }, []);
  useEffect(() => {
    void refresh();
    const t = window.setInterval(() => void refresh(), 2500);
    return () => window.clearInterval(t);
  }, [refresh]);
  useEffect(() => { if (!selected && downloaded.length) setSelected(downloaded[0]); }, [downloaded, selected]);
  useEffect(() => { logEndRef.current?.scrollIntoView({ block: "end" }); }, [log]);

  const connected = status?.connected ?? false;
  const append = (line: LogLine) => setLog((l) => [...l, line].slice(-400));

  async function connect() {
    if (!selected) { setToast({ tone: "error", message: "Download a model first." }); return; }
    setBusy("connecting");
    try {
      const s = await workspaceApi.agentConnect(selected);
      setStatus(s);
      setToast({ tone: "success", message: `Connected — ${nameFor(selected)} is live and offline.` });
    } catch (e) {
      setToast({ tone: "error", message: "Connect failed: " + String(e) });
    } finally { setBusy(null); }
  }

  async function disconnect() {
    setBusy("connecting");
    try { await workspaceApi.agentDisconnect(); await refresh(); } catch { /* ignore */ }
    finally { setBusy(null); }
  }

  async function runProbe() {
    setProbeReply("…");
    try { setProbeReply(await workspaceApi.agentProbe(probe) || "(empty reply)"); }
    catch (e) { setProbeReply("Error: " + String(e)); }
  }

  async function runReview() {
    if (!connected) { setToast({ tone: "error", message: "Connect a model first." }); return; }
    if (!activeProjectId) { setToast({ tone: "error", message: "Select a project first." }); return; }
    cancelRef.current = false;
    setBusy("scanning");
    setLog([{ kind: "info", text: `Agentic review starting on ${activeProject?.display_name ?? activeProjectId}…` }]);
    try {
      const files = await workspaceApi.listFiles(activeProjectId, null, 25);
      const targets = files.map((f) => ({ relative_path: f.relative_path }));
      if (!targets.length) {
        append({ kind: "info", text: "No source files indexed for this project yet. Import or re-open the project, then run the AI review." });
        setBusy(null); return;
      }
      append({ kind: "info", text: `Reviewing ${targets.length} source file(s) with the local model (≤25 per run)…` });
      let total = 0;
      for (let i = 0; i < targets.length; i++) {
        if (cancelRef.current) { append({ kind: "info", text: "Cancelled." }); break; }
        const f = targets[i];
        append({ kind: "file", text: `[${i + 1}/${targets.length}] ${f.relative_path}` });
        try {
          const { findings } = await workspaceApi.agentReviewFile(activeProjectId, f.relative_path);
          if (!findings.length) append({ kind: "finding", text: "   ✓ agent found no new issues" });
          for (const fd of findings) {
            total++;
            append({ kind: "finding", severity: fd.severity, text: `   L${fd.line} · ${fd.severity.toUpperCase()}${fd.cwe ? ` · ${fd.cwe}` : ""} · ${fd.title} → ${fd.fix}` });
          }
        } catch (e) { append({ kind: "error", text: `   ! ${String(e)}` }); }
      }
      append({ kind: "done", text: `Done — agent surfaced ${total} issue(s) across ${targets.length} file(s).` });
    } catch (e) {
      append({ kind: "error", text: String(e) });
    } finally { setBusy(null); }
  }

  return (
    <Panel title="Agent — connect & run" action={
      <span className={`sa-chip sa-status ${connected ? "sa-ok" : "sa-info"}`}><span className={`sa-dot${connected ? " sa-dot-on" : ""}`} aria-hidden="true" />{connected ? "Active" : "Not connected"}</span>
    }>
      <style>{CONSOLE_CSS}</style>
      <div className="ac-status">
        <div><dt>Runtime</dt><dd>{status?.runtime_present ? "llama.cpp ready" : "will download on first connect (~25 MB)"}</dd></div>
        <div><dt>Endpoint</dt><dd className="mono">{connected ? `127.0.0.1:${status?.port}` : "—"}</dd></div>
        <div><dt>Model</dt><dd className="mono">{status?.model ? status.model.split(/[\\/]/).pop() : "—"}</dd></div>
      </div>

      <div className="ac-row">
        <select className="ac-select" value={selected} onChange={(e) => setSelected(e.target.value)} disabled={busy !== null || connected}>
          {downloaded.length === 0 && <option value="">No models downloaded yet</option>}
          {downloaded.map((f) => <option key={f} value={f}>{nameFor(f)}</option>)}
        </select>
        {connected ? (
          <button className="ws-button ws-button-secondary" disabled={busy !== null} onClick={() => void disconnect()}>
            <Icon name="close" />Disconnect
          </button>
        ) : (
          <button className="ws-button ws-button-primary" disabled={busy !== null || !selected} onClick={() => void connect()}>
            <Icon name="deploy" />{busy === "connecting" ? "Starting model…" : "Connect"}
          </button>
        )}
      </div>
      {busy === "connecting" && !connected && (
        <p className="ws-form-help">Launching the local model server and loading weights — this can take a few seconds to a minute for larger models.</p>
      )}

      {connected && (
        <div className="ac-probe">
          <input className="ac-input" placeholder="Ask the agent anything (live test)…" value={probe}
            onChange={(e) => setProbe(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") void runProbe(); }} />
          <button className="ws-button ws-button-secondary" onClick={() => void runProbe()}><Icon name="testing" />Test</button>
        </div>
      )}
      {probeReply !== null && <pre className="ac-reply">{probeReply}</pre>}

      {connected && (
        <div className="ac-run">
          <div className="ac-run-head">
            <strong>Agentic security review</strong>
            <span>{activeProject ? `Project: ${activeProject.display_name}` : "Select a project"}</span>
          </div>
          <div className="ac-row">
            <button className="ws-button ws-button-primary" disabled={busy === "scanning" || !activeProjectId} onClick={() => void runReview()}>
              <Icon name="security" />{busy === "scanning" ? "Reviewing…" : "Run AI review on flagged files"}
            </button>
            {busy === "scanning" && (
              <button className="ws-button ws-button-secondary" onClick={() => { cancelRef.current = true; }}>Cancel</button>
            )}
          </div>
          {log.length > 0 && (
            <div className="ac-log" role="log" aria-live="polite">
              {log.map((l, i) => (
                <div key={i} className={`ac-line ac-${l.kind}${l.severity ? ` ac-sev-${l.severity}` : ""}`}>{l.text}</div>
              ))}
              <div ref={logEndRef} />
            </div>
          )}
          <p className="ws-form-help">
            The agent reads the project's source files line-by-line and reasons about security issues — fully offline, on-device.
            Small models are faster but less precise than larger ones.
          </p>
        </div>
      )}
    </Panel>
  );
}

const CONSOLE_CSS = `
.ac-status{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:12px}
@media (max-width:720px){.ac-status{grid-template-columns:1fr}}
.ac-status>div{display:grid;gap:2px}
.ac-status dt{opacity:.6;font-size:11px}
.ac-status dd{margin:0;font-size:13px}
.ac-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.ac-select,.ac-input{flex:1;min-width:180px;padding:7px 10px;border-radius:8px;border:1px solid rgba(128,128,128,.3);background:rgba(128,128,128,.06);color:inherit;font-size:13px}
.ac-probe{display:flex;gap:8px;margin-top:12px}
.ac-reply{margin:8px 0 0;padding:10px;border-radius:8px;background:rgba(128,128,128,.08);border:1px solid rgba(128,128,128,.2);white-space:pre-wrap;font-size:12.5px;max-height:180px;overflow:auto}
.ac-run{margin-top:16px;padding-top:14px;border-top:1px solid rgba(128,128,128,.2)}
.ac-run-head{display:flex;justify-content:space-between;align-items:baseline;gap:10px;margin-bottom:10px}
.ac-run-head span{opacity:.65;font-size:12px}
.ac-log{margin-top:10px;max-height:320px;overflow:auto;border-radius:8px;background:#0c0f14;color:#cfd6e4;padding:10px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;line-height:1.5}
.ac-line{white-space:pre-wrap}
.ac-file{color:#9ab7ff;margin-top:4px}
.ac-info{opacity:.75}
.ac-done{color:#5ac878;margin-top:4px}
.ac-error{color:#ff8a8a}
.ac-sev-high{color:#ff6b6b}
.ac-sev-medium{color:#f0a500}
.ac-sev-low{color:#86b7ff}
`;
