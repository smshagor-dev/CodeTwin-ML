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

  useEffect(() => { void detect(); }, [detect]);
  useEffect(() => {
    void refreshModels();
    const t = window.setInterval(() => void refreshModels(), 1000);
    return () => window.clearInterval(t);
  }, [refreshModels]);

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
`;
