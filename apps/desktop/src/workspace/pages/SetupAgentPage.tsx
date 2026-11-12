import { useCallback, useEffect, useMemo, useState } from "react";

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

type Family = "NVIDIA" | "Qwen" | "DeepSeek";
type CatalogModel = {
  id: string;
  brand: string;
  family: Family;
  base: string;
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
  { id: "qwen-coder-1_5b", brand: "OpenMind AI Lite", family: "Qwen", base: "Qwen2.5-Coder 1.5B", params: "1.5B", quant: "Q4_K_M", minVramGb: 2, sizeGb: 1.1, repo: "Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF", file: "qwen2.5-coder-1.5b-instruct-q4_k_m.gguf", note: "Fast, low-VRAM coding assistant." },
  { id: "qwen-coder-3b", brand: "OpenMind AI Lite", family: "Qwen", base: "Qwen2.5-Coder 3B", params: "3B", quant: "Q4_K_M", minVramGb: 4, sizeGb: 2.0, repo: "Qwen/Qwen2.5-Coder-3B-Instruct-GGUF", file: "qwen2.5-coder-3b-instruct-q4_k_m.gguf", note: "Balanced small coder." },
  { id: "nemotron-mini-4b", brand: "OpenMind AI Lite", family: "NVIDIA", base: "Nemotron-Mini 4B", params: "4B", quant: "Q4_K_M", minVramGb: 4, sizeGb: 2.7, repo: "bartowski/Nemotron-Mini-4B-Instruct-GGUF", file: "Nemotron-Mini-4B-Instruct-Q4_K_M.gguf", note: "NVIDIA small instruct model." },
  { id: "qwen-coder-7b", brand: "OpenMind AI Core", family: "Qwen", base: "Qwen2.5-Coder 7B", params: "7B", quant: "Q4_K_M", minVramGb: 6, sizeGb: 4.7, repo: "Qwen/Qwen2.5-Coder-7B-Instruct-GGUF", file: "qwen2.5-coder-7b-instruct-q4_k_m.gguf", note: "Strong local coding model." },
  { id: "deepseek-coder-6_7b", brand: "OpenMind AI Core", family: "DeepSeek", base: "DeepSeek-Coder 6.7B", params: "6.7B", quant: "Q4_K_M", minVramGb: 6, sizeGb: 4.1, repo: "TheBloke/deepseek-coder-6.7B-instruct-GGUF", file: "deepseek-coder-6.7b-instruct.Q4_K_M.gguf", note: "DeepSeek code specialist." },
  { id: "deepseek-r1-7b", brand: "OpenMind AI Core", family: "DeepSeek", base: "DeepSeek-R1-Distill-Qwen 7B", params: "7B", quant: "Q4_K_M", minVramGb: 6, sizeGb: 4.7, repo: "bartowski/DeepSeek-R1-Distill-Qwen-7B-GGUF", file: "DeepSeek-R1-Distill-Qwen-7B-Q4_K_M.gguf", note: "Reasoning model (R1 distill)." },
  { id: "nemotron-llama-8b", brand: "OpenMind AI Core", family: "NVIDIA", base: "Llama-3.1-Nemotron 8B", params: "8B", quant: "Q4_K_M", minVramGb: 7, sizeGb: 4.9, repo: "bartowski/Llama-3.1-Nemotron-Nano-8B-v1-GGUF", file: "Llama-3.1-Nemotron-Nano-8B-v1-Q4_K_M.gguf", note: "NVIDIA tuned Llama 3.1." },
  { id: "qwen-coder-14b", brand: "OpenMind AI Pro", family: "Qwen", base: "Qwen2.5-Coder 14B", params: "14B", quant: "Q4_K_M", minVramGb: 10, sizeGb: 9.0, repo: "Qwen/Qwen2.5-Coder-14B-Instruct-GGUF", file: "qwen2.5-coder-14b-instruct-q4_k_m.gguf", note: "High-accuracy coder." },
  { id: "deepseek-r1-14b", brand: "OpenMind AI Pro", family: "DeepSeek", base: "DeepSeek-R1-Distill-Qwen 14B", params: "14B", quant: "Q4_K_M", minVramGb: 10, sizeGb: 9.0, repo: "bartowski/DeepSeek-R1-Distill-Qwen-14B-GGUF", file: "DeepSeek-R1-Distill-Qwen-14B-Q4_K_M.gguf", note: "Deeper reasoning." },
  { id: "qwen-coder-32b", brand: "OpenMind AI Pro", family: "Qwen", base: "Qwen2.5-Coder 32B", params: "32B", quant: "Q4_K_M", minVramGb: 20, sizeGb: 20.0, repo: "Qwen/Qwen2.5-Coder-32B-Instruct-GGUF", file: "qwen2.5-coder-32b-instruct-q4_k_m.gguf", note: "Top local coder; AirLLM can run it on low VRAM." },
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

export function SetupAgentPage() {
  const { setToast } = useWorkspace();
  const [hw, setHw] = useState<Hardware | null>(null);
  const [hwError, setHwError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [models, setModels] = useState<ModelFile[]>([]);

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
      setModels(JSON.parse(await workspaceApi.agentModelsStatus()) as ModelFile[]);
    } catch { /* models dir may not exist yet */ }
  }, []);

  useEffect(() => { void detect(); }, [detect]);
  useEffect(() => {
    void refreshModels();
    const t = window.setInterval(() => void refreshModels(), 2500);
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
      setToast({ tone: "success", message: `Downloading ${m.brand} · ${m.base} (${fmtGb(m.sizeGb)} GB). Progress shows below.` });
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
                    <span className={`sa-fam sa-fam-${m.family.toLowerCase()}`}>{m.family}</span>
                    <span className={`sa-chip sa-${f.tone}`}>{f.label}</span>
                  </div>
                  <strong className="sa-base">{m.base}</strong>
                  <div className="sa-meta">{m.params} · {m.quant} · ~{fmtGb(m.sizeGb)} GB · needs {m.minVramGb} GB VRAM</div>
                  <p className="sa-note">{m.note}</p>
                  <div className="sa-actions">
                    {d?.downloading ? (
                      <span className="sa-dl"><span className="ws-spinner"/>Downloading… {fmtGb(gb(d.bytes / 1024))} / {fmtGb(m.sizeGb)} GB</span>
                    ) : d ? (
                      <span className="sa-dl sa-ready"><Icon name="check" size={15}/>Downloaded ({fmtGb(gb(d.bytes / 1024))} GB)</span>
                    ) : (
                      <button className="ws-button ws-button-primary" onClick={() => void download(m)}><Icon name="deploy"/>Download</button>
                    )}
                    <span className="mono sa-repo" title={`${m.repo}/${m.file}`}>{m.repo}</span>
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
.sa-dl.sa-ready{color:#5ac878}
.sa-fam{font-size:11px;padding:1px 8px;border-radius:999px;border:1px solid transparent}
.sa-fam-nvidia{background:rgba(118,185,0,.16);border-color:rgba(118,185,0,.45);color:#8ec63f}
.sa-fam-qwen{background:rgba(120,110,255,.16);border-color:rgba(120,110,255,.45);color:#9a8cff}
.sa-fam-deepseek{background:rgba(90,150,255,.16);border-color:rgba(90,150,255,.45);color:#6ea8ff}
.sa-chip{font-size:11px;padding:1px 8px;border-radius:999px;border:1px solid transparent}
.sa-ok{background:rgba(90,200,120,.16);border-color:rgba(90,200,120,.45);color:#5ac878}
.sa-warn{background:rgba(255,170,0,.16);border-color:rgba(255,170,0,.45);color:#f0a500}
.sa-info{background:rgba(90,150,255,.16);border-color:rgba(90,150,255,.45);color:#6ea8ff}
.sa-bad{background:rgba(255,80,80,.14);border-color:rgba(255,80,80,.4);color:#ff6b6b}
`;
