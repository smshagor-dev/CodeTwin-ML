import { useCallback, useEffect, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";

/**
 * First-run privacy consent gate for OpenMindAI Technologies Limited.
 *
 * Blocks the whole application behind a full-screen privacy policy until the
 * user accepts. Consent is persisted by the Rust backend (a JSON file in the
 * CodeTwin data directory) and mirrored to localStorage for an instant gate on
 * subsequent launches. Bumping POLICY_VERSION (here and in the backend)
 * re-prompts every user.
 */

const POLICY_VERSION = "1.0.0";
const OWNER = "OpenMindAI Technologies Limited";
const LS_KEY = "codetwin.privacyConsent.v" + POLICY_VERSION;

interface PrivacyConsent {
  accepted: boolean;
  version: string;
  current_version: string;
  owner: string;
  accepted_at: string | null;
}

type GateState = "checking" | "needs-consent" | "accepted" | "saving";

export function PrivacyConsentGate({ children }: { children: ReactNode }) {
  const [state, setState] = useState<GateState>(() => {
    try {
      return localStorage.getItem(LS_KEY) === "accepted" ? "accepted" : "checking";
    } catch {
      return "checking";
    }
  });
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (state !== "checking") return;
    let cancelled = false;
    (async () => {
      try {
        const consent = await invoke<PrivacyConsent>("get_privacy_consent");
        if (cancelled) return;
        if (consent.accepted) {
          try {
            localStorage.setItem(LS_KEY, "accepted");
          } catch {
            /* ignore storage failures */
          }
          setState("accepted");
        } else {
          setState("needs-consent");
        }
      } catch {
        // Backend unavailable (e.g. web preview). Fall back to localStorage only.
        if (cancelled) return;
        setState("needs-consent");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [state]);

  const accept = useCallback(async () => {
    setError(null);
    setState("saving");
    try {
      try {
        localStorage.setItem(LS_KEY, "accepted");
      } catch {
        /* ignore storage failures */
      }
      await invoke<PrivacyConsent>("accept_privacy_consent");
      setState("accepted");
    } catch (err) {
      // Even if the backend write fails, honor the localStorage acceptance so
      // the user is not trapped; surface the error for transparency.
      setError(String(err));
      setState("accepted");
    }
  }, []);

  if (state === "accepted") return <>{children}</>;

  if (state === "checking") {
    return (
      <div className="pcg-root" role="status" aria-live="polite">
        <PcgStyles />
        <div className="pcg-card pcg-card--loading">Loading…</div>
      </div>
    );
  }

  return (
    <div className="pcg-root" role="dialog" aria-modal="true" aria-labelledby="pcg-title">
      <PcgStyles />
      <div className="pcg-card">
        <header className="pcg-head">
          <div className="pcg-brand">OpenMind AI</div>
          <h1 id="pcg-title">Privacy Policy &amp; Terms of Use</h1>
          <p className="pcg-sub">
            CodeTwin ML — a product of {OWNER}. Version {POLICY_VERSION}.
          </p>
        </header>

        <div className="pcg-body" tabIndex={0}>
          <PolicyText />
        </div>

        <footer className="pcg-foot">
          {error ? (
            <p className="pcg-error">
              Consent saved locally, but the record could not be written to disk: {error}
            </p>
          ) : (
            <p className="pcg-note">
              By continuing you confirm you have read and agree to the Privacy Policy and Terms of Use.
            </p>
          )}
          <button
            type="button"
            className="pcg-agree"
            onClick={accept}
            disabled={state === "saving"}
          >
            {state === "saving" ? "Saving…" : "I Agree & Continue"}
          </button>
        </footer>
      </div>
    </div>
  );
}

function PolicyText() {
  return (
    <div className="pcg-policy">
      <p>
        {OWNER} (&ldquo;OpenMindAI,&rdquo; &ldquo;we,&rdquo; &ldquo;us&rdquo;) develops CodeTwin ML, an
        offline-first desktop application for source-code and application security analysis. This policy
        explains what the application does with your data. Please read it before using the software.
      </p>

      <h2>1. Local-first by design</h2>
      <p>
        CodeTwin ML runs entirely on your computer. Your source code, scan results, security findings,
        project metadata, and AI model files are stored locally in the application&rsquo;s data directory
        and the application&rsquo;s local database. We do not operate a cloud backend that receives,
        collects, stores, or processes your code or findings.
      </p>

      <h2>2. No telemetry</h2>
      <p>
        The application does not transmit analytics, usage telemetry, crash reports, or the contents of
        your projects to {OWNER} or any third party. Analysis, including local AI model inference, is
        performed on your device.
      </p>

      <h2>3. Network activity you control</h2>
      <p>
        Network connections occur only for actions you explicitly initiate, and only to the destinations
        those actions require:
      </p>
      <ul>
        <li>
          <strong>AI model downloads.</strong> When you choose to download an offline AI model, the
          application retrieves the model file from the configured public model host (e.g. Hugging Face).
          Only the model identifier you select is sent; your code is never included.
        </li>
        <li>
          <strong>Runtime components.</strong> First-time setup may download a local inference runtime
          and supporting datasets so analysis can run offline thereafter.
        </li>
        <li>
          <strong>Authorized web assessment.</strong> If you use the web-security features, the
          application contacts only the targets you explicitly enter and authorize. You are responsible
          for ensuring you have permission to test those targets.
        </li>
      </ul>

      <h2>4. Authorized use &amp; your responsibility</h2>
      <p>
        CodeTwin ML is a security tool intended for code you own or are authorized to analyze and for
        systems you are authorized to test. You are solely responsible for operating the software lawfully
        and within the scope of your authorization. Do not use it to scan, test, or attack systems without
        permission.
      </p>

      <h2>5. Local AI models</h2>
      <p>
        Offline AI models you download run locally and do not send your prompts or code to any external
        service. Model files are provided by their respective publishers under their own licenses; your
        use of a model is subject to that model&rsquo;s license.
      </p>

      <h2>6. Data retention &amp; removal</h2>
      <p>
        Because data stays on your device, you control retention. Removing the application&rsquo;s data
        directory and local database permanently deletes your projects, findings, downloaded models, and
        this consent record.
      </p>

      <h2>7. Disclaimer of warranty</h2>
      <p>
        The software is provided &ldquo;as is,&rdquo; without warranty of any kind. Security analysis is
        inherently imperfect: findings may include false positives and may not cover every vulnerability.
        {" "}
        {OWNER} is not liable for decisions made or actions taken based on the software&rsquo;s output, to
        the maximum extent permitted by law.
      </p>

      <h2>8. Changes to this policy</h2>
      <p>
        If this policy changes materially, the application will ask you to review and accept the updated
        version before continuing.
      </p>

      <p className="pcg-contact">
        Questions about this policy may be directed to {OWNER}.
      </p>
    </div>
  );
}

function PcgStyles() {
  return (
    <style>{`
.pcg-root{position:fixed;inset:0;z-index:99999;display:flex;align-items:center;justify-content:center;
  padding:24px;background:#0b0f17;color:#e6edf3;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;}
.pcg-card{display:flex;flex-direction:column;width:min(760px,100%);max-height:calc(100vh - 48px);
  background:#121826;border:1px solid #243049;border-radius:14px;box-shadow:0 24px 80px rgba(0,0,0,.6);overflow:hidden;}
.pcg-card--loading{align-items:center;justify-content:center;padding:48px;color:#8b98ad;}
.pcg-head{padding:24px 28px 16px;border-bottom:1px solid #1f2a40;}
.pcg-brand{display:inline-block;font-weight:700;letter-spacing:.04em;font-size:12px;text-transform:uppercase;
  color:#7aa2ff;background:#16233f;border:1px solid #28406e;border-radius:999px;padding:4px 12px;margin-bottom:12px;}
.pcg-head h1{margin:0;font-size:22px;line-height:1.25;}
.pcg-sub{margin:6px 0 0;color:#8b98ad;font-size:13px;}
.pcg-body{padding:8px 28px;overflow:auto;}
.pcg-body:focus{outline:none;}
.pcg-policy p{margin:12px 0;font-size:14px;line-height:1.6;color:#cdd7e4;}
.pcg-policy h2{margin:20px 0 6px;font-size:15px;color:#e6edf3;}
.pcg-policy ul{margin:8px 0 8px 18px;padding:0;}
.pcg-policy li{margin:6px 0;font-size:14px;line-height:1.55;color:#cdd7e4;}
.pcg-contact{color:#8b98ad;font-size:13px;}
.pcg-foot{padding:16px 28px 22px;border-top:1px solid #1f2a40;display:flex;flex-direction:column;gap:12px;background:#0f1522;}
.pcg-note{margin:0;color:#8b98ad;font-size:13px;}
.pcg-error{margin:0;color:#ffcf8b;font-size:13px;}
.pcg-agree{align-self:flex-end;appearance:none;border:none;cursor:pointer;
  background:linear-gradient(180deg,#3b82f6,#2563eb);color:#fff;font-weight:600;font-size:15px;
  padding:11px 22px;border-radius:10px;transition:filter .15s ease;}
.pcg-agree:hover:not(:disabled){filter:brightness(1.08);}
.pcg-agree:disabled{opacity:.6;cursor:default;}
@media (prefers-color-scheme: light){
  .pcg-root{background:#eef1f6;color:#101828;}
  .pcg-card{background:#fff;border-color:#d7deea;box-shadow:0 24px 80px rgba(16,24,40,.18);}
  .pcg-head{border-bottom-color:#e6eaf2;}
  .pcg-brand{color:#2457d6;background:#eaf0ff;border-color:#c9d8ff;}
  .pcg-sub,.pcg-note,.pcg-contact,.pcg-card--loading{color:#5a6678;}
  .pcg-policy p,.pcg-policy li{color:#28333f;}
  .pcg-policy h2{color:#101828;}
  .pcg-foot{background:#f6f8fc;border-top-color:#e6eaf2;}
}
    `}</style>
  );
}
