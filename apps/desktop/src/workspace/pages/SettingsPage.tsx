import { useEffect, useState } from "react";

import { Icon } from "../Icon";
import { PerformanceControls } from "../PerformanceControls";
import type { AppPreferences } from "../types";
import { PageHeader, Panel } from "../ui";
import { useWorkspace } from "../WorkspaceContext";

export function SettingsPage() {
  const { preferences, savePreferences } = useWorkspace();
  const [draft, setDraft] = useState<AppPreferences>(preferences);
  const [saving, setSaving] = useState(false);

  useEffect(() => setDraft(preferences), [preferences]);

  function patch(next: Partial<AppPreferences>) {
    setDraft((current) => ({ ...current, ...next }));
  }

  // Read an uploaded image, cover-crop it to a 256x256 thumbnail and store it as
  // a small JPEG data URL so the avatar stays tiny in settings.
  function handleAvatar(file: File | null | undefined) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const size = 256;
        const canvas = document.createElement("canvas");
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext("2d");
        if (!ctx) return;
        const scale = Math.max(size / img.width, size / img.height);
        const w = img.width * scale;
        const h = img.height * scale;
        ctx.drawImage(img, (size - w) / 2, (size - h) / 2, w, h);
        patch({ avatar: canvas.toDataURL("image/jpeg", 0.85) });
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  }

  async function save() {
    setSaving(true);
    try {
      await savePreferences(draft);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div>
      <PageHeader
        eyebrow="LOCAL PREFERENCES"
        title="Settings"
        description="Manage your local profile, theme and import preferences."
        actions={<button className="ws-button ws-button-primary" onClick={() => void save()} disabled={saving}><Icon name="check"/>{saving ? "Saving…" : "Save Settings"}</button>}
      />
      <Panel title="Workspace preferences" className="ws-preferences-panel">
        <div className="ws-preference-row">
          <div><h3>Profile</h3><p>Used only in this local workspace. Your photo appears in the sidebar and header.</p></div>
          <div className="ws-form-stack">
            <label className="ws-field"><span>Local display name</span><input value={draft.display_name} maxLength={80} onChange={(event) => patch({ display_name: event.target.value })}/></label>
            <div className="ws-field">
              <span>Profile image</span>
              <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
                {draft.avatar
                  ? <img src={draft.avatar} alt="" style={{ width: "48px", height: "48px", borderRadius: "50%", objectFit: "cover" }}/>
                  : <span className="ws-avatar" style={{ width: "48px", height: "48px" }}>{(draft.display_name || "U").trim().charAt(0).toUpperCase()}</span>}
                <label className="ws-button ws-button-secondary" style={{ cursor: "pointer" }}>
                  <Icon name="file"/>{draft.avatar ? "Change image" : "Upload image"}
                  <input type="file" accept="image/*" style={{ display: "none" }} onChange={(event) => handleAvatar(event.target.files?.[0])}/>
                </label>
                {draft.avatar ? <button type="button" className="ws-text-button" onClick={() => patch({ avatar: "" })}>Remove</button> : null}
              </div>
              <small className="ws-form-help">Resized to a small thumbnail. Click “Save Settings” to apply.</small>
            </div>
          </div>
        </div>
        <div className="ws-preference-row">
          <div><h3>Appearance</h3><p>Restored when you reopen CodeTwin.</p></div>
          <label className="ws-field"><span>Theme</span><select value={draft.theme} onChange={(event) => patch({ theme: event.target.value as AppPreferences["theme"] })}><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label>
        </div>
        <div className="ws-preference-row">
          <div><h3>On project import</h3><p>Test and config discovery only. Security review is the on-device AI agent (Account → Setup Agent).</p></div>
          <div className="ws-form-stack">
            <label className="ws-check-field"><input type="checkbox" checked={draft.auto_discover_tests_on_import} onChange={(event) => patch({ auto_discover_tests_on_import: event.target.checked })}/><span><strong>Discover tests and configs</strong><small>Does not execute repository tests.</small></span></label>
          </div>
        </div>
      </Panel>
      <Panel title="Performance & CPU usage" className="ws-preferences-panel">
        <div className="ws-preference-row ws-preference-row-stacked">
          <div>
            <h3>Scanning CPU mode</h3>
            <p>
              Controls how much CPU on-device scanning (AI review, indexing and deep scans)
              may use. Balanced is recommended. Switching takes effect immediately — no
              restart, no loss of scan coverage.
            </p>
          </div>
          <PerformanceControls variant="full" />
        </div>
      </Panel>
    </div>
  );
}
