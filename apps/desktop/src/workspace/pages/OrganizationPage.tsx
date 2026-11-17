import { useEffect, useState } from "react";

import { Icon } from "../Icon";
import { PageHeader, Panel } from "../ui";
import { useWorkspace } from "../WorkspaceContext";
import {
  emptyOrganization,
  organizationApi,
  type Organization,
} from "../organizationApi";

type FieldKey = keyof Organization;

const FIELDS: { key: FieldKey; label: string; placeholder: string; textarea?: boolean; full?: boolean }[] = [
  { key: "name", label: "Organization name", placeholder: "e.g. OpenMind AI", full: true },
  { key: "legal_name", label: "Legal / registered name", placeholder: "Full legal entity name" },
  { key: "registration_id", label: "Registration / tax ID", placeholder: "Company or VAT number" },
  { key: "address", label: "Address", placeholder: "Street address", full: true },
  { key: "city", label: "City / region", placeholder: "City, state/region, postal code" },
  { key: "country", label: "Country", placeholder: "Country" },
  { key: "email", label: "Email", placeholder: "contact@example.com" },
  { key: "phone", label: "Phone", placeholder: "+1 555 000 0000" },
  { key: "website", label: "Website", placeholder: "https://example.com" },
  { key: "contact_person", label: "Primary contact person", placeholder: "Full name / role" },
  { key: "notes", label: "Other info / notes", placeholder: "Anything else to record about the organization", textarea: true, full: true },
];

export function OrganizationPage() {
  const { setToast } = useWorkspace();
  const [org, setOrg] = useState<Organization>(emptyOrganization());
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [dirty, setDirty] = useState(false);

  useEffect(() => {
    let active = true;
    organizationApi
      .get()
      .then((loaded) => { if (active) setOrg({ ...emptyOrganization(), ...loaded }); })
      .catch((error) => setToast({ tone: "error", message: "Could not load organization: " + String(error) }))
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [setToast]);

  function update(key: FieldKey, value: string) {
    setOrg((prev) => ({ ...prev, [key]: value }));
    setDirty(true);
  }

  async function save() {
    setSaving(true);
    try {
      const saved = await organizationApi.save(org);
      setOrg({ ...emptyOrganization(), ...saved });
      setDirty(false);
      setToast({ tone: "success", message: "Organization details saved." });
    } catch (error) {
      setToast({ tone: "error", message: "Could not save organization: " + String(error) });
    } finally {
      setSaving(false);
    }
  }

  return (
    <div>
      <PageHeader
        eyebrow="ACCOUNT"
        title="Organization"
        description="Your organization details — used across reports and available to the project AI assistant."
      />
      <Panel title="Organization profile">
        {loading ? (
          <p className="ws-form-help">Loading…</p>
        ) : (
          <>
            <div className="ws-org-grid" style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: "16px" }}>
              {FIELDS.map((field) => (
                <label
                  key={field.key}
                  className="ws-field"
                  style={{ display: "flex", flexDirection: "column", gap: "6px", gridColumn: field.full ? "1 / -1" : "auto" }}
                >
                  <span className="ws-form-help" style={{ fontWeight: 600 }}>{field.label}</span>
                  {field.textarea ? (
                    <textarea
                      className="ws-input"
                      rows={4}
                      value={org[field.key]}
                      placeholder={field.placeholder}
                      onChange={(event) => update(field.key, event.target.value)}
                    />
                  ) : (
                    <input
                      className="ws-input"
                      type="text"
                      value={org[field.key]}
                      placeholder={field.placeholder}
                      onChange={(event) => update(field.key, event.target.value)}
                    />
                  )}
                </label>
              ))}
            </div>
            <div style={{ marginTop: "20px", display: "flex", gap: "12px", alignItems: "center" }}>
              <button className="ws-button ws-button-primary" disabled={saving || !dirty} onClick={() => void save()}>
                <Icon name="settings" />
                {saving ? "Saving…" : "Save organization"}
              </button>
              {dirty && !saving ? <span className="ws-form-help">Unsaved changes</span> : null}
            </div>
          </>
        )}
      </Panel>
    </div>
  );
}
