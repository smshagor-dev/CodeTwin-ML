import { invoke } from "@tauri-apps/api/core";

/**
 * Organization profile (the operator's own organization details). Mirrors
 * `apps/desktop/src-tauri/src/organization_commands.rs`.
 */
export interface Organization {
  name: string;
  legal_name: string;
  address: string;
  city: string;
  country: string;
  email: string;
  phone: string;
  website: string;
  registration_id: string;
  contact_person: string;
  notes: string;
}

export const emptyOrganization = (): Organization => ({
  name: "",
  legal_name: "",
  address: "",
  city: "",
  country: "",
  email: "",
  phone: "",
  website: "",
  registration_id: "",
  contact_person: "",
  notes: "",
});

export const organizationApi = {
  get(): Promise<Organization> {
    return invoke<Organization>("get_organization");
  },
  save(organization: Organization): Promise<Organization> {
    return invoke<Organization>("save_organization", { organization });
  },
};
