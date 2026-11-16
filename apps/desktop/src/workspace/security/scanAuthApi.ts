import { invoke } from "@tauri-apps/api/core";

/**
 * Proof-of-control authorization for active web scanning via a `.well-known`
 * file. Mirrors `apps/desktop/src-tauri/src/scan_authorization_commands.rs`.
 */

export type ScanAuthStatus = "pending" | "verified" | "failed";

export interface ScanAuthChallenge {
  id: string;
  host: string;
  token: string;
  well_known_url: string;
  file_name: string;
  file_content: string;
  status: ScanAuthStatus;
  instructions: string;
}

export interface ScanAuthResult {
  id: string;
  host: string;
  status: ScanAuthStatus;
  detail: string;
}

export interface ScanAuthRow {
  id: string;
  host: string;
  status: ScanAuthStatus;
  created_ms: number;
  verified_ms: number | null;
  detail: string | null;
}

export const scanAuthApi = {
  create(target: string): Promise<ScanAuthChallenge> {
    return invoke("create_scan_authorization", { target });
  },
  verify(id: string): Promise<ScanAuthResult> {
    return invoke("verify_scan_authorization", { id });
  },
  list(): Promise<ScanAuthRow[]> {
    return invoke("list_scan_authorizations");
  },
  isAuthorized(host: string): Promise<boolean> {
    return invoke("is_host_authorized", { host });
  },
};
