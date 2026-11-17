import { describe, expect, it } from "vitest";

import {
  buildGuidedRequests,
  guidedConfigFor,
  validateGuidedConfig,
} from "./guidedSecurityModel";

describe("guided security developer mode", () => {
  it("uses a full, unbounded deep profile", () => {
    const config = guidedConfigFor("https://staging.example.test", "staging", "deep");
    // Deep is a full check: budgets are raised to cover the whole target.
    expect(config.scope.max_requests).toBe(1_000_000);
    expect(config.scope.max_crawl_depth).toBe(64);
    expect(config.scope.concurrency).toBe(32);
    // Safety posture stays pinned regardless of depth.
    expect(config.scope.allow_non_idempotent_methods).toBe(false);
    expect(config.scope.enable_timing_probes).toBe(false);
  });

  it("runs a full, unbounded check against authorized production but keeps the safety posture", () => {
    const config = guidedConfigFor("https://example.test", "authorized_production", "deep");
    config.scope.authorization_confirmed = true;
    // Size/budget limits are intentionally unbounded for an authorized full check.
    expect(config.scope.max_crawl_depth).toBeGreaterThan(2);
    expect(config.scope.max_requests).toBeGreaterThan(350);
    expect(config.scope.concurrency).toBeGreaterThan(2);
    // Safety posture stays pinned regardless of depth.
    expect(config.scope.allow_private_networks).toBe(false);
    expect(config.scope.allow_non_idempotent_methods).toBe(false);
    expect(config.scope.enable_timing_probes).toBe(false);
    expect(config.scope.excluded_paths).toEqual(expect.arrayContaining([
      "/payment",
      "/delete",
      "/email/send",
      "/webhook/production",
      "/admin/destructive",
    ]));

    // A full-size check is allowed (no numeric cap rejects it).
    expect(validateGuidedConfig(config, "authorized_production")).toBeNull();

    // But the safety posture is still enforced.
    config.scope.allow_non_idempotent_methods = true;
    expect(validateGuidedConfig(config, "authorized_production")).toMatch(/state-changing/i);
  });

  it("keeps authentication secrets outside persisted config", () => {
    const config = guidedConfigFor("http://localhost:3000", "local", "standard");
    config.scope.authorization_confirmed = true;
    const { prepare, execution } = buildGuidedRequests({
      websiteId: null,
      projectId: "project-1",
      environment: "local",
      testingDepth: "standard",
      authMode: "test_accounts_a_b",
      config,
      primaryCookie: "session=primary-secret",
      primaryBearer: "primary-token",
      primaryHeaders: "X-Test: alpha",
      secondaryCookie: "session=secondary-secret",
      secondaryBearer: "secondary-token",
      secondaryHeaders: "X-Test: beta",
    });

    expect(prepare.primary_auth.cookie_header).toBe("session=primary-secret");
    expect(prepare.secondary_auth?.cookie_header).toBe("session=secondary-secret");
    expect(JSON.stringify(prepare.config)).not.toContain("primary-secret");
    expect(JSON.stringify(prepare.config)).not.toContain("secondary-secret");
    expect(execution.guided_session_id).toBeNull();
  });
});
