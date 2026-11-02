// UI integration uses fixture IPC; adversarial_lab.rs verifies real HTTP/state.
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const { spawn } = require("node:child_process");
const { chromium } = require("playwright");
const root = path.resolve(__dirname, "../..");
const origin = "http://127.0.0.1:4179";
const contract = JSON.parse(
  fs.readFileSync(
    path.join(root, "fixtures/p2-commerce-lab/contract.json"),
    "utf8",
  ),
);
(async () => {
  const server = spawn(
    process.execPath,
    [
      path.join(root, "node_modules/vite/bin/vite.js"),
      "preview",
      "--host",
      "127.0.0.1",
      "--port",
      "4179",
      "--strictPort",
    ],
    { cwd: path.join(root, "apps/desktop"), stdio: "pipe" },
  );
  let browser;
  try {
    for (let n = 0; n < 100; n++) {
      assert.equal(server.exitCode, null);
      try {
        await fetch(origin);
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    browser = await chromium.launch({
      headless: true,
      ...(process.env.CHROMIUM_EXECUTABLE
        ? { executablePath: process.env.CHROMIUM_EXECUTABLE }
        : {}),
      args: ["--no-sandbox"],
    });
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
    });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.addInitScript(() => {
      window.isTauri = true;
      window.p2Fixture = { sessions: [], calls: [], fail: false, hold: false };
      window.__TAURI_INTERNALS__ = {
        invoke: async (command, args = {}) => {
          const f = window.p2Fixture;
          f.calls.push({ command, args });
          if (command === "get_app_preferences")
            return {
              display_name: "Synthetic tester",
              theme: "light",
              auto_run_security_on_import: false,
              auto_discover_tests_on_import: false,
            };
          if (command === "workspace_summary")
            return {
              project_count: 0,
              website_count: 0,
              active_agents: 0,
              security_scan_count: 0,
            };
          if (command === "p2_sessions")
            return f.sessions.map(
              ({ id, target_origin, status, created_ms, updated_ms }) => ({
                id,
                target_origin,
                status,
                created_ms,
                updated_ms,
              }),
            );
          if (command === "p2_session")
            return structuredClone(f.sessions.find((s) => s.id === args.id));
          if (command === "p2_prepare") {
            if (f.fail) throw Error("Fixture scope denied");
            const c = args.assessment;
            const id = "p2-ui-" + (f.sessions.length + 1);
            const now = Date.now();
            const session = {
              id,
              target_origin: c.sandbox_origin,
              project_id: null,
              plan_digest: "fixture-digest",
              status: "prepared",
              created_ms: now,
              updated_ms: now,
              error: null,
              report: null,
              plan: {
                digest: "fixture-digest",
                created_ms: now,
                routes: [
                  {
                    method: "POST",
                    url: c.sandbox_origin + "/legacy/cashback",
                    sources: ["source_route:lab", "javascript"],
                    classifications: [
                      "possibly_undocumented",
                      "legacy_candidate",
                    ],
                    observed_status: null,
                  },
                ],
                workflows: c.workflows.map((w) => ({
                  ...w,
                  transitions: w.transitions.map((t) => ({ ...t, body: null })),
                })),
                tests: [
                  {
                    id: "case-1",
                    kind: "skip_prerequisites",
                    identity_id: "regular",
                    workflow_id: "cashback",
                    transition_id: "cashback",
                    method: "POST",
                    path: "/legacy/cashback",
                    expected_allowed: false,
                    setup: [],
                    repeat: 1,
                  },
                ],
                coverage: { "inventory/routes": 1 },
                uncertainty: [
                  "Bounded discovery does not prove complete coverage.",
                ],
              },
            };
            f.sessions.unshift(session);
            return {
              session: structuredClone(session),
              effective_source_seeds: c.source_seeds,
            };
          }
          if (command === "p2_run") {
            const s = f.sessions.find((s) => s.id === args.id);
            s.status = "running";
            if (!f.hold)
              setTimeout(() => {
                const approved = args.approval.state_changes_approved;
                s.status = approved ? "completed" : "partial";
                s.updated_ms = Date.now();
                s.report = {
                  requests_used: approved ? 3 : 0,
                  results: [
                    {
                      test_id: "case-1",
                      status: approved ? "failed" : "skipped",
                      identity_id: "regular",
                      method: "POST",
                      url: s.target_origin + "/legacy/cashback",
                      timestamp_ms: Date.now(),
                      response_status: approved ? 200 : null,
                      response_sha256: approved ? "response-digest" : null,
                      state_before_sha256: approved ? "before-digest" : null,
                      state_after_sha256: approved ? "after-digest" : null,
                      reason: approved
                        ? null
                        : "state-changing tests require approved scope and synthetic sandbox",
                    },
                  ],
                  findings: approved
                    ? [
                        {
                          id: "finding-1",
                          rule: "payment_before_cashback",
                          test_id: "case-1",
                          timestamp_ms: Date.now(),
                          confidence: "verified_backend_state",
                          impact: "Synthetic wallet credited without payment",
                          expected: "Cashback requires settled payment",
                          actual: "paid predicate failed",
                        },
                      ]
                    : [],
                };
              }, 100);
            return;
          }
          if (command === "p2_cancel") {
            f.sessions.find((s) => s.id === args.id).status = "cancelled";
            return;
          }
          return [];
        },
      };
    });
    await page.goto(origin + "/#/adversarial");
    await page
      .getByLabel("Load JSON contract")
      .setInputFiles({
        name: "owner.json",
        mimeType: "application/json",
        buffer: Buffer.from(JSON.stringify(contract)),
      });
    await page
      .getByRole("checkbox", {
        name: "I own or am explicitly authorized to test this target.",
      })
      .check();
    await page
      .getByRole("button", { name: "Discover routes & prepare plan" })
      .click();
    await page.getByRole("heading", { name: "Session: prepared" }).waitFor();
    await page
      .getByRole("img", { name: "cashback expected state graph" })
      .waitFor();
    assert(
      !(await page.locator("body").innerText()).includes(
        "synthetic-user-secret",
      ),
    );
    await page.getByRole("button", { name: "Run approved plan" }).click();
    await page.getByRole("heading", { name: "Session: partial" }).waitFor();
    await page
      .getByText("case-1 · regular · skipped", { exact: false })
      .waitFor();
    await page
      .getByRole("button", { name: "Discover routes & prepare plan" })
      .click();
    await page.getByRole("heading", { name: "Session: prepared" }).waitFor();
    await page
      .getByRole("checkbox", {
        name: "I approve this plan's state-changing tests",
        exact: false,
      })
      .check();
    await page.getByRole("button", { name: "Run approved plan" }).click();
    await page.getByRole("heading", { name: "Session: completed" }).waitFor();
    await page
      .getByRole("heading", { name: "payment_before_cashback" })
      .waitFor();
    const sent = await page.evaluate(() =>
      window.p2Fixture.calls.filter((c) => c.command === "p2_run").at(-1),
    );
    assert.equal(sent.args.approval.digest, "fixture-digest");
    assert.equal(
      sent.args.assessment.identities[1].auth.bearer_token,
      "synthetic-user-secret",
    );
    await page.getByText("case-1 · regular · failed", { exact: false }).click();
    await page.getByText("after-digest", { exact: true }).waitFor();
    await page.setViewportSize({ width: 390, height: 900 });
    assert(
      await page
        .locator(".p2-page")
        .evaluate((e) => e.getBoundingClientRect().width <= innerWidth),
    );
    await page.evaluate(
      () => (document.documentElement.dataset.theme = "dark"),
    );
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.evaluate(() => (window.p2Fixture.hold = true));
    await page
      .getByRole("button", { name: "Discover routes & prepare plan" })
      .click();
    await page.getByRole("heading", { name: "Session: prepared" }).waitFor();
    await page.getByRole("button", { name: "Run approved plan" }).click();
    await page.getByRole("button", { name: "Cancel remaining tests" }).click();
    await page.getByRole("heading", { name: "Session: cancelled" }).waitFor();
    await page.evaluate(() => (window.p2Fixture.fail = true));
    await page
      .getByRole("button", { name: "Discover routes & prepare plan" })
      .click();
    await page
      .getByRole("alert")
      .filter({ hasText: "Fixture scope denied" })
      .waitFor();
    await page.waitForTimeout(1700);
    assert(
      await page
        .getByRole("alert")
        .filter({ hasText: "Fixture scope denied" })
        .isVisible(),
    );
    assert.deepEqual(errors, []);
    console.log(
      "P2 UI: real command boundary, scope approval, skipped mutations, persisted findings/state hashes, cancellation, secret-free DOM, mobile/dark layout and durable errors passed (fixture IPC).",
    );
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
