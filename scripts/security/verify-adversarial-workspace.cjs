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
// Owner-approved concurrency ceiling so the bounded race check can be exercised.
contract.scope.concurrency = 4;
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
      window.p2Fixture = {
        sessions: [],
        calls: [],
        fail: false,
        hold: false,
        malformed: true,
        p23: {},
        events: {},
      };
      const p23View = (id) =>
        window.p2Fixture.p23[id] ??
        (window.p2Fixture.p23[id] = {
          intelligence: null,
          verification: null,
          concurrency: [],
        });
      const p23Event = (id, stage, message) => {
        const list = (window.p2Fixture.events[id] ??= []);
        list.push({ id: list.length + 1, created_ms: Date.now(), stage, message });
      };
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
          if (command === "p23_intelligence")
            // `malformed` reproduces the 4afbec2 crash input: a list instead of P23View.
            return f.malformed ? [] : structuredClone(p23View(args.id));
          if (command === "p23_events")
            return (f.events[args.id] ?? []).filter((e) => e.id > args.after);
          if (command === "p23_verify") {
            p23Event(args.id, "verify", "independently reproducing 1 failed cases");
            const intelligence = {
              version: "p2.3.1",
              generated_ms: Date.now(),
              routes: [
                {
                  method: "POST",
                  url: args.assessment.sandbox_origin + "/legacy/cashback",
                  sources: ["source_route:lab", "javascript"],
                  classifications: ["legacy_candidate", "possibly_undocumented"],
                  tests: 1,
                },
              ],
              authorization: {
                nodes: [{ id: "identity:regular", kind: "identity", label: "regular" }],
                edges: [],
                decisions: [
                  {
                    test_id: "case-9",
                    method: "GET",
                    path: "/admin/orders",
                    permission: "orders:read",
                    identity_id: "regular",
                    role: "user",
                    tenant: "tenant-a",
                    expected: "deny",
                    observed: "allow",
                    response_status: 200,
                    category: "function_level_vertical",
                    consistent: false,
                  },
                ],
                inconsistencies: [],
              },
              workflows: [
                {
                  id: "cashback",
                  owner_tenant: "tenant-a",
                  actor_id: "regular",
                  states: ["created", "settled", "rewarded"],
                  state_oracle: "/state?case={{case_id}}",
                  transitions: [],
                  invariants: [
                    {
                      id: "payment_before_cashback",
                      workflow_id: "cashback",
                      description: "Cashback requires settled payment",
                      provenance: "owner_confirmed",
                      status: "confirmed_rule",
                      evaluation: "violated",
                      evidence: ["case-1"],
                    },
                    {
                      id: "inferred:cashback:requires:pay",
                      workflow_id: "cashback",
                      description: "'cashback' should only succeed after 'pay' (inferred from workflow graph)",
                      provenance: "inferred",
                      status: "unconfirmed_hypothesis",
                      evaluation: "contradicted_by_observation_needs_owner_confirmation",
                      evidence: ["case-1"],
                    },
                  ],
                },
              ],
              records: [
                {
                  test_id: "case-1",
                  version: "p2.3.1",
                  kind: "skip_prerequisites",
                  method: "POST",
                  route: args.assessment.sandbox_origin + "/legacy/cashback",
                  workflow_id: "cashback",
                  transition_id: "cashback",
                  timestamp_ms: Date.now(),
                  identity_id: "regular",
                  role: "user",
                  tenant: "tenant-a",
                  permission_context: "cashback:write",
                  expected_state: "operation denied and synthetic state unchanged",
                  actual_state: "HTTP 200; paid predicate failed",
                  evidence: ["response:response-digest", "state_after:after-digest"],
                  verdict: "confirmed",
                  confidence: "verified_backend_state",
                  business_impact: "Synthetic wallet credited without payment",
                  limitations: [],
                  retest_status: "failed",
                  rules: ["payment_before_cashback"],
                },
              ],
              hypotheses: [],
              remediation: [
                {
                  finding_rule: "payment_before_cashback",
                  test_id: "case-1",
                  trace: ["API route: POST /legacy/cashback"],
                  root_cause: "Prerequisite for 'cashback' is not verified server-side",
                  suggested_change: "Re-validate payment settlement before crediting",
                  regression_test: { kind: "skip_prerequisites" },
                  requires_human_approval: true,
                },
              ],
              verdicts: { confirmed: 1 },
              limitations: ["Bounded discovery does not prove complete coverage."],
            };
            Object.assign(p23View(args.id), {
              intelligence,
              verification: { results: [], findings: [], requests_used: 3 },
            });
            p23Event(args.id, "report", 'verdicts {"confirmed":1}');
            return structuredClone(intelligence);
          }
          if (command === "p23_concurrency") {
            const run = {
              test_id: "concurrency-cashback-cashback",
              workflow_id: args.spec.workflow_id,
              transition_id: args.spec.transition_id,
              workers: args.spec.workers,
              started_ms: Date.now(),
              finished_ms: Date.now(),
              verdict: "confirmed",
              requests_used: 21,
              findings: [],
              limitations: ["Race windows are timing dependent."],
              rounds: [1, 2, 3].map((round) => ({
                round,
                accepted: args.spec.workers,
                rejected: 0,
                errors: 0,
                violations: ["reward_once"],
                status: "failed",
                reason: null,
                state_before_sha256: "before",
                state_after_sha256: "after",
              })),
            };
            p23View(args.id).concurrency.unshift(run);
            p23Event(args.id, "concurrency", "verdict confirmed (21 requests)");
            return structuredClone(run);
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
    // Malformed P2.3 data is an explicit error, never a crash or a verdict.
    const malformed = page.getByRole("alert").filter({
      hasText:
        "Malformed P2.3 data at p23 view: expected an object, received array",
    });
    await malformed.waitFor();
    const p23 = page.getByRole("region", { name: "P2.3 security intelligence" });
    assert.equal(await p23.locator(".p2-metrics").count(), 0);
    assert(!/\b\d+\s*passed\b/i.test(await p23.innerText()));
    await page.evaluate(() => (window.p2Fixture.malformed = false));
    await malformed.waitFor({ state: "detached" });
    await p23.getByText("No concurrency runs yet.").waitFor();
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

    // P2.3: independent reproduction, evidence-graded views and bounded concurrency.
    await page
      .getByRole("button", { name: "Independently reproduce & analyze" })
      .click();
    await page
      .getByText('VERIFY   independently reproducing 1 failed cases', {
        exact: false,
      })
      .waitFor();
    const verify = await page.evaluate(() =>
      window.p2Fixture.calls.filter((c) => c.command === "p23_verify").at(-1),
    );
    assert.equal(verify.args.approval.digest, "fixture-digest");
    assert.equal(verify.args.approval.state_changes_approved, false);
    const tab = (name) => page.getByRole("button", { name, exact: true }).click();
    await tab("Verified findings");
    await page
      .getByRole("heading", { name: "CONFIRMED · payment_before_cashback" })
      .waitFor();
    await tab("Authorization graph");
    await page.getByText("function_level_vertical", { exact: true }).waitFor();
    await tab("Business invariants");
    await page.getByText("unconfirmed_hypothesis", { exact: false }).waitFor();
    await tab("Remediation & retest");
    await page.getByText("Minimal defensive change:", { exact: false }).waitFor();
    await tab("Evidence & impact");
    await page.getByText("state_after:after-digest", { exact: false }).waitFor();
    await tab("Live execution");
    const runRace = page.getByRole("button", { name: "Run concurrency check" });
    await page
      .getByRole("combobox", { name: /^Workflow/ })
      .selectOption("cashback");
    await page
      .getByRole("combobox", { name: /^Transition/ })
      .selectOption("cashback");
    // Concurrency always mutates synthetic state: blocked until explicitly approved.
    assert(await runRace.isDisabled());
    await page
      .getByRole("checkbox", {
        name: "Approve synthetic state changes for reproduction",
        exact: false,
      })
      .check();
    await runRace.click();
    await page.getByText("Round 3: 2 accepted", { exact: false }).waitFor({
      state: "attached",
    });
    const race = await page.evaluate(() =>
      window.p2Fixture.calls.filter((c) => c.command === "p23_concurrency").at(-1),
    );
    assert.deepEqual(race.args.spec, {
      workflow_id: "cashback",
      transition_id: "cashback",
      workers: 2,
      rounds: 3,
      timing_header: null,
    });
    assert.equal(race.args.approval.digest, "fixture-digest");
    assert(
      !(await page.locator("body").innerText()).includes(
        "synthetic-user-secret",
      ),
    );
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
      "P2 UI: real command boundary, scope approval, skipped mutations, persisted findings/state hashes, P2.3 verification/graph/invariant/remediation views, approval-gated concurrency, cancellation, secret-free DOM, mobile/dark layout and durable errors passed (fixture IPC).",
    );
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
