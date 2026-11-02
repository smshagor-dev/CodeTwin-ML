// Data below comes from the real Chromium -> Rust -> SQLite acceptance test.
// IPC is replaced only to render that persisted evidence in a browser UI test.
const assert = require("node:assert/strict"),
  fs = require("node:fs"),
  path = require("node:path");
const { spawn } = require("node:child_process");
const { chromium } = require("playwright");
const root = path.resolve(__dirname, "../..");
const evidence = JSON.parse(
  fs.readFileSync(process.env.CODETWIN_P22_EVIDENCE, "utf8"),
);
assert.ok(evidence.events.some((e) => e.kind === "observation"));
assert.ok(
  evidence.session.report.tests.findings.some(
    (f) => f.rule === "payment_before_cashback",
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
      "4187",
      "--strictPort",
    ],
    { cwd: path.join(root, "apps/desktop"), stdio: "ignore" },
  );
  let browser;
  try {
    for (let n = 0; n < 100; n++) {
      try {
        await fetch("http://127.0.0.1:4187");
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    browser = await chromium.launch({
      headless: true,
      args: ["--no-sandbox"],
      ...(process.env.CHROMIUM_EXECUTABLE
        ? { executablePath: process.env.CHROMIUM_EXECUTABLE }
        : {}),
    });
    const page = await browser.newPage({
      viewport: { width: 1440, height: 1000 },
    });
    const errors = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.addInitScript(({ session, events }) => {
      window.isTauri = true;
      window.p22Calls = [];
      window.__TAURI_INTERNALS__ = {
        transformCallback: () => 0,
        unregisterCallback: () => {},
        invoke: async (command, args = {}) => {
          window.p22Calls.push({ command, args });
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
          if (command === "p22_sessions")
            return [{ ...session, report: null, plan: null }];
          if (command === "p22_session") return session;
          if (command === "p22_events")
            return events.filter((e) => e.seq > args.after).slice(0, 200);
          if (command === "p22_start") return session.id;
          return [];
        },
      };
    }, evidence);
    await page.goto("http://127.0.0.1:4187/#/autonomous-pentest");
    await page
      .getByRole("heading", { name: "Autonomous Pentest", exact: true })
      .waitFor();
    const start = page.getByRole("button", {
      name: "Start Autonomous Security Assessment",
    });
    assert.ok(await start.isDisabled());
    await page
      .getByLabel(
        "I own this system or have explicit authorization for this scope.",
      )
      .check();
    await start.click();
    await page
      .getByRole("heading", { name: "Verified findings", exact: true })
      .waitFor();
    await page
      .getByRole("heading", { name: "payment_before_cashback", exact: true })
      .waitFor();

    const text = await page.locator("body").innerText();
    assert.ok(text.includes("/api/v2/catalog"));
    assert.ok(text.includes("verified_backend_state"));
    const terminal = await page
      .getByLabel("Live assessment terminal")
      .textContent();
    assert.ok(terminal.includes("OBSERVATION"));
    assert.ok(terminal.includes("/api/v2/catalog"));
    for (const secret of [
      "synthetic-user-secret",
      "synthetic-admin-secret",
      "synthetic-other-secret",
    ])
      assert.ok(!text.includes(secret));
    const calls = await page.evaluate(() => window.p22Calls);
    assert.ok(
      calls.some(
        (c) => c.command === "p22_events" && typeof c.args.after === "number",
      ),
    );
    const request = calls.find((c) => c.command === "p22_start").args.request;
    assert.equal(request.contract, null);
    assert.equal(request.browser.scope.authorization_confirmed, true);
    assert.equal(request.browser.scope.active_testing, false);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.emulateMedia({ colorScheme: "dark" });
    assert.ok(
      (await page.locator("body").innerText()).includes(
        "Live assessment workspace",
      ),
    );
    assert.deepEqual(errors, []);
    console.log(
      "P22 dashboard rendered real persisted Chromium and state-oracle evidence",
    );
  } finally {
    await browser?.close();
    server.kill();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
