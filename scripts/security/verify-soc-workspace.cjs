// Endpoint Security Operations workspace in the production build, driven in
// Chromium with fixture IPC generated from real persisted backend state
// (crates/endpoint-security/tests/dashboard_contract.rs). Not native Tauri
// validation: it proves the ten views load, filter, and send the right
// commands with the right arguments, and that secrets never reach the DOM.
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright');
const root = path.resolve(__dirname, '../..');
const origin = 'http://127.0.0.1:4174';
const fixture = require(path.join(root, 'apps/desktop/src/workspace/security/__fixtures__/soc-dashboard.json'));
const VIEWS = ['Overview', 'Endpoints & Assets', 'Live Events', 'Detections', 'Incidents', 'File Integrity',
  'Vulnerabilities & Posture', 'AI Analyst', 'Response & Approvals', 'Reports & Monitoring'];
const SECRET_URL = 'https://hooks.example.test/T000/B000/fixture-secret-token';

(async () => {
  const server = spawn(process.execPath, [path.join(root, 'node_modules/vite/bin/vite.js'), 'preview', '--host', '127.0.0.1', '--port', '4174', '--strictPort'], { cwd: path.join(root, 'apps/desktop'), stdio: 'pipe' });
  let browser;
  let serverError = '';
  server.stderr.on('data', data => { serverError += data; });
  try {
    let ready = false;
    for (let attempt = 0; attempt < 100 && !ready; attempt++) {
      assert.equal(server.exitCode, null, `Preview exited: ${serverError}`);
      try { await fetch(origin); ready = true; } catch { await new Promise(resolve => setTimeout(resolve, 100)); }
    }
    assert(ready, 'Production preview did not start');
    browser = await chromium.launch({ headless: true, ...(process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {}), args: ['--no-sandbox'] });
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/*', route => route.request().url().startsWith(`${origin}/`) ? route.continue() : route.abort());
    await page.addInitScript(fx => {
      const detail = fx.incident.detail;
      const incident = detail.incident;
      const response = { id: 'rsp_fixture', incident_id: incident.id, action: 'fim_rebaseline', target: { path_id: 'fim_fixture' }, state: 'proposed',
        preview: { path: '/srv/fixture', files: 1 }, preview_sha256: 'f'.repeat(64), requested_by: 'operator:fixture', approved_by: null,
        result: null, rollback: null, created_ms: Date.now(), updated_ms: Date.now(), audit: [{ at_ms: Date.now(), actor: 'operator:fixture', event: 'proposed', detail: 'dry run' }] };
      const state = { channels: [], fim: [], online: false };
      window.__calls = [];
      window.__unknown = [];
      const handlers = {
        soc_overview: () => fx.overview,
        soc_alerts: () => fx.alerts,
        soc_alert: () => ({ alert: fx.alerts[0], events: detail.timeline.map(t => t.event) }),
        soc_incidents: () => [incident],
        soc_incident: () => fx.incident,
        soc_events: ({ filter }) => detail.timeline.map(t => t.event).filter(e => !filter.query || JSON.stringify(e).includes(filter.query)),
        soc_rules: () => ({ rules: [], suppressions: [], iocs: [] }),
        soc_assets: () => ({ assets: [], agents: [] }),
        soc_capabilities: () => ({ privileged: false, os: 'windows', capabilities: [] }),
        soc_prioritize: () => [],
        soc_set_incident_status: ({ status }) => ({ ...incident, status }),
        soc_fim_paths: () => state.fim,
        soc_fim_add: ({ path, recursive, exclusions }) => { const p = { id: 'fim_new', path, recursive, exclusions, max_files: 20000, max_file_bytes: 67108864, enabled: true, added_by: 'operator:fixture', added_ms: Date.now(), last_scan_ms: null, last_file_count: null }; state.fim.push(p); return p; },
        soc_realtime_status: () => ({ owner: 'desktop:agt_fixture', started_ms: Date.now(), updated_ms: Date.now(), watching: ['/srv/fixture'], unwatchable: [], notifications: 3, batches: 1, changes: 1, overflows: 0, reconciliations: 1, last_change_ms: Date.now(), errors: [] }),
        soc_posture: () => [],
        soc_vulnerabilities: () => ({ observations: [], advisories: 0 }),
        soc_feed_states: () => ({ online_updates: state.online, ecosystem: 'Ubuntu:24.04:LTS', states: [] }),
        soc_set_setting: ({ key, value }) => { if (key === 'osv_online_updates') state.online = value === 'true'; return null; },
        soc_settings: () => ({ event_retention_days: '30', max_events: '1000000', correlation_window_secs: '3600', desktop_notification_min_severity: 'high', osv_online_updates: 'false', osv_max_age_hours: '24' }),
        soc_analyst_model_status: () => ({ available: false, detail: 'Model endpoint is not configured' }),
        soc_investigate: () => fx.incident.investigations[0],
        soc_responses: () => ({ responses: [response], refusals: [], allowed_actions: ['quarantine_file', 'fim_rebaseline', 'suppress_detection', 'add_ioc'] }),
        soc_approve_response: () => ({ ...response, state: 'approved', approved_by: 'operator:fixture' }),
        soc_notifications: () => [],
        soc_channels: () => state.channels,
        soc_add_channel: ({ name, minSeverity, config }) => {
          const c = { id: 'nch_' + state.channels.length, name, enabled: true, min_severity: minSeverity,
            config: config.kind === 'webhook' ? { kind: 'webhook', display: 'https://hooks.example.test', signed: false } : config,
            has_secret: config.kind !== 'os', secret_source: config.kind === 'os' ? null : 'os_credential_store', created_by: 'operator:fixture', created_ms: Date.now(), updated_ms: Date.now() };
          state.channels.push(c);
          return c;
        },
        soc_test_channel: () => ({ delivered: true, error: null }),
        soc_service_status: () => ({ kind: 'windows_service', installed: false, running: false }),
        soc_fleet_devices: () => ({ devices: [], audit: [] }),
      };
      window.isTauri = true;
      window.__TAURI_INTERNALS__ = {
        transformCallback: () => 0,
        invoke: async (command, args) => {
          if (command.startsWith('plugin:event|')) return 0;
          window.__calls.push([command, args ?? null]);
          if (command === 'get_app_preferences') return { display_name: 'Local Developer', theme: 'light', auto_run_security_on_import: false, auto_discover_tests_on_import: false };
          if (handlers[command]) return handlers[command](args ?? {});
          if (command.startsWith('soc_')) { window.__unknown.push(command); throw new Error(`unmocked ${command}`); }
          return [];
        },
      };
    }, fixture);
    const calls = () => page.evaluate(() => window.__calls);
    const last = async name => (await calls()).filter(([c]) => c === name).pop();
    // Wait until `name` has been called with arguments satisfying `pred`.
    const called = async (name, pred = () => true) => {
      await page.waitForFunction(([n, p]) => window.__calls.some(([c, a]) => c === n && new Function('a', `return (${p})(a)`)(a)), [name, pred.toString()], { timeout: 10_000 });
      return last(name);
    };

    await page.goto(`${origin}/#/security`);
    await page.getByRole('tab', { name: 'Endpoint Security Operations' }).click();
    await page.getByRole('tablist', { name: 'Security operations views' }).waitFor();
    for (const view of VIEWS) {
      await page.getByRole('tab', { name: view, exact: true }).click();
      assert.equal(await page.getByRole('tab', { name: view, exact: true }).getAttribute('aria-selected'), 'true');
      await page.waitForTimeout(350);
      const alerts = await page.locator('.soc [role=alert]').allInnerTexts();
      assert.deepEqual(alerts, [], `${view} shows an error: ${alerts.join(' | ')}`);
    }
    assert.deepEqual(await page.evaluate(() => window.__unknown), [], 'every command the views call is a real soc_* command');
    console.log(`PASS all ${VIEWS.length} SOC views load without errors`);

    // Live events: real records render; the search filter reaches the backend.
    await page.getByRole('tab', { name: 'Live Events', exact: true }).click();
    const firstEvent = fixture.incident.detail.timeline[0].event;
    await page.getByText(firstEvent.summary).first().waitFor();
    await page.getByLabel('Search', { exact: true }).fill('svc-backup');
    await called('soc_events', a => a.filter.query === 'svc-backup');
    console.log('PASS live events render persisted records and send the search filter');

    // Incidents: open the real incident and move it through the lifecycle.
    await page.getByRole('tab', { name: 'Incidents', exact: true }).click();
    await page.getByText(fixture.incident.detail.incident.title).first().click();
    await page.getByRole('heading', { name: /Timeline/ }).waitFor();
    await page.getByRole('button', { name: 'Move to investigating' }).click();
    assert.equal((await called('soc_set_incident_status'))[1].status, 'investigating');
    console.log('PASS incident detail, timeline and status transition');

    // File integrity: configure a path; real-time status is shown.
    await page.getByRole('tab', { name: 'File Integrity', exact: true }).click();
    await page.getByText('Real-time file monitoring').waitFor();
    await page.getByLabel('Folder or file').fill('/srv/app/config');
    await page.getByRole('button', { name: 'Add', exact: true }).click();
    await page.getByText('/srv/app/config').first().waitFor();
    assert.deepEqual((await last('soc_fim_add'))[1], { path: '/srv/app/config', recursive: true, exclusions: [] });
    console.log('PASS FIM path configuration and real-time status');

    // Advisory feeds: online updates need an explicit opt-in.
    await page.getByRole('tab', { name: 'Vulnerabilities & Posture', exact: true }).click();
    const update = page.getByRole('button', { name: 'Update advisories now' });
    assert(await update.isDisabled(), 'feed refresh is disabled until online updates are enabled');
    await page.getByLabel(/Download advisories from OSV.dev/).check();
    assert.deepEqual((await called('soc_set_setting'))[1], { key: 'osv_online_updates', value: 'true' });
    await page.waitForFunction(() => [...document.querySelectorAll('button')].some(b => b.textContent === 'Update advisories now' && !b.disabled));
    console.log('PASS advisory feed consent toggle');

    // Analyst: model option disabled without a local model; deterministic run works.
    await page.getByRole('tab', { name: 'AI Analyst', exact: true }).click();
    assert(await page.getByLabel('Add local-model hypotheses').isDisabled());
    await page.getByRole('button', { name: 'Investigate', exact: true }).click();
    assert.equal((await called('soc_investigate'))[1].useLocalModel, false);
    console.log('PASS analyst runs deterministically when no local model is available');

    // Response: approval is bound to the exact preview hash after confirmation.
    await page.getByRole('tab', { name: 'Response & Approvals', exact: true }).click();
    await page.getByRole('button', { name: 'Approve…' }).click();
    await page.getByRole('button', { name: 'Confirm approval' }).click();
    assert.deepEqual((await called('soc_approve_response'))[1], { id: 'rsp_fixture', previewSha256: 'f'.repeat(64) });
    console.log('PASS approval requires confirmation and sends the preview hash');

    // Monitoring: service state is separate; a webhook secret never reaches the DOM after saving.
    await page.getByRole('tab', { name: 'Reports & Monitoring', exact: true }).click();
    await page.getByText('Background agent: Windows service CodeTwinEndpointAgent is not installed.').waitFor();
    await page.getByLabel('Name', { exact: true }).fill('SOC webhook');
    await page.getByLabel('HTTPS URL').fill(SECRET_URL);
    await page.getByRole('button', { name: 'Add channel' }).click();
    await page.getByText('https://hooks.example.test').first().waitFor();
    const add = await last('soc_add_channel');
    assert.equal(add[1].secret.value, SECRET_URL, 'the secret goes only to the add command');
    assert(!(await page.content()).includes('fixture-secret-token'), 'the webhook secret is not left in the page');
    await page.getByRole('button', { name: 'Send test' }).click();
    await page.getByText('Test delivered via SOC webhook.').waitFor();
    console.log('PASS delivery channel added, secret kept out of the DOM, test send reported');

    // Narrow layout: nothing in the SOC workspace sticks out of the window
    // (wide tables scroll inside themselves). Overflow from the surrounding
    // app shell is reported, not attributed to this workspace.
    await page.setViewportSize({ width: 390, height: 844 });
    for (const view of VIEWS) {
      await page.getByRole('tab', { name: view, exact: true }).click();
      await page.waitForTimeout(250);
      const found = await page.evaluate(() => {
        const out = (e) => e.getBoundingClientRect().right > window.innerWidth + 1;
        const outermost = (els) => els.filter(e => !(e.parentElement && out(e.parentElement) && e.parentElement !== document.body))
          .slice(0, 6).map(e => `${e.tagName.toLowerCase()}.${[...e.classList].join('.')} "${(e.textContent || '').slice(0, 40)}"`);
        const all = [...document.body.querySelectorAll('*')].filter(out);
        // Content inside a scroll container may be wider; the container may not.
        const soc = all.filter(e => e.closest('.soc') && !e.parentElement?.closest('.soc-table, .soc-json'));
        return { soc: outermost(soc), shell: outermost(all.filter(e => !e.closest('.soc'))) };
      });
      assert.deepEqual(found.soc, [], `${view}: SOC elements overflow at 390px: ${found.soc.join(', ')}`);
      if (found.shell.length) console.log(`NOTE ${view}: app shell (outside the SOC workspace) overflows at 390px: ${found.shell.join(', ')}`);
    }
    console.log('PASS every view at 390px keeps the SOC workspace inside the window');

    assert.deepEqual(errors, [], `page errors: ${errors.join(' | ')}`);
    console.log('SOC workspace E2E passed (fixture IPC; not native Tauri validation).');
  } finally {
    if (browser) await browser.close();
    server.kill();
  }
})().catch(error => {
  console.error(error);
  // Surface the reason as a workflow annotation (readable without log access).
  if (process.env.GITHUB_ACTIONS) console.log(`::error title=verify-soc-workspace::${String(error.message).replace(/\r?\n/g, ' ').slice(0, 900)}`);
  process.exitCode = 1;
});
