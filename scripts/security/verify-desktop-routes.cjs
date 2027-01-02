// Production chunk/route smoke with fixture IPC; not native Tauri validation.
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright');
const root = path.resolve(__dirname, '../..');
const origin = 'http://127.0.0.1:4173';
const socFixture = require(path.join(root, 'apps/desktop/src/workspace/security/__fixtures__/soc-dashboard.json'));
const primaryRoutes = ['dashboard', 'projects', 'websites', 'agents', 'code-analysis', 'security', 'tools', 'testing', 'deployments', 'integrations', 'settings', 'documentation', 'support'];
const securityModes = ['Developer Security Test', 'Expert Web Testing', 'HTTP Workbench', 'Network Assessment', 'Static Source Analysis', 'Secrets & Dependencies', 'Dataset Benchmarks', 'Endpoint Security Operations'];
const routes = ['engineering', 'web-security', 'database', 'runtime', 'qa', 'ml', 'repair', 'repair-apply'];
(async () => {
  const server = spawn(process.execPath, [path.join(root, 'node_modules/vite/bin/vite.js'), 'preview', '--host', '127.0.0.1', '--port', '4173', '--strictPort'], { cwd: path.join(root, 'apps/desktop'), stdio: 'pipe' });
  let browser;
  let ready = false;
  let serverError = '';
  server.stderr.on('data', data => { serverError += data; });
  try {
    for (let attempt = 0; attempt < 100; attempt++) {
      assert.equal(server.exitCode, null, `Preview exited: ${serverError}`);
      try { await fetch(origin); ready = true; break; }
      catch { await new Promise(resolve => setTimeout(resolve, 100)); }
    }
    assert(ready, 'Production preview did not start');
    browser = await chromium.launch({ headless: true, ...(process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {}), args: ['--no-sandbox'] });
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    const errors = [];
    const requests = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('request', request => requests.push(request.url()));
    await page.route('**/*', route => route.request().url().startsWith(`${origin}/`) ? route.continue() : route.abort());
    await page.addInitScript(fx => {
      window.isTauri = true;
      let callbackId = 0;
      window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} };
      window.__TAURI_INTERNALS__ = { transformCallback: () => ++callbackId, unregisterCallback: () => {}, invoke: async command => {
        if (command.startsWith('plugin:event|')) return 0;
        if (command === 'soc_overview') return fx.overview;
        if (command === 'soc_prioritize' || command === 'soc_notifications') return [];
        if (command.startsWith('soc_')) throw new Error(`unmocked SOC command: ${command}`);
        if (command === 'get_app_preferences') return { display_name: 'Local Developer', theme: 'light', auto_run_security_on_import: false, auto_discover_tests_on_import: false };
        if (command === 'dataset_benchmark_status') return { datasets_root: '', root_exists: false, datasets: [] };
        if (command === 'workspace_summary') return { project_count: 0, website_count: 0, active_agents: 0, security_scan_count: 0 };
        return [];
      } };
    }, socFixture);
    await page.goto(`${origin}/#/dashboard`);
    await page.getByRole('heading', { name: 'Workspace Overview' }).waitFor();
    assert(!requests.some(url => /\/(App|\w+Workspace)-[^/]+\.js/.test(url)), 'Advanced chunks loaded on dashboard');
    console.log('PASS production dashboard excludes advanced chunks');
    await page.goto(`${origin}/#/security`);
    await page.getByRole('tab', { name: 'Expert Web Testing' }).click();
    const newScan = page.getByRole('button', { name: 'New Scan', exact: true });
    await newScan.click();
    const target = page.getByLabel('Target URL', { exact: true });
    const typed = 'https://staging.example.test/native focus';
    await target.pressSequentially(typed);
    assert.equal(await target.inputValue(), typed, 'Controlled modal input lost keystrokes');
    assert(await target.evaluate(element => element === document.activeElement), 'Modal rerender moved input focus');
    await target.press('Escape');
    assert.equal(await page.getByRole('dialog').count(), 0, 'Escape did not close the current modal');
    assert(await newScan.evaluate(element => element === document.activeElement), 'Modal did not restore trigger focus');
    console.log('PASS modal keeps keyboard focus across form edits and restores it on close');
    for (const route of routes) {
      await page.goto(`${origin}/#/${route}`);
      await page.locator('.ws-advanced-shell h1').first().waitFor();
      assert.equal(await page.getByText('Loading workspace…', { exact: true }).count(), 0);
      console.log(`PASS lazy workspace ${route}`);
      await page.getByRole('button', { name: '← Dashboard', exact: true }).click();
      await page.getByRole('heading', { name: 'Workspace Overview' }).waitFor();
    }
    for (const theme of ['light', 'dark']) {
      for (const width of [1440, 390]) {
        await page.setViewportSize({ width, height: 844 });
        for (const route of [...primaryRoutes, ...routes]) {
          await page.goto(`${origin}/#/${route}`);
          console.log(`CHECK layout ${route} ${width}px ${theme}`);
          await page.locator('h1').first().waitFor();
          await page.evaluate(theme => document.documentElement.dataset.theme = theme, theme);
          assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, `${route} overflows at ${width}px in ${theme}`);
          if (route === 'integrations') {
            const toggles = page.locator('.ws-integration-toggle');
            assert.equal(await toggles.count(), 3);
            await toggles.nth(1).click();
            await page.getByLabel('Executable path', { exact: true }).nth(1).fill('/trusted/pyright');
            await toggles.nth(2).click();
            await toggles.nth(1).click();
            assert.equal(await page.getByLabel('Executable path', { exact: true }).nth(1).inputValue(), '/trusted/pyright', 'Switching integrations lost edits');
            assert.equal(await page.locator('.ws-integration-toggle[aria-expanded="true"]').count(), 1);
          }
          if (routes.includes(route)) {
            assert.equal(await page.locator('.ws-advanced-bar a[aria-current="page"]').count(), 1);
          }
          if (route === 'security') {
            const tabs = page.getByRole('tablist', { name: 'Security workspace mode' });
            assert.deepEqual((await tabs.getByRole('tab').allTextContents()).map(text => text.trim()), securityModes);
            for (const mode of securityModes) {
              const tab = tabs.getByRole('tab', { name: mode, exact: true });
              await tab.click();
              assert.equal(await tab.getAttribute('aria-selected'), 'true');
              assert.equal(await tabs.locator('[aria-selected="true"]').count(), 1);
              if (mode === 'Endpoint Security Operations') {
                await page.getByRole('tablist', { name: 'Security operations views' }).waitFor();
                await page.getByRole('heading', { name: 'Open incidents by priority' }).waitFor();
                assert.deepEqual(await page.locator('.soc [role="alert"]').allInnerTexts(), []);
              }
              assert.deepEqual(errors, [], `Page error in security mode ${mode}`);
              assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, `${mode} overflows at ${width}px in ${theme}`);
            }
          }
          const disclosure = page.locator('details.ws-disclosure, details.ws-tool-disclosure').first();
          if (await disclosure.count()) {
            await disclosure.locator(':scope > summary').click();
            assert.equal(await disclosure.evaluate(element => element.open), true, `${route} disclosure did not open`);
            assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, `${route} expanded details overflow at ${width}px`);
          }

        }
        await page.goto(`${origin}/#/security`);
        await page.getByRole('tab', { name: 'Expert Web Testing' }).click();
        await page.getByRole('button', { name: 'New Scan', exact: true }).click();
        await page.evaluate(theme => document.documentElement.dataset.theme = theme, theme);
        const dialog = page.getByRole('dialog');
        const start = dialog.getByRole('button', { name: 'Start Passive Scan', exact: true });
        const bounds = await start.boundingBox();
        assert(bounds && bounds.y >= 0 && bounds.y + bounds.height <= 844, 'Scan submission must stay visible');
        assert.equal(await dialog.evaluate(element => element.scrollWidth > element.clientWidth), false, 'Modal overflows horizontally');
        const colors = await dialog.locator('select').first().evaluate(element => {
          const style = getComputedStyle(element);
          return [style.color, style.backgroundColor];
        });
        assert.notEqual(colors[0], colors[1], 'Native select text must remain readable');
        await page.keyboard.press('Escape');
      }
    }
    console.log('PASS all 21 routes, seven security modes, editable integration accordion and disclosures at desktop/mobile in light/dark');
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${origin}/#/web-security`);
    await page.locator('.ws-advanced-shell h1').waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    assert.deepEqual(errors, []);
    console.log('PASS mobile layout and zero page errors; fixture IPC only');
  } finally {
    await browser?.close();
    server.kill();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
