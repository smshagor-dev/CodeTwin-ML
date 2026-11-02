// Native desktop validation of the Endpoint Security Operations workspace.
//
// Launches the real CodeTwin desktop executable (Tauri + WebView2 + the Rust
// backend) against an isolated, temporary data folder (CODETWIN_DATA_DIR),
// attaches to its WebView over the Chrome DevTools Protocol and drives real
// flows end to end: enrollment, FIM configuration and baseline, desktop
// monitoring with real-time file watching, a real file change becoming an
// event, alert and incident, incident lifecycle, approval-gated response
// executed by the backend, local investigation, and webhook delivery to a
// loopback receiver. Windows only (WebView2). Nothing touches the user's
// profile, credential store or network beyond loopback.
//
//   node scripts/security/verify-soc-desktop.cjs [path\to\codetwin-desktop.exe]
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright');

const root = path.resolve(__dirname, '../..');
const exe = process.argv[2] || path.join(root, 'target/debug/codetwin-desktop.exe');
const CDP_PORT = 9333;
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function until(fn, what, timeout = 60_000, every = 500) {
  const end = Date.now() + timeout;
  let last;
  while (Date.now() < end) {
    try { if ((last = await fn())) return last; } catch (e) { last = e; }
    await sleep(every);
  }
  throw new Error(`timed out waiting for ${what}${last instanceof Error ? `: ${last.message}` : ''}`);
}

(async () => {
  assert(process.platform === 'win32', 'native desktop validation runs on Windows (WebView2)');
  assert(fs.existsSync(exe), `desktop executable not found: ${exe} (cargo build -p codetwin-desktop --features tauri/custom-protocol)`);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'codetwin-desktop-e2e-'));
  const dataDir = path.join(work, 'data');
  const watched = path.join(work, 'watched');
  fs.mkdirSync(dataDir);
  fs.mkdirSync(watched);
  fs.writeFileSync(path.join(watched, 'app.conf'), 'listen=127.0.0.1:8080\n');

  // Loopback webhook receiver: proves the backend really delivers.
  const received = [];
  const hook = http.createServer((req, res) => {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => { received.push({ path: req.url, body: JSON.parse(body || '{}'), headers: req.headers }); res.writeHead(204).end(); });
  });
  await new Promise(r => hook.listen(0, '127.0.0.1', r));
  const hookUrl = `http://127.0.0.1:${hook.address().port}/soc-hook`;

  const app = spawn(exe, [], {
    env: {
      ...process.env,
      CODETWIN_DATA_DIR: dataDir,
      CODETWIN_SOC_E2E_HOOK: JSON.stringify({ url: hookUrl }),
      WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${CDP_PORT}`,
    },
    stdio: 'ignore',
  });
  let browser;
  let page;
  const errors = [];
  try {
    await until(async () => (await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`)).ok, 'the WebView2 DevTools endpoint', 90_000);
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${CDP_PORT}`);
    page = await until(() => browser.contexts().flatMap(c => c.pages()).find(p => !p.url().startsWith('devtools')), 'the app window');
    page.on('pageerror', e => errors.push(e.message));
    page.on('console', m => { if (m.type() === 'error') errors.push(`console: ${m.text()}`); });
    page.setDefaultTimeout(20_000);
    console.log(`PASS real desktop app started (${path.basename(exe)}, data in ${dataDir})`);

    await page.evaluate(() => { location.hash = '#/security'; });
    await page.getByRole('tab', { name: 'Endpoint Security Operations' }).click();
    const tab = name => page.getByRole('tab', { name, exact: true }).click();

    // Enrollment (real backend: soc_assets row for this host).
    await tab('Overview');
    await page.getByRole('button', { name: /^Enroll / }).click();
    await page.getByText(/Enrolled /).waitFor();
    console.log('PASS machine enrolled through the UI');

    // FIM: add the folder and take the baseline.
    await tab('File Integrity');
    await page.getByLabel('Folder or file').fill(watched);
    await page.getByRole('button', { name: 'Add', exact: true }).click();
    await page.getByText(/first scan records its baseline/).waitFor();
    await page.getByRole('button', { name: 'Scan now' }).click();
    await page.getByText('Scan completed.').waitFor();
    console.log('PASS FIM path added and baseline scanned by the backend');

    // Desktop monitoring (scheduler + real-time watcher in the app).
    await tab('Reports & Monitoring');
    await page.getByText(/Background agent: Windows service CodeTwinEndpointAgent/).waitFor();
    await page.getByRole('button', { name: 'Start monitoring while open' }).click();
    await page.getByText(/Desktop monitoring started/).waitFor();
    await until(async () => {
      await tab('Overview'); await tab('File Integrity');
      const panel = page.locator('.soc-realtime');
      await panel.waitFor({ timeout: 15_000 });
      return (await panel.innerText()).includes(`Watching: ${watched}`);
    }, 'the real-time watcher to report the monitored folder', 120_000);
    console.log('PASS desktop monitoring and real-time watcher running');

    // A real file change on disk → event → alert → incident in the UI.
    fs.writeFileSync(path.join(watched, 'app.conf'), 'listen=0.0.0.0:8080\n');
    await until(async () => {
      await tab('Overview'); await tab('Incidents');
      await page.getByText(/Monitored file changed/).first().waitFor({ timeout: 10_000 });
      return true;
    }, 'the incident raised by the file change', 90_000, 1500);
    console.log('PASS real file change produced an incident visible in the desktop UI');

    await page.getByText(/Monitored file changed/).first().click();
    await page.getByRole('heading', { name: /Timeline/ }).waitFor();
    await page.getByRole('button', { name: 'Move to investigating' }).click();
    await page.getByText('Incident moved to investigating.').waitFor();
    console.log('PASS incident lifecycle transition persisted');

    // Webhook channel with an environment-variable secret, routing everything.
    await tab('Reports & Monitoring');
    await page.getByLabel('Name', { exact: true }).fill('E2E webhook');
    await page.getByLabel('From severity').selectOption('info');
    await page.getByLabel('…or secret from environment variable').fill('CODETWIN_SOC_E2E_HOOK');
    await page.getByRole('button', { name: 'Add channel' }).click();
    await page.getByText('Channel E2E webhook added.').waitFor();
    await page.getByRole('button', { name: 'Send test' }).click();
    await page.getByText('Test delivered via E2E webhook.').waitFor();
    assert(received.some(r => r.body.title === 'CodeTwin test notification'), 'test message reached the receiver');
    // The scheduler's notifications task delivers the real incident too.
    await until(() => received.find(r => /Monitored file changed/.test(r.body.title || '')), 'incident delivery by the notifications task', 120_000, 1000);
    console.log('PASS webhook test send and real incident delivery by the backend');

    // Approval-gated response executed by the backend: accept the new baseline.
    await tab('Response & Approvals');
    await page.getByLabel('Action').selectOption('fim_rebaseline');
    const pathSelect = page.getByLabel('Monitored path');
    await pathSelect.selectOption({ index: 1 });
    await page.getByRole('button', { name: 'Preview' }).click();
    await page.getByText(/Proposed fim_rebaseline/).waitFor();
    await page.getByRole('button', { name: 'Approve…' }).click();
    await page.getByRole('button', { name: 'Confirm approval' }).click();
    await page.getByText('Approved.').waitFor();
    await page.getByRole('button', { name: 'Execute' }).click();
    await page.getByText('Executed and verified.').waitFor();
    console.log('PASS response proposed, approved against its preview and executed');

    // Local, evidence-bound investigation.
    await tab('AI Analyst');
    await page.getByRole('button', { name: 'Investigate', exact: true }).click();
    await page.getByText(/Investigation .* stored/).waitFor();
    console.log('PASS investigation stored by the backend');

    // Multi-machine: a token from the UI, the real collector on the app's
    // database, a second "machine" (its own database) joining, revocation
    // from the UI refusing that machine's next request.
    const agent = path.join(path.dirname(exe), 'codetwin-agent.exe');
    if (fs.existsSync(agent)) {
      const run = (args) => require('node:child_process').spawnSync(agent, args, { encoding: 'utf8' });
      const appDb = path.join(dataDir, 'codetwin.sqlite3');
      const remoteDb = path.join(work, 'remote', 'remote.sqlite3');
      await tab('Endpoints & Assets');
      await page.getByLabel('Collector address agents will use').fill('127.0.0.1:47931');
      await page.getByLabel('Label', { exact: true }).fill('lab-remote');
      await page.getByRole('button', { name: 'Create enrollment token' }).click();
      const joinLine = await page.locator('code', { hasText: 'codetwin-agent fleet join' }).innerText();
      const token = joinLine.replace('codetwin-agent fleet join ', '').trim();
      const collector = spawn(agent, ['fleet', 'serve', '--bind', '127.0.0.1:47931', '--db', appDb], { stdio: 'ignore' });
      try {
        await sleep(1500);
        assert.equal(run(['enroll', '--db', remoteDb]).status, 0);
        const join = run(['fleet', 'join', token, '--db', remoteDb]);
        assert.equal(join.status, 0, join.stderr);
        assert.equal(run(['fleet', 'push', '--db', remoteDb]).status, 0, 'enrolled device is accepted');
        await until(async () => {
          await tab('Overview'); await tab('Endpoints & Assets');
          await page.getByRole('button', { name: 'Revoke' }).first().waitFor({ timeout: 8000 });
          return true;
        }, 'the remote device in the desktop UI');
        await page.getByRole('button', { name: 'Revoke' }).first().click();
        await page.getByText(/ revoked\.$/).waitFor();
        const refused = run(['fleet', 'push', '--db', remoteDb]);
        assert(refused.status !== 0 && /revoked/.test(refused.stderr), `revoked device refused: ${refused.stderr}`);
        console.log('PASS remote endpoint enrolled via a UI token over TLS, listed, revoked from the UI and refused');
      } finally {
        collector.kill();
      }
    } else {
      console.log('SKIP multi-machine flow: codetwin-agent.exe not built next to the desktop executable');
    }

    for (const view of ['Endpoints & Assets', 'Live Events', 'Detections', 'Vulnerabilities & Posture']) {
      await tab(view);
      await sleep(600);
      const alerts = await page.locator('.soc [role=alert]').allInnerTexts();
      assert.deepEqual(alerts, [], `${view}: ${alerts.join(' | ')}`);
    }
    console.log('PASS remaining views load from the real backend without errors');

    await tab('Reports & Monitoring');
    await page.getByRole('button', { name: 'Stop desktop monitoring' }).click();
    await page.getByText('Stopping desktop monitoring.').waitFor();
    assert.deepEqual(errors, [], `page errors: ${errors.join(' | ')}`);
    console.log('Native desktop validation passed (real Tauri app, real backend, isolated data).');
  } catch (error) {
    // Show what the real window displayed when a step failed.
    if (page) {
      console.error(`--- window text ---\n${(await page.locator('.soc').innerText().catch(() => '')).slice(0, 2500)}`);
      console.error(`--- page errors: ${JSON.stringify(errors).slice(0, 3000)}`);
      console.error(`--- body: ${(await page.locator('body').innerText().catch(e => e.message)).slice(0, 1200)}`);
      console.error(`--- debug: watched=${JSON.stringify(watched)} panels=${await page.locator('.soc-realtime').count().catch(e => e.message)} panelText=${JSON.stringify(await page.locator('.soc-realtime').first().innerText().catch(e => e.message))}`);
    }
    throw error;
  } finally {
    if (browser) await browser.close().catch(() => {});
    app.kill();
    hook.close();
    await sleep(1500);
    if (process.env.KEEP_E2E_DATA) console.log(`kept ${work}`); else fs.rmSync(work, { recursive: true, force: true });
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
