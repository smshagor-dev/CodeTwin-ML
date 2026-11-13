"use strict";
// Website content never becomes Node code. Every HTTP request is fulfilled by
// the Rust scope supervisor; Chromium has no direct DNS/network escape hatch.
const { chromium } = require("playwright-core");
const { createInterface } = require("node:readline");
const { createHash } = require("node:crypto");
const pending = new Map();
let config,
  browser,
  context,
  launching,
  closing,
  stopped = false,
  serial = 0,
  requests = 0,
  activeRoutes = 0,
  lastNetworkActivity = 0;
const emit = (type, data = {}) =>
  process.stdout.write(JSON.stringify({ version: 1, type, ...data }) + "\n");
const digest = (s) => createHash("sha256").update(s).digest("hex");
function location(value) {
  try {
    const u = new URL(value);
    u.username = "";
    u.password = "";
    u.hash = "";
    for (const k of [...u.searchParams.keys()])
      u.searchParams.set(k, "[redacted]");
    u.pathname = u.pathname
      .split("/")
      .map((p) =>
        /^(\d+|[0-9a-f-]{20,})$/i.test(p) ||
        p.includes("@") ||
        p.toLowerCase().includes("%40") ||
        p.length > 60
          ? ":id"
          : p,
      )
      .join("/");
    return u.href;
  } catch {
    return "[invalid-url]";
  }
}
function category(text) {
  for (const [name, pattern] of Object.entries({
    authentication: /login|sign.?in|register|password/i,
    administration: /admin|manage.?users/i,
    checkout: /cart|checkout|order/i,
    payment: /pay|settle/i,
    refund: /refund|return/i,
    cashback: /cashback|reward/i,
    ownership: /profile|account|tenant/i,
  }))
    if (pattern.test(text)) return name;
  return "navigation";
}
function parameters(request) {
  const names = [...new URL(request.url()).searchParams.keys()];
  const body = request.postData();
  if (body && body.length < 65536)
    try {
      const value = JSON.parse(body);
      if (value && typeof value === "object" && !Array.isArray(value))
        names.push(...Object.keys(value));
    } catch {
      if (
        (request.headers()["content-type"] || "").includes(
          "x-www-form-urlencoded",
        )
      )
        names.push(...new URLSearchParams(body).keys());
    }
  return [...new Set(names)].slice(0, 30).map((k) => k.slice(0, 80));
}
const dangerous =
  /delete|remove|pay|purchase|buy|checkout|refund|cashback|reward|credit|submit|send|logout|sign.?out|cancel|confirm|approve|transfer|settle|register|login|sign.?in|save|update|create|unsubscribe/i;
async function close(reason) {
  if (closing) return closing;
  stopped = true;
  closing = (async () => {
    for (const p of pending.values()) p.reject(new Error("cancelled"));
    pending.clear();
    const active = browser || (await launching?.catch(() => undefined));
    await active?.close().catch(() => {});
    emit("health", { status: reason, cleaned_up: true });
  })();
  return closing;
}
function upstream(request) {
  if (stopped || ++requests > config.max_requests)
    return Promise.reject(new Error("request budget"));
  const id = ++serial;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error("supervisor timeout"));
    }, 15000);
    pending.set(id, {
      resolve: (x) => {
        clearTimeout(timer);
        resolve(x);
      },
      reject: (e) => {
        clearTimeout(timer);
        reject(e);
      },
    });
    emit("request", { id, url: request.url(), method: request.method() });
  });
}
// A click may start a rate-limited burst of API calls before updating the DOM.
// Inspect the next state only after traffic settles, with a finite wait for
// polling pages. A fixed delay can miss multi-step SPA controls entirely.
async function settle(page) {
  const deadline = Date.now() + 5000;
  while (!stopped && Date.now() < deadline) {
    if (!activeRoutes && !pending.size && Date.now() - lastNetworkActivity >= 500)
      return;
    await page.waitForTimeout(100);
  }
}
async function run(c) {
  config = c;
  if (
    c.version !== 1 ||
    !/^p22-[a-zA-Z0-9-]+$/.test(c.session_id) ||
    !Number.isInteger(c.max_pages) ||
    c.max_pages < 1 ||
    c.max_pages > 100000 ||
    !Number.isInteger(c.max_states) ||
    c.max_states < 1 ||
    c.max_states > 100000
  )
    throw new Error("invalid configuration");
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(c.proxy_server))
    throw new Error("supervisor deny proxy missing");
  const executablePath = process.env.CODETWIN_CHROMIUM_EXECUTABLE;
  launching = chromium.launch({
    headless: c.headless !== false,
    executablePath: executablePath || undefined,
    chromiumSandbox: process.env.CODETWIN_BROWSER_LAB_UNSANDBOXED !== "1",
    args: [
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-domain-reliability",
      "--disable-quic",
      "--renderer-process-limit=2",
      "--js-flags=--max-old-space-size=128",
      "--no-pings",
      "--host-resolver-rules=MAP * ~NOTFOUND",
      "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    ],
  });
  browser = await launching;
  if (stopped) return;
  browser.on("disconnected", () => {
    if (!stopped) {
      emit("health", { status: "crashed", cleaned_up: true });
      stopped = true;
    }
  });
  context = await browser.newContext({
    serviceWorkers: "block",
    acceptDownloads: false,
    proxy: { server: c.proxy_server, bypass: "<-loopback>" },
    viewport: { width: 1280, height: 800 },
  });
  await context.routeWebSocket("**/*", (socket) => socket.close());
  await context.route("**/*", async (route) => {
    activeRoutes++;
    lastNetworkActivity = Date.now();
    const req = route.request(),
      start = Date.now();
    try {
      const reply = await upstream(req);
      if (!reply.allowed) {
        emit("blocked", {
          initiator: req.resourceType(),
          auth_context_id: c.identity_id,
          parameter_names: parameters(req),
          route_template: new URL(location(req.url())).pathname,
          status: null,
          timestamp_ms: Date.now(),
          url: location(req.url()),
          method: req.method(),
          reason: reply.reason || "scope or operation restriction",
        });
        return await route.abort();
      }
      emit("observation", {
        url: location(req.url()),
        method: req.method(),
        status: reply.status,
        content_type: reply.content_type,
        response_sha256: reply.response_sha256,
        elapsed_ms: Date.now() - start,
        initiator: req.resourceType(),
        page_context: location(req.frame().url()),
        parameter_names: parameters(req),
        route_template: new URL(location(req.url())).pathname,
        api_endpoint_id: digest(req.method() + location(req.url())),
        api_kind: /graphql/i.test(req.url())
          ? "graphql"
          : ["xhr", "fetch"].includes(req.resourceType())
            ? "ajax_or_rest"
            : "navigation_or_resource",
        auth_context_id: c.identity_id,
        redirected_from: req.redirectedFrom()
          ? location(req.redirectedFrom().url())
          : null,
        timestamp_ms: Date.now(),
      });
      await route.fulfill({
        status: reply.status,
        headers: reply.headers,
        body: Buffer.from(reply.body_base64, "base64"),
      });
    } catch {
      await route.abort().catch(() => {});
    } finally {
      activeRoutes--;
      lastNetworkActivity = Date.now();
    }
  });
  context.on("page", (p) => {
    if (context.pages().length > 1) p.close().catch(() => {});
  });
  const page = await context.newPage();
  page.on("dialog", (d) => d.dismiss().catch(() => {}));
  page.on("download", (d) => d.cancel().catch(() => {}));
  page.on("crash", () => {
    emit("health", { status: "crashed", cleaned_up: false });
    close("interrupted").catch(() => {});
  });
  emit("health", { status: "running", cleaned_up: false });
  const queue = [c.target_url],
    visited = new Set(),
    states = new Set(),
    actions = new Set();
  let last = null,
    repeats = 0;
  while (
    !stopped &&
    queue.length &&
    visited.size < c.max_pages &&
    states.size < c.max_states
  ) {
    const target = queue.shift();
    if (visited.has(target)) continue;
    visited.add(target);
    emit("navigation", { url: location(target), pages_visited: visited.size });
    try {
      await page.goto(target, {
        waitUntil: "domcontentloaded",
        timeout: 12000,
      });
      await settle(page);
    } catch {
      if (page.isClosed() || !browser.isConnected()) {
        await close("interrupted");
        return;
      }
      emit("navigation_failed", { url: location(target) });
      continue;
    }
    for (
      let depth = 0;
      depth < 64 && !stopped && states.size < c.max_states;
      depth++
    ) {
      const elements = await page
        .locator("a[href],button,[role=button],input,select,textarea,form")
        .evaluateAll((nodes) =>
          nodes.slice(0, 200).map((n, index) => ({
            index,
            tag: n.tagName.toLowerCase(),
            href: n.href || "",
            label: (
              n.getAttribute("aria-label") ||
              n.innerText ||
              n.getAttribute("name") ||
              ""
            ).slice(0, 120),
            type: n.getAttribute("type") || "",
            role: n.getAttribute("role") || "",
            form: !!n.closest("form"),
          })),
        );
      if (!visited.has(page.url())) {
        if (visited.size >= c.max_pages) break;
        visited.add(page.url());
        emit("navigation", {
          url: location(page.url()),
          pages_visited: visited.size,
          action: "spa_transition",
        });
      }
      const fragment = new URL(page.url()).hash;
      const spaRoute = fragment.startsWith("#/")
        ? location(new URL(page.url()).origin + fragment.slice(1)).replace(
            new URL(page.url()).origin,
            "",
          )
        : null;
      const state = digest(c.identity_id+page.url() + JSON.stringify(elements));
      if (states.has(state)) {
        if (++repeats >= 3) break;
      } else repeats = 0;
      states.add(state);
      emit("state", {
        state_id: state,
        auth_context_id:c.identity_id,
        spa_route: spaRoute,
        previous_state: last,
        url: location(page.url()),
        states_visited: states.size,
        actions: elements
          .map((e) => ({
            kind: e.tag,
            category: category(e.label + " " + e.href),
            url: e.href ? location(e.href) : null,
            requires_confirmation:
              e.form || dangerous.test(e.label + " " + e.href),
          }))
          .slice(0, 100),
      });
      last = state;
      for (const e of elements) {
        if (!e.href || dangerous.test(e.label + " " + e.href)) continue;
        try {
          const u = new URL(e.href);
          if (
            u.origin === new URL(c.target_url).origin &&
            /^https?:$/.test(u.protocol) &&
            queue.length < 100 &&
            !visited.has(u.href)
          )
            queue.push(u.href);
        } catch {}
      }
      const candidate = elements.find(
        (e) =>
          (e.tag === "button" || e.role === "button") &&
          !e.form &&
          e.type !== "submit" &&
          !dangerous.test(e.label) &&
          /next|previous|back|page|menu|tab|shop|catalog|products|dashboard|profile|account|overview|details/i.test(
            e.label,
          ) &&
          !actions.has(state + ":" + e.index),
      );
      if (!candidate) break;
      actions.add(state + ":" + candidate.index);
      emit("action", {
        action: "safe_navigation_click",
        category: category(candidate.label),
        url: location(page.url()),
      });
      try {
        await page
          .locator("a[href],button,[role=button],input,select,textarea,form")
          .nth(candidate.index)
          .click({ timeout: 1500, noWaitAfter: true });
        await settle(page);
      } catch {
        if (page.isClosed() || !browser.isConnected()) {
          await close("interrupted");
          return;
        }
        emit("action_skipped", {
          reason: "element unavailable or navigation failed",
        });
      }
    }
  }
  if (stopped) return;
  const unvisited = [...new Set(queue.filter((target) => !visited.has(target)))];
  const bounded = unvisited.length > 0 ||
    states.size >= c.max_states || requests > c.max_requests;
  // Name which budget bounded coverage so "partial" is explainable, not just reported.
  emit("exploration_complete", {
    pages_visited: visited.size,
    states_visited: states.size,
    requests_observed: requests,
    bounded,
    max_pages: c.max_pages,
    max_states: c.max_states,
    max_requests: c.max_requests,
    visited: [...visited].slice(0, 50).map(location),
    unvisited: unvisited.slice(0, 20).map(location),
  });
  await close(bounded ? "partial" : "completed");
}
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
lines.on("line", (line) => {
  if (line.length > 4_500_000) return close("failed");
  try {
    const message = JSON.parse(line);
    if (message.type === "start" && !config) {
      config = message;
      run(message).catch(() => close(
        browser ? "interrupted" : "failed",
      ));
    } else if (message.type === "response") {
      const p = pending.get(message.id);
      pending.delete(message.id);
      p?.resolve(message);
    } else if (message.type === "cancel") close("cancelled").catch(() => {});
  } catch {
    close("failed").catch(() => {});
  }
});
lines.on("close", () => close("interrupted").finally(() => process.exit(0)));
process.on("SIGTERM", () => close("cancelled").finally(() => process.exit(0)));
