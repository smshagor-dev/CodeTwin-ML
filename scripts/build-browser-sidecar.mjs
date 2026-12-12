// Bundle the current maintained Node runtime and Playwright core with Tauri.
// Release builds include Chromium; compile-only CI can use --without-browser.
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  writeFileSync,
  chmodSync,
} from "node:fs";
import { dirname, join, relative, resolve, basename } from "node:path";
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
const require = createRequire(import.meta.url),
  root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const rust = spawnSync("rustc", ["-vV"], { encoding: "utf8" });
const host = /^host:\s*(\S+)$/m.exec(rust.stdout || "")?.[1];
const target =
  process.env.TAURI_ENV_TARGET_TRIPLE || process.env.CARGO_BUILD_TARGET || host;
if (!target || target !== host)
  throw new Error("Build the browser sidecar on its native target platform");
const dir = join(root, "apps/desktop/src-tauri/browser-runtime");
mkdirSync(dir, { recursive: true });
const binary = join(
  root,
  "apps/desktop/src-tauri/binaries",
  `codetwin-browser-${target}${process.platform === "win32" ? ".exe" : ""}`,
);
mkdirSync(dirname(binary), { recursive: true });
cpSync(process.execPath, binary);
chmodSync(binary, 0o755);
cpSync(join(root, "scripts/browser-agent/engine.cjs"), join(dir, "engine.cjs"));
const core = dirname(require.resolve("playwright-core/package.json"));
cpSync(core, join(dir, "node_modules/playwright-core"), { recursive: true });
let executable = null;
if (!process.argv.includes("--without-browser")) {
  const localInstalledBrowser =
    process.platform === "win32"
      ? join(
          process.env.ProgramFiles || "C:/Program Files",
          "CodeTwin ML",
          "resources",
          "browser",
          "chromium",
          "chrome-win64",
          "chrome.exe",
        )
      : null;
  const path =
    process.env.CODETWIN_CHROMIUM_EXECUTABLE ||
    (localInstalledBrowser && existsSync(localInstalledBrowser)
      ? localInstalledBrowser
      : require("playwright-core").chromium.executablePath());
  const usingLocalInstalledBrowser =
    Boolean(localInstalledBrowser && path === localInstalledBrowser);
  if (!existsSync(path)) {
    const result = spawnSync(
      process.execPath,
      [join(root, "node_modules/playwright/cli.js"), "install", "chromium"],
      { stdio: "inherit" },
    );
    if (result.status !== 0)
      throw new Error(
        "Chromium installation failed; no functional browser bundle was produced",
      );
  }
  let ancestor = dirname(path);
  while (
    !/^chromium[-_]/.test(basename(ancestor)) &&
    dirname(ancestor) !== ancestor
  )
    ancestor = dirname(ancestor);
  if (
    dirname(ancestor) === ancestor &&
    !process.env.CODETWIN_CHROMIUM_EXECUTABLE &&
    !usingLocalInstalledBrowser
  )
    throw new Error(
      "Use the Playwright-managed Chromium distribution for redistributable release bundles",
    );
  if (dirname(ancestor) === ancestor) ancestor = dirname(path);
  cpSync(ancestor, join(dir, "chromium"), { recursive: true });
  executable = join("chromium", relative(ancestor, path));
}
writeFileSync(
  join(dir, "manifest.json"),
  JSON.stringify({
    version: 1,
    engine: "engine.cjs",
    executable,
    node: process.version,
    playwright: require("playwright-core/package.json").version,
  }),
);
console.log(
  `Browser sidecar prepared for ${target}; Chromium ${executable ? "included" : "not included (compile-only)"}`,
);

if (
  process.env.GITHUB_ENV &&
  process.argv.includes("--github-env") &&
  executable
) {
  appendFileSync(
    process.env.GITHUB_ENV,
    `CODETWIN_BROWSER_NODE=${binary}\nCODETWIN_BROWSER_ENGINE=${join(dir, "engine.cjs")}\nCHROMIUM_EXECUTABLE=${join(dir, executable)}\n`,
  );
}
