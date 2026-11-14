// Collect the built installer(s) into a versioned release folder, the same shape
// the OpenMind Studio editor uses: release/v<version>/windows/x64/<installers>
// plus release/v<version>/metadata/SHA256SUMS.txt.
//
// Usage:
//   node scripts/release.mjs            collect existing bundles from target/release/bundle
//   node scripts/release.mjs --build    run `cargo tauri build --bundles nsis` first, then collect
//
// Nothing is uploaded and no secret is read/written. The release/ folder is
// git-ignored — it is a local, directly-installable artifact for end users.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const version = JSON.parse(
  readFileSync(join(root, "apps", "desktop", "src-tauri", "tauri.conf.json"), "utf8"),
).version;

if (args.includes("--build")) {
  console.log("Building NSIS installer (cargo tauri build --bundles nsis)…");
  execFileSync("cargo", ["tauri", "build", "--bundles", "nsis"], {
    cwd: join(root, "apps", "desktop"),
    stdio: "inherit",
  });
}

const bundleDir = join(root, "target", "release", "bundle");
const outDir = join(root, "release", `v${version}`, "windows", "x64");
const metaDir = join(root, "release", `v${version}`, "metadata");

/** Newest file with one of the extensions in dir, or null. */
function newest(dir, exts) {
  if (!existsSync(dir)) return null;
  const files = readdirSync(dir)
    .filter((f) => exts.some((e) => f.toLowerCase().endsWith(e)))
    .map((f) => ({ path: join(dir, f), name: f, mtime: statSync(join(dir, f)).mtimeMs }))
    .sort((a, b) => b.mtime - a.mtime);
  return files[0] ?? null;
}

const sources = [
  newest(join(bundleDir, "nsis"), [".exe"]),
  newest(join(bundleDir, "msi"), [".msi"]),
].filter(Boolean);

if (sources.length === 0) {
  console.error(
    `No installers found under ${bundleDir}. Run with --build, or build first:\n` +
      `  (cd apps/desktop && cargo tauri build --bundles nsis)`,
  );
  process.exit(1);
}

mkdirSync(outDir, { recursive: true });
mkdirSync(metaDir, { recursive: true });

const lines = [];
for (const src of sources) {
  const dest = join(outDir, src.name);
  copyFileSync(src.path, dest);
  const bytes = readFileSync(dest);
  const sha = createHash("sha256").update(bytes).digest("hex");
  const mb = (bytes.length / 1048576).toFixed(1);
  lines.push(`${sha}  windows/x64/${src.name}`);
  console.log(`collected ${src.name} (${mb} MB)`);
}

writeFileSync(join(metaDir, "SHA256SUMS.txt"), lines.join("\n") + "\n");
console.log(`\nRelease ready: release/v${version}`);
console.log(`  windows/x64/        ${sources.length} installer(s)`);
console.log(`  metadata/SHA256SUMS.txt`);
