#!/usr/bin/env node
// Prepares the isolated P2.5 Laravel/Next.js lab from its lockfiles: Composer install for the
// Laravel backend and `npm ci` + `next build` for the frontend. Installs nothing globally and
// runs no package scripts. Usage: node scripts/p25-lab/prepare.mjs
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const lab = join(dirname(fileURLToPath(import.meta.url)), "../../fixtures/p25-laravel-lab");
const windows = process.platform === "win32";

function run(cwd, command, args, env = {}) {
  console.log(`> (${cwd.split(/[\\/]/).slice(-1)[0]}) ${command} ${args.join(" ")}`);
  // Composer and npm are batch files on Windows, which only a shell can start. The arguments
  // are fixed literals above, so joining them for the shell concatenates nothing external.
  const options = { cwd, stdio: "inherit", env: { ...process.env, ...env } };
  const r = windows
    ? spawnSync([command, ...args].join(" "), { ...options, shell: true })
    : spawnSync(command, args, options);
  if (r.status !== 0) {
    console.error(`${command} failed with status ${r.status ?? r.error}`);
    process.exit(1);
  }
}

const backend = join(lab, "backend");
run(backend, "composer", ["install", "--no-interaction", "--prefer-dist", "--no-scripts", "--no-progress"]);
if (!existsSync(join(backend, "vendor/autoload.php"))) {
  console.error("Composer did not produce vendor/autoload.php");
  process.exit(1);
}

const frontend = join(lab, "frontend");
run(frontend, "npm", ["ci", "--ignore-scripts", "--no-audit", "--no-fund"]);
run(frontend, "node", [join("node_modules", "next", "dist", "bin", "next"), "build"], {
  NEXT_TELEMETRY_DISABLED: "1",
});
console.log("P2.5 lab prepared.");
