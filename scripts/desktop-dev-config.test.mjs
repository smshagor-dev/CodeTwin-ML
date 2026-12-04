import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (relative) => readFileSync(path.join(repoRoot, relative), "utf8");
const json = (relative) => JSON.parse(read(relative));

test("Tauri dev URL matches the Vite IPv4 loopback and fixed port", () => {
  const tauri = json("apps/desktop/src-tauri/tauri.conf.json");
  const vite = read("apps/desktop/vite.config.ts");
  const url = new URL(tauri.build.devUrl);

  assert.equal(url.protocol, "http:");
  assert.equal(url.hostname, "127.0.0.1");
  assert.equal(url.port, "5173");
  assert.match(vite, /host:\s*["']127\.0\.0\.1["']/);
  assert.match(vite, /port:\s*5173\b/);
  assert.match(vite, /strictPort:\s*true\b/);
});

test("Repository root delegates Tauri commands to the desktop workspace", () => {
  const rootScripts = json("package.json").scripts;
  const desktopScripts = json("apps/desktop/package.json").scripts;

  assert.match(rootScripts.tauri, /--workspace @codetwin\/desktop run tauri --$/);
  assert.match(rootScripts["tauri:dev"], /--workspace @codetwin\/desktop run tauri:dev$/);
  assert.match(rootScripts["tauri:build"], /--workspace @codetwin\/desktop run tauri:build$/);
  assert.equal(desktopScripts.tauri, "cargo tauri");
  assert.equal(desktopScripts["tauri:dev"], "cargo tauri dev");
  assert.equal(desktopScripts["tauri:build"], "cargo tauri build");
});

test("Windows Tauri icon contains valid PNG-backed resolution variants", () => {
  const png = readFileSync(path.join(repoRoot, "apps/desktop/src-tauri/icons/icon.png"));
  const ico = readFileSync(path.join(repoRoot, "apps/desktop/src-tauri/icons/icon.ico"));
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  assert.deepEqual(png.subarray(0, 8), signature);
  assert.equal(png.readUInt32BE(16), 512);
  assert.equal(png.readUInt32BE(20), 512);

  assert.equal(ico.readUInt16LE(0), 0);
  assert.equal(ico.readUInt16LE(2), 1);
  const count = ico.readUInt16LE(4);
  assert.equal(count, 6);
  const sizes = [];
  const ranges = [];
  for (let i = 0; i < count; i++) {
    const entry = 6 + i * 16;
    const width = ico[entry] || 256;
    const height = ico[entry + 1] || 256;
    const length = ico.readUInt32LE(entry + 8);
    const offset = ico.readUInt32LE(entry + 12);
    assert.equal(width, height);
    assert.equal(ico.readUInt16LE(entry + 6), 32);
    assert.ok(length >= 33 && offset >= 6 + count * 16);
    assert.ok(offset + length <= ico.length);
    const image = ico.subarray(offset, offset + length);
    assert.deepEqual(image.subarray(0, 8), signature);
    assert.equal(image.toString("ascii", 12, 16), "IHDR");
    assert.equal(image.readUInt32BE(16), width);
    assert.equal(image.readUInt32BE(20), height);
    sizes.push(width);
    ranges.push([offset, offset + length]);
  }
  assert.deepEqual(sizes.sort((a, b) => a - b), [16, 24, 32, 48, 64, 256]);
  ranges.sort((a, b) => a[0] - b[0]);
  let cursor = 6 + count * 16;
  for (const [start, end] of ranges) {
    assert.equal(start, cursor);
    cursor = end;
  }
  assert.equal(cursor, ico.length);
});
