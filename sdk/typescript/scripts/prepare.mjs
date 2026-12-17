#!/usr/bin/env node
/**
 * Zero-dependency prepare/build script for `@future-agi/trajectdb`.
 * Ensures `dist/trajectdb.js` (and `dist/trajectdb.d.ts` when `tsc` is installed) exists
 * when installing directly from a source checkout (`npm install ./sdk/typescript`).
 */
import * as cp from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(here, "..");
const srcPath = path.join(pkgRoot, "trajectdb.ts");
const distDir = path.join(pkgRoot, "dist");
const outJs = path.join(distDir, "trajectdb.js");

function isFresh() {
  if (!fs.existsSync(outJs)) return false;
  try {
    return fs.statSync(outJs).mtimeMs >= fs.statSync(srcPath).mtimeMs;
  } catch {
    return true;
  }
}

if (isFresh()) {
  process.exit(0);
}

// 1. Prefer `tsc --declaration` when TypeScript is available.
const tscRun = cp.spawnSync("tsc", ["--project", path.join(pkgRoot, "tsconfig.json")], {
  cwd: pkgRoot,
  stdio: "inherit",
});
if (tscRun.status === 0 && fs.existsSync(outJs)) {
  process.exit(0);
}

// 2. Zero-dependency fallback on Node >= 22.6 via built-in `module.stripTypeScriptTypes`.
const mod = await import("node:module");
if (typeof mod.stripTypeScriptTypes === "function") {
  fs.mkdirSync(distDir, { recursive: true });
  const tsSource = fs.readFileSync(srcPath, "utf8");
  const stripped = mod.stripTypeScriptTypes(tsSource, { mode: "strip" });
  fs.writeFileSync(outJs, stripped, "utf8");
  process.exit(0);
}

if (fs.existsSync(outJs)) {
  // Prebuilt dist/trajectdb.js already exists; keep working cleanly without tsc on Node versions that lack `module.stripTypeScriptTypes` (such as Node 20).
  process.exit(0);
}

console.error(
  "[@future-agi/trajectdb] Could not build dist/trajectdb.js (neither `tsc` nor Node >= 22.6 stripTypeScriptTypes available)."
);
process.exit(1);
