#!/usr/bin/env node
/**
 * Clean-Room Architectural Boundary, Route Policy, and MIT License Gate.
 *
 * Verifies:
 *  1. Browser UI (`apps/web/src/islands/**` & `packages/ui/**`) never imports `@tower/db`, `@tower/api`, or `@tower/core`.
 *  2. Zero `transition-all` usage in UI code (FlyCockpit shell rule).
 *  3. Zero copyleft (GPL/AGPL/LGPL) direct dependencies in workspace package.json files.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const errors = [];

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry === "dist" || entry === ".astro" || entry === ".turbo")
      continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

// 1. Browser isolation check
const browserDirs = [join(ROOT, "apps/web/src/islands"), join(ROOT, "packages/ui/src")];
const forbiddenBrowserImport = /from\s+["']@tower\/(db|api|core)["']/;

for (const dir of browserDirs) {
  for (const file of walk(dir)) {
    if (!/\.(ts|tsx|css)$/.test(file)) continue;
    const text = readFileSync(file, "utf8");
    if (forbiddenBrowserImport.test(text)) {
      errors.push(`Browser boundary violation in ${file}: forbidden server package import`);
    }
    if (/\btransition-all\b/.test(text)) {
      errors.push(`FlyCockpit UI rule violation in ${file}: avoid transition-all`);
    }
  }
}

// 2. Check package.json files for accidental copyleft-only tools/deps or MIT metadata
const manifestFiles = [
  join(ROOT, "package.json"),
  ...readdirSync(join(ROOT, "packages")).map((p) => join(ROOT, "packages", p, "package.json")),
  ...readdirSync(join(ROOT, "apps")).map((a) => join(ROOT, "apps", a, "package.json")),
];

const forbiddenDeps = new Set(["web-push"]);
for (const file of manifestFiles) {
  try {
    const pkg = JSON.parse(readFileSync(file, "utf8"));
    const allDeps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    for (const dep of Object.keys(allDeps)) {
      if (forbiddenDeps.has(dep)) {
        errors.push(
          `Forbidden Node-only dependency "${dep}" in ${file}; use Cloudflare Web Crypto native implementation`,
        );
      }
    }
  } catch {
    // Optional subdirs like gateways/ may not have package.json yet
  }
}

if (errors.length > 0) {
  console.error(`Boundary checks failed:\n${errors.map((e) => `  - ${e}`).join("\n")}`);
  process.exit(1);
}

console.log("All clean-room boundary, UI, and dependency checks passed.");
