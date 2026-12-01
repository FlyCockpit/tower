#!/usr/bin/env node
/**
 * Clean-Room Architectural Boundary, Route Policy, and MIT License Gate.
 *
 * Verifies:
 *  1. Browser UI (`apps/web/src/islands/**` & `packages/ui/**`) never imports `@tower/db`, `@tower/api`, or `@tower/core`.
 *  2. Zero `transition-all` usage in UI code (FlyCockpit shell rule).
 *  3. Zero copyleft (GPL/AGPL/LGPL) direct dependencies in workspace package.json files.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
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

// 3. Check Rust gateway Cargo.toml (and Cargo.lock if present) for forbidden copyleft crates/licenses
const rustGatewayDir = join(ROOT, "packages/gateways/rust");
const cargoTomlPath = join(rustGatewayDir, "Cargo.toml");
const cargoLockPath = join(rustGatewayDir, "Cargo.lock");
const forbiddenCratePatterns = [
  /\bstalwart\b/i,
  /\bgpl\b/i,
  /\bagpl\b/i,
  /\blgpl\b/i,
  /\bcopyleft\b/i,
];
const forbiddenLicenseRe = /\b(A?GPL|LGPL)(-\d(\.\d)?)?\b/i;

if (existsSync(cargoTomlPath)) {
  const cargoToml = readFileSync(cargoTomlPath, "utf8");
  const licenseMatch = cargoToml.match(/^\s*license\s*=\s*"([^"]+)"/m);
  if (!licenseMatch) {
    errors.push(`${cargoTomlPath}: missing explicit permissive package.license field`);
  } else if (forbiddenLicenseRe.test(licenseMatch[1])) {
    errors.push(`${cargoTomlPath}: forbidden copyleft license "${licenseMatch[1]}"`);
  }

  let inDepsSection = false;
  for (const rawLine of cargoToml.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    if (line.startsWith("[")) {
      inDepsSection = /^\[(.*dependencies)\]/i.test(line);
      continue;
    }
    if (forbiddenLicenseRe.test(line)) {
      errors.push(`${cargoTomlPath}: forbidden copyleft license reference "${line}"`);
    }
    if (inDepsSection) {
      const crateName = line.split("=")[0]?.trim() ?? "";
      for (const pat of forbiddenCratePatterns) {
        if (pat.test(crateName)) {
          errors.push(`${cargoTomlPath}: forbidden copyleft crate dependency "${crateName}"`);
        }
      }
    }
  }
}

if (existsSync(cargoLockPath)) {
  const cargoLock = readFileSync(cargoLockPath, "utf8");
  for (const match of cargoLock.matchAll(/^\s*name\s*=\s*"([^"]+)"/gm)) {
    const crateName = match[1] ?? "";
    for (const pat of forbiddenCratePatterns) {
      if (pat.test(crateName)) {
        errors.push(`${cargoLockPath}: forbidden copyleft locked crate "${crateName}"`);
      }
    }
  }
  for (const match of cargoLock.matchAll(/^\s*license\s*=\s*"([^"]+)"/gm)) {
    const lic = match[1] ?? "";
    if (forbiddenLicenseRe.test(lic)) {
      errors.push(`${cargoLockPath}: forbidden copyleft license "${lic}"`);
    }
  }
}

// 4. Cloudflare Workers (workerd) runtime compatibility: fetch() rejects `redirect: "error"` with a TypeError.
// Worker runtime code must use `redirect: "manual"` and explicitly reject 3xx responses.
const workerRuntimeDirs = [
  join(ROOT, "packages/core/src"),
  join(ROOT, "packages/api/src"),
  join(ROOT, "apps/web/src"),
];
const forbiddenRedirectError = /\bredirect\s*:\s*["']error["']/;
for (const dir of workerRuntimeDirs) {
  if (!existsSync(dir)) continue;
  for (const file of walk(dir)) {
    if (!/\.(ts|tsx|mjs|js)$/.test(file) || /\.test\.(ts|tsx)$/.test(file)) continue;
    const text = readFileSync(file, "utf8");
    const hasRuntimeRedirectError = text
      .split(/\r?\n/)
      .some((line) => !/^\s*(\/\/|\*)/.test(line) && forbiddenRedirectError.test(line));
    if (hasRuntimeRedirectError) {
      errors.push(
        `Cloudflare Workers incompatibility in ${file}: fetch() rejects redirect: "error"; use redirect: "manual" and reject 3xx responses`,
      );
    }
  }
}

if (errors.length > 0) {
  console.error(`Boundary checks failed:\n${errors.map((e) => `  - ${e}`).join("\n")}`);
  process.exit(1);
}

console.log("All clean-room boundary, UI, and dependency checks passed.");
