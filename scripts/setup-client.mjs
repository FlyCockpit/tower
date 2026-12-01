#!/usr/bin/env node
/**
 * FlyCockpit/tower — Interactive Client Onboarding & GitHub Environment Setup Script
 *
 * Allows any user or business client to:
 *  1. Create a private (or public) shared-history copy in their own GitHub org/account
 *     (keeping `upstream` pointed at FlyCockpit/tower for clean `git merge upstream/main`)
 *     OR fork the repository (`--mode fork`).
 *  2. Auto-generate deployment cryptographic secrets locally:
 *     - `TOWER_ENCRYPTION_KEY` (and synced `TOWER_KEK_PRIMARY` alias) for AES-256-GCM mailbox DEK wrapping & secrets
 *     - `TOWER_AUTH_SECRET` for auth signing/session derivation
 *     - `TOWER_BOOTSTRAP_SECRET` required by `POST /api/v1/auth/bootstrap` to create the initial super-admin
 *     - `VAPID_PRIVATE_KEY` / `VAPID_PUBLIC_KEY` P-256 keypair for PWA Web Push
 *  3. Upload `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, domain, and generated secrets
 *     directly into the target repo's `production` GitHub Environment via `gh` CLI
 *     (never writing secrets to git or disk).
 */
import { execFileSync } from "node:child_process";
import { randomBytes, webcrypto } from "node:crypto";
import { stdin as input, stdout as output } from "node:process";
import { createInterface } from "node:readline/promises";

const UPSTREAM_REPO = process.env.TOWER_UPSTREAM_REPO || "FlyCockpit/tower";

function parseArgs(argv) {
  const args = {
    dryRun: false,
    mode: "clone",
    visibility: "private",
    org: "",
    repoName: "tower",
    domain: "",
    mailDomain: "",
    envName: "production",
    skipCfSecrets: false,
    skipBootstrapSecret: false,
    skipResendKey: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") args.dryRun = true;
    else if (a === "--skip-cf-secrets") args.skipCfSecrets = true;
    else if (a === "--skip-bootstrap-secret") args.skipBootstrapSecret = true;
    else if (a === "--skip-resend-key") args.skipResendKey = true;
    else if (a === "--mode" && argv[i + 1]) args.mode = argv[++i];
    else if (a === "--visibility" && argv[i + 1]) args.visibility = argv[++i];
    else if (a === "--org" && argv[i + 1]) args.org = argv[++i];
    else if (a === "--repo" && argv[i + 1]) args.repoName = argv[++i];
    else if (a === "--domain" && argv[i + 1]) args.domain = argv[++i];
    else if (a === "--mail-domain" && argv[i + 1]) args.mailDomain = argv[++i];
    else if (a === "--env" && argv[i + 1]) args.envName = argv[++i];
    else if (a === "--help" || a === "-h") {
      console.log(`Usage: node scripts/setup-client.mjs [options]

Options:
  --mode <clone|fork>          Create shared-history private/public repo (clone) or fork (default: clone)
  --visibility <private|public> Visibility when mode=clone (default: private)
  --org <github-org-or-user>   Target GitHub organization or username
  --repo <name>                Target repository name (default: tower)
  --domain <hostname>          Primary deployment hostname (e.g. tower.acme.com)
  --mail-domain <domain>       Primary mail domain for Cloudflare Email Routing & SPF/DMARC (e.g. acme.com)
  --env <name>                 GitHub Actions environment name (default: production)
  --skip-cf-secrets            Skip prompting/uploading CLOUDFLARE_API_TOKEN & CLOUDFLARE_ACCOUNT_ID (set them manually later)
  --skip-bootstrap-secret      Skip auto-uploading TOWER_BOOTSTRAP_SECRET (set it manually so you retain the value)
  --skip-resend-key            Skip prompting/uploading optional RESEND_API_KEY
  --dry-run                    Print planned commands without modifying GitHub
`);
      process.exit(0);
    }
  }
  return args;
}

function toBase64Url(buf) {
  return Buffer.from(buf).toString("base64url");
}

async function generateVapidPair() {
  const kp = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const jwk = await webcrypto.subtle.exportKey("jwk", kp.privateKey);
  const pub = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ]);
  return { publicKey: toBase64Url(pub), privateKey: jwk.d };
}

function runGh(args, options = {}) {
  return execFileSync("gh", args, {
    stdio: options.input ? ["pipe", "inherit", "inherit"] : "inherit",
    ...options,
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const rl = opts.dryRun ? null : createInterface({ input, output });

  try {
    const ask = async (label, fallback) => {
      if (fallback) return fallback;
      if (!rl) return `example-${label.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
      const ans = (await rl.question(`${label}: `)).trim();
      return ans || fallback;
    };

    const targetOwner = await ask("Target GitHub org or username", opts.org);
    const targetRepo = `${targetOwner}/${opts.repoName}`;
    const domain = await ask("Primary deployment domain (e.g. tower.acme.com)", opts.domain);
    const suggestedMailDomain =
      domain.split(".").length > 2 ? domain.split(".").slice(1).join(".") : domain;
    const mailDomain =
      opts.mailDomain ||
      (opts.dryRun
        ? suggestedMailDomain
        : (
            await rl.question(
              `Primary mail domain for Email Routing & DNS (default: ${suggestedMailDomain}, or 'skip'): `,
            )
          ).trim() || suggestedMailDomain);
    const resolvedMailDomain = mailDomain.toLowerCase() === "skip" ? "" : mailDomain;
    const cfAccountId = opts.dryRun
      ? "<CLOUDFLARE_ACCOUNT_ID>"
      : opts.skipCfSecrets
        ? ""
        : process.env.CLOUDFLARE_ACCOUNT_ID || (await ask("Cloudflare Account ID", ""));
    const cfApiToken = opts.dryRun
      ? "<CLOUDFLARE_API_TOKEN>"
      : opts.skipCfSecrets
        ? ""
        : process.env.CLOUDFLARE_API_TOKEN ||
          (await ask("Cloudflare API Token (Workers/D1/R2/Queues/Email)", ""));
    const resendApiKey = opts.dryRun
      ? ""
      : opts.skipCfSecrets || opts.skipResendKey
        ? ""
        : // biome-ignore lint/suspicious/noUndeclaredEnvVars: standalone onboarding CLI reads optional RESEND_API_KEY outside Turbo tasks
          (process.env.RESEND_API_KEY ?? "").trim() ||
          (
            await rl.question(
              "Optional Resend API Key for instant outbound email (leave blank to configure later in Admin UI): ",
            )
          ).trim();

    const vapid = await generateVapidPair();
    const encryptionKey = toBase64Url(randomBytes(32));
    const generatedSecrets = {
      ...(cfApiToken ? { CLOUDFLARE_API_TOKEN: cfApiToken } : {}),
      ...(cfAccountId ? { CLOUDFLARE_ACCOUNT_ID: cfAccountId } : {}),
      ...(resendApiKey ? { RESEND_API_KEY: resendApiKey } : {}),
      TOWER_ENCRYPTION_KEY: encryptionKey,
      TOWER_KEK_PRIMARY: encryptionKey,
      TOWER_AUTH_SECRET: toBase64Url(randomBytes(32)),
      ...(opts.skipBootstrapSecret ? {} : { TOWER_BOOTSTRAP_SECRET: toBase64Url(randomBytes(32)) }),
      VAPID_PRIVATE_KEY: vapid.privateKey,
    };
    const vars = {
      TOWER_PRIMARY_DOMAIN: domain,
      ...(resolvedMailDomain ? { TOWER_MAIL_DOMAIN: resolvedMailDomain } : {}),
      TOWER_APP_NAME: "Cockpit Tower",
      VAPID_PUBLIC_KEY: vapid.publicKey,
      VAPID_SUBJECT: `mailto:ops@${domain}`,
    };

    console.log(
      `\nPlan for ${targetRepo} (mode=${opts.mode}, visibility=${opts.visibility}, env=${opts.envName}):`,
    );
    if (opts.mode === "fork") {
      console.log(
        `  1. gh repo fork ${UPSTREAM_REPO} --org ${targetOwner} --fork-name ${opts.repoName}`,
      );
    } else {
      console.log(
        `  1. gh repo create ${targetRepo} --${opts.visibility} --description "Self-hosted Cockpit Tower workspace"`,
      );
      console.log(
        `  2. Push shared git history from ${UPSTREAM_REPO} to origin (${targetRepo}) and configure upstream remote`,
      );
    }
    console.log(`  3. Ensure GitHub Environment "${opts.envName}" exists on ${targetRepo}`);
    console.log(
      `  4. Upload ${Object.keys(generatedSecrets).length} encrypted secrets via \`gh secret set --env ${opts.envName}\` (values redacted):`,
    );
    console.log(`     - ${Object.keys(generatedSecrets).join(", ")}`);
    console.log(
      `     - Note: TOWER_BOOTSTRAP_SECRET gates first-admin setup on POST /api/v1/auth/bootstrap;`,
    );
    console.log(
      `       TOWER_ENCRYPTION_KEY wraps per-mailbox DEKs for R2 raw MIME & attachment storage.`,
    );
    console.log(
      `  5. Upload ${Object.keys(vars).length} environment variables via \`gh variable set --env ${opts.envName}\`: ${Object.keys(vars).join(", ")}`,
    );

    if (opts.dryRun) {
      console.log("\nDry run complete — no GitHub or git changes were made.");
      return;
    }

    if (opts.mode === "fork") {
      runGh(["repo", "fork", UPSTREAM_REPO, "--org", targetOwner, "--fork-name", opts.repoName]);
    } else {
      runGh([
        "repo",
        "create",
        targetRepo,
        `--${opts.visibility}`,
        "--description",
        "Self-hosted Cockpit Tower workspace",
      ]);
      execFileSync(
        "git",
        ["push", `https://github.com/${targetRepo}.git`, "HEAD:refs/heads/main"],
        { stdio: "inherit" },
      );
    }

    // Create GitHub Environment via REST API
    runGh(["api", "--method", "PUT", `repos/${targetRepo}/environments/${opts.envName}`]);

    for (const [name, value] of Object.entries(generatedSecrets)) {
      if (!value) continue;
      runGh(["secret", "set", name, "--repo", targetRepo, "--env", opts.envName], { input: value });
    }
    for (const [name, value] of Object.entries(vars)) {
      runGh([
        "variable",
        "set",
        name,
        "--repo",
        targetRepo,
        "--env",
        opts.envName,
        "--body",
        value,
      ]);
    }

    console.log(
      `\nDone! Trigger the Deploy workflow in https://github.com/${targetRepo}/actions to provision Cloudflare infra and deploy Cockpit Tower.`,
    );
    if (resolvedMailDomain) {
      console.log(
        `\nOnce the Worker is deployed, configure Cloudflare Email Routing + SPF/DMARC + Catch-All Worker routing for "${resolvedMailDomain}" with:\n` +
          `  pnpm provision:cf -- --mail-only --mail-domain ${resolvedMailDomain}\n` +
          `  (Requires CLOUDFLARE_ACCOUNT_ID and a CLOUDFLARE_API_TOKEN with Zone:Read, Zone Settings:Edit, DNS:Edit, Email Routing Rules:Edit on ${resolvedMailDomain}.)`,
      );
    }
  } finally {
    rl?.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
