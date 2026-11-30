#!/usr/bin/env node
/**
 * FlyCockpit/tower — Offline Operator Disaster Recovery & Cryptographic Ops CLI
 *
 * Pure Node 26 ESM with zero external dependencies (uses `node:crypto` webcrypto).
 *
 * Subcommands:
 *   generate-vapid            Generate fresh P-256 VAPID keypair (base64url)
 *   generate-secrets          Generate fresh 256-bit base64url deployment secrets
 *   verify-audit <path>       Offline SHA-256 hash-chain & sequence verification
 *   escrow-generate-keypair   Generate offline RSA-OAEP-256 custodian keypair
 *   escrow-wrap               Create 2-of-2 RSA-OAEP-256 KEK escrow package
 *   escrow-unwrap             Recover KEK from 2-of-2 escrow package + 2 private keys
 *   break-glass-ip-reset      Validate break-glass inputs & print loopback recovery procedure
 */

import { randomBytes, webcrypto } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const encoder = new TextEncoder();

function readEnv(name) {
  const value = process.env[name];
  return typeof value === "string" ? value : "";
}

function toBase64Url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function fromBase64Url(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("Invalid base64url encoding.");
  }
  return Buffer.from(str, "base64url");
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

async function sha256Hex(input) {
  const data = typeof input === "string" ? encoder.encode(input) : new Uint8Array(input);
  const digest = new Uint8Array(await webcrypto.subtle.digest("SHA-256", data));
  return Array.from(digest)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function toPem(label, derBuffer) {
  const b64 = Buffer.from(derBuffer).toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function fromPem(pemText, expectedLabel) {
  const normalized = pemText.replace(/\r\n/g, "\n").trim();
  const header = `-----BEGIN ${expectedLabel}-----`;
  const footer = `-----END ${expectedLabel}-----`;
  if (!normalized.startsWith(header) || !normalized.endsWith(footer)) {
    throw new Error(`Expected PEM block with "${header}".`);
  }
  const body = normalized
    .slice(header.length, normalized.length - footer.length)
    .replace(/\s+/g, "");
  return Buffer.from(body, "base64");
}

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (arg?.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === "-h") {
      flags.help = true;
    } else if (arg !== undefined) {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function printHelp() {
  console.log(`Cockpit Tower — Offline Operator Disaster Recovery CLI (scripts/tower-ops.mjs)

Usage:
  node scripts/tower-ops.mjs <command> [options]

Commands:
  generate-vapid [--format json|env]
      Generate a fresh P-256 VAPID keypair (uncompressed base64url public key + private scalar).

  generate-secrets [--format json|env]
      Generate fresh 256-bit base64url secrets:
        TOWER_KEK_PRIMARY, TOWER_AUTH_SECRET, TOWER_BOOTSTRAP_SECRET

  verify-audit <path-to-audit-export.json> [--allow-gaps]
      Verify offline SHA-256 hash-chain continuity, sequence monotonicity, and zero tampering.
      Supports JSON arrays, { entries | records | events } objects, and NDJSON exports.

  escrow-generate-keypair [--holder <name>] [--out-dir <dir>] [--bits 4096|2048]
      Generate an offline RSA-OAEP-256 custodian keypair (SPKI public + PKCS#8 private PEM).

  escrow-wrap --kek <b64url-32B> --pub1 <path> --pub2 <path> [--kid <id>] [--out <path>]
      Split a 256-bit KEK into 2-of-2 XOR shares and wrap each share with a custodian's
      RSA-OAEP-256 public key. Requires BOTH custodians to recover.

  escrow-unwrap --package <path> --priv1 <path> --priv2 <path>
      Unwrap both custodian shares with RSA-OAEP-256 private keys, recombine the KEK,
      and verify its cryptographic fingerprint before printing.

  break-glass-ip-reset --dry-run [options]
      Validate break-glass inputs and print the safe loopback IP-lockout reset procedure.
      Options (or env vars):
        --worker-url <https://...>     (env: TOWER_WORKER_URL)
        --bootstrap-secret <secret>    (env: TOWER_BOOTSTRAP_SECRET)
        --admin-email <email>          (env: TOWER_BREAK_GLASS_EMAIL)
        --allow-cidr <cidr>            (env: TOWER_ALLOW_CIDR)
        --totp-code <6-digits>         (optional in --dry-run; required for live execution)

  --help, -h
      Show this usage help.
`);
}

async function cmdGenerateVapid(flags) {
  const kp = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const jwk = await webcrypto.subtle.exportKey("jwk", kp.privateKey);
  if (!jwk.x || !jwk.y || !jwk.d) {
    throw new Error("Failed to export P-256 VAPID JWK coordinates.");
  }
  const uncompressedPub = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, "base64url"),
    Buffer.from(jwk.y, "base64url"),
  ]);
  const publicKey = toBase64Url(uncompressedPub);
  const privateKey = jwk.d;

  if (flags.format === "env") {
    console.log(`VAPID_PUBLIC_KEY=${publicKey}`);
    console.log(`VAPID_PRIVATE_KEY=${privateKey}`);
    return;
  }
  console.log(
    JSON.stringify(
      {
        algorithm: "ECDSA-P256-VAPID",
        publicKey,
        privateKey,
      },
      null,
      2,
    ),
  );
}

function cmdGenerateSecrets(flags) {
  const secrets = {
    TOWER_KEK_PRIMARY: toBase64Url(randomBytes(32)),
    TOWER_AUTH_SECRET: toBase64Url(randomBytes(32)),
    TOWER_BOOTSTRAP_SECRET: toBase64Url(randomBytes(32)),
  };

  if (flags.format === "env") {
    for (const [key, val] of Object.entries(secrets)) {
      console.log(`${key}=${val}`);
    }
    return;
  }
  console.log(JSON.stringify(secrets, null, 2));
}

function parseAuditExportFile(rawText) {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return [];
  }
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) return parsed;
    if (parsed && typeof parsed === "object") {
      if (Array.isArray(parsed.entries)) return parsed.entries;
      if (Array.isArray(parsed.records)) return parsed.records;
      if (Array.isArray(parsed.events)) return parsed.events;
      if (Array.isArray(parsed.auditLog)) return parsed.auditLog;
    }
    throw new Error(
      "Audit export JSON must be an array or an object containing entries/records/events.",
    );
  }
  // Support NDJSON export
  return trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function normalizeAuditEntry(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Audit entry must be a JSON object.");
  }
  const seq = raw.seq;
  const prevHash = raw.prevHash ?? raw.prev_hash;
  const chainHash = raw.chainHash ?? raw.chain_hash;
  const actorPseudonym = raw.actorPseudonym ?? raw.actor_pseudonym;
  const agentId = raw.agentId ?? raw.agent_id ?? null;
  const sponsorUserId = raw.sponsorUserId ?? raw.sponsor_user_id ?? null;
  const credentialId = raw.credentialId ?? raw.credential_id ?? null;
  const action = raw.action;
  const target = raw.target;
  const hasOutcome = raw.outcome !== undefined;
  const outcome = raw.outcome ?? "";
  const createdAt = raw.createdAt ?? raw.created_at;
  const metadataJson =
    typeof raw.metadataJson === "string"
      ? raw.metadataJson
      : typeof raw.metadata_json === "string"
        ? raw.metadata_json
        : JSON.stringify(raw.metadata ?? {});

  return {
    seq,
    prevHash,
    chainHash,
    actorPseudonym,
    agentId,
    sponsorUserId,
    credentialId,
    action,
    target,
    hasOutcome,
    outcome,
    createdAt,
    metadataJson,
  };
}

async function computeAuditEntryHash(entry, schema) {
  if (schema === "db-v1") {
    return sha256Hex(
      [
        entry.prevHash,
        entry.actorPseudonym,
        entry.agentId ?? "",
        entry.sponsorUserId ?? "",
        entry.credentialId ?? "",
        entry.action,
        entry.target,
        entry.outcome,
        entry.metadataJson,
        entry.createdAt,
      ].join("|"),
    );
  }
  return sha256Hex(
    `${entry.prevHash}|${entry.seq}|${entry.actorPseudonym}|${entry.action}|${entry.target}|${entry.createdAt}|${entry.metadataJson}`,
  );
}

async function cmdVerifyAudit(positional, flags) {
  const filePath = positional[0];
  if (!filePath) {
    throw new Error("Usage: verify-audit <path-to-audit-export.json>");
  }

  const rawText = readFileSync(resolve(filePath), "utf8");
  const rawEntries = parseAuditExportFile(rawText);
  const allowGaps = Boolean(flags["allow-gaps"]);

  if (rawEntries.length === 0) {
    console.log(
      JSON.stringify({ valid: true, count: 0, message: "Audit export is empty." }, null, 2),
    );
    return;
  }

  const firstNormalized = normalizeAuditEntry(rawEntries[0]);
  const schema = firstNormalized.hasOutcome ? "db-v1" : "core-v1";
  const validGenesisPrev = new Set(["GENESIS", "0".repeat(64)]);

  let expectedPrev = null;
  let prevSeq = null;
  let headHash = "";
  let firstSeq = 0;
  let lastSeq = 0;

  for (let i = 0; i < rawEntries.length; i++) {
    const entry = normalizeAuditEntry(rawEntries[i]);

    if (typeof entry.seq !== "number" || !Number.isInteger(entry.seq) || entry.seq < 1) {
      console.error(
        JSON.stringify(
          {
            valid: false,
            index: i,
            reason: `Invalid sequence number at index ${i}: ${String(entry.seq)}`,
          },
          null,
          2,
        ),
      );
      process.exit(1);
    }

    if (
      typeof entry.prevHash !== "string" ||
      typeof entry.chainHash !== "string" ||
      typeof entry.actorPseudonym !== "string" ||
      typeof entry.action !== "string" ||
      typeof entry.target !== "string" ||
      typeof entry.createdAt !== "string"
    ) {
      console.error(
        JSON.stringify(
          {
            valid: false,
            brokenAtSeq: entry.seq,
            reason: "Missing required string fields in audit entry.",
          },
          null,
          2,
        ),
      );
      process.exit(1);
    }

    if (i === 0) {
      firstSeq = entry.seq;
      if (!validGenesisPrev.has(entry.prevHash)) {
        console.error(
          JSON.stringify(
            {
              valid: false,
              brokenAtSeq: entry.seq,
              reason: `First audit entry prev_hash must be GENESIS or 64 zeros; got "${entry.prevHash}".`,
            },
            null,
            2,
          ),
        );
        process.exit(1);
      }
    } else {
      if (prevSeq !== null) {
        if (entry.seq <= prevSeq) {
          console.error(
            JSON.stringify(
              {
                valid: false,
                brokenAtSeq: entry.seq,
                reason: `Non-monotonic sequence: ${entry.seq} followed ${prevSeq}.`,
              },
              null,
              2,
            ),
          );
          process.exit(1);
        }
        if (!allowGaps && entry.seq !== prevSeq + 1) {
          console.error(
            JSON.stringify(
              {
                valid: false,
                brokenAtSeq: entry.seq,
                reason: `Sequence gap detected between ${prevSeq} and ${entry.seq}.`,
              },
              null,
              2,
            ),
          );
          process.exit(1);
        }
      }
      if (entry.prevHash !== expectedPrev) {
        console.error(
          JSON.stringify(
            {
              valid: false,
              brokenAtSeq: entry.seq,
              reason: "Hash chain discontinuity: prev_hash does not match previous chain_hash.",
            },
            null,
            2,
          ),
        );
        process.exit(1);
      }
    }

    const expectedChainHash = await computeAuditEntryHash(entry, schema);
    const actualBytes = encoder.encode(entry.chainHash.toLowerCase());
    const expectedBytes = encoder.encode(expectedChainHash.toLowerCase());
    if (!constantTimeEqual(actualBytes, expectedBytes)) {
      console.error(
        JSON.stringify(
          {
            valid: false,
            brokenAtSeq: entry.seq,
            reason: "Tampering detected: recomputed SHA-256 chain_hash does not match entry.",
          },
          null,
          2,
        ),
      );
      process.exit(1);
    }

    expectedPrev = entry.chainHash;
    prevSeq = entry.seq;
    lastSeq = entry.seq;
    headHash = entry.chainHash;
  }

  console.log(
    JSON.stringify(
      {
        valid: true,
        schema,
        count: rawEntries.length,
        firstSeq,
        lastSeq,
        headHash,
      },
      null,
      2,
    ),
  );
}

async function cmdEscrowGenerateKeypair(flags) {
  const holder =
    typeof flags.holder === "string" && flags.holder.trim()
      ? flags.holder.trim().replace(/[^A-Za-z0-9._-]/g, "_")
      : "custodian";
  const bits = Number.parseInt(String(flags.bits ?? "4096"), 10);
  if (bits !== 2048 && bits !== 4096) {
    throw new Error("--bits must be 2048 or 4096 (default: 4096).");
  }

  const keyPair = await webcrypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: bits,
      publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  );

  const spki = await webcrypto.subtle.exportKey("spki", keyPair.publicKey);
  const pkcs8 = await webcrypto.subtle.exportKey("pkcs8", keyPair.privateKey);
  const publicPem = toPem("PUBLIC KEY", spki);
  const privatePem = toPem("PRIVATE KEY", pkcs8);
  const keyFingerprint = await sha256Hex(new Uint8Array(spki));

  if (typeof flags["out-dir"] === "string" && flags["out-dir"].trim()) {
    const outDir = resolve(flags["out-dir"]);
    mkdirSync(outDir, { recursive: true });
    const pubPath = join(outDir, `${holder}.pub.pem`);
    const privPath = join(outDir, `${holder}.priv.pem`);
    writeFileSync(pubPath, publicPem, "utf8");
    writeFileSync(privPath, privatePem, { encoding: "utf8", mode: 0o600 });
    chmodSync(privPath, 0o600);
    console.log(
      JSON.stringify(
        {
          holder,
          algorithm: "RSA-OAEP-256",
          modulusBits: bits,
          keyFingerprint,
          publicKeyPath: pubPath,
          privateKeyPath: privPath,
        },
        null,
        2,
      ),
    );
    return;
  }

  console.log(
    JSON.stringify(
      {
        holder,
        algorithm: "RSA-OAEP-256",
        modulusBits: bits,
        keyFingerprint,
        publicPem,
        privatePem,
      },
      null,
      2,
    ),
  );
}

async function importEscrowPublicKey(pemPath) {
  const pem = readFileSync(resolve(pemPath), "utf8");
  const der = fromPem(pem, "PUBLIC KEY");
  const key = await webcrypto.subtle.importKey(
    "spki",
    der,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  const fingerprint = await sha256Hex(der);
  return { key, fingerprint };
}

async function importEscrowPrivateKey(pemPath) {
  const pem = readFileSync(resolve(pemPath), "utf8");
  const der = fromPem(pem, "PRIVATE KEY");
  return webcrypto.subtle.importKey("pkcs8", der, { name: "RSA-OAEP", hash: "SHA-256" }, false, [
    "decrypt",
  ]);
}

async function computeKekFingerprint(kekBytes) {
  const prefix = encoder.encode("tower-kek-escrow-v1:");
  const combined = new Uint8Array(prefix.length + kekBytes.length);
  combined.set(prefix, 0);
  combined.set(kekBytes, prefix.length);
  return sha256Hex(combined);
}

async function cmdEscrowWrap(flags) {
  const kekB64 = typeof flags.kek === "string" ? flags.kek : readEnv("TOWER_KEK_PRIMARY");
  const pub1Path = flags.pub1;
  const pub2Path = flags.pub2;
  if (!kekB64 || typeof pub1Path !== "string" || typeof pub2Path !== "string") {
    throw new Error(
      "Usage: escrow-wrap --kek <b64url-32B> --pub1 <holder1.pub.pem> --pub2 <holder2.pub.pem> [--kid <id>] [--out <file>]",
    );
  }

  const kekBytes = fromBase64Url(kekB64);
  if (kekBytes.length !== 32) {
    throw new Error(`KEK must be exactly 32 bytes (256-bit); got ${kekBytes.length} bytes.`);
  }

  const holder1 = await importEscrowPublicKey(pub1Path);
  const holder2 = await importEscrowPublicKey(pub2Path);
  if (holder1.fingerprint === holder2.fingerprint) {
    throw new Error("Two-person KEK escrow requires two distinct custodian public keys.");
  }

  // 2-of-2 cryptographically random XOR secret split
  const share1 = randomBytes(32);
  const share2 = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    share2[i] = (kekBytes[i] ?? 0) ^ (share1[i] ?? 0);
  }

  const wrapped1 = await webcrypto.subtle.encrypt({ name: "RSA-OAEP" }, holder1.key, share1);
  const wrapped2 = await webcrypto.subtle.encrypt({ name: "RSA-OAEP" }, holder2.key, share2);

  const pkg = {
    version: 1,
    algorithm: "RSA-OAEP-256+XOR-2of2",
    kid: typeof flags.kid === "string" && flags.kid.trim() ? flags.kid.trim() : "kek-primary",
    createdAt: new Date().toISOString(),
    kekFingerprint: await computeKekFingerprint(kekBytes),
    shares: [
      {
        index: 1,
        keyFingerprint: holder1.fingerprint,
        wrappedShare: toBase64Url(new Uint8Array(wrapped1)),
      },
      {
        index: 2,
        keyFingerprint: holder2.fingerprint,
        wrappedShare: toBase64Url(new Uint8Array(wrapped2)),
      },
    ],
  };

  const json = `${JSON.stringify(pkg, null, 2)}\n`;
  if (typeof flags.out === "string" && flags.out.trim()) {
    const outPath = resolve(flags.out);
    writeFileSync(outPath, json, "utf8");
    console.log(
      JSON.stringify(
        {
          written: outPath,
          kid: pkg.kid,
          kekFingerprint: pkg.kekFingerprint,
          custodians: [holder1.fingerprint.slice(0, 16), holder2.fingerprint.slice(0, 16)],
        },
        null,
        2,
      ),
    );
    return;
  }

  console.log(json);
}

async function cmdEscrowUnwrap(flags) {
  const pkgPath = flags.package;
  const priv1Path = flags.priv1;
  const priv2Path = flags.priv2;
  if (
    typeof pkgPath !== "string" ||
    typeof priv1Path !== "string" ||
    typeof priv2Path !== "string"
  ) {
    throw new Error(
      "Usage: escrow-unwrap --package <escrow.json> --priv1 <holder1.priv.pem> --priv2 <holder2.priv.pem>",
    );
  }

  const pkg = JSON.parse(readFileSync(resolve(pkgPath), "utf8"));
  if (
    pkg.version !== 1 ||
    pkg.algorithm !== "RSA-OAEP-256+XOR-2of2" ||
    !Array.isArray(pkg.shares) ||
    pkg.shares.length !== 2
  ) {
    throw new Error("Unsupported or malformed KEK escrow package.");
  }

  const priv1 = await importEscrowPrivateKey(priv1Path);
  const priv2 = await importEscrowPrivateKey(priv2Path);

  const share1Buf = new Uint8Array(
    await webcrypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      priv1,
      fromBase64Url(pkg.shares[0].wrappedShare),
    ),
  );
  const share2Buf = new Uint8Array(
    await webcrypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      priv2,
      fromBase64Url(pkg.shares[1].wrappedShare),
    ),
  );

  if (share1Buf.length !== 32 || share2Buf.length !== 32) {
    throw new Error("Decrypted KEK share length is invalid.");
  }

  const recovered = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    recovered[i] = (share1Buf[i] ?? 0) ^ (share2Buf[i] ?? 0);
  }

  const recomputedFingerprint = await computeKekFingerprint(recovered);
  if (
    !constantTimeEqual(
      encoder.encode(recomputedFingerprint),
      encoder.encode(String(pkg.kekFingerprint ?? "")),
    )
  ) {
    throw new Error(
      "Recovered KEK failed fingerprint verification (wrong keys or tampered package).",
    );
  }

  console.log(
    JSON.stringify(
      {
        version: 1,
        kid: pkg.kid,
        kek: toBase64Url(recovered),
        kekFingerprint: recomputedFingerprint,
        verified: true,
      },
      null,
      2,
    ),
  );
}

function isValidCidr(value) {
  const parts = value.split("/");
  if (parts.length !== 2) return false;
  const [ip, prefixStr] = parts;
  if (!ip || !prefixStr || !/^\d{1,3}$/.test(prefixStr)) return false;
  const prefix = Number.parseInt(prefixStr, 10);
  if (ip.includes(":")) {
    return prefix >= 0 && prefix <= 128 && /^[0-9a-fA-F:]+$/.test(ip);
  }
  const octets = ip.split(".");
  if (octets.length !== 4) return false;
  for (const oct of octets) {
    if (!/^(0|[1-9]\d{0,2})$/.test(oct)) return false;
    const n = Number.parseInt(oct, 10);
    if (n < 0 || n > 255) return false;
  }
  return prefix >= 0 && prefix <= 32;
}

function cmdBreakGlassIpReset(flags) {
  const dryRun = Boolean(flags["dry-run"]);
  const workerUrl =
    typeof flags["worker-url"] === "string"
      ? flags["worker-url"].trim()
      : readEnv("TOWER_WORKER_URL").trim();
  const bootstrapSecret =
    typeof flags["bootstrap-secret"] === "string"
      ? flags["bootstrap-secret"].trim()
      : readEnv("TOWER_BOOTSTRAP_SECRET").trim();
  const adminEmail =
    typeof flags["admin-email"] === "string"
      ? flags["admin-email"].trim()
      : readEnv("TOWER_BREAK_GLASS_EMAIL").trim();
  const allowCidr =
    typeof flags["allow-cidr"] === "string"
      ? flags["allow-cidr"].trim()
      : readEnv("TOWER_ALLOW_CIDR").trim();
  const totpCode = typeof flags["totp-code"] === "string" ? flags["totp-code"].trim() : "";

  const validationErrors = [];
  const missingInputs = [];

  if (!workerUrl) {
    missingInputs.push("--worker-url (or TOWER_WORKER_URL)");
  } else {
    try {
      const parsed = new URL(workerUrl);
      const isLoopback =
        parsed.hostname === "127.0.0.1" ||
        parsed.hostname === "localhost" ||
        parsed.hostname === "::1";
      if (parsed.protocol !== "https:" && !isLoopback) {
        validationErrors.push(
          "worker-url must use https:// (or loopback http://127.0.0.1 for local tunnel).",
        );
      }
    } catch {
      validationErrors.push("worker-url is not a valid URL.");
    }
  }

  if (!bootstrapSecret) {
    missingInputs.push("--bootstrap-secret (or TOWER_BOOTSTRAP_SECRET)");
  } else if (bootstrapSecret.length < 24) {
    validationErrors.push("bootstrap-secret must be at least 24 characters.");
  }

  if (!adminEmail) {
    missingInputs.push("--admin-email (or TOWER_BREAK_GLASS_EMAIL)");
  } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(adminEmail)) {
    validationErrors.push("admin-email must be a valid email address.");
  }

  if (allowCidr && !isValidCidr(allowCidr)) {
    validationErrors.push("allow-cidr must be a valid IPv4 or IPv6 CIDR (e.g. 203.0.113.10/32).");
  }

  if (totpCode && !/^\d{6}$/.test(totpCode)) {
    validationErrors.push("totp-code must be a 6-digit RFC 6238 code.");
  }

  if (validationErrors.length > 0) {
    console.error("Break-glass IP reset input validation failed:");
    for (const err of validationErrors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  if (!dryRun) {
    if (missingInputs.length > 0 || !totpCode || !flags["confirm-break-glass"]) {
      console.error(
        "Refusing to run break-glass IP reset without --dry-run unless all required inputs, --totp-code, and --confirm-break-glass are explicitly provided.",
      );
      if (missingInputs.length > 0) {
        console.error(`Missing: ${missingInputs.join(", ")}`);
      }
      process.exit(1);
    }
    console.error(
      "Live network mutation is intentionally handled via the loopback Worker break-glass runbook; re-run with --dry-run to view the verified operator procedure.",
    );
    process.exit(1);
  }

  console.log("=== Cockpit Tower Break-Glass IP-Lockout Reset (DRY RUN) ===\n");
  console.log("Input check (secret values are never printed):");
  console.log(`  - worker-url:       ${workerUrl || "<not provided>"}`);
  console.log(`  - admin-email:      ${adminEmail || "<not provided>"}`);
  console.log(
    `  - bootstrap-secret: ${bootstrapSecret ? "[REDACTED: present]" : "<not provided>"}`,
  );
  console.log(`  - allow-cidr:       ${allowCidr || "<reset org/admin allowlist to open>"}`);
  console.log(
    `  - totp-code:        ${totpCode ? "[REDACTED: 6 digits]" : "<prompt at execution>"}`,
  );
  if (missingInputs.length > 0) {
    console.log(`\nRequired before live recovery:\n  - ${missingInputs.join("\n  - ")}`);
  } else {
    console.log("\nAll required break-glass inputs validated cleanly.");
  }

  console.log(`
Safe Loopback IP-Lockout Recovery Procedure:
  1. Confirm you have Cloudflare account access (wrangler auth) and the bootstrap super-admin's
     local password + active TOTP / Passkey authenticator (break-glass bypasses external IdPs and
     BYOK, never MFA).
  2. Start an isolated local Worker tunnel / loopback session bound strictly to 127.0.0.1:
       pnpm --filter web exec wrangler dev --remote --ip 127.0.0.1 --port 8787
  3. Submit the authenticated break-glass reset against loopback using the operator secret,
     bootstrap admin password, and fresh 6-digit TOTP code:
       POST http://127.0.0.1:8787/api/v1/admin/break-glass/ip-reset
       Headers:
         x-tower-bootstrap-secret: $TOWER_BOOTSTRAP_SECRET
       Body:
         { "email": "${adminEmail || "admin@example.com"}", "allowCidr": ${allowCidr ? JSON.stringify(allowCidr) : "null"}, "totpCode": "<6-digit-code>" }
  4. Verify an immutable "break_glass.ip_reset" entry was appended to the hash-chained audit_log
     and run \`node scripts/tower-ops.mjs verify-audit <export.json>\`.
  5. Stop the loopback tunnel and immediately rotate TOWER_BOOTSTRAP_SECRET via Cloudflare secrets.

Dry run complete — zero network requests or state changes were made.`);
}

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === "--help" || command === "-h" || command === "help") {
    printHelp();
    return;
  }

  const { positional, flags } = parseFlags(rest);
  if (flags.help) {
    printHelp();
    return;
  }

  switch (command) {
    case "generate-vapid":
      await cmdGenerateVapid(flags);
      break;
    case "generate-secrets":
      cmdGenerateSecrets(flags);
      break;
    case "verify-audit":
      await cmdVerifyAudit(positional, flags);
      break;
    case "escrow-generate-keypair":
      await cmdEscrowGenerateKeypair(flags);
      break;
    case "escrow-wrap":
      await cmdEscrowWrap(flags);
      break;
    case "escrow-unwrap":
      await cmdEscrowUnwrap(flags);
      break;
    case "break-glass-ip-reset":
      cmdBreakGlassIpReset(flags);
      break;
    default:
      console.error(`Unknown command "${command}". Run with --help for usage.`);
      process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
