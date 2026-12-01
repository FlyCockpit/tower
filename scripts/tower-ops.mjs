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
 *   break-glass-ip-reset      Execute (or --dry-run validate) live break-glass IP allowlist reset
 *   imap-import               Live TLS IMAP importer -> mboxrd batches -> Tower /api/v1/mail/import/mbox
 *   backup-restore            Trigger & verify Tower /api/v1/backups/restore (dry_run or isolated)
 */

import { randomBytes, webcrypto } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import tls from "node:tls";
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

  break-glass-ip-reset [--dry-run] [options]
      Call POST <url>/api/v1/admin/break-glass/ip-reset (or validate with --dry-run).
      Options (or env vars; prompted interactively on TTY if omitted):
        --url <https://...>            (alias: --worker-url; env: TOWER_WORKER_URL)
        --bootstrap-secret <secret>    (env: TOWER_BOOTSTRAP_SECRET)
        --email <email>                (alias: --admin-email; env: TOWER_BREAK_GLASS_EMAIL)
        --password <password>          (env: TOWER_BREAK_GLASS_PASSWORD)
        --totp <6-digits>              (optional; alias: --totp-code)
        --allow-cidr <cidr>            (optional; env: TOWER_ALLOW_CIDR)
        --allow-local                  (allow loopback http:// url for local testing)
        --dry-run                      (validate inputs & print procedure without network call)

  imap-import --host <imap-host> --user <email> --password <pass> --worker-url <url> [options]
      Connect directly over TLS (default port 993) to an external IMAP server, stream folders via
      UID FETCH 1:* (FLAGS INTERNALDATE BODY.PEEK[]), pack into mboxrd batches, and upload to
      Tower's POST /api/v1/mail/import/mbox with zero credential persistence.
      Private/loopback IMAP hosts are rejected unless --allow-local is passed.
      Options:
        --port <993>                   (env: IMAP_PORT)
        --folder <name>                (optional single folder filter; defaults to all folders)
        --mailbox-id <id>              (optional Tower mailboxId)
        --target-folder-id <id>        (optional Tower folderId)
        --batch-size <25>              (messages per mboxrd upload batch, 1-100)
        --token <bearer>               (env: TOWER_API_TOKEN)
        --tower-user <email>           (optional Basic auth user; env: TOWER_USER)
        --tower-password <pass>        (optional Basic auth password; env: TOWER_PASSWORD)
        --allow-local                  (allow loopback/private hosts for local testing)
        --insecure-tls                 (only valid with --allow-local for self-signed test certs)
        --dry-run                      (fetch & pack mboxrd batches without uploading)

  backup-restore --worker-url <url> (--backup-id <id> | --key <r2-key>) [options]
      Invoke Tower's POST /api/v1/backups/restore in dry_run or isolated mode and report the
      verified manifest, table row counts, and GDPR deletion-ledger replay summary.
      Options:
        --mode <dry_run|isolated>      (default: dry_run)
        --token <bearer>               (env: TOWER_API_TOKEN)
        --tower-user <email>           (optional Basic auth user; env: TOWER_USER)
        --tower-password <pass>        (optional Basic auth password; env: TOWER_PASSWORD)
        --allow-local                  (allow loopback http:// worker-url)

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

async function promptInteractiveValue(promptText, { secret = false } = {}) {
  if (!process.stdin.isTTY || !process.stderr.isTTY) {
    return "";
  }
  if (secret && typeof process.stdin.setRawMode === "function") {
    return await new Promise((resolvePrompt) => {
      process.stderr.write(promptText);
      const wasRaw = Boolean(process.stdin.isRaw);
      process.stdin.setRawMode(true);
      process.stdin.resume();
      let value = "";
      const onData = (chunk) => {
        const str = chunk.toString("utf8");
        for (const ch of str) {
          if (ch === "\r" || ch === "\n") {
            process.stdin.setRawMode(wasRaw);
            process.stdin.pause();
            process.stdin.off("data", onData);
            process.stderr.write("\n");
            resolvePrompt(value.trim());
            return;
          }
          if (ch === "\u0003") {
            process.stdin.setRawMode(wasRaw);
            process.stdin.off("data", onData);
            process.stderr.write("\n");
            process.exit(130);
          }
          if (ch === "\u007f" || ch === "\b") {
            value = value.slice(0, -1);
          } else {
            value += ch;
          }
        }
      };
      process.stdin.on("data", onData);
    });
  }
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const answer = await rl.question(promptText);
    return answer.trim();
  } finally {
    rl.close();
  }
}

export async function executeBreakGlassIpReset(input, fetchImpl = fetch) {
  const allowLocal = Boolean(input.allowLocal);
  const baseUrl = validateTowerWorkerUrl(String(input.url ?? "").trim(), allowLocal);
  const bootstrapSecret = String(input.bootstrapSecret ?? "").trim();
  const email = String(input.email ?? "").trim();
  const password = String(input.password ?? "");
  const totp = String(input.totp ?? "").trim();
  const allowCidr = String(input.allowCidr ?? "").trim();

  if (!bootstrapSecret || bootstrapSecret.length < 16) {
    throw new Error("bootstrap-secret must be at least 16 characters.");
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error("email must be a valid email address.");
  }
  if (!password) {
    throw new Error("password is required for live break-glass IP reset.");
  }
  if (allowCidr && !isValidCidr(allowCidr)) {
    throw new Error("allow-cidr must be a valid IPv4 or IPv6 CIDR (e.g. 203.0.113.10/32).");
  }
  if (totp && !/^\d{6}$/.test(totp)) {
    throw new Error("totp must be a 6-digit RFC 6238 code.");
  }

  const resp = await fetchImpl(`${baseUrl}/api/v1/admin/break-glass/ip-reset`, {
    method: "POST",
    redirect: "error",
    headers: {
      "Content-Type": "application/json",
      "x-tower-bootstrap-secret": bootstrapSecret,
    },
    body: JSON.stringify({
      bootstrapSecret,
      email,
      password,
      ...(totp ? { totpCode: totp } : {}),
      ...(allowCidr ? { allowCidr } : {}),
    }),
  });

  const text = await resp.text();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = { raw: text };
  }
  return { ok: resp.ok, status: resp.status, body: parsed };
}

async function cmdBreakGlassIpReset(flags) {
  const dryRun = Boolean(flags["dry-run"]);
  const allowLocal = Boolean(flags["allow-local"]);

  let workerUrl =
    typeof flags.url === "string" && flags.url.trim()
      ? flags.url.trim()
      : typeof flags["worker-url"] === "string" && flags["worker-url"].trim()
        ? flags["worker-url"].trim()
        : (readEnv("TOWER_WORKER_URL") || readEnv("TOWER_UPSTREAM_URL")).trim();
  let bootstrapSecret =
    typeof flags["bootstrap-secret"] === "string" && flags["bootstrap-secret"].trim()
      ? flags["bootstrap-secret"].trim()
      : readEnv("TOWER_BOOTSTRAP_SECRET").trim();
  let adminEmail =
    typeof flags.email === "string" && flags.email.trim()
      ? flags.email.trim()
      : typeof flags["admin-email"] === "string" && flags["admin-email"].trim()
        ? flags["admin-email"].trim()
        : readEnv("TOWER_BREAK_GLASS_EMAIL").trim();
  let password =
    typeof flags.password === "string" && flags.password
      ? flags.password
      : readEnv("TOWER_BREAK_GLASS_PASSWORD");
  const allowCidr =
    typeof flags["allow-cidr"] === "string"
      ? flags["allow-cidr"].trim()
      : readEnv("TOWER_ALLOW_CIDR").trim();
  let totpCode =
    typeof flags.totp === "string" && flags.totp.trim()
      ? flags.totp.trim()
      : typeof flags["totp-code"] === "string"
        ? flags["totp-code"].trim()
        : "";

  if (!dryRun && process.stdin.isTTY && process.stderr.isTTY) {
    if (!workerUrl) workerUrl = await promptInteractiveValue("Tower URL (https://...): ");
    if (!bootstrapSecret) {
      bootstrapSecret = await promptInteractiveValue("Bootstrap secret: ", { secret: true });
    }
    if (!adminEmail) adminEmail = await promptInteractiveValue("Bootstrap admin email: ");
    if (!password) password = await promptInteractiveValue("Admin password: ", { secret: true });
    if (!totpCode) {
      totpCode = await promptInteractiveValue("TOTP code (optional, 6 digits): ", { secret: true });
    }
  }

  const validationErrors = [];
  const missingInputs = [];

  let normalizedUrl = "";
  if (!workerUrl) {
    missingInputs.push("--url (or --worker-url / TOWER_WORKER_URL)");
  } else {
    try {
      normalizedUrl = validateTowerWorkerUrl(workerUrl, allowLocal || dryRun);
    } catch (err) {
      validationErrors.push(err instanceof Error ? err.message : String(err));
    }
  }

  if (!bootstrapSecret) {
    missingInputs.push("--bootstrap-secret (or TOWER_BOOTSTRAP_SECRET)");
  } else if (bootstrapSecret.length < 16) {
    validationErrors.push("bootstrap-secret must be at least 16 characters.");
  }

  if (!adminEmail) {
    missingInputs.push("--email (or --admin-email / TOWER_BREAK_GLASS_EMAIL)");
  } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(adminEmail)) {
    validationErrors.push("email must be a valid email address.");
  }

  if (!dryRun && !password) {
    missingInputs.push("--password (or TOWER_BREAK_GLASS_PASSWORD)");
  }

  if (allowCidr && !isValidCidr(allowCidr)) {
    validationErrors.push("allow-cidr must be a valid IPv4 or IPv6 CIDR (e.g. 203.0.113.10/32).");
  }

  if (totpCode && !/^\d{6}$/.test(totpCode)) {
    validationErrors.push("totp must be a 6-digit RFC 6238 code.");
  }

  if (validationErrors.length > 0) {
    console.error("Break-glass IP reset input validation failed:");
    for (const err of validationErrors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  if (!dryRun) {
    if (missingInputs.length > 0) {
      console.error("Missing required inputs for break-glass IP reset:");
      for (const item of missingInputs) {
        console.error(`  - ${item}`);
      }
      process.exit(1);
    }

    const result = await executeBreakGlassIpReset({
      url: normalizedUrl,
      bootstrapSecret,
      email: adminEmail,
      password,
      totp: totpCode,
      allowCidr,
      allowLocal,
    });

    if (!result.ok) {
      console.error(
        JSON.stringify(
          {
            ok: false,
            status: result.status,
            error: result.body?.error ?? result.body?.code ?? "Break-glass IP reset failed",
          },
          null,
          2,
        ),
      );
      process.exit(1);
    }

    console.log(
      JSON.stringify(
        {
          ok: true,
          status: result.status,
          url: `${normalizedUrl}/api/v1/admin/break-glass/ip-reset`,
          email: adminEmail,
          allowCidr: allowCidr || null,
          result: result.body,
        },
        null,
        2,
      ),
    );
    return;
  }

  console.log("=== Cockpit Tower Break-Glass IP-Lockout Reset (DRY RUN) ===\n");
  console.log("Input check (secret values are never printed):");
  console.log(`  - url:              ${workerUrl || "<not provided>"}`);
  console.log(`  - email:            ${adminEmail || "<not provided>"}`);
  console.log(
    `  - bootstrap-secret: ${bootstrapSecret ? "[REDACTED: present]" : "<not provided>"}`,
  );
  console.log(`  - password:         ${password ? "[REDACTED: present]" : "<not provided>"}`);
  console.log(`  - allow-cidr:       ${allowCidr || "<reset org/admin allowlist to open>"}`);
  console.log(
    `  - totp:             ${totpCode ? "[REDACTED: 6 digits]" : "<optional / prompt at execution>"}`,
  );
  if (missingInputs.length > 0) {
    console.log(`\nRequired before live recovery:\n  - ${missingInputs.join("\n  - ")}`);
  } else {
    console.log("\nAll required break-glass inputs validated cleanly.");
  }

  console.log(`
Safe Loopback IP-Lockout Recovery Procedure:
  1. Confirm you have Cloudflare account access (wrangler auth) and the bootstrap super-admin's
     local password + active TOTP authenticator (break-glass bypasses external IdPs and BYOK).
  2. Start an isolated local Worker tunnel / loopback session bound strictly to 127.0.0.1:
       pnpm --filter web exec wrangler dev --remote --ip 127.0.0.1 --port 8787
  3. Run live break-glass reset (never logs secrets):
       node scripts/tower-ops.mjs break-glass-ip-reset \\
         --url "${normalizedUrl || "http://127.0.0.1:8787"}" --allow-local \\
         --email "${adminEmail || "admin@example.com"}" \\
         ${allowCidr ? `--allow-cidr "${allowCidr}"` : ""}
  4. Verify an immutable "break_glass.ip_reset" entry was appended to the hash-chained audit_log
     and run \`node scripts/tower-ops.mjs verify-audit <export.json>\`.
  5. Stop the loopback tunnel and immediately rotate TOWER_BOOTSTRAP_SECRET via Cloudflare secrets.

Dry run complete — zero network requests or state changes were made.`);
}

const MAX_IMAP_LINE_BYTES = 64 * 1024;
const MAX_IMAP_LITERAL_BYTES = 25 * 1024 * 1024;
const MAX_IMAP_COMMAND_BYTES = 64 * 1024 * 1024;
const IMAP_CONNECT_TIMEOUT_MS = 15_000;
const IMAP_READ_TIMEOUT_MS = 30_000;

function parseIpv4ToBytes(ip) {
  if (isIP(ip) !== 4) return null;
  const parts = ip.split(".").map((s) => Number.parseInt(s, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return new Uint8Array(parts);
}

function isPrivateOrReservedIpv4Bytes(bytes) {
  if (bytes?.length !== 4) return true;
  const [a, b, c] = bytes;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && (b & 0xc0) === 64) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // Link-local 169.254.0.0/16
  if (a === 172 && (b & 0xf0) === 16) return true; // RFC 1918 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 192 && b === 168) return true; // RFC 1918 192.168.0.0/16
  if (a === 198 && (b & 0xfe) === 18) return true; // Benchmarking 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function parseIpv6ToBytes(ip) {
  if (isIP(ip) !== 6) return null;
  let working = ip.toLowerCase();

  // Convert embedded dotted-quad IPv4 tail (e.g. ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:10.0.0.1)
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const v4Bytes = parseIpv4ToBytes(working.slice(lastColon + 1));
    if (!v4Bytes) return null;
    const hi = ((v4Bytes[0] << 8) | v4Bytes[1]).toString(16);
    const lo = ((v4Bytes[2] << 8) | v4Bytes[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = working.split("::");
  if (doubleColonParts.length > 2) return null;

  let groups;
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(":") : [];
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...new Array(missing).fill("0"), ...right];
  } else {
    groups = working.split(":");
    if (groups.length !== 8) return null;
  }

  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const seg = groups[i];
    if (!seg || !/^[0-9a-f]{1,4}$/.test(seg)) return null;
    const val = Number.parseInt(seg, 16);
    bytes[i * 2] = (val >> 8) & 0xff;
    bytes[i * 2 + 1] = val & 0xff;
  }
  return bytes;
}

function isPrivateOrReservedIpv6Bytes(bytes) {
  if (bytes?.length !== 16) return true;

  // ::/96 (includes ::/128 unspecified, ::1/128 loopback, and deprecated IPv4-compatible ::w.x.y.z)
  let first12Zero = true;
  for (let i = 0; i < 12; i++) {
    if (bytes[i] !== 0) {
      first12Zero = false;
      break;
    }
  }
  if (first12Zero) return true;

  // ::ffff:0:0/96 (IPv4-mapped IPv6, catching ::ffff:127.0.0.1, ::ffff:7f00:1, 0:0:0:0:0:ffff:10.0.0.1, etc.)
  let first10Zero = true;
  for (let i = 0; i < 10; i++) {
    if (bytes[i] !== 0) {
      first10Zero = false;
      break;
    }
  }
  if (first10Zero && bytes[10] === 0xff && bytes[11] === 0xff) {
    return isPrivateOrReservedIpv4Bytes(bytes.subarray(12, 16));
  }

  // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated)
  let first8Zero = true;
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== 0) {
      first8Zero = false;
      break;
    }
  }
  if (first8Zero && bytes[8] === 0xff && bytes[9] === 0xff && bytes[10] === 0 && bytes[11] === 0) {
    return isPrivateOrReservedIpv4Bytes(bytes.subarray(12, 16));
  }

  // 64:ff9b::/96 (NAT64 well-known prefix) & 64:ff9b:1::/48 (local-use NAT64)
  if (bytes[0] === 0x00 && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b) {
    if (bytes[4] === 0x00 && bytes[5] === 0x01) return true;
    let mid6Zero = true;
    for (let i = 4; i < 12; i++) {
      if (bytes[i] !== 0) {
        mid6Zero = false;
        break;
      }
    }
    if (mid6Zero) {
      return isPrivateOrReservedIpv4Bytes(bytes.subarray(12, 16));
    }
  }

  // 100::/64 (Discard-only)
  if (
    bytes[0] === 0x01 &&
    bytes[1] === 0x00 &&
    bytes[2] === 0 &&
    bytes[3] === 0 &&
    bytes[4] === 0 &&
    bytes[5] === 0 &&
    bytes[6] === 0 &&
    bytes[7] === 0
  ) {
    return true;
  }

  // 2001:db8::/32 (Documentation) & 2001:0000::/32 (Teredo)
  if (bytes[0] === 0x20 && bytes[1] === 0x01) {
    if (bytes[2] === 0x0d && bytes[3] === 0xb8) return true;
    if (bytes[2] === 0x00 && bytes[3] === 0x00) return true;
  }

  // 2002::/16 (6to4 embeds IPv4 in bytes 2..6)
  if (bytes[0] === 0x20 && bytes[1] === 0x02) {
    return isPrivateOrReservedIpv4Bytes(bytes.subarray(2, 6));
  }

  // fc00::/7 (Unique Local Address)
  if ((bytes[0] & 0xfe) === 0xfc) return true;

  // fe80::/10 (Link-local) & fec0::/10 (Deprecated site-local)
  if (bytes[0] === 0xfe && ((bytes[1] & 0xc0) === 0x80 || (bytes[1] & 0xc0) === 0xc0)) {
    return true;
  }

  // ff00::/8 (Multicast)
  if (bytes[0] === 0xff) return true;

  return false;
}

export function isPrivateOrReservedIp(ip) {
  let normalized = String(ip ?? "")
    .trim()
    .toLowerCase();
  if (normalized.startsWith("[") && normalized.endsWith("]")) {
    normalized = normalized.slice(1, -1);
  }
  if (!normalized || normalized.includes("%")) {
    return true;
  }
  const family = isIP(normalized);
  if (family === 4) {
    const bytes = parseIpv4ToBytes(normalized);
    return !bytes || isPrivateOrReservedIpv4Bytes(bytes);
  }
  if (family === 6) {
    const bytes = parseIpv6ToBytes(normalized);
    return !bytes || isPrivateOrReservedIpv6Bytes(bytes);
  }
  return true;
}

async function resolveSafeImapTarget(host, allowLocal) {
  const trimmed = host.trim();
  if (!trimmed) {
    throw new Error("IMAP --host is required.");
  }
  const unbracketed =
    trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  const lower = unbracketed.toLowerCase();

  const literalFamily = isIP(unbracketed);
  if (literalFamily !== 0) {
    if (!allowLocal && isPrivateOrReservedIp(unbracketed)) {
      throw new Error(
        `Refusing private/loopback IMAP IP "${host}". Pass --allow-local explicitly for local testing.`,
      );
    }
    return {
      connectHost: unbracketed,
      servername: undefined,
      family: literalFamily,
    };
  }

  if (
    !allowLocal &&
    (lower === "localhost" ||
      lower.endsWith(".localhost") ||
      lower.endsWith(".local") ||
      lower.endsWith(".internal"))
  ) {
    throw new Error(
      `Refusing private/loopback IMAP host "${host}". Pass --allow-local explicitly for local testing.`,
    );
  }

  const resolved = await dnsLookup(unbracketed, { all: true, verbatim: true });
  if (!resolved.length) {
    throw new Error(`Unable to resolve IMAP host "${host}".`);
  }

  if (!allowLocal) {
    for (const record of resolved) {
      if (isPrivateOrReservedIp(record.address)) {
        throw new Error(
          `Refusing IMAP host "${host}" resolving to private/loopback IP ${record.address}. Pass --allow-local explicitly for local testing.`,
        );
      }
    }
  }

  const chosen = resolved[0];
  return {
    connectHost: chosen.address,
    servername: unbracketed,
    family: chosen.family,
  };
}

function buildTowerAuthHeaders(flags) {
  const token =
    typeof flags.token === "string" && flags.token.trim()
      ? flags.token.trim()
      : readEnv("TOWER_API_TOKEN").trim();
  if (token) {
    return { Authorization: `Bearer ${token}` };
  }
  const user =
    typeof flags["tower-user"] === "string" && flags["tower-user"].trim()
      ? flags["tower-user"].trim()
      : readEnv("TOWER_USER").trim();
  const password =
    typeof flags["tower-password"] === "string" && flags["tower-password"]
      ? flags["tower-password"]
      : readEnv("TOWER_PASSWORD");
  if (user && password) {
    return {
      Authorization: `Basic ${Buffer.from(`${user}:${password}`, "utf8").toString("base64")}`,
    };
  }
  return {};
}

function validateTowerWorkerUrl(rawUrl, allowLocal) {
  if (!rawUrl) {
    throw new Error("Missing --worker-url (or TOWER_WORKER_URL / TOWER_UPSTREAM_URL).");
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid --worker-url: ${rawUrl}`);
  }
  const isLoopback =
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "localhost" ||
    parsed.hostname === "::1" ||
    parsed.hostname === "[::1]";
  if (parsed.protocol !== "https:" && !(allowLocal && isLoopback)) {
    throw new Error(
      "worker-url must use https:// (or loopback http:// with --allow-local for local tests).",
    );
  }
  return rawUrl.replace(/\/+$/, "");
}

function quoteImapString(str) {
  return `"${String(str).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

class ImapTlsClient {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
    this.closed = false;
    this.error = null;
    this.tagSeq = 0;

    socket.on("data", (chunk) => {
      if (this.buffer.length + chunk.length > MAX_IMAP_LITERAL_BYTES + MAX_IMAP_LINE_BYTES) {
        this.error = new Error("IMAP receive buffer exceeded maximum allowed size.");
        this.closed = true;
        socket.destroy(this.error);
        this.#wake();
        return;
      }
      this.buffer =
        this.buffer.length === 0 ? Buffer.from(chunk) : Buffer.concat([this.buffer, chunk]);
      this.#wake();
    });
    socket.on("error", (err) => {
      this.error = err;
      this.closed = true;
      this.#wake();
    });
    socket.on("close", () => {
      this.closed = true;
      this.#wake();
    });
  }

  static connect({ host, port, servername, family, rejectUnauthorized }) {
    return new Promise((resolveConn, rejectConn) => {
      let settled = false;
      const socket = tls.connect(
        {
          host,
          port,
          ...(family ? { family } : {}),
          servername: servername && !isIP(servername) ? servername : undefined,
          rejectUnauthorized,
        },
        () => {
          if (settled) return;
          settled = true;
          clearTimeout(connectTimer);
          resolveConn(new ImapTlsClient(socket));
        },
      );
      const connectTimer = setTimeout(() => {
        if (settled) return;
        settled = true;
        const err = new Error(`IMAP TLS connection timed out after ${IMAP_CONNECT_TIMEOUT_MS}ms.`);
        socket.destroy(err);
        rejectConn(err);
      }, IMAP_CONNECT_TIMEOUT_MS);
      socket.once("error", (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(connectTimer);
        rejectConn(err);
      });
    });
  }

  #wake() {
    const list = this.waiters.splice(0, this.waiters.length);
    for (const fn of list) fn();
  }

  async #waitForData(timeoutMs = IMAP_READ_TIMEOUT_MS) {
    if (this.error) throw this.error;
    if (this.closed) throw new Error("IMAP TLS connection closed unexpectedly.");
    await new Promise((res, rej) => {
      const onWake = () => {
        clearTimeout(timer);
        res();
      };
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(onWake);
        if (idx !== -1) this.waiters.splice(idx, 1);
        const err = new Error(`IMAP socket read timed out after ${timeoutMs}ms.`);
        this.error = err;
        this.closed = true;
        this.socket.destroy(err);
        rej(err);
      }, timeoutMs);
      this.waiters.push(onWake);
    });
    if (this.error) throw this.error;
  }

  async readLine() {
    while (true) {
      const nl = this.buffer.indexOf(0x0a);
      if (nl !== -1) {
        if (nl > MAX_IMAP_LINE_BYTES) {
          this.close();
          throw new Error(`IMAP response line exceeds ${MAX_IMAP_LINE_BYTES} byte limit.`);
        }
        const lineBuf = this.buffer.subarray(0, nl);
        this.buffer = Buffer.from(this.buffer.subarray(nl + 1));
        const stripped =
          lineBuf.length > 0 && lineBuf[lineBuf.length - 1] === 0x0d
            ? lineBuf.subarray(0, lineBuf.length - 1)
            : lineBuf;
        return stripped.toString("utf8");
      }
      if (this.buffer.length > MAX_IMAP_LINE_BYTES) {
        this.close();
        throw new Error(`IMAP response line exceeds ${MAX_IMAP_LINE_BYTES} byte limit.`);
      }
      await this.#waitForData();
    }
  }

  async readExact(byteCount) {
    if (!Number.isInteger(byteCount) || byteCount < 0 || byteCount > MAX_IMAP_LITERAL_BYTES) {
      this.close();
      throw new Error(
        `IMAP literal size ${byteCount} exceeds maximum allowed (${MAX_IMAP_LITERAL_BYTES} bytes).`,
      );
    }
    while (this.buffer.length < byteCount) {
      await this.#waitForData();
    }
    const slice = Buffer.from(this.buffer.subarray(0, byteCount));
    this.buffer = Buffer.from(this.buffer.subarray(byteCount));
    return slice;
  }

  async readGreeting() {
    const line = await this.readLine();
    if (!line.startsWith("* OK")) {
      throw new Error(`Unexpected IMAP greeting: ${line}`);
    }
    return line;
  }

  async command(cmdLine) {
    this.tagSeq += 1;
    const tag = `T${this.tagSeq}`;
    await new Promise((res, rej) => {
      this.socket.write(`${tag} ${cmdLine}\r\n`, "utf8", (err) => (err ? rej(err) : res()));
    });

    const responses = [];
    let totalResponseBytes = 0;
    while (true) {
      const line = await this.readLine();
      totalResponseBytes += Buffer.byteLength(line, "utf8");
      if (totalResponseBytes > MAX_IMAP_COMMAND_BYTES) {
        this.close();
        throw new Error(
          `IMAP response exceeded maximum aggregate size (${MAX_IMAP_COMMAND_BYTES} bytes).`,
        );
      }

      if (line.startsWith(`${tag} `)) {
        const rest = line.slice(tag.length + 1);
        const status = rest.split(" ", 1)[0]?.toUpperCase() ?? "";
        if (status !== "OK") {
          throw new Error(`IMAP command failed (${tag}): ${rest}`);
        }
        return { tag, status, line, responses };
      }

      // Check for trailing literal `{N}` on untagged response lines (e.g. FETCH BODY[])
      let fullLine = line;
      const literals = [];
      while (true) {
        const match = fullLine.match(/\{(\d+)\}$/);
        if (!match) break;
        const size = Number.parseInt(match[1], 10);
        if (!Number.isSafeInteger(size) || size > MAX_IMAP_LITERAL_BYTES) {
          this.close();
          throw new Error(
            `IMAP literal size ${size} exceeds maximum allowed (${MAX_IMAP_LITERAL_BYTES} bytes).`,
          );
        }
        totalResponseBytes += size;
        if (totalResponseBytes > MAX_IMAP_COMMAND_BYTES) {
          this.close();
          throw new Error(
            `IMAP response exceeded maximum aggregate size (${MAX_IMAP_COMMAND_BYTES} bytes).`,
          );
        }
        const literalBuf = await this.readExact(size);
        literals.push(literalBuf);
        const tail = await this.readLine();
        totalResponseBytes += Buffer.byteLength(tail, "utf8");
        if (totalResponseBytes > MAX_IMAP_COMMAND_BYTES) {
          this.close();
          throw new Error(
            `IMAP response exceeded maximum aggregate size (${MAX_IMAP_COMMAND_BYTES} bytes).`,
          );
        }
        fullLine = `${fullLine}\n${tail}`;
      }
      responses.push({ line: fullLine, literals });
    }
  }

  close() {
    try {
      this.socket.end();
      this.socket.destroy();
    } catch {
      // ignore close errors
    }
  }
}

function parseImapSearchUids(responses) {
  const uids = [];
  const seen = new Set();
  for (const item of responses) {
    const match = item.line.match(/^\*\s+SEARCH(?:\s+(.*))?$/i);
    if (!match?.[1]) continue;
    for (const token of match[1].trim().split(/\s+/)) {
      if (/^\d+$/.test(token) && !seen.has(token)) {
        seen.add(token);
        uids.push(token);
      }
    }
  }
  return uids;
}

function parseImapListResponse(responses) {
  const folders = [];
  for (const item of responses) {
    const match = item.line.match(/^\*\s+LIST\s+\(([^)]*)\)\s+(?:"[^"]*"|NIL)\s+(.+)$/i);
    if (!match) continue;
    const attrs = match[1].toLowerCase();
    if (attrs.includes("\\noselect")) continue;
    let name = match[2].trim();
    if (name.startsWith('"') && name.endsWith('"')) {
      name = name.slice(1, -1).replace(/\\(["\\])/g, "$1");
    }
    if (name && !folders.includes(name)) {
      folders.push(name);
    }
  }
  return folders;
}

function formatMboxrdEntry(rawMime, internalDate) {
  const normalized = rawMime.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const fromMatch = normalized.match(/^From:\s*(.+)$/im);
  let envelopeSender = "unknown@imap.import";
  if (fromMatch?.[1]) {
    const angle = fromMatch[1].match(/<([^>\s]+@[^>\s]+)>/);
    const bare = fromMatch[1].match(/([^\s<>]+@[^\s<>]+)/);
    envelopeSender = (angle?.[1] ?? bare?.[1] ?? envelopeSender).trim();
  }
  const parsedDate = internalDate ? new Date(internalDate) : new Date();
  const dt = Number.isNaN(parsedDate.getTime()) ? new Date() : parsedDate;
  const asctime = dt
    .toUTCString()
    .replace(/^(\w+),\s+(\d+)\s+(\w+)\s+(\d+)\s+([\d:]+)\s+GMT$/, "$1 $3 $2 $5 $4");
  // RFC 4155 / mboxrd quoting: prepend '>' to any line starting with zero or more '>' followed by "From "
  const escapedBody = normalized.replace(/^(>*From )/gm, ">$1");
  const suffix = escapedBody.endsWith("\n") ? "\n" : "\n\n";
  return `From ${envelopeSender} ${asctime}\n${escapedBody}${suffix}`;
}

async function cmdImapImport(flags) {
  const allowLocal = Boolean(flags["allow-local"]);
  const insecureTls = Boolean(flags["insecure-tls"]);
  const dryRun = Boolean(flags["dry-run"]);

  if (insecureTls && !allowLocal) {
    throw new Error(
      "--insecure-tls is only allowed together with --allow-local for local testing.",
    );
  }

  const host =
    typeof flags.host === "string" && flags.host.trim()
      ? flags.host.trim()
      : readEnv("IMAP_HOST").trim();
  const port = Number.parseInt(String(flags.port ?? (readEnv("IMAP_PORT") || "993")), 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid IMAP --port: ${String(flags.port)}`);
  }

  const user =
    typeof flags.user === "string" && flags.user.trim()
      ? flags.user.trim()
      : readEnv("IMAP_USER").trim();
  const password =
    typeof flags.password === "string" && flags.password
      ? flags.password
      : readEnv("IMAP_PASSWORD");

  if (!host || !user || !password) {
    throw new Error(
      "Usage: imap-import --host <imap-host> --user <email> --password <pass> --worker-url <url> [--port 993] [--folder <name>] [--allow-local]",
    );
  }

  const rawWorkerUrl =
    typeof flags["worker-url"] === "string"
      ? flags["worker-url"].trim()
      : (readEnv("TOWER_WORKER_URL") || readEnv("TOWER_UPSTREAM_URL")).trim();
  const workerUrl = dryRun && !rawWorkerUrl ? "" : validateTowerWorkerUrl(rawWorkerUrl, allowLocal);

  const batchSize = Math.min(
    Math.max(Number.parseInt(String(flags["batch-size"] ?? "25"), 10) || 25, 1),
    100,
  );
  const mailboxId =
    typeof flags["mailbox-id"] === "string" ? flags["mailbox-id"].trim() : undefined;
  const targetFolderId =
    typeof flags["target-folder-id"] === "string" ? flags["target-folder-id"].trim() : undefined;
  const folderFilter = typeof flags.folder === "string" ? flags.folder.trim() : "";

  const target = await resolveSafeImapTarget(host, allowLocal);

  const authHeaders = buildTowerAuthHeaders(flags);
  const client = await ImapTlsClient.connect({
    host: target.connectHost,
    port,
    servername: target.servername,
    family: target.family,
    rejectUnauthorized: !(allowLocal && insecureTls),
  });

  const summary = {
    ok: true,
    host,
    port,
    dryRun,
    foldersProcessed: [],
    messagesFetched: 0,
    batchesUploaded: 0,
    imported: 0,
    duplicates: 0,
    quarantinedErrors: 0,
  };

  try {
    await client.readGreeting();
    await client.command(`LOGIN ${quoteImapString(user)} ${quoteImapString(password)}`);

    const listRes = await client.command('LIST "" "*"');
    const allFolders = parseImapListResponse(listRes.responses);
    const folders = folderFilter
      ? allFolders.filter((f) => f.toLowerCase() === folderFilter.toLowerCase())
      : allFolders.length > 0
        ? allFolders
        : ["INBOX"];

    for (const folder of folders) {
      const examineRes = await client.command(`EXAMINE ${quoteImapString(folder)}`);
      let existsCount = 0;
      for (const r of examineRes.responses) {
        const m = r.line.match(/^\*\s+(\d+)\s+EXISTS$/i);
        if (m) existsCount = Number.parseInt(m[1], 10);
      }

      console.error(`[imap-import] Folder "${folder}": ${existsCount} message(s)`);
      summary.foldersProcessed.push({ folder, exists: existsCount });

      if (existsCount === 0) continue;

      // Fetch UID list first, then fetch + upload in bounded UID batches to cap RAM usage.
      const searchRes = await client.command("UID SEARCH ALL");
      const uids = parseImapSearchUids(searchRes.responses);
      if (uids.length === 0) continue;

      for (let i = 0; i < uids.length; i += batchSize) {
        const uidBatch = uids.slice(i, i + batchSize);
        const batchNum = Math.floor(i / batchSize) + 1;
        const fetchRes = await client.command(
          `UID FETCH ${uidBatch.join(",")} (FLAGS INTERNALDATE BODY.PEEK[])`,
        );

        const mboxEntries = [];
        for (const item of fetchRes.responses) {
          if (!/^\*\s+\d+\s+FETCH\s+\(/i.test(item.line)) continue;
          if (item.literals.length === 0) continue;
          const internalDateMatch = item.line.match(/INTERNALDATE\s+"([^"]+)"/i);
          const rawMime = item.literals[item.literals.length - 1].toString("utf8");
          mboxEntries.push(formatMboxrdEntry(rawMime, internalDateMatch?.[1] ?? ""));
        }

        if (mboxEntries.length === 0) continue;
        summary.messagesFetched += mboxEntries.length;
        const mboxPayload = mboxEntries.join("");

        if (dryRun) {
          console.error(
            `[imap-import] [dry-run] Folder "${folder}" batch ${batchNum}: ${mboxEntries.length} message(s) (${mboxPayload.length} bytes)`,
          );
          continue;
        }

        const resp = await fetch(`${workerUrl}/api/v1/mail/import/mbox`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...authHeaders,
          },
          body: JSON.stringify({
            ...(mailboxId ? { mailboxId } : {}),
            ...(targetFolderId ? { folderId: targetFolderId } : {}),
            mbox: mboxPayload,
          }),
        });

        const text = await resp.text();
        if (!resp.ok) {
          throw new Error(
            `Tower mbox import failed on folder "${folder}" batch ${batchNum} (HTTP ${resp.status}): ${text}`,
          );
        }

        const result = JSON.parse(text);
        summary.batchesUploaded += 1;
        summary.imported += Number(result.imported ?? 0);
        summary.duplicates += Number(result.duplicates ?? 0);
        summary.quarantinedErrors += Array.isArray(result.quarantinedErrors)
          ? result.quarantinedErrors.length
          : 0;

        console.error(
          `[imap-import] Uploaded "${folder}" batch ${batchNum}: imported=${result.imported ?? 0}, duplicates=${result.duplicates ?? 0}`,
        );
      }
    }

    try {
      await client.command("LOGOUT");
    } catch {
      // Ignore clean disconnect races on LOGOUT
    }
  } finally {
    client.close();
  }

  console.log(JSON.stringify(summary, null, 2));
}

async function cmdBackupRestore(flags) {
  const allowLocal = Boolean(flags["allow-local"]);
  const rawWorkerUrl =
    typeof flags["worker-url"] === "string"
      ? flags["worker-url"].trim()
      : (readEnv("TOWER_WORKER_URL") || readEnv("TOWER_UPSTREAM_URL")).trim();
  const workerUrl = validateTowerWorkerUrl(rawWorkerUrl, allowLocal);

  const backupId = typeof flags["backup-id"] === "string" ? flags["backup-id"].trim() : "";
  const key = typeof flags.key === "string" ? flags.key.trim() : "";
  if (!backupId && !key) {
    throw new Error(
      "Usage: backup-restore --worker-url <url> (--backup-id <id> | --key <r2-key>) [--mode dry_run|isolated] [--token <bearer>]",
    );
  }

  const mode = typeof flags.mode === "string" ? flags.mode.trim() : "dry_run";
  if (mode !== "dry_run" && mode !== "isolated") {
    throw new Error(`Invalid --mode "${mode}": must be "dry_run" or "isolated".`);
  }

  const authHeaders = buildTowerAuthHeaders(flags);
  const resp = await fetch(`${workerUrl}/api/v1/backups/restore`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...authHeaders,
    },
    body: JSON.stringify({
      ...(backupId ? { backupId } : {}),
      ...(key ? { key } : {}),
      mode,
    }),
  });

  const text = await resp.text();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = { raw: text };
  }

  if (!resp.ok) {
    console.error(
      JSON.stringify(
        {
          ok: false,
          status: resp.status,
          error: parsed.error ?? parsed.errors ?? text,
        },
        null,
        2,
      ),
    );
    process.exit(1);
  }

  console.log(
    JSON.stringify(
      {
        ok: Boolean(parsed.ok),
        verified: Boolean(parsed.verified),
        mode: parsed.mode ?? mode,
        backupId: parsed.backupId ?? backupId,
        manifestSha256: parsed.manifestSha256 ?? null,
        chunkCount: parsed.chunkCount ?? 0,
        totalRestoredRows: parsed.totalRestoredRows ?? 0,
        tableCounts: parsed.tableCounts ?? {},
        ledgerEntriesReplayed: parsed.ledgerEntriesReplayed ?? 0,
        deletionReplay: parsed.deletionReplay ?? null,
      },
      null,
      2,
    ),
  );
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
      await cmdBreakGlassIpReset(flags);
      break;
    case "imap-import":
      await cmdImapImport(flags);
      break;
    case "backup-restore":
      await cmdBackupRestore(flags);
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
