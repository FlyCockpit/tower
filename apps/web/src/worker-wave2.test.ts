import { registerHooks } from "node:module";
import {
  composeMimeMessage,
  openAesGcmText,
  resolveKekRing,
  type SealedEnvelope,
  sealAesGcm,
} from "@tower/core";
import {
  AuthRepository,
  createId,
  createLocalD1Database,
  createTowerObjectStores,
  MailRepository,
  MemoryR2Bucket,
  nowIso,
  type TowerEnvBindings,
} from "@tower/db";
import { afterEach, describe, expect, it, vi } from "vitest";

// Resolve Cloudflare/Astro virtual modules when importing ./worker.ts under Vitest.
// (Pattern mirrors packages/api/src/e3-ops-worker.test.ts.)
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "cloudflare:workers") {
      return {
        url: "data:text/javascript,export class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }",
        shortCircuit: true,
      };
    }
    if (
      specifier === "@astrojs/cloudflare/handler" ||
      specifier.includes("@astrojs/cloudflare") ||
      specifier.startsWith("virtual:") ||
      specifier.startsWith("astro:")
    ) {
      return {
        url: "data:text/javascript,export async function handle() { return new Response('astro-fallback', { status: 200 }); } export function createApp() { return { match: () => null, render: async () => new Response('astro-fallback', { status: 200 }) }; } export default {};",
        shortCircuit: true,
      };
    }
    return nextResolve(specifier, context);
  },
});

vi.mock("cloudflare:workers", () => ({
  DurableObject: class MockDurableObject {
    ctx: unknown;
    env: unknown;
    constructor(ctx: unknown, env: unknown) {
      this.ctx = ctx;
      this.env = env;
    }
  },
}));

vi.mock("@astrojs/cloudflare/handler", () => ({
  handle: async () => new Response("astro-fallback", { status: 200 }),
}));

const TEST_KEK = "dGVzdC1rZWstdjEtMzItYnl0ZXMtbG9uZy1rZXktMTI=";

function makeMockQueue() {
  const sent: unknown[] = [];
  const queue = {
    sent,
    async send(body: unknown) {
      sent.push(body);
    },
    async sendBatch(messages: Array<{ body: unknown }>) {
      for (const m of messages) sent.push(m.body);
    },
  };
  return queue as unknown as Queue & { sent: unknown[] };
}

function makeQueueMessage(body: unknown, attempts = 1) {
  let acked = false;
  let retried: { delaySeconds?: number } | null = null;
  const msg = {
    id: createId("qmsg"),
    timestamp: new Date(),
    body,
    attempts,
    ack() {
      acked = true;
    },
    retry(opts?: { delaySeconds?: number }) {
      retried = opts ?? {};
    },
  } as unknown as Message<unknown>;
  return { msg, isAcked: () => acked, getRetried: () => retried };
}

function makeInboundEmail(params: { from: string; to: string; raw: string }) {
  const rawBytes = new TextEncoder().encode(params.raw);
  const headers = new Headers();
  let rejectedReason: string | null = null;
  const forwardedTo: string[] = [];
  const message = {
    from: params.from,
    to: params.to,
    headers,
    raw: new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(rawBytes);
        controller.close();
      },
    }),
    rawSize: rawBytes.byteLength,
    setReject(reason: string) {
      rejectedReason = reason;
    },
    async forward(rcptTo: string) {
      forwardedTo.push(rcptTo);
    },
    async reply() {},
  } as unknown as ForwardableEmailMessage;
  return { message, getRejected: () => rejectedReason, getForwardedTo: () => forwardedTo };
}

function dmarcXml(domain: string, org: string, reportId: string): string {
  const lt = String.fromCharCode(60);
  const gt = String.fromCharCode(62);
  const lines = [
    lt + "feedback" + gt,
    lt + "report_metadata" + gt,
    lt + "org_name" + gt + org + lt + "/org_name" + gt,
    lt + "email" + gt + "noreply@" + domain + lt + "/email" + gt,
    lt + "report_id" + gt + reportId + lt + "/report_id" + gt,
    lt +
      "date_range" +
      gt +
      lt +
      "begin" +
      gt +
      "1764288000" +
      lt +
      "/begin" +
      gt +
      lt +
      "end" +
      gt +
      "1764374400" +
      lt +
      "/end" +
      gt +
      lt +
      "/date_range" +
      gt,
    lt + "/report_metadata" + gt,
    lt +
      "policy_published" +
      gt +
      lt +
      "domain" +
      gt +
      domain +
      lt +
      "/domain" +
      gt +
      lt +
      "p" +
      gt +
      "quarantine" +
      lt +
      "/p" +
      gt +
      lt +
      "pct" +
      gt +
      "100" +
      lt +
      "/pct" +
      gt +
      lt +
      "/policy_published" +
      gt,
    lt +
      "record" +
      gt +
      lt +
      "row" +
      gt +
      lt +
      "source_ip" +
      gt +
      "198.51.100.10" +
      lt +
      "/source_ip" +
      gt +
      lt +
      "count" +
      gt +
      "3" +
      lt +
      "/count" +
      gt +
      lt +
      "policy_evaluated" +
      gt +
      lt +
      "disposition" +
      gt +
      "none" +
      lt +
      "/disposition" +
      gt +
      lt +
      "dkim" +
      gt +
      "pass" +
      lt +
      "/dkim" +
      gt +
      lt +
      "spf" +
      gt +
      "pass" +
      lt +
      "/spf" +
      gt +
      lt +
      "/policy_evaluated" +
      gt +
      lt +
      "/row" +
      gt +
      lt +
      "identifiers" +
      gt +
      lt +
      "header_from" +
      gt +
      domain +
      lt +
      "/header_from" +
      gt +
      lt +
      "/identifiers" +
      gt +
      lt +
      "/record" +
      gt,
    lt + "/feedback" + gt,
  ];
  return lines.join("\n");
}

async function seedMailWorld(db: D1Database, hostname: string) {
  const mailRepo = new MailRepository(db);
  const authRepo = new AuthRepository(db);
  const owner = await authRepo.createUser({
    email: "owner@" + hostname,
    displayName: "Mail Owner",
    role: "super_admin",
  });
  const domain = await mailRepo.createDomain({
    hostname,
    status: "active",
    inboundEnabled: true,
    outboundEnabled: true,
  });
  const mailbox = await mailRepo.createMailbox({
    ownerUserId: owner.id,
    domainId: domain.id,
    localPart: "rua",
    displayName: "DMARC Reports",
    mirrorAllDomains: true,
  });
  return { mailRepo, authRepo, owner, domain, mailbox };
}
async function dmarcRowCount(db: D1Database) {
  const row = (await db.prepare("SELECT COUNT(*) AS cnt FROM dmarc_reports").first()) as Record<
    string,
    any
  >;
  return Number(row.cnt);
}

function dmarcInboundRaw(opts: {
  domain: string;
  org: string;
  reportId: string;
  to: string;
  fromDomain: string;
  authHeader: string | null;
}) {
  const LT = String.fromCharCode(60);
  const GT = String.fromCharCode(62);
  const xml = dmarcXml(opts.domain, opts.org, opts.reportId);
  const b64 = Buffer.from(xml, "utf8").toString("base64");
  const lines = [];
  if (opts.authHeader) lines.push(opts.authHeader);
  lines.push("From: DMARC Reports " + LT + "noreply@" + opts.fromDomain + GT);
  lines.push("To: " + opts.to);
  lines.push("Subject: DMARC report");
  lines.push("MIME-Version: 1.0");
  lines.push("Content-Type: multipart/mixed; boundary=BOUND");
  lines.push("");
  lines.push("--BOUND");
  lines.push("Content-Type: text/plain");
  lines.push("");
  lines.push("report attached");
  lines.push("--BOUND");
  lines.push("Content-Type: application/xml; name=report.xml");
  lines.push("Content-Transfer-Encoding: base64");
  lines.push("Content-Disposition: attachment; filename=report.xml");
  lines.push("");
  lines.push(b64);
  lines.push("--BOUND--");
  return lines.join(String.fromCharCode(10));
}
afterEach(() => {
  vi.restoreAllMocks();
});

// Every test here runs createLocalD1Database({ migrate: true }) and the
// suite's first dynamic import of ./worker.ts. Under CI's parallel load
// that cold migration + module transform can exceed Vitest's default 5s
// test timeout, so raise the per-test budget for the whole suite.
const WORKER_TEST_TIMEOUT_MS = 120_000;

describe("worker wave2 hardening", { timeout: WORKER_TEST_TIMEOUT_MS }, () => {
  it("DMARC: verified aligned report to configured rua address is stored", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    await db
      .prepare("UPDATE domains SET dns_audit_json = ? WHERE id = ?")
      .bind(
        JSON.stringify({
          records: [
            {
              type: "TXT",
              name: "_dmarc.acme.io",
              expectedValue: "v=DMARC1; p=quarantine; rua=mailto:rua@acme.io",
              observedValues: [],
            },
          ],
        }),
        world.domain.id,
      )
      .run();
    const bucket = new MemoryR2Bucket();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
    } as unknown as TowerEnvBindings;
    const raw = dmarcInboundRaw({
      domain: "acme.io",
      org: "Google",
      reportId: "rpt-ok-1",
      to: "rua@acme.io",
      fromDomain: "google.com",
      authHeader: "Authentication-Results: mx.tower.test; dkim=pass header.d=google.com",
    });
    const inbound = makeInboundEmail({ from: "noreply@google.com", to: "rua@acme.io", raw });
    await workerMod.default.email(inbound.message, env);
    expect(inbound.getRejected()).toBeNull();
    expect(await dmarcRowCount(db)).toBe(1);
  });

  it("DMARC: unconfigured dmarc@/rua@ addresses and inactive domains are rejected; aligned SPF and multi-RUA with !size are accepted", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    const bucket = new MemoryR2Bucket();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
    } as unknown as TowerEnvBindings;

    // 1. Without configured rua in dns_audit_json, rua@acme.io is NOT admitted.
    const rawUnconfigured = dmarcInboundRaw({
      domain: "acme.io",
      org: "Google",
      reportId: "rpt-unconf-1",
      to: "rua@acme.io",
      fromDomain: "google.com",
      authHeader: "Authentication-Results: mx.tower.test; dkim=pass header.d=google.com",
    });
    const inUnconf = makeInboundEmail({
      from: "noreply@google.com",
      to: "rua@acme.io",
      raw: rawUnconfigured,
    });
    await workerMod.default.email(inUnconf.message, env);
    expect(await dmarcRowCount(db)).toBe(0);

    // 2. Configure comma-separated rua with RFC 7489 !size suffixes, but mark domain pending -> rejected.
    await db
      .prepare("UPDATE domains SET status = 'pending', dns_audit_json = ? WHERE id = ?")
      .bind(
        JSON.stringify({
          records: [
            {
              type: "TXT",
              name: "_dmarc.acme.io",
              expectedValue:
                "v=DMARC1; p=reject; rua=mailto:first@acme.io!10m, mailto:rua@acme.io!500k",
              observedValues: [],
            },
          ],
        }),
        world.domain.id,
      )
      .run();
    const rawInactive = dmarcInboundRaw({
      domain: "acme.io",
      org: "Google",
      reportId: "rpt-inactive-1",
      to: "rua@acme.io",
      fromDomain: "google.com",
      authHeader: "Authentication-Results: mx.tower.test; dkim=pass header.d=google.com",
    });
    const inInactive = makeInboundEmail({
      from: "noreply@google.com",
      to: "rua@acme.io",
      raw: rawInactive,
    });
    await workerMod.default.email(inInactive.message, env);
    expect(await dmarcRowCount(db)).toBe(0);

    // 3. Re-activate domain: aligned SPF-only report to second comma-separated RUA with !500k suffix is accepted!
    await db
      .prepare("UPDATE domains SET status = 'active' WHERE id = ?")
      .bind(world.domain.id)
      .run();
    const rawSpf = dmarcInboundRaw({
      domain: "acme.io",
      org: "Fastmail",
      reportId: "rpt-spf-multi-1",
      to: "rua@acme.io",
      fromDomain: "fastmail.com",
      authHeader:
        "Authentication-Results: mx.tower.test; spf=pass smtp.mailfrom=noreply@fastmail.com",
    });
    const inSpf = makeInboundEmail({
      from: "noreply@fastmail.com",
      to: "rua@acme.io",
      raw: rawSpf,
    });
    await workerMod.default.email(inSpf.message, env);
    expect(inSpf.getRejected()).toBeNull();
    expect(await dmarcRowCount(db)).toBe(1);
  });

  it("DMARC: unauthenticated report is ignored (no insert)", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedMailWorld(db, "acme.io");
    const bucket = new MemoryR2Bucket();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
    } as unknown as TowerEnvBindings;
    const raw = dmarcInboundRaw({
      domain: "acme.io",
      org: "Google",
      reportId: "rpt-noauth-1",
      to: "rua@acme.io",
      fromDomain: "google.com",
      authHeader: null,
    });
    const inbound = makeInboundEmail({ from: "noreply@google.com", to: "rua@acme.io", raw });
    await workerMod.default.email(inbound.message, env);
    expect(await dmarcRowCount(db)).toBe(0);
  });

  it("DMARC: report for unconfigured domain is ignored", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedMailWorld(db, "acme.io");
    const bucket = new MemoryR2Bucket();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
    } as unknown as TowerEnvBindings;
    const raw = dmarcInboundRaw({
      domain: "other.example",
      org: "Google",
      reportId: "rpt-other-1",
      to: "rua@acme.io",
      fromDomain: "google.com",
      authHeader: "Authentication-Results: mx.tower.test; dkim=pass header.d=google.com",
    });
    const inbound = makeInboundEmail({ from: "noreply@google.com", to: "rua@acme.io", raw });
    await workerMod.default.email(inbound.message, env);
    expect(await dmarcRowCount(db)).toBe(0);
  });

  it("DMARC: report sent to non-rua recipient is ignored", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedMailWorld(db, "acme.io");
    const bucket = new MemoryR2Bucket();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
    } as unknown as TowerEnvBindings;
    const raw = dmarcInboundRaw({
      domain: "acme.io",
      org: "Google",
      reportId: "rpt-wrongrcpt-1",
      to: "alice@acme.io",
      fromDomain: "google.com",
      authHeader: "Authentication-Results: mx.tower.test; dkim=pass header.d=google.com",
    });
    const inbound = makeInboundEmail({ from: "noreply@google.com", to: "alice@acme.io", raw });
    await workerMod.default.email(inbound.message, env);
    expect(await dmarcRowCount(db)).toBe(0);
  });

  it("Outbound: domain outbound disabled permanently fails the job", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    await db
      .prepare("UPDATE domains SET outbound_enabled = 0 WHERE id = ?")
      .bind(world.domain.id)
      .run();
    const msg = await world.mailRepo.insertMessage({
      mailboxId: world.mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Owner",
      fromAddress: "rua@acme.io",
      to: ["rcpt@external.org"],
      subject: "hi",
      textBody: "hello",
    });
    const jobId = createId("job");
    await db
      .prepare(
        "INSERT INTO mail_send_jobs (id, mailbox_id, message_id, status, created_at, updated_at) VALUES (?, ?, ?, 'queued', ?, ?)",
      )
      .bind(jobId, world.mailbox.id, msg.id, nowIso(), nowIso())
      .run();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: new MemoryR2Bucket(),
      TOWER_ENCRYPTION_KEY: TEST_KEK,
    } as unknown as TowerEnvBindings;
    const item = makeQueueMessage({
      type: "outbound_mail",
      jobId,
      messageId: msg.id,
      mailboxId: world.mailbox.id,
    });
    await workerMod.default.queue(
      { queue: "outbound", messages: [item.msg] } as unknown as MessageBatch,
      env,
    );
    const jobRow = (await db
      .prepare("SELECT status, last_error FROM mail_send_jobs WHERE id = ?")
      .bind(jobId)
      .first()) as Record<string, string | number | null>;
    const msgRow = (await db
      .prepare("SELECT status FROM mail_messages WHERE id = ?")
      .bind(msg.id)
      .first()) as Record<string, string | number | null>;
    expect(jobRow?.status).toBe("failed");
    expect(msgRow?.status).toBe("failed");
    expect(item.isAcked()).toBe(true);
  });

  it("Outbound: undecryptable attachment permanently fails the job", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    const msg = await world.mailRepo.insertMessage({
      mailboxId: world.mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Owner",
      fromAddress: "rua@acme.io",
      to: ["rcpt@external.org"],
      subject: "with att",
      textBody: "hello",
    });
    await db
      .prepare(
        "INSERT INTO mail_attachments (id, message_id, filename, mime_type, size_bytes, r2_key, sha256, created_at) VALUES (?, ?, 'a.txt', 'text/plain', 5, 'obj/missing', 'deadbeef', ?)",
      )
      .bind(createId("att"), msg.id, nowIso())
      .run();
    await db
      .prepare(
        "INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at) VALUES ('tr1', 'Edge', 'edge_email', '{}', 1, 1, 1, ?, ?)",
      )
      .bind(nowIso(), nowIso())
      .run();
    const jobId = createId("job");
    await db
      .prepare(
        "INSERT INTO mail_send_jobs (id, mailbox_id, message_id, status, transport_id, created_at, updated_at) VALUES (?, ?, ?, 'queued', 'tr1', ?, ?)",
      )
      .bind(jobId, world.mailbox.id, msg.id, nowIso(), nowIso())
      .run();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: new MemoryR2Bucket(),
      TOWER_ENCRYPTION_KEY: TEST_KEK,
    } as unknown as TowerEnvBindings;
    const item = makeQueueMessage({
      type: "outbound_mail",
      jobId,
      messageId: msg.id,
      mailboxId: world.mailbox.id,
    });
    await workerMod.default.queue(
      { queue: "outbound", messages: [item.msg] } as unknown as MessageBatch,
      env,
    );
    const jobRow = (await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(jobId)
      .first()) as Record<string, string | number | null>;
    const msgRow = (await db
      .prepare("SELECT status FROM mail_messages WHERE id = ?")
      .bind(msg.id)
      .first()) as Record<string, string | number | null>;
    expect(jobRow?.status).toBe("failed");
    expect(msgRow?.status).toBe("failed");
    expect(item.isAcked()).toBe(true);
  });

  it("Inbound: large body is capped in D1 and attachment key is deterministic", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedMailWorld(db, "acme.io");
    const bucket = new MemoryR2Bucket();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
    } as unknown as TowerEnvBindings;
    const bigText = "x".repeat(400 * 1024);
    const composed = composeMimeMessage({
      from: { name: "Sender", address: "sender@partner.org" },
      to: ["rua@acme.io"],
      subject: "big",
      text: bigText,
      attachments: [
        {
          filename: "a.txt",
          contentType: "text/plain",
          content: new TextEncoder().encode("hello att"),
        },
      ],
    });
    const inbound = makeInboundEmail({
      from: "sender@partner.org",
      to: "rua@acme.io",
      raw: composed.raw,
    });
    await workerMod.default.email(inbound.message, env);
    expect(inbound.getRejected()).toBeNull();
    const row = (await db
      .prepare(
        "SELECT length(text_body) AS n, body_r2_key FROM mail_messages WHERE subject = 'big'",
      )
      .first()) as Record<string, string | number | null>;
    expect(row?.n).toBeLessThanOrEqual(256 * 1024);
    expect(row?.body_r2_key).toBeTruthy();
    const att = (await db
      .prepare("SELECT r2_key FROM mail_attachments ORDER BY created_at DESC LIMIT 1")
      .first()) as Record<string, string | number | null>;
    expect(att?.r2_key).not.toContain("random");
    expect(String(att?.r2_key)).toMatch(/^obj\//);
  });

  it("Inbound: forwarded copy carries sanitized html only", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    await db
      .prepare("UPDATE mailboxes SET local_part = 'alice' WHERE id = ?")
      .bind(world.mailbox.id)
      .run();
    await db
      .prepare(
        "INSERT INTO mailbox_forwarding (id, mailbox_id, forward_to_email, keep_copy, verified, created_at, updated_at) VALUES (?, ?, 'backup@external.org', 1, 1, ?, ?)",
      )
      .bind(createId("fwd"), world.mailbox.id, nowIso(), nowIso())
      .run();
    await db
      .prepare(
        "INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at) VALUES ('tr2', 'Edge', 'edge_email', '{}', 1, 1, 1, ?, ?)",
      )
      .bind(nowIso(), nowIso())
      .run();
    const outQueue = makeMockQueue();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: new MemoryR2Bucket(),
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      OUTBOUND_MAIL_QUEUE: outQueue,
    } as unknown as TowerEnvBindings;
    const composed = composeMimeMessage({
      from: { name: "Sender", address: "sender@partner.org" },
      to: ["alice@acme.io"],
      subject: "fwd test",
      text: "plain",
      html: "<script>alert(1)</script><p>clean</p>",
    });
    const inbound = makeInboundEmail({
      from: "sender@partner.org",
      to: "alice@acme.io",
      raw: composed.raw,
    });
    await workerMod.default.email(inbound.message, env);
    expect(outQueue.sent.length).toBeGreaterThan(0);
    const first = outQueue.sent[0] as { payload?: { html?: string } };
    expect(String(first.payload?.html ?? "")).not.toContain("script");
  });

  it("Scheduled: retention prunes old feedback, ooo, and soft bounce rows", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedMailWorld(db, "acme.io");
    const old = "2020-01-01T00:00:00.000Z";
    const recent = new Date().toISOString();
    await db
      .prepare(
        "INSERT INTO provider_feedback_events (provider, event_id, received_at) VALUES ('p', 'old1', ?)",
      )
      .bind(old)
      .run();
    await db
      .prepare(
        "INSERT INTO provider_feedback_events (provider, event_id, received_at) VALUES ('p', 'new1', ?)",
      )
      .bind(recent)
      .run();
    await db
      .prepare(
        "INSERT INTO mail_soft_bounces (id, recipient_email, provider, recorded_at) VALUES ('b1', 'a@b.org', 'p', ?)",
      )
      .bind(old)
      .run();
    await db
      .prepare(
        "INSERT INTO ooo_reply_log (mailbox_id, sender_email, replied_at) SELECT id, 's@x.org', ? FROM mailboxes LIMIT 1",
      )
      .bind(old)
      .run();
    const workerMod = await import("./worker.ts");
    const env = { TOWER_DB: db } as unknown as TowerEnvBindings;
    const controller = {
      scheduledTime: Date.now(),
      cron: "0 0 * * *",
    } as unknown as ScheduledController;
    await workerMod.default.scheduled(controller, env);
    const fb = (await db
      .prepare("SELECT COUNT(*) AS cnt FROM provider_feedback_events")
      .first()) as Record<string, string | number | null>;
    const sb = (await db
      .prepare("SELECT COUNT(*) AS cnt FROM mail_soft_bounces")
      .first()) as Record<string, string | number | null>;
    const oo = (await db.prepare("SELECT COUNT(*) AS cnt FROM ooo_reply_log").first()) as Record<
      string,
      any
    >;
    expect(fb?.cnt).toBe(1);
    expect(sb?.cnt).toBe(0);
    expect(oo?.cnt).toBe(0);
  });

  it("Webhook: included body html is sanitized", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    await db
      .prepare("UPDATE mailboxes SET local_part = 'bob' WHERE id = ?")
      .bind(world.mailbox.id)
      .run();
    const kekRing = await resolveKekRing({ TOWER_ENCRYPTION_KEY: TEST_KEK });
    const sealed = await sealAesGcm(
      kekRing.primary as string,
      "kek_v1",
      "whsec_testsecret",
      "webhook:" + world.owner.id,
    );
    await db
      .prepare(
        "INSERT INTO webhook_subscriptions (id, owner_user_id, url, events_json, secret_envelope_json, include_body, mailbox_id, enabled, created_at, updated_at) VALUES (?, ?, 'https://hooks.example.com/x', '[\"message.inbound\"]', ?, 1, ?, 1, ?, ?)",
      )
      .bind(
        createId("whsub"),
        world.owner.id,
        JSON.stringify(sealed),
        world.mailbox.id,
        nowIso(),
        nowIso(),
      )
      .run();
    const whQueue = makeMockQueue();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: new MemoryR2Bucket(),
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      WEBHOOK_QUEUE: whQueue,
    } as unknown as TowerEnvBindings;
    const composed = composeMimeMessage({
      from: { name: "Sender", address: "sender@partner.org" },
      to: ["bob@acme.io"],
      subject: "wh test",
      text: "plain",
      html: "<script>alert(1)</script><p>clean</p>",
    });
    const inbound = makeInboundEmail({
      from: "sender@partner.org",
      to: "bob@acme.io",
      raw: composed.raw,
    });
    await workerMod.default.email(inbound.message, env);
    expect(whQueue.sent.length).toBeGreaterThan(0);
    const first = whQueue.sent[0] as { payload?: { htmlBody?: string } };
    expect(String(first.payload?.htmlBody ?? "")).not.toContain("script");
  });

  it("Inbound: same-name same-size attachments with different contents get distinct keys and decrypt to their own bytes", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    const bucket = new MemoryR2Bucket();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
    } as unknown as TowerEnvBindings;
    const contentA = new TextEncoder().encode("AAAA-content-a");
    const contentB = new TextEncoder().encode("BBBB-content-b");
    expect(contentA.byteLength).toBe(contentB.byteLength);
    const composed = composeMimeMessage({
      from: { name: "Sender", address: "sender@partner.org" },
      to: ["rua@acme.io"],
      subject: "dup attachments",
      text: "see attached",
      attachments: [
        { filename: "photo.jpg", contentType: "image/jpeg", content: contentA },
        { filename: "photo.jpg", contentType: "image/jpeg", content: contentB },
      ],
    });
    const inbound = makeInboundEmail({
      from: "sender@partner.org",
      to: "rua@acme.io",
      raw: composed.raw,
    });
    await workerMod.default.email(inbound.message, env);
    expect(inbound.getRejected()).toBeNull();

    const atts = await world.mailRepo.listMessageAttachments(
      (await db.prepare("SELECT id FROM mail_messages WHERE subject = 'dup attachments'").first())!
        .id as string,
    );
    expect(atts).toHaveLength(2);
    expect(atts[0]!.r2Key).not.toBe(atts[1]!.r2Key);

    const mailboxRow = (await db
      .prepare("SELECT wrapped_dek_json FROM mailboxes WHERE id = ?")
      .bind(world.mailbox.id)
      .first()) as { wrapped_dek_json: string } | null;
    expect(mailboxRow?.wrapped_dek_json).toBeTruthy();
    // The worker seals the DEK under the derived primary KEK, not the raw
    // TEST_KEK string, so resolve the ring the same way it does.
    const ring = await resolveKekRing({ TOWER_ENCRYPTION_KEY: TEST_KEK });
    expect(ring.primary).toBeTruthy();
    const dek = await openAesGcmText(
      ring.primary as string,
      JSON.parse(mailboxRow!.wrapped_dek_json) as SealedEnvelope,
      "mailbox_dek:" + world.mailbox.id,
    );
    const stores = createTowerObjectStores({
      MAIL_BUCKET: bucket,
      ARCHIVE_BUCKET: bucket,
      BACKUP_BUCKET: bucket,
    });
    const decoded = new Set(
      await Promise.all(
        atts.map(async (a) => {
          const got = await stores.mail.getEncryptedObject(
            world.mailbox.id,
            dek,
            "attachment",
            a.r2Key,
          );
          return new TextDecoder().decode(got.bytes);
        }),
      ),
    );
    expect(decoded).toEqual(new Set(["AAAA-content-a", "BBBB-content-b"]));

    // Re-delivery of the identical raw mail must reuse the same keys (idempotent retry).
    const inboundRetry = makeInboundEmail({
      from: "sender@partner.org",
      to: "rua@acme.io",
      raw: composed.raw,
    });
    await workerMod.default.email(inboundRetry.message, env);
    const attsAfterRetry = await world.mailRepo.listMessageAttachments(
      (await db.prepare("SELECT id FROM mail_messages WHERE subject = 'dup attachments'").first())!
        .id as string,
    );
    expect(attsAfterRetry.map((a) => a.r2Key).sort()).toEqual(atts.map((a) => a.r2Key).sort());
  });

  it("Outbound: linked attachment with no MAIL_BUCKET permanently fails the job instead of sending incomplete", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    const msg = await world.mailRepo.insertMessage({
      mailboxId: world.mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Owner",
      fromAddress: "rua@acme.io",
      to: ["rcpt@external.org"],
      subject: "bucket missing",
      textBody: "hello",
    });
    await db
      .prepare(
        "INSERT INTO mail_attachments (id, message_id, filename, mime_type, size_bytes, r2_key, sha256, created_at) VALUES (?, ?, 'a.txt', 'text/plain', 5, 'obj/whatever', 'deadbeef', ?)",
      )
      .bind(createId("att"), msg.id, nowIso())
      .run();
    await db
      .prepare(
        "INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at) VALUES ('tr1', 'Edge', 'edge_email', '{}', 1, 1, 1, ?, ?)",
      )
      .bind(nowIso(), nowIso())
      .run();
    const jobId = createId("job");
    await db
      .prepare(
        "INSERT INTO mail_send_jobs (id, mailbox_id, message_id, status, transport_id, created_at, updated_at) VALUES (?, ?, ?, 'queued', 'tr1', ?, ?)",
      )
      .bind(jobId, world.mailbox.id, msg.id, nowIso(), nowIso())
      .run();
    const workerMod = await import("./worker.ts");
    // Deliberately no MAIL_BUCKET binding in env. Provide a working edge
    // binding so that, absent the attachment failure, the send would be
    // accepted and marked "sent" with the attachment silently dropped.
    const edgeSendCalls: unknown[] = [];
    const env = {
      TOWER_DB: db,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      SEND_EMAIL: {
        async send(messageArg: unknown) {
          edgeSendCalls.push(messageArg);
          return { messageId: "edge-ok-1" };
        },
      },
    } as unknown as TowerEnvBindings;
    const item = makeQueueMessage({
      type: "outbound_mail",
      jobId,
      messageId: msg.id,
      mailboxId: world.mailbox.id,
    });
    await workerMod.default.queue(
      { queue: "outbound", messages: [item.msg] } as unknown as MessageBatch,
      env,
    );
    const jobRow = (await db
      .prepare("SELECT status, last_error FROM mail_send_jobs WHERE id = ?")
      .bind(jobId)
      .first()) as { status: string; last_error: string | null } | null;
    const msgRow = (await db
      .prepare("SELECT status FROM mail_messages WHERE id = ?")
      .bind(msg.id)
      .first()) as { status: string } | null;
    expect(edgeSendCalls).toHaveLength(0);
    expect(jobRow?.status).toBe("failed");
    expect(String(jobRow?.last_error ?? "")).toMatch(/MAIL_BUCKET|attachment/i);
    expect(msgRow?.status).toBe("failed");
    expect(item.isAcked()).toBe(true);
  });

  it("DMARC: bare @-string in observed DNS values does not widen the configured rua set", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    // Route reports@acme.io into the seeded mailbox via mirroring so the
    // message actually reaches the DMARC gate.
    await db
      .prepare("UPDATE mailboxes SET local_part = 'reports' WHERE id = ?")
      .bind(world.mailbox.id)
      .run();
    // The audit JSON only contains a bare observed value, no configured
    // rua=mailto: for reports@acme.io. It must not be admitted.
    await db
      .prepare("UPDATE domains SET dns_audit_json = ? WHERE id = ?")
      .bind(
        JSON.stringify({
          domainId: world.domain.id,
          domain: "acme.io",
          records: [
            {
              type: "TXT",
              name: "_dmarc.acme.io",
              expectedValue: "v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.io",
              observedValues: ["reports@acme.io"],
            },
          ],
        }),
        world.domain.id,
      )
      .run();
    const raw = dmarcInboundRaw({
      domain: "acme.io",
      org: "Google",
      reportId: "rpt-bare-1",
      to: "reports@acme.io",
      fromDomain: "google.com",
      authHeader: "Authentication-Results: mx.tower.test; dkim=pass header.d=google.com",
    });
    const bucket = new MemoryR2Bucket();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
    } as unknown as TowerEnvBindings;
    const inbound = makeInboundEmail({
      from: "noreply@google.com",
      to: "reports@acme.io",
      raw,
    });
    await workerMod.default.email(inbound.message, env);
    expect(inbound.getRejected()).toBeNull();
    expect(await dmarcRowCount(db)).toBe(0);
  });

  it("DMARC: rua=mailto in configured expected value still admits the report", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    await db
      .prepare("UPDATE mailboxes SET local_part = 'reports' WHERE id = ?")
      .bind(world.mailbox.id)
      .run();
    await db
      .prepare("UPDATE domains SET dns_audit_json = ? WHERE id = ?")
      .bind(
        JSON.stringify({
          domainId: world.domain.id,
          domain: "acme.io",
          records: [
            {
              type: "TXT",
              name: "_dmarc.acme.io",
              expectedValue: "v=DMARC1; p=quarantine; rua=mailto:reports@acme.io",
              observedValues: [],
            },
          ],
        }),
        world.domain.id,
      )
      .run();
    const raw = dmarcInboundRaw({
      domain: "acme.io",
      org: "Google",
      reportId: "rpt-expected-1",
      to: "reports@acme.io",
      fromDomain: "google.com",
      authHeader: "Authentication-Results: mx.tower.test; dkim=pass header.d=google.com",
    });
    const bucket = new MemoryR2Bucket();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      TOWER_TRUSTED_AUTHSERV_ID: "mx.tower.test",
    } as unknown as TowerEnvBindings;
    const inbound = makeInboundEmail({
      from: "noreply@google.com",
      to: "reports@acme.io",
      raw,
    });
    await workerMod.default.email(inbound.message, env);
    expect(inbound.getRejected()).toBeNull();
    expect(await dmarcRowCount(db)).toBe(1);
  });

  it("Inbound: forwarding never falls back to raw unsanitized message.forward when queue is unavailable", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    await db
      .prepare("UPDATE mailboxes SET local_part = 'alice' WHERE id = ?")
      .bind(world.mailbox.id)
      .run();
    await db
      .prepare(
        "INSERT INTO mailbox_forwarding (id, mailbox_id, forward_to_email, keep_copy, verified, created_at, updated_at) VALUES (?, ?, 'backup@external.org', 1, 1, ?, ?)",
      )
      .bind(createId("fwd"), world.mailbox.id, nowIso(), nowIso())
      .run();
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: new MemoryR2Bucket(),
      TOWER_ENCRYPTION_KEY: TEST_KEK,
    } as unknown as TowerEnvBindings;
    const composed = composeMimeMessage({
      from: { name: "Sender", address: "sender@partner.org" },
      to: ["alice@acme.io"],
      subject: "no raw fallback",
      text: "plain",
      html: "<script>alert(1)</script><p>clean</p>",
    });
    const inbound = makeInboundEmail({
      from: "sender@partner.org",
      to: "alice@acme.io",
      raw: composed.raw,
    });
    await workerMod.default.email(inbound.message, env);
    expect(inbound.getForwardedTo()).toEqual([]);
  });

  it("Outbound: send-as disabled domain and inline disabled domain both fail permanently without calling transport", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    await world.mailRepo.createDomain({
      hostname: "muted.example",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: false,
    });
    await db
      .prepare(
        "INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at) VALUES ('tr_sa', 'Edge', 'edge_email', '{}', 1, 1, 1, ?, ?)",
      )
      .bind(nowIso(), nowIso())
      .run();

    // 1. DB-backed job where mailbox primary domain (acme.io) is enabled, but from_address uses disabled muted.example.
    const msg = await world.mailRepo.insertMessage({
      mailboxId: world.mailbox.id,
      direction: "outbound",
      status: "queued",
      fromName: "Muted Alias",
      fromAddress: "sales@muted.example",
      to: ["rcpt@external.org"],
      subject: "send-as disabled",
      textBody: "hello",
    });
    const jobId = createId("job");
    await db
      .prepare(
        "INSERT INTO mail_send_jobs (id, mailbox_id, message_id, status, transport_id, created_at, updated_at) VALUES (?, ?, ?, 'queued', 'tr_sa', ?, ?)",
      )
      .bind(jobId, world.mailbox.id, msg.id, nowIso(), nowIso())
      .run();

    const edgeSendCalls: unknown[] = [];
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: new MemoryR2Bucket(),
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      SEND_EMAIL: {
        async send(arg: unknown) {
          edgeSendCalls.push(arg);
          return { messageId: "edge-should-not-send" };
        },
      },
    } as unknown as TowerEnvBindings;

    const item1 = makeQueueMessage({
      type: "outbound_mail",
      jobId,
      messageId: msg.id,
      mailboxId: world.mailbox.id,
    });
    await workerMod.default.queue(
      { queue: "outbound", messages: [item1.msg] } as unknown as MessageBatch,
      env,
    );
    expect(edgeSendCalls).toHaveLength(0);
    expect(item1.isAcked()).toBe(true);
    const jobRow = (await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(jobId)
      .first()) as { status: string } | null;
    expect(jobRow?.status).toBe("failed");

    // 2. Inline payload path (used by forwarding/OOO) with disabled sender domain -> blocked!
    const item2 = makeQueueMessage({
      type: "outbound_mail",
      payload: {
        from: "no-reply@muted.example",
        to: ["rcpt@external.org"],
        subject: "inline disabled",
        text: "hello",
      },
      transport: { kind: "edge", config: { mode: "binding" } },
    });
    await workerMod.default.queue(
      { queue: "outbound", messages: [item2.msg] } as unknown as MessageBatch,
      env,
    );
    expect(edgeSendCalls).toHaveLength(0);
    expect(item2.isAcked()).toBe(true);
  });

  it("Outbound: hydrates full offloaded body from body_r2_key before dispatch and fails closed on foreign key", async () => {
    const db = createLocalD1Database({ migrate: true });
    const world = await seedMailWorld(db, "acme.io");
    const bucket = new MemoryR2Bucket();
    await db
      .prepare(
        "INSERT INTO outbound_transports (id, name, kind, config_json, is_default, enabled, data_residency_accepted, created_at, updated_at) VALUES ('tr_hyd', 'Edge', 'edge_email', '{}', 1, 1, 1, ?, ?)",
      )
      .bind(nowIso(), nowIso())
      .run();

    const fullTail = "HYDRATED_OUTBOUND_TAIL_MARKER";
    const fullText = "z".repeat(260 * 1024) + fullTail;
    const msgId = createId("msg");
    const bodyKey = `mail/bodies/${world.mailbox.id}/${msgId}.json`;

    const ring = await resolveKekRing({ TOWER_ENCRYPTION_KEY: TEST_KEK });
    const dek = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const sealedDek = await sealAesGcm(
      ring.primary as string,
      "kek_v1",
      dek,
      "mailbox_dek:" + world.mailbox.id,
    );
    await db
      .prepare("UPDATE mailboxes SET wrapped_dek_json = ? WHERE id = ?")
      .bind(JSON.stringify(sealedDek), world.mailbox.id)
      .run();

    const stores = createTowerObjectStores({
      MAIL_BUCKET: bucket,
      ARCHIVE_BUCKET: bucket,
      BACKUP_BUCKET: bucket,
    });
    await stores.mail.putEncryptedObject(
      world.mailbox.id,
      dek,
      "body",
      JSON.stringify({ v: 1, textBody: fullText, htmlBody: null }),
      "application/json",
      { key: bodyKey },
    );

    const queued = await world.mailRepo.createQueuedSendAtomic({
      messageId: msgId,
      mailboxId: world.mailbox.id,
      fromName: "Owner",
      fromAddress: "rua@acme.io",
      to: ["rcpt@external.org"],
      subject: "Big outbound",
      textBody: fullText,
      bodyR2Key: bodyKey,
      transportId: "tr_hyd",
    });

    const deliveredRaw: string[] = [];
    const workerMod = await import("./worker.ts");
    const env = {
      TOWER_DB: db,
      MAIL_BUCKET: bucket,
      TOWER_ENCRYPTION_KEY: TEST_KEK,
      SEND_EMAIL: {
        async send(messageArg: { raw?: string | Uint8Array; text?: string }) {
          const decoded =
            messageArg?.raw instanceof Uint8Array
              ? new TextDecoder().decode(messageArg.raw)
              : String(messageArg?.raw ?? messageArg?.text ?? "");
          deliveredRaw.push(decoded);
          return { messageId: "edge-hyd-1" };
        },
      },
    } as unknown as TowerEnvBindings;

    const item = makeQueueMessage({
      type: "outbound_mail",
      jobId: queued.sendJob.id,
      messageId: queued.message.id,
      mailboxId: world.mailbox.id,
    });
    await workerMod.default.queue(
      { queue: "outbound", messages: [item.msg] } as unknown as MessageBatch,
      env,
    );
    expect(item.isAcked()).toBe(true);
    expect(deliveredRaw).toHaveLength(1);
    expect(deliveredRaw[0]).toContain(fullTail);

    // Cross-mailbox body_r2_key fails closed without dispatching.
    const foreignSend = await world.mailRepo.createQueuedSendAtomic({
      mailboxId: world.mailbox.id,
      fromName: "Owner",
      fromAddress: "rua@acme.io",
      to: ["rcpt@external.org"],
      subject: "Foreign body key",
      textBody: "truncated",
      bodyR2Key: "mail/bodies/mbx_other/msg_x.json",
      transportId: "tr_hyd",
    });
    const itemForeign = makeQueueMessage({
      type: "outbound_mail",
      jobId: foreignSend.sendJob.id,
      messageId: foreignSend.message.id,
      mailboxId: world.mailbox.id,
    });
    await workerMod.default.queue(
      { queue: "outbound", messages: [itemForeign.msg] } as unknown as MessageBatch,
      env,
    );
    expect(deliveredRaw).toHaveLength(1);
    expect(itemForeign.isAcked()).toBe(true);
    const foreignJob = (await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(foreignSend.sendJob.id)
      .first()) as { status: string } | null;
    expect(foreignJob?.status).toBe("failed");
  });
});
