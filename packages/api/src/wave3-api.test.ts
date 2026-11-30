import { signWebhookPayload } from "@tower/core";
import {
  createLocalD1Database,
  IdpOpsRepository,
  MailRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import { createTowerApi, ROUTE_POLICY_MANIFEST } from "./index.ts";

function toBase64(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    for (let j = 0; j < slice.length; j++) {
      binary += String.fromCharCode(slice[j] ?? 0);
    }
  }
  return btoa(binary);
}

async function signSvixPayload(
  rawBody: string,
  secretWithPrefix: string,
  id: string,
  timestamp: string,
): Promise<string> {
  const rawSecret = secretWithPrefix.startsWith("whsec_")
    ? secretWithPrefix.slice("whsec_".length)
    : secretWithPrefix;
  const bin = atob(rawSecret);
  const keyBytes = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) keyBytes[i] = bin.charCodeAt(i);
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const payload = new TextEncoder().encode(`${id}.${timestamp}.${rawBody}`);
  const payloadCopy = new Uint8Array(new ArrayBuffer(payload.byteLength));
  payloadCopy.set(payload);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, payloadCopy));
  return `v1,${toBase64(sig)}`;
}

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

const SAMPLE_DMARC_XML = `<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>=Google Inc.</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <report_id>rpt-2026-11-28-001</report_id>
    <date_range>
      <begin>1764288000</begin>
      <end>1764374400</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>tower.local</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>reject</p>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>198.51.100.10</source_ip>
      <count>12</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>tower.local</header_from>
    </identifiers>
  </record>
  <record>
    <row>
      <source_ip>203.0.113.44</source_ip>
      <count>3</count>
      <policy_evaluated>
        <disposition>reject</disposition>
        <dkim>fail</dkim>
        <spf>fail</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>tower.local</header_from>
    </identifiers>
  </record>
</feedback>`;

describe("@tower/api Wave 3B integration", () => {
  it("registers all Wave 3B routes explicitly in ROUTE_POLICY_MANIFEST with zero wildcards", async () => {
    const expectedPaths = [
      "POST /api/v1/mail/attachments",
      "GET /api/v1/mail/attachments/:key",
      "GET /api/v1/mail/messages/:id/raw",
      "POST /api/v1/mail/export",
      "POST /api/v1/mail/import/mbox",
      "POST /webhooks/provider/:provider",
      "POST /api/v1/dmarc/ingest",
      "GET /api/v1/dmarc/reports",
      "GET /api/v1/dmarc/reports.csv",
      "POST /api/v1/backups/create",
      "POST /api/v1/backups/verify",
      "POST /api/v1/meetings/:id/token",
      "POST /api/v1/rsvp/:token",
    ];

    const registered = new Set(ROUTE_POLICY_MANIFEST.map((r) => `${r.method} ${r.path}`));
    for (const entry of expectedPaths) {
      expect(registered.has(entry), `Missing manifest route: ${entry}`).toBe(true);
    }
    for (const route of ROUTE_POLICY_MANIFEST) {
      for (const scope of route.scopes) {
        expect(scope).not.toContain("*");
      }
    }

    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });
    const specRes = await api.request("https://tower.example.com/api/openapi.json");
    expect(specRes.status).toBe(200);
    const spec = (await specRes.json()) as {
      paths: Record<string, unknown>;
      "x-tower-route-count": number;
    };
    expect(spec["x-tower-route-count"]).toBe(ROUTE_POLICY_MANIFEST.length);
    expect(spec.paths["/api/v1/mail/attachments/{key}"]).toBeDefined();
    expect(spec.paths["/webhooks/provider/{provider}"]).toBeDefined();
    expect(spec.paths["/api/v1/rsvp/{token}"]).toBeDefined();
  });

  it("encrypts attachments in MAIL_BUCKET (AES-256-GCM), enforces 10 MiB cap, and forces download for active MIME types", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailBucket = new MemoryR2Bucket();
    const api = createTowerApi(
      () => ({
        MAIL_BUCKET: mailBucket,
        ARCHIVE_BUCKET: new MemoryR2Bucket(),
        BACKUP_BUCKET: new MemoryR2Bucket(),
      }),
      { db },
    );

    // 1. Safe inline type: application/pdf
    const pdfPayload = "%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF";
    const pdfUp = await api.request("https://tower.example.com/api/v1/mail/attachments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        filename: "quarterly-report.pdf",
        mimeType: "application/pdf",
        contentBase64: toBase64(pdfPayload),
      }),
    });
    expect(pdfUp.status).toBe(201);
    const pdfMeta = (await pdfUp.json()) as {
      key: string;
      sha256: string;
      plaintextBytes: number;
      ciphertextBytes: number;
    };
    expect(pdfMeta.key).toMatch(/^obj\//);
    expect(pdfMeta.plaintextBytes).toBe(pdfPayload.length);
    expect(pdfMeta.ciphertextBytes).toBeGreaterThan(pdfMeta.plaintextBytes);

    // Raw bytes in R2 must be encrypted (magic header "TWE\x01", never plaintext)
    const rawStored = mailBucket.getRawBytesForTesting(pdfMeta.key);
    expect(rawStored).not.toBeNull();
    expect(new TextDecoder().decode(rawStored ?? new Uint8Array())).not.toContain("%PDF-1.7");

    // Download via URL-encoded key -> safe inline preview + sandbox CSP + nosniff
    const pdfDown = await api.request(
      `https://tower.example.com/api/v1/mail/attachments/${encodeURIComponent(pdfMeta.key)}?mailboxId=mbx_demo_admin`,
    );
    expect(pdfDown.status).toBe(200);
    expect(pdfDown.headers.get("content-type")).toBe("application/pdf");
    expect(pdfDown.headers.get("content-disposition")).toBe(
      'inline; filename="quarterly-report.pdf"',
    );
    expect(pdfDown.headers.get("content-security-policy")).toBe(
      "default-src 'none'; img-src 'self'; sandbox",
    );
    expect(pdfDown.headers.get("x-content-type-options")).toBe("nosniff");
    expect(await pdfDown.text()).toBe(pdfPayload);

    // Also works via unencoded slash path `obj/<uuid>`
    const pdfDownUnencoded = await api.request(
      `https://tower.example.com/api/v1/mail/attachments/${pdfMeta.key}?mailboxId=mbx_demo_admin`,
    );
    expect(pdfDownUnencoded.status).toBe(200);
    expect(await pdfDownUnencoded.text()).toBe(pdfPayload);

    // 2. Active MIME types MUST force Content-Disposition: attachment
    const activeCases = [
      { filename: "evil.html", mimeType: "text/html", content: "<script>alert(1)</script>" },
      { filename: "icon.svg", mimeType: "image/svg+xml", content: "<svg onload=alert(1)/>" },
      { filename: "run.js", mimeType: "application/javascript", content: "alert(1);" },
      { filename: "feed.xml", mimeType: "text/xml", content: "<xml/>" },
    ];

    for (const tc of activeCases) {
      const up = await api.request("https://tower.example.com/api/v1/mail/attachments", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          filename: tc.filename,
          mimeType: tc.mimeType,
          contentBase64: toBase64(tc.content),
        }),
      });
      expect(up.status).toBe(201);
      const { key } = (await up.json()) as { key: string };

      const down = await api.request(
        `https://tower.example.com/api/v1/mail/attachments/${encodeURIComponent(key)}?mailboxId=mbx_demo_admin`,
      );
      expect(down.status).toBe(200);
      expect(down.headers.get("content-disposition")).toBe(`attachment; filename="${tc.filename}"`);
      expect(down.headers.get("content-security-policy")).toBe(
        "default-src 'none'; img-src 'self'; sandbox",
      );
      expect(down.headers.get("x-content-type-options")).toBe("nosniff");
      expect(await down.text()).toBe(tc.content);
    }

    // 3. Enforce 10 MiB attachment limit (413)
    const oversizedBase64 = "A".repeat(14_000_000); // > 10 MiB binary
    const overRes = await api.request("https://tower.example.com/api/v1/mail/attachments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        filename: "huge.bin",
        mimeType: "application/octet-stream",
        contentBase64: oversizedBase64,
      }),
    });
    expect(overRes.status).toBe(413);

    // 4. Tampered ciphertext fails integrity check cleanly (403)
    if (rawStored) {
      const tampered = new Uint8Array(rawStored);
      tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 0xff;
      mailBucket.setRawBytesForTesting(pdfMeta.key, tampered);
    }
    const tamperedDown = await api.request(
      `https://tower.example.com/api/v1/mail/attachments/${encodeURIComponent(pdfMeta.key)}?mailboxId=mbx_demo_admin`,
    );
    expect(tamperedDown.status).toBe(403);
  });

  it("exports .eml with owner Bcc inclusion vs ?redactBcc=1 and read-only scope strict Bcc redaction", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailRepo = new MailRepository(db);
    const msg = await mailRepo.insertMessage({
      mailboxId: "mbx_demo_admin",
      direction: "outbound",
      status: "sent",
      fromName: "Tower Operator",
      fromAddress: "admin@tower.local",
      to: ["public-recipient@example.org"],
      cc: ["cc-recipient@example.org"],
      bcc: ["hidden-audit@example.org"],
      subject: "Confidential Bcc Test",
      textBody: "Body line 1.\nFrom someone in the body.\n>From already escaped line.",
    });

    const api = createTowerApi(() => ({}), { db });

    // Owner receives private Bcc by default
    const ownerRaw = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${msg.id}/raw?mailboxId=mbx_demo_admin`,
    );
    expect(ownerRaw.status).toBe(200);
    expect(ownerRaw.headers.get("content-type")).toContain("message/rfc822");
    expect(ownerRaw.headers.get("x-tower-bcc-included")).toBe("true");
    const ownerEml = await ownerRaw.text();
    expect(ownerEml).toContain("Bcc: hidden-audit@example.org");
    expect(ownerEml).toContain("To: public-recipient@example.org");

    // Explicit ?redactBcc=1 strictly strips Bcc even for owner
    const redactedRaw = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${msg.id}/raw?mailboxId=mbx_demo_admin&redactBcc=1`,
    );
    expect(redactedRaw.status).toBe(200);
    expect(redactedRaw.headers.get("x-tower-bcc-included")).toBe("false");
    const redactedEml = await redactedRaw.text();
    expect(redactedEml).not.toContain("hidden-audit@example.org");
    expect(redactedEml).not.toMatch(/^Bcc:/im);

    // Read-only API key (only mail:read, no mail:write) strictly strips Bcc even without ?redactBcc=1
    const keyRes = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Read-Only Mail Key",
        kind: "agent_api_key",
        scopes: ["mail:read"],
        mailboxAllowlist: ["mbx_demo_admin"],
      }),
    });
    expect(keyRes.status).toBe(201);
    const { secret: readOnlySecret } = (await keyRes.json()) as { secret: string };

    const readOnlyRaw = await api.request(
      `https://tower.example.com/api/v1/mail/messages/${msg.id}/raw?mailboxId=mbx_demo_admin`,
      { headers: { Authorization: `Bearer ${readOnlySecret}` } },
    );
    expect(readOnlyRaw.status).toBe(200);
    expect(readOnlyRaw.headers.get("x-tower-bcc-included")).toBe("false");
    const readOnlyEml = await readOnlyRaw.text();
    expect(readOnlyEml).not.toContain("hidden-audit@example.org");
    expect(readOnlyEml).not.toMatch(/^Bcc:/im);
  });

  it("round-trips mboxrd export and import with deduplication, quarantine, and 500-msg cap", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailRepo = new MailRepository(db);
    const fromLineMsg = await mailRepo.insertMessage({
      mailboxId: "mbx_demo_admin",
      direction: "inbound",
      status: "received",
      fromName: "Alice Sender",
      fromAddress: "alice@partner.org",
      to: ["admin@tower.local"],
      subject: "Mboxrd Escaping Test",
      textBody: "First line\nFrom Alice in body\n>From quoted line\nLast line",
    });

    const api = createTowerApi(() => ({}), { db });

    // Enforce 500-message cap on export
    const overCapRes = await api.request("https://tower.example.com/api/v1/mail/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mailboxId: "mbx_demo_admin", limit: 501 }),
    });
    expect(overCapRes.status).toBe(422);

    // Export specific messages as mboxrd
    const exportRes = await api.request("https://tower.example.com/api/v1/mail/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        messageIds: ["msg_demo_welcome", fromLineMsg.id],
      }),
    });
    expect(exportRes.status).toBe(200);
    expect(exportRes.headers.get("content-type")).toContain("application/mbox");
    expect(exportRes.headers.get("x-tower-message-count")).toBe("2");
    const mboxText = await exportRes.text();
    expect(mboxText).toContain(">From Alice in body");
    expect(mboxText).toContain(">>From quoted line");

    // Append a malformed record to verify quarantine-on-error does not abort valid records
    const mboxWithMalformed = `${mboxText}From broken@example.org Thu Jan  1 00:00:00 1970\nNot-A-Valid-Header-Without-Colon\n\nBroken body\n\n`;

    const importRes1 = await api.request("https://tower.example.com/api/v1/mail/import/mbox", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        mbox: mboxWithMalformed,
      }),
    });
    expect(importRes1.status).toBe(200);
    const imp1 = (await importRes1.json()) as {
      imported: number;
      duplicates: number;
      quarantinedErrors: Array<{ reason: string }>;
      importedMessageIds: string[];
    };
    expect(imp1.imported).toBe(2);
    expect(imp1.duplicates).toBe(0);
    expect(imp1.quarantinedErrors).toHaveLength(1);

    // Verify lossless unescaping of `From ` and `>From ` lines in imported message
    const importedMsgs = await Promise.all(
      imp1.importedMessageIds.map((id) => mailRepo.getMessageById("mbx_demo_admin", id)),
    );
    const roundTripped = importedMsgs.find((m) => m?.subject === "Mboxrd Escaping Test");
    expect(roundTripped).toBeDefined();
    expect(roundTripped?.textBody).toContain("From Alice in body");
    expect(roundTripped?.textBody).toContain(">From quoted line");
    expect(roundTripped?.textBody).not.toContain(">>From quoted line");

    // Re-importing the exact same mboxrd deduplicates both valid messages
    const importRes2 = await api.request("https://tower.example.com/api/v1/mail/import/mbox", {
      method: "POST",
      headers: { "Content-Type": "application/mbox" },
      body: mboxText,
    });
    expect(importRes2.status).toBe(200);
    const imp2 = (await importRes2.json()) as {
      imported: number;
      duplicates: number;
      quarantinedErrors: unknown[];
    };
    expect(imp2.imported).toBe(0);
    expect(imp2.duplicates).toBe(2);
    expect(imp2.quarantinedErrors).toHaveLength(0);
  });

  it("processes signed SNS/SES and Resend/Svix provider feedback webhooks, rejects unsigned ones, and auto-creates D1 suppressions", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const opsRepo = new IdpOpsRepository(db);

    // Configure Resend transport with Svix signing secret and Tower webhook relay secret for SES
    const svixSecret = `whsec_${toBase64("tower-svix-test-secret-bytes-32!")}`;
    const towerWebhookSecret = "tower-feedback-relay-secret-32-bytes!";
    await opsRepo.createOutboundTransport({
      name: "Resend Feedback Test",
      kind: "resend",
      config: { webhookSecret: svixSecret },
      dataResidencyAccepted: true,
    });

    const api = createTowerApi(
      () => ({ TOWER_WEBHOOK_SECRET: towerWebhookSecret }) as Record<string, unknown>,
      { db },
    );

    // 1. AWS SNS wrapping SES permanent hard bounce -> unsigned rejected (401); signed accepted -> auto-suppression
    const snsPayload = JSON.stringify({
      Type: "Notification",
      MessageId: "sns-msg-hard-1",
      Timestamp: new Date().toISOString(),
      Message: JSON.stringify({
        notificationType: "Bounce",
        bounce: {
          feedbackId: "ses-fb-hard-1",
          bounceType: "Permanent",
          timestamp: new Date().toISOString(),
          bouncedRecipients: [
            { emailAddress: "hardbounce@example.net", diagnosticCode: "550 5.1.1 User unknown" },
          ],
        },
      }),
    });

    const unsignedSesRes = await api.request("https://tower.example.com/webhooks/provider/ses", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: snsPayload,
    });
    expect(unsignedSesRes.status).toBe(401);
    expect(await opsRepo.isEmailSuppressed("hardbounce@example.net")).toBe(false);

    const signedSes = await signWebhookPayload(snsPayload, towerWebhookSecret);
    const sesRes = await api.request("https://tower.example.com/webhooks/provider/ses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-tower-signature": signedSes.headerValue,
      },
      body: snsPayload,
    });
    expect(sesRes.status).toBe(200);
    expect(await sesRes.json()).toMatchObject({ processed: 1, suppressed: 1, deduplicated: 0 });
    expect(await opsRepo.isEmailSuppressed("hardbounce@example.net")).toBe(true);

    // Replaying exact same signed event is deduplicated cleanly
    const replaySesRes = await api.request("https://tower.example.com/webhooks/provider/ses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-tower-signature": signedSes.headerValue,
      },
      body: snsPayload,
    });
    expect(replaySesRes.status).toBe(200);
    expect(await replaySesRes.json()).toMatchObject({
      processed: 0,
      suppressed: 0,
      deduplicated: 1,
    });

    // 2. Resend/Svix complaint: missing signature -> 401; invalid signature -> 401; valid signature -> auto-suppression
    const resendBody = JSON.stringify({
      type: "email.complained",
      created_at: new Date().toISOString(),
      data: {
        email_id: "re_complaint_1",
        to: ["complainer@example.net"],
      },
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const svixId = "msg_svix_1";

    const unsignedResend = await api.request("https://tower.example.com/webhooks/provider/resend", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: resendBody,
    });
    expect(unsignedResend.status).toBe(401);

    const badSigRes = await api.request("https://tower.example.com/webhooks/provider/resend", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "svix-id": svixId,
        "svix-timestamp": ts,
        "svix-signature": "v1,invalidSignatureBase64==",
      },
      body: resendBody,
    });
    expect(badSigRes.status).toBe(401);

    const validSig = await signSvixPayload(resendBody, svixSecret, svixId, ts);
    const goodSigRes = await api.request("https://tower.example.com/webhooks/provider/resend", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "svix-id": svixId,
        "svix-timestamp": ts,
        "svix-signature": validSig,
      },
      body: resendBody,
    });
    expect(goodSigRes.status).toBe(200);
    expect(await goodSigRes.json()).toMatchObject({ processed: 1, suppressed: 1 });
    expect(await opsRepo.isEmailSuppressed("complainer@example.net")).toBe(true);

    // 3. Soft bounces: 4 distinct signed events do NOT suppress; 5th distinct signed event triggers 24h auto-suppression
    for (let i = 1; i <= 4; i++) {
      const sbBody = JSON.stringify({
        notificationType: "Bounce",
        bounce: {
          feedbackId: `soft-fb-${i}`,
          bounceType: "Transient",
          timestamp: new Date().toISOString(),
          bouncedRecipients: [{ emailAddress: "softbox@example.net" }],
        },
      });
      const signedSb = await signWebhookPayload(sbBody, towerWebhookSecret);
      const sbRes = await api.request("https://tower.example.com/webhooks/provider/ses", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-tower-signature": signedSb.headerValue,
        },
        body: sbBody,
      });
      expect(sbRes.status).toBe(200);
      expect(await sbRes.json()).toMatchObject({ processed: 1, suppressed: 0 });
    }
    expect(await opsRepo.isEmailSuppressed("softbox@example.net")).toBe(false);

    const fifthSbBody = JSON.stringify({
      notificationType: "Bounce",
      bounce: {
        feedbackId: "soft-fb-5",
        bounceType: "Transient",
        timestamp: new Date().toISOString(),
        bouncedRecipients: [{ emailAddress: "softbox@example.net" }],
      },
    });
    const signedFifth = await signWebhookPayload(fifthSbBody, towerWebhookSecret);
    const fifthSbRes = await api.request("https://tower.example.com/webhooks/provider/ses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-tower-signature": signedFifth.headerValue,
      },
      body: fifthSbBody,
    });
    expect(fifthSbRes.status).toBe(200);
    expect(await fifthSbRes.json()).toMatchObject({ processed: 1, suppressed: 1 });
    expect(await opsRepo.isEmailSuppressed("softbox@example.net")).toBe(true);
  });

  it("ingests DMARC XML, rejects XXE payloads, deduplicates reports, and exports formula-safe CSV", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // XXE attack payload strictly rejected (422)
    const xxePayload = `<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<feedback><report_metadata><org_name>&xxe;</org_name></report_metadata></feedback>`;
    const xxeRes = await api.request("https://tower.example.com/api/v1/dmarc/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/xml" },
      body: xxePayload,
    });
    expect(xxeRes.status).toBe(422);
    expect((await xxeRes.json()) as { code: string }).toMatchObject({ code: "forbidden_doctype" });

    // Valid DMARC aggregate XML ingest -> 201
    const ingestRes = await api.request("https://tower.example.com/api/v1/dmarc/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/xml" },
      body: SAMPLE_DMARC_XML,
    });
    expect(ingestRes.status).toBe(201);
    const ingestJson = (await ingestRes.json()) as {
      id: string;
      deduplicated: boolean;
      summary: { totalMessages: number; alignedMessages: number; failedMessages: number };
    };
    expect(ingestJson.deduplicated).toBe(false);
    expect(ingestJson.summary.totalMessages).toBe(15);
    expect(ingestJson.summary.alignedMessages).toBe(12);
    expect(ingestJson.summary.failedMessages).toBe(3);

    // Duplicate report_id from same org -> deduplicated (200)
    const dupRes = await api.request("https://tower.example.com/api/v1/dmarc/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ xml: SAMPLE_DMARC_XML }),
    });
    expect(dupRes.status).toBe(200);
    expect((await dupRes.json()) as { deduplicated: boolean; id: string }).toMatchObject({
      deduplicated: true,
      id: ingestJson.id,
    });

    // List JSON reports
    const listRes = await api.request("https://tower.example.com/api/v1/dmarc/reports");
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { reports: Array<{ id: string; domain: string }> };
    expect(listJson.reports).toHaveLength(1);
    expect(listJson.reports[0]?.domain).toBe("tower.local");

    // Export formula-safe CSV (leading `=` in `=Google Inc.` neutralized to `'=Google Inc.`)
    const csvRes = await api.request("https://tower.example.com/api/v1/dmarc/reports.csv");
    expect(csvRes.status).toBe(200);
    expect(csvRes.headers.get("content-type")).toContain("text/csv");
    const csvText = await csvRes.text();
    expect(csvText).toContain("org_name,report_id,domain,policy");
    expect(csvText).toContain("'=Google Inc.");
    expect(csvText).toContain("198.51.100.10,12,none,true,true,true");
    expect(csvText).toContain("203.0.113.44,3,reject,false,false,false");
  });

  it("creates and verifies encrypted backups in BACKUP_BUCKET while strictly stripping sessions, tokens, and agent collection grants", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const backupBucket = new MemoryR2Bucket();
    const api = createTowerApi(
      () => ({
        MAIL_BUCKET: new MemoryR2Bucket(),
        ARCHIVE_BUCKET: new MemoryR2Bucket(),
        BACKUP_BUCKET: backupBucket,
      }),
      { db },
    );

    // Populate a live session row and an API key with collection grants so we can assert they are stripped
    const now = new Date().toISOString();
    const future = new Date(Date.now() + 86_400_000).toISOString();
    await db
      .prepare(
        `INSERT INTO sessions (id, user_id, token_hash, auth_generation, mfa_methods_json, expires_at, created_at, last_seen_at)
         VALUES ('ses_sensitive_1', 'usr_demo_admin', 'hash_should_never_backup', 1, '["pwd"]', ?, ?, ?)`,
      )
      .bind(future, now, now)
      .run();

    const keyRes = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Backup Exclusion Key",
        kind: "agent_api_key",
        scopes: ["mail:read"],
        mailboxAllowlist: ["mbx_demo_admin"],
        collectionGrants: { cal_demo_primary: "read" },
      }),
    });
    expect(keyRes.status).toBe(201);

    // Create encrypted backup bundle
    const createRes = await api.request("https://tower.example.com/api/v1/backups/create", {
      method: "POST",
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      backupId: string;
      key: string;
      manifest: {
        includesAgentCollectionGrants: boolean;
        includedTables: string[];
        excludedTables: string[];
        manifestSha256: string;
      };
      excludedTables: string[];
    };
    expect(created.manifest.includesAgentCollectionGrants).toBe(false);
    expect(created.manifest.includedTables).not.toContain("sessions");
    expect(created.manifest.includedTables).not.toContain("idp_tokens");
    expect(created.manifest.includedTables).not.toContain("api_keys");
    expect(created.manifest.includedTables).not.toContain("agent_credentials");
    expect(created.excludedTables).toContain("sessions");
    expect(created.excludedTables).toContain("api_keys");

    // Verify stored R2 object is encrypted ciphertext (not plaintext)
    const rawBackupBytes = backupBucket.getRawBytesForTesting(created.key);
    expect(rawBackupBytes).not.toBeNull();
    expect(new TextDecoder().decode(rawBackupBytes ?? new Uint8Array())).not.toContain(
      "hash_should_never_backup",
    );

    // Verify encrypted backup bundle
    const verifyRes = await api.request("https://tower.example.com/api/v1/backups/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ backupId: created.backupId }),
    });
    expect(verifyRes.status).toBe(200);
    const verified = (await verifyRes.json()) as {
      verified: boolean;
      backupId: string;
      tableNames: string[];
      includesAgentCollectionGrants: boolean;
    };
    expect(verified.verified).toBe(true);
    expect(verified.backupId).toBe(created.backupId);
    expect(verified.includesAgentCollectionGrants).toBe(false);
    expect(verified.tableNames).toContain("users");
    expect(verified.tableNames).toContain("mail_messages");
    expect(verified.tableNames).not.toContain("sessions");
    expect(verified.tableNames).not.toContain("api_keys");
    expect(verified.tableNames).not.toContain("idp_tokens");

    // Tamper with R2 backup object -> verification fails with 422
    if (rawBackupBytes) {
      const tampered = new Uint8Array(rawBackupBytes);
      tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 0xff;
      backupBucket.setRawBytesForTesting(created.key, tampered);
    }
    const tamperedVerify = await api.request("https://tower.example.com/api/v1/backups/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: created.key }),
    });
    expect(tamperedVerify.status).toBe(422);
    expect((await tamperedVerify.json()) as { verified: boolean }).toMatchObject({
      verified: false,
    });
  });

  it("mints meeting tokens (preview fallback when unconfigured, RealtimeKit when configured) and handles public session-less RSVP", async () => {
    const db = createLocalD1Database({ migrate: true });

    // Bootstrap non-demo workspace so we prove /api/v1/rsvp/:token truly works with zero session/auth!
    const previewApi = createTowerApi(() => ({}), { db });
    const bootRes = await previewApi.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "host@acme.io",
        displayName: "Alice Host",
        password: "SuperSecurePassword!2026",
      }),
    });
    expect(bootRes.status).toBe(201);
    const cookie = extractSessionCookie(bootRes);

    // 1. Create calendar event with video meeting & attendee -> returns opaque RSVP token
    const start = new Date(Date.now() + 3_600_000).toISOString();
    const end = new Date(Date.now() + 5_400_000).toISOString();
    const evtRes = await previewApi.request("https://tower.example.com/api/v1/calendar/events", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        title: "Architecture Review",
        startsAt: start,
        endsAt: end,
        attendees: ["guest@partner.example"],
        attachVideoMeeting: true,
      }),
    });
    expect(evtRes.status).toBe(201);
    const evtJson = (await evtRes.json()) as {
      event: { id: string; meetingId: string };
      rsvpTokens: Record<string, string>;
    };
    const meetingId = evtJson.event.meetingId;
    const rsvpToken = evtJson.rsvpTokens["guest@partner.example"];
    expect(meetingId).toBeTruthy();
    expect(rsvpToken).toBeTruthy();

    // 2. Unconfigured meeting token -> clean preview response
    const previewTokenRes = await previewApi.request(
      `https://tower.example.com/api/v1/meetings/${meetingId}/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({}),
      },
    );
    expect(previewTokenRes.status).toBe(200);
    expect(await previewTokenRes.json()).toMatchObject({
      configured: false,
      mode: "preview",
      roomId: meetingId,
      role: "host",
      iceServers: [],
    });

    // 3. Configured RealtimeKit meeting token -> calls createRealtimeKitProvider endpoints cleanly
    const realtimeCalls: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      realtimeCalls.push(url);
      if (url.endsWith("/meetings")) {
        return new Response(
          JSON.stringify({
            success: true,
            data: { id: "cf-rtk-mtg-99", title: "Architecture Review", status: "ACTIVE" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/meetings/cf-rtk-mtg-99/participants")) {
        return new Response(
          JSON.stringify({
            success: true,
            data: { id: "cf-part-1", token: "rtk_jwt_signed_participant_token_12345" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("Not found", { status: 404 });
    };

    const liveApi = createTowerApi(
      () => ({
        CF_REALTIME_APP_ID: "org_test_app_123",
        CF_REALTIME_API_TOKEN: "secret_rtk_api_token_xyz",
      }),
      { db, realtimeFetch: mockFetch },
    );

    const liveTokenRes = await liveApi.request(
      `https://tower.example.com/api/v1/meetings/${meetingId}/token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ displayName: "Alice Host" }),
      },
    );
    expect(liveTokenRes.status).toBe(200);
    const liveTokenJson = (await liveTokenRes.json()) as {
      configured: boolean;
      mode: string;
      roomId: string;
      providerMeetingId: string;
      authToken: string;
      role: string;
    };
    expect(liveTokenJson).toMatchObject({
      configured: true,
      mode: "live",
      roomId: meetingId,
      providerMeetingId: "cf-rtk-mtg-99",
      authToken: "rtk_jwt_signed_participant_token_12345",
      role: "host",
    });
    expect(realtimeCalls).toHaveLength(2);

    // 4. Public session-less RSVP (NO Cookie, NO Authorization header!)
    const rsvpRes = await previewApi.request(
      `https://tower.example.com/api/v1/rsvp/${encodeURIComponent(rsvpToken ?? "")}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "accepted", note: "Count me in!" }),
      },
    );
    expect(rsvpRes.status).toBe(200);
    expect(await rsvpRes.json()).toMatchObject({
      ok: true,
      rsvp: {
        eventId: evtJson.event.id,
        attendeeEmail: "guest@partner.example",
        status: "accepted",
        comment: "Count me in!",
      },
    });

    // Event attendee list reflects updated RSVP status
    const listEvts = await previewApi.request("https://tower.example.com/api/v1/calendar/events", {
      headers: { Cookie: cookie },
    });
    expect(listEvts.status).toBe(200);
    const listEvtsJson = (await listEvts.json()) as {
      events: Array<{ id: string; attendees: Array<{ email: string; status: string }> }>;
    };
    expect(listEvtsJson.events[0]?.attendees).toEqual([
      { email: "guest@partner.example", status: "accepted" },
    ]);

    // Invalid RSVP status rejected (400), unknown token rejected (404)
    const badRsvpStatus = await previewApi.request(
      `https://tower.example.com/api/v1/rsvp/${encodeURIComponent(rsvpToken ?? "")}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "maybe" }),
      },
    );
    expect(badRsvpStatus.status).toBe(400);

    const unknownTokenRes = await previewApi.request(
      "https://tower.example.com/api/v1/rsvp/rsvp_nonexistent_token_999",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: "declined" }),
      },
    );
    expect(unknownTokenRes.status).toBe(404);
  });
});
