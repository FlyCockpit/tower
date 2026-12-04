import { CHAT_MEDIA_LIMITS, FILE_SHARE_LIMITS } from "@tower/contracts";
import { hashPassword, sha256Hex } from "@tower/core";
import {
  AuthRepository,
  ChatAgentRepository,
  createLocalD1Database,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import { createTowerApi, ROUTE_POLICY_MANIFEST } from "./index.ts";
import {
  hashSharePasscode,
  parseByteRangeHeader,
  sanitizeDownloadFilename,
  sniffMediaMime,
  verifySharePasscode,
} from "./routes/media-utils.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

async function loginAs(
  api: ReturnType<typeof createTowerApi>,
  email: string,
  password: string,
): Promise<string> {
  const res = await api.request("https://tower.example.com/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  expect(res.status).toBe(200);
  return extractSessionCookie(res);
}

// Minimal valid 1x1 PNG
const VALID_PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
]);

// Synthetic 64-byte MP4 buffer (`ftypisom` header + sequential payload bytes)
const VALID_MP4_BYTES = (() => {
  const buf = new Uint8Array(64);
  buf.set(
    [
      0x00,
      0x00,
      0x00,
      0x18, // box size
      0x66,
      0x74,
      0x79,
      0x70, // "ftyp"
      0x69,
      0x73,
      0x6f,
      0x6d, // "isom"
      0x00,
      0x00,
      0x02,
      0x00,
      0x69,
      0x73,
      0x6f,
      0x6d,
      0x6d,
      0x70,
      0x34,
      0x31,
    ],
    0,
  );
  for (let i = 24; i < 64; i++) {
    buf[i] = i;
  }
  return buf;
})();

const SVG_XSS_BYTES = new TextEncoder().encode(
  '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect width="10" height="10"/></svg>',
);

describe("Phase 2: Chat Media Attachments, Thread Broadcast & Mail Drop File Shares", () => {
  it("registers all new chat attachment and Mail Drop share routes in ROUTE_POLICY_MANIFEST with zero wildcards", () => {
    const byKey = new Map(ROUTE_POLICY_MANIFEST.map((r) => [`${r.method} ${r.path}`, r]));
    const expected = [
      "POST /api/v1/chat/channels/:id/attachments",
      "GET /api/v1/chat/attachments/:id",
      "POST /api/v1/shares",
      "GET /api/v1/shares",
      "DELETE /api/v1/shares/:id",
      "GET /api/v1/shares/public/:token",
      "GET /api/v1/shares/public/:token/download",
      "POST /api/v1/shares/public/:token/download",
    ];
    for (const key of expected) {
      const entry = byKey.get(key);
      expect(entry, `Expected ${key} in ROUTE_POLICY_MANIFEST`).toBeDefined();
      for (const scope of entry?.scopes ?? []) {
        expect(scope).not.toContain("*");
      }
    }
  });

  it("sniffs media magic bytes safely, blocks SVG/HTML from inline image kind, parses ranges, and verifies PBKDF2 passcodes", async () => {
    expect(sniffMediaMime(VALID_PNG_BYTES, "application/octet-stream", "shot.bin")).toEqual({
      mimeType: "image/png",
      kind: "image",
    });
    expect(sniffMediaMime(VALID_MP4_BYTES, "application/octet-stream", "clip.mp4")).toEqual({
      mimeType: "video/mp4",
      kind: "video",
    });
    expect(sniffMediaMime(SVG_XSS_BYTES, "image/svg+xml", "vector.svg")).toEqual({
      mimeType: "image/svg+xml",
      kind: "file",
    });
    expect(
      sniffMediaMime(
        new TextEncoder().encode("<!DOCTYPE html><html><script>alert(1)</script></html>"),
        "image/png",
        "spoof.png",
      ),
    ).toEqual({
      mimeType: "text/html",
      kind: "file",
    });

    expect(sanitizeDownloadFilename('../../evil\r\n"name";.png')).toBe("_._evil_name__.png");
    expect(parseByteRangeHeader("bytes=0-15", 64)).toEqual({ start: 0, end: 15 });
    expect(parseByteRangeHeader("bytes=50-", 64)).toEqual({ start: 50, end: 63 });
    expect(parseByteRangeHeader("bytes=-10", 64)).toEqual({ start: 54, end: 63 });
    expect(parseByteRangeHeader("bytes=100-200", 64)).toBe("invalid");
    expect(parseByteRangeHeader("bytes=0-1,2-3", 64)).toBe("invalid");

    const hash = await hashSharePasscode("S3cret-Drop!");
    expect(hash.startsWith("pbkdf2_sha256$100000$")).toBe(true);
    expect(await verifySharePasscode("S3cret-Drop!", hash)).toBe(true);
    expect(await verifySharePasscode("Wrong-Pass", hash)).toBe(false);
  });

  it("uploads PNG, MP4 (with HTTP 206 Range streaming), and SVG (forced to attachment), binds to empty-body message, propagates alsoSendToChannel, and cleans up R2 on delete", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailBucket = new MemoryR2Bucket();
    const broadcasts: Array<Record<string, unknown>> = [];

    const authRepo = new AuthRepository(db);
    const chatRepo = new ChatAgentRepository(db);

    const alice = await authRepo.createUser({
      email: "alice-media@tower.local",
      displayName: "Alice Media",
      passwordHash: await hashPassword("AliceMedia!2026"),
      role: "super_admin",
    });
    await authRepo.createUser({
      email: "bob-media@tower.local",
      displayName: "Bob Outsider",
      passwordHash: await hashPassword("BobMedia!2026"),
      role: "user",
    });

    const privateChannel = await chatRepo.createChannel({
      name: "Secret Media Room",
      slug: "secret-media-room",
      kind: "private",
      createdBy: alice.id,
    });

    const mockChatHub = {
      idFromName: (name: string) => ({ name }) as unknown as DurableObjectId,
      get: () => ({
        fetch: async (_input: string | Request, init?: RequestInit) => {
          if (typeof init?.body === "string") {
            broadcasts.push(JSON.parse(init.body) as Record<string, unknown>);
          }
          return new Response("ok");
        },
      }),
    };

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        MAIL_BUCKET: mailBucket,
        CHAT_ROOM_HUB: mockChatHub as unknown as DurableObjectNamespace,
      }),
      { db, seedDemo: false, buckets: { MAIL_BUCKET: mailBucket } },
    );

    const aliceCookie = await loginAs(api, "alice-media@tower.local", "AliceMedia!2026");
    const bobCookie = await loginAs(api, "bob-media@tower.local", "BobMedia!2026");

    // 1. Upload PNG with dimensions -> 201 inline image
    const pngForm = new FormData();
    pngForm.append("file", new File([VALID_PNG_BYTES], "screenshot.png", { type: "image/png" }));
    pngForm.append("width", "1280");
    pngForm.append("height", "720");

    const pngUploadRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${privateChannel.id}/attachments`,
      {
        method: "POST",
        headers: { Cookie: aliceCookie, Origin: "https://tower.example.com" },
        body: pngForm,
      },
    );
    expect(pngUploadRes.status).toBe(201);
    const pngJson = (await pngUploadRes.json()) as {
      attachment: {
        id: string;
        channelId: string;
        kind: string;
        mimeType: string;
        width: number | null;
        height: number | null;
        url: string;
      };
    };
    expect(pngJson.attachment.kind).toBe("image");
    expect(pngJson.attachment.mimeType).toBe("image/png");
    expect(pngJson.attachment.width).toBe(1280);
    expect(pngJson.attachment.height).toBe(720);
    expect(pngJson.attachment.url).toBe(`/api/v1/chat/attachments/${pngJson.attachment.id}`);

    // Member can fetch PNG inline with security headers
    const pngGetRes = await api.request(`https://tower.example.com${pngJson.attachment.url}`, {
      headers: { Cookie: aliceCookie },
    });
    expect(pngGetRes.status).toBe(200);
    expect(pngGetRes.headers.get("content-type")).toBe("image/png");
    expect(pngGetRes.headers.get("content-disposition")).toContain("inline;");
    expect(pngGetRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(pngGetRes.headers.get("content-security-policy")).toBe("default-src 'none'; sandbox");

    // Non-member (Bob) is rejected with 403 on both upload and download
    const bobGetRes = await api.request(`https://tower.example.com${pngJson.attachment.url}`, {
      headers: { Cookie: bobCookie },
    });
    expect(bobGetRes.status).toBe(403);

    const bobUploadForm = new FormData();
    bobUploadForm.append(
      "file",
      new File([VALID_PNG_BYTES], "intruder.png", { type: "image/png" }),
    );
    const bobUploadRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${privateChannel.id}/attachments`,
      {
        method: "POST",
        headers: { Cookie: bobCookie, Origin: "https://tower.example.com" },
        body: bobUploadForm,
      },
    );
    expect(bobUploadRes.status).toBe(403);

    // 2. Upload MP4 -> 201 video + HTTP 206 Partial Content Range streaming
    const mp4Form = new FormData();
    mp4Form.append("file", new File([VALID_MP4_BYTES], "demo.mp4", { type: "video/mp4" }));
    const mp4UploadRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${privateChannel.id}/attachments`,
      {
        method: "POST",
        headers: { Cookie: aliceCookie, Origin: "https://tower.example.com" },
        body: mp4Form,
      },
    );
    expect(mp4UploadRes.status).toBe(201);
    const mp4Json = (await mp4UploadRes.json()) as {
      attachment: { id: string; kind: string; mimeType: string; url: string };
    };
    expect(mp4Json.attachment.kind).toBe("video");
    expect(mp4Json.attachment.mimeType).toBe("video/mp4");

    const rangeRes = await api.request(`https://tower.example.com${mp4Json.attachment.url}`, {
      headers: { Cookie: aliceCookie, Range: "bytes=24-39" },
    });
    expect(rangeRes.status).toBe(206);
    expect(rangeRes.headers.get("accept-ranges")).toBe("bytes");
    expect(rangeRes.headers.get("content-range")).toBe("bytes 24-39/64");
    expect(rangeRes.headers.get("content-length")).toBe("16");
    const rangeBytes = new Uint8Array(await rangeRes.arrayBuffer());
    expect(Array.from(rangeBytes)).toEqual(Array.from(VALID_MP4_BYTES.slice(24, 40)));

    const badRangeRes = await api.request(`https://tower.example.com${mp4Json.attachment.url}`, {
      headers: { Cookie: aliceCookie, Range: "bytes=999-1000" },
    });
    expect(badRangeRes.status).toBe(416);

    // 3. Upload SVG -> forced to kind: "file" and Content-Disposition: attachment
    const svgForm = new FormData();
    svgForm.append("file", new File([SVG_XSS_BYTES], "logo.svg", { type: "image/svg+xml" }));
    const svgUploadRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${privateChannel.id}/attachments`,
      {
        method: "POST",
        headers: { Cookie: aliceCookie, Origin: "https://tower.example.com" },
        body: svgForm,
      },
    );
    expect(svgUploadRes.status).toBe(201);
    const svgJson = (await svgUploadRes.json()) as {
      attachment: { id: string; kind: string; mimeType: string; url: string };
    };
    expect(svgJson.attachment.kind).toBe("file");

    const svgGetRes = await api.request(`https://tower.example.com${svgJson.attachment.url}`, {
      headers: { Cookie: aliceCookie },
    });
    expect(svgGetRes.status).toBe(200);
    expect(svgGetRes.headers.get("content-disposition")).toContain("attachment;");
    expect(svgGetRes.headers.get("content-security-policy")).toBe("default-src 'none'; sandbox");

    // 4. Size limit (> 25 MiB) rejected with 413
    const tooBigRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${privateChannel.id}/attachments`,
      {
        method: "POST",
        headers: {
          Cookie: aliceCookie,
          Origin: "https://tower.example.com",
          "Content-Length": String(CHAT_MEDIA_LIMITS.maxAttachmentBytes + 2 * 1024 * 1024),
        },
        body: new FormData(),
      },
    );
    expect(tooBigRes.status).toBe(413);

    // 5. Bind PNG + MP4 to message with empty body (`body: ""`)
    const msgRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${privateChannel.id}/messages`,
      {
        method: "POST",
        headers: {
          Cookie: aliceCookie,
          Origin: "https://tower.example.com",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          body: "",
          attachmentIds: [pngJson.attachment.id, mp4Json.attachment.id],
        }),
      },
    );
    expect(msgRes.status).toBe(201);
    const msgJson = (await msgRes.json()) as {
      message: {
        id: string;
        body: string;
        attachments: Array<{ id: string; kind: string }>;
        alsoSendToChannel: boolean;
      };
    };
    expect(msgJson.message.body).toBe("");
    expect(msgJson.message.attachments.map((a) => a.id)).toEqual([
      pngJson.attachment.id,
      mp4Json.attachment.id,
    ]);
    expect(msgJson.message.alsoSendToChannel).toBe(false);

    // WS broadcast included attachments
    const lastBroadcast = broadcasts[broadcasts.length - 1] as {
      type: string;
      message: { id: string; attachments: Array<{ id: string }> };
    };
    expect(lastBroadcast.type).toBe("message.created");
    expect(lastBroadcast.message.id).toBe(msgJson.message.id);
    expect(lastBroadcast.message.attachments.map((a) => a.id)).toEqual([
      pngJson.attachment.id,
      mp4Json.attachment.id,
    ]);

    // 6. Thread reply with `alsoSendToChannel: true` via REST + via oRPC
    const replyRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${privateChannel.id}/messages`,
      {
        method: "POST",
        headers: {
          Cookie: aliceCookie,
          Origin: "https://tower.example.com",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          body: "Broadcast thread reply!",
          threadRootId: msgJson.message.id,
          alsoSendToChannel: true,
        }),
      },
    );
    expect(replyRes.status).toBe(201);
    const replyJson = (await replyRes.json()) as {
      message: { id: string; threadRootId: string; alsoSendToChannel: boolean };
    };
    expect(replyJson.message.threadRootId).toBe(msgJson.message.id);
    expect(replyJson.message.alsoSendToChannel).toBe(true);

    // Verify oRPC `chat.messages.send` supports `alsoSendToChannel` and `attachmentIds`
    const orpcRes = await api.request("https://tower.example.com/rpc/chat/messages/send", {
      method: "POST",
      headers: {
        Cookie: aliceCookie,
        Origin: "https://tower.example.com",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        json: {
          channelId: privateChannel.id,
          body: "",
          threadRootId: msgJson.message.id,
          alsoSendToChannel: true,
          attachmentIds: [svgJson.attachment.id],
        },
      }),
    });
    expect(orpcRes.status).toBe(200);
    const orpcEnvelope = (await orpcRes.json()) as {
      json: {
        message: {
          id: string;
          alsoSendToChannel: boolean;
          attachments: Array<{ id: string }>;
        };
      };
    };
    const orpcReply = orpcEnvelope.json;
    expect(orpcReply.message.alsoSendToChannel).toBe(true);
    expect(orpcReply.message.attachments.map((a) => a.id)).toEqual([svgJson.attachment.id]);

    // Both broadcast replies appear in channel feed AND in thread view
    const listFeedRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${privateChannel.id}/messages`,
      { headers: { Cookie: aliceCookie } },
    );
    expect(listFeedRes.status).toBe(200);
    const listFeedJson = (await listFeedRes.json()) as {
      messages: Array<{ id: string; alsoSendToChannel: boolean; attachments: unknown[] }>;
    };
    expect(
      listFeedJson.messages.some((m) => m.id === replyJson.message.id && m.alsoSendToChannel),
    ).toBe(true);
    expect(listFeedJson.messages.some((m) => m.id === String(orpcReply.message.id))).toBe(true);

    // 7. Delete message cleans up R2 objects and returns 404 on subsequent attachment GET
    expect(
      await mailBucket.head(`chat/${privateChannel.id}/${pngJson.attachment.id}`),
    ).not.toBeNull();
    expect(
      await mailBucket.head(`chat/${privateChannel.id}/${mp4Json.attachment.id}`),
    ).not.toBeNull();

    const delRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${privateChannel.id}/messages/${msgJson.message.id}`,
      {
        method: "DELETE",
        headers: { Cookie: aliceCookie, Origin: "https://tower.example.com" },
      },
    );
    expect(delRes.status).toBe(200);
    expect(await mailBucket.head(`chat/${privateChannel.id}/${pngJson.attachment.id}`)).toBeNull();
    expect(await mailBucket.head(`chat/${privateChannel.id}/${mp4Json.attachment.id}`)).toBeNull();

    const deletedAttGet = await api.request(`https://tower.example.com${pngJson.attachment.url}`, {
      headers: { Cookie: aliceCookie },
    });
    expect(deletedAttGet.status).toBe(404);
  });

  it("enforces agent canUploadFiles permission on chat attachment uploads", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailBucket = new MemoryR2Bucket();

    const authRepo = new AuthRepository(db);
    const chatRepo = new ChatAgentRepository(db);
    const sponsor = await authRepo.createUser({
      email: "sponsor-media@tower.local",
      displayName: "Sponsor",
      passwordHash: await hashPassword("SponsorPass!2026"),
      role: "super_admin",
    });

    const channel = await chatRepo.createChannel({
      name: "Agent Media Lab",
      slug: "agent-media-lab",
      kind: "public",
      createdBy: sponsor.id,
    });

    const agent = await chatRepo.createAgentIdentity({
      handle: "mediabot",
      displayName: "Media Bot",
      sponsorUserId: sponsor.id,
    });
    const rawAgentToken = "twag_test_mediabot_secret_0123456789abcdef";
    await chatRepo.createAgentCredential({
      agentId: agent.id,
      name: "default",
      prefix: "twag_test",
      secretHash: await sha256Hex(rawAgentToken),
      scopes: ["chat:read", "chat:write"],
    });

    // Invite with canUploadFiles: false
    await chatRepo.inviteAgentToChannel({
      agentId: agent.id,
      channelId: channel.id,
      visibility: "all-messages",
      canPost: true,
      canUploadFiles: false,
      addedByUserId: sponsor.id,
    });

    const api = createTowerApi(() => ({ TOWER_STRICT_AUTH: "true", MAIL_BUCKET: mailBucket }), {
      db,
      seedDemo: false,
      buckets: { MAIL_BUCKET: mailBucket },
    });

    const deniedForm = new FormData();
    deniedForm.append("file", new File([VALID_PNG_BYTES], "chart.png", { type: "image/png" }));
    const deniedRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channel.id}/attachments`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${rawAgentToken}` },
        body: deniedForm,
      },
    );
    expect(deniedRes.status).toBe(403);

    // Grant canUploadFiles: true -> upload + empty-body message succeeds
    await chatRepo.inviteAgentToChannel({
      agentId: agent.id,
      channelId: channel.id,
      visibility: "all-messages",
      canPost: true,
      canUploadFiles: true,
      addedByUserId: sponsor.id,
    });

    const allowedForm = new FormData();
    allowedForm.append("file", new File([VALID_PNG_BYTES], "chart.png", { type: "image/png" }));
    const allowedRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channel.id}/attachments`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${rawAgentToken}` },
        body: allowedForm,
      },
    );
    expect(allowedRes.status).toBe(201);
    const allowedJson = (await allowedRes.json()) as { attachment: { id: string } };

    const agentMsgRes = await api.request(
      `https://tower.example.com/api/v1/chat/channels/${channel.id}/messages`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rawAgentToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          body: "",
          attachmentIds: [allowedJson.attachment.id],
        }),
      },
    );
    expect(agentMsgRes.status).toBe(201);
    const agentMsgJson = (await agentMsgRes.json()) as {
      message: { attachments: Array<{ id: string }> };
    };
    expect(agentMsgJson.message.attachments.map((a) => a.id)).toEqual([allowedJson.attachment.id]);
  });

  it("supports Mail Drop shares (7d, never, passcode-protected), public metadata/download, totalActiveBytes, and immediate R2 delete -> 410 Gone", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const mailBucket = new MemoryR2Bucket();

    const authRepo = new AuthRepository(db);
    await authRepo.createUser({
      email: "sender-drop@tower.local",
      displayName: "Sender Drop",
      passwordHash: await hashPassword("SenderDrop!2026"),
      role: "user",
    });

    const api = createTowerApi(() => ({ TOWER_STRICT_AUTH: "true", MAIL_BUCKET: mailBucket }), {
      db,
      seedDemo: false,
      buckets: { MAIL_BUCKET: mailBucket },
    });
    const cookie = await loginAs(api, "sender-drop@tower.local", "SenderDrop!2026");

    // 1. Create a 7d passcode-protected share (even for PNG, downloads must ALWAYS be attachment!)
    const protectedForm = new FormData();
    protectedForm.append("file", new File([VALID_PNG_BYTES], "deck.png", { type: "image/png" }));
    protectedForm.append("expiresIn", "7d");
    protectedForm.append("passcode", "DropSecret42");

    const createProtectedRes = await api.request("https://tower.example.com/api/v1/shares", {
      method: "POST",
      headers: { Cookie: cookie, Origin: "https://tower.example.com" },
      body: protectedForm,
    });
    expect(createProtectedRes.status).toBe(201);
    const protectedJson = (await createProtectedRes.json()) as {
      share: {
        id: string;
        filename: string;
        sizeBytes: number;
        hasPasscode: boolean;
        expiresAt: string | null;
        status: string;
      };
      shareUrl: string;
      token: string;
    };
    expect(protectedJson.share.hasPasscode).toBe(true);
    expect(protectedJson.share.expiresAt).not.toBeNull();
    expect(protectedJson.share.status).toBe("active");
    expect(protectedJson.shareUrl).toBe(`https://tower.example.com/share/${protectedJson.token}`);

    // 2. Create a "never" expiring share without passcode
    const payloadNever = new TextEncoder().encode("Permanent archive payload");
    const neverForm = new FormData();
    neverForm.append("file", new File([payloadNever], "notes.txt", { type: "text/plain" }));
    neverForm.append("expiresIn", "never");

    const createNeverRes = await api.request("https://tower.example.com/api/v1/shares", {
      method: "POST",
      headers: { Cookie: cookie, Origin: "https://tower.example.com" },
      body: neverForm,
    });
    expect(createNeverRes.status).toBe(201);
    const neverJson = (await createNeverRes.json()) as {
      share: { id: string; expiresAt: string | null; sizeBytes: number };
      token: string;
    };
    expect(neverJson.share.expiresAt).toBeNull();

    // 3. Unauthenticated public metadata -> 200 + Cache-Control: no-store
    const pubMetaRes = await api.request(
      `https://tower.example.com/api/v1/shares/public/${protectedJson.token}`,
    );
    expect(pubMetaRes.status).toBe(200);
    expect(pubMetaRes.headers.get("cache-control")).toBe("no-store");
    const pubMetaJson = (await pubMetaRes.json()) as {
      share: { filename: string; hasPasscode: boolean; sizeBytes: number; status: string };
    };
    expect(pubMetaJson.share.filename).toBe("deck.png");
    expect(pubMetaJson.share.hasPasscode).toBe(true);
    expect(pubMetaJson.share.sizeBytes).toBe(VALID_PNG_BYTES.byteLength);
    expect(pubMetaJson.share.status).toBe("active");

    // 4. Passcode checks on download: missing -> 401, wrong -> 403, correct -> 200 attachment + downloadCount++
    const missingPassRes = await api.request(
      `https://tower.example.com/api/v1/shares/public/${protectedJson.token}/download`,
    );
    expect(missingPassRes.status).toBe(401);
    const missingPassJson = (await missingPassRes.json()) as { requiresPasscode: boolean };
    expect(missingPassJson.requiresPasscode).toBe(true);

    const wrongPassRes = await api.request(
      `https://tower.example.com/api/v1/shares/public/${protectedJson.token}/download`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passcode: "WrongCode" }),
      },
    );
    expect(wrongPassRes.status).toBe(403);

    const okDownloadRes = await api.request(
      `https://tower.example.com/api/v1/shares/public/${protectedJson.token}/download`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passcode: "DropSecret42" }),
      },
    );
    expect(okDownloadRes.status).toBe(200);
    expect(okDownloadRes.headers.get("content-disposition")).toContain("attachment;");
    expect(okDownloadRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(okDownloadRes.headers.get("content-security-policy")).toBe(
      "default-src 'none'; sandbox",
    );
    expect(okDownloadRes.headers.get("cache-control")).toBe("no-store");
    const downloadedBytes = new Uint8Array(await okDownloadRes.arrayBuffer());
    expect(Array.from(downloadedBytes)).toEqual(Array.from(VALID_PNG_BYTES));

    // 5. GET /api/v1/shares lists both shares, tracks downloadCount = 1, and sums totalActiveBytes
    const listRes = await api.request("https://tower.example.com/api/v1/shares", {
      headers: { Cookie: cookie },
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      shares: Array<{ id: string; downloadCount: number; status: string }>;
      totalActiveBytes: number;
    };
    expect(listJson.shares.length).toBe(2);
    expect(listJson.totalActiveBytes).toBe(VALID_PNG_BYTES.byteLength + payloadNever.byteLength);
    const protectedListed = listJson.shares.find((s) => s.id === protectedJson.share.id);
    expect(protectedListed?.downloadCount).toBe(1);

    // 6. DELETE /api/v1/shares/:id immediately deletes R2 object, reclaims bytes, and returns 410 Gone publicly
    expect(await mailBucket.head(`shares/${protectedJson.share.id}`)).not.toBeNull();
    const revokeRes = await api.request(
      `https://tower.example.com/api/v1/shares/${protectedJson.share.id}`,
      {
        method: "DELETE",
        headers: { Cookie: cookie, Origin: "https://tower.example.com" },
      },
    );
    expect(revokeRes.status).toBe(200);
    const revokeJson = (await revokeRes.json()) as {
      ok: boolean;
      reclaimedBytes: number;
      share: { status: string; r2DeletedAt: string | null };
    };
    expect(revokeJson.ok).toBe(true);
    expect(revokeJson.reclaimedBytes).toBe(VALID_PNG_BYTES.byteLength);
    expect(revokeJson.share.status).toBe("revoked");
    expect(revokeJson.share.r2DeletedAt).not.toBeNull();
    expect(await mailBucket.head(`shares/${protectedJson.share.id}`)).toBeNull();

    const listAfterRevoke = await api.request("https://tower.example.com/api/v1/shares", {
      headers: { Cookie: cookie },
    });
    const listAfterJson = (await listAfterRevoke.json()) as { totalActiveBytes: number };
    expect(listAfterJson.totalActiveBytes).toBe(payloadNever.byteLength);

    const goneMetaRes = await api.request(
      `https://tower.example.com/api/v1/shares/public/${protectedJson.token}`,
    );
    expect(goneMetaRes.status).toBe(410);
    const goneMetaJson = (await goneMetaRes.json()) as { status: string };
    expect(goneMetaJson.status).toBe("revoked");

    const goneDownloadRes = await api.request(
      `https://tower.example.com/api/v1/shares/public/${protectedJson.token}/download`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passcode: "DropSecret42" }),
      },
    );
    expect(goneDownloadRes.status).toBe(410);

    // 7. Reject > 100 MiB share uploads with 413
    const tooLargeShareRes = await api.request("https://tower.example.com/api/v1/shares", {
      method: "POST",
      headers: {
        Cookie: cookie,
        Origin: "https://tower.example.com",
        "Content-Length": String(FILE_SHARE_LIMITS.maxShareBytes + 2 * 1024 * 1024),
      },
      body: new FormData(),
    });
    expect(tooLargeShareRes.status).toBe(413);
  });
});
