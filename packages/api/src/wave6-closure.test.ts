import {
  type ChunkedBackupManifest,
  computePkceS256Challenge,
  generateTotpCode,
  hashPassword,
  sha256Hex,
  signWebhookPayload,
} from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  ChatAgentRepository,
  createLocalD1Database,
  IdpOpsRepository,
  MailRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it, vi } from "vitest";
import { base32Decode } from "./context.ts";
import { createTowerApi } from "./index.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

function toBase64(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

describe("@tower/api Wave 6 Closure (Pass 2 Security & Cost Findings)", () => {
  it("COST-04: normal mail submit & DLP approval both enqueue exact { type: 'outbound_mail', jobId, messageId, mailboxId }", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const reviewer = await authRepo.createUser({
      email: "dlp-rev-w6@tower.local",
      displayName: "Wave 6 DLP Reviewer",
      passwordHash: await hashPassword("ReviewerW6!2026"),
      role: "dlp_reviewer",
    });

    const queued: unknown[] = [];
    const api = createTowerApi(
      () =>
        ({
          OUTBOUND_MAIL_QUEUE: {
            async send(msg: unknown) {
              queued.push(msg);
            },
          },
        }) as Record<string, unknown>,
      { db },
    );

    // 1. Clean normal submit -> exact IDs-only envelope
    const sendRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "w6-cost04-normal-1" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@example.org"],
        subject: "Wave 6 Queue Envelope",
        text: "Clean outbound body",
      }),
    });
    expect(sendRes.status).toBe(201);
    const sendJson = (await sendRes.json()) as {
      sendJobId: string;
      messageId: string;
      enqueued: boolean;
    };
    expect(sendJson.enqueued).toBe(true);
    expect(queued).toHaveLength(1);
    expect(queued[0]).toEqual({
      type: "outbound_mail",
      jobId: sendJson.sendJobId,
      messageId: sendJson.messageId,
      mailboxId: "mbx_demo_admin",
    });

    // 2. DLP-held message -> approval enqueues the exact same IDs-only envelope
    const polRes = await api.request("https://tower.example.com/api/v1/compliance/dlp/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Require Approval Wave 6",
        verdict: "require-approval",
        rules: [
          { id: "r1", type: "literal", pattern: "APPROVE-ME-W6", action: "require-approval" },
        ],
      }),
    });
    expect(polRes.status).toBe(201);

    const heldRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "w6-cost04-dlp-1" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@example.org"],
        subject: "Held Mail",
        text: "Payload contains APPROVE-ME-W6 marker",
      }),
    });
    expect(heldRes.status).toBe(202);
    const heldJson = (await heldRes.json()) as {
      reviewId: string;
      sendJobId: string;
      messageId: string;
    };
    expect(queued).toHaveLength(1);

    const revLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: reviewer.email, password: "ReviewerW6!2026" }),
    });
    const revCookie = extractSessionCookie(revLogin);

    const approveRes = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${heldJson.reviewId}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: revCookie },
        body: JSON.stringify({ decision: "approve", note: "Verified for Wave 6" }),
      },
    );
    expect(approveRes.status).toBe(200);
    expect(queued).toHaveLength(2);
    expect(queued[1]).toEqual({
      type: "outbound_mail",
      jobId: heldJson.sendJobId,
      messageId: heldJson.messageId,
      mailboxId: "mbx_demo_admin",
    });
  });

  it("SEC-03: agents:manage-only token cannot mint unheld scopes, and interactive admin can", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const api = createTowerApi(() => ({}), { db });

    // Mint an API key holding ONLY `agents:manage`
    const keyRes = await api.request("https://tower.example.com/api/v1/connections/keys", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Agents-Only Manager Key",
        kind: "agent_api_key",
        scopes: ["agents:manage"],
      }),
    });
    expect(keyRes.status).toBe(201);
    const { secret: agentsOnlyKey } = (await keyRes.json()) as { secret: string };

    // Attempting to create an agent with issueCredential: true (which requests chat:read/chat:write/mcp:access) MUST fail 403
    const deniedMint = await api.request("https://tower.example.com/api/v1/agents", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${agentsOnlyKey}`,
      },
      body: JSON.stringify({
        displayName: "Escalated Bot",
        handle: "escalated-bot",
        description: "Should fail scope ceiling check",
        issueCredential: true,
      }),
    });
    expect(deniedMint.status).toBe(403);
    expect(await deniedMint.json()).toMatchObject({ code: "SCOPE_CEILING_EXCEEDED" });

    // Confirm orphan agent identity was NOT created
    const chatRepo = new ChatAgentRepository(db);
    expect(await chatRepo.getAgentByHandle("escalated-bot")).toBeNull();

    // Interactive admin session CAN create agent with credential
    const allowedMint = await api.request("https://tower.example.com/api/v1/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Legit Admin Bot",
        handle: "legit-admin-bot",
        description: "Minted by interactive admin",
        issueCredential: true,
      }),
    });
    expect(allowedMint.status).toBe(201);
    const allowedJson = (await allowedMint.json()) as { credentialSecret?: string };
    expect(allowedJson.credentialSecret).toMatch(/^twr_agt_/);
  });

  it("SEC-04 & COST-09: send_as delegation can send, returns 403 on read, is excluded from listReadableMailboxesForUser and /workspace, and /workspace exposes capabilities.realtimeWs", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);

    const senderOnly = await authRepo.createUser({
      email: "delegate-send@tower.local",
      displayName: "Send-As Delegate",
      passwordHash: await hashPassword("DelegatePass!2026"),
      role: "user",
    });

    // Grant ONLY send_as delegation on admin's mailbox (user has no own mailbox)
    await mailRepo.grantMailboxDelegation({
      mailboxId: "mbx_demo_admin",
      granteeType: "user",
      granteeId: senderOnly.id,
      permission: "send_as",
      grantedByUserId: "usr_demo_admin",
    });

    // listReadableMailboxesForUser MUST exclude send_as-only mailbox
    const readable = await mailRepo.listReadableMailboxesForUser(senderOnly.id);
    expect(readable.map((m) => m.id)).not.toContain("mbx_demo_admin");

    const apiWithHub = createTowerApi(
      () => ({ USER_REALTIME_HUB: {} }) as Record<string, unknown>,
      { db },
    );

    const loginRes = await apiWithHub.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: senderOnly.email, password: "DelegatePass!2026" }),
    });
    expect(loginRes.status).toBe(200);
    const delegateCookie = extractSessionCookie(loginRes);

    // Reading admin's mailbox with send_as-only delegation MUST return 403
    const readDenied = await apiWithHub.request(
      "https://tower.example.com/api/v1/mail/messages?mailboxId=mbx_demo_admin",
      { headers: { Cookie: delegateCookie } },
    );
    expect(readDenied.status).toBe(403);

    // Sending via send_as delegation MUST succeed (201)
    const sendAllowed = await apiWithHub.request(
      "https://tower.example.com/api/v1/mail/messages/send",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: delegateCookie,
          "Idempotency-Key": "sec04-send-as-ok-1",
        },
        body: JSON.stringify({
          mailboxId: "mbx_demo_admin",
          to: ["client@example.org"],
          subject: "On behalf of admin",
          text: "Sent with send_as permission only",
        }),
      },
    );
    expect(sendAllowed.status).toBe(201);

    // /workspace for send_as-only user MUST NOT leak admin's inbox messages, and MUST expose capabilities.realtimeWs
    const wsRes = await apiWithHub.request("https://tower.example.com/api/v1/workspace", {
      headers: { Cookie: delegateCookie },
    });
    expect(wsRes.status).toBe(200);
    const wsJson = (await wsRes.json()) as {
      capabilities: { realtimeWs: boolean };
      mail: { messages: Array<{ id: string }> };
    };
    expect(wsJson.capabilities).toEqual({
      realtimeWs: true,
      transcriptionGloballyEnabled: false,
    });
    expect(wsJson.mail.messages).toEqual([]);

    // Without USER_REALTIME_HUB binding -> capabilities.realtimeWs is false
    const apiNoHub = createTowerApi(() => ({}), { db });
    const wsNoHub = await apiNoHub.request("https://tower.example.com/api/v1/workspace", {
      headers: { Cookie: delegateCookie },
    });
    expect(wsNoHub.status).toBe(200);
    expect(
      ((await wsNoHub.json()) as { capabilities: { realtimeWs: boolean } }).capabilities,
    ).toEqual({ realtimeWs: false, transcriptionGloballyEnabled: false });
  });

  it("SEC-06: paused agent blocked on pin & react, private channels redacted from agent directory, cross-channel threadRootId rejected, huddle & meetings ACL enforced", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const chatRepo = new ChatAgentRepository(db);
    const calRepo = new CalendarMeetingRepository(db);

    const outsider = await authRepo.createUser({
      email: "outsider-w6@tower.local",
      displayName: "Outsider W6",
      passwordHash: await hashPassword("OutsiderW6!2026"),
      role: "user",
    });

    const api = createTowerApi(() => ({}), { db });
    const outsiderLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: outsider.email, password: "OutsiderW6!2026" }),
    });
    const outsiderCookie = extractSessionCookie(outsiderLogin);

    // 1. Create agent, invite into BOTH public #general and private #ops, then pause it
    const agentRes = await api.request("https://tower.example.com/api/v1/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        displayName: "Pin React Guard Bot",
        handle: "pin-react-guard",
        description: "Tests pause on pin/react and channel redaction",
        issueCredential: true,
      }),
    });
    expect(agentRes.status).toBe(201);
    const { agent, credentialSecret } = (await agentRes.json()) as {
      agent: { id: string };
      credentialSecret: string;
    };

    await chatRepo.inviteAgentToChannel({
      agentId: agent.id,
      channelId: "chn_demo_general",
      visibility: "all-messages",
      canPost: true,
      addedByUserId: "usr_demo_admin",
    });
    await chatRepo.inviteAgentToChannel({
      agentId: agent.id,
      channelId: "chn_demo_ops",
      visibility: "all-messages",
      canPost: true,
      addedByUserId: "usr_demo_admin",
    });
    await chatRepo.setAgentPaused(agent.id, true);

    // Paused agent MUST be blocked on BOTH react and pin (403)
    const pausedReact = await api.request(
      "https://tower.example.com/api/v1/chat/messages/cmsg_demo_1/reactions",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${credentialSecret}`,
        },
        body: JSON.stringify({ emoji: "👍" }),
      },
    );
    expect(pausedReact.status).toBe(403);

    const pausedPin = await api.request(
      "https://tower.example.com/api/v1/chat/messages/cmsg_demo_1/pin",
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${credentialSecret}`,
        },
        body: JSON.stringify({ pinned: true }),
      },
    );
    expect(pausedPin.status).toBe(403);

    // 2. Private channel `chn_demo_ops` MUST be redacted from GET /api/v1/agents for non-member outsider
    const outsiderAgentsRes = await api.request("https://tower.example.com/api/v1/agents", {
      headers: { Cookie: outsiderCookie },
    });
    expect(outsiderAgentsRes.status).toBe(200);
    const outsiderAgents = (
      (await outsiderAgentsRes.json()) as {
        agents: Array<{ id: string; joinedChannels: Array<{ channelId: string }> }>;
      }
    ).agents;
    const foundBot = outsiderAgents.find((a) => a.id === agent.id);
    expect(foundBot).toBeDefined();
    expect(foundBot?.joinedChannels.map((c) => c.channelId)).toContain("chn_demo_general");
    expect(foundBot?.joinedChannels.map((c) => c.channelId)).not.toContain("chn_demo_ops");

    // 3. Cross-channel threadRootId (cmsg_demo_2 lives in chn_demo_ops, posted to chn_demo_general) MUST be rejected (400)
    const crossThread = await api.request(
      "https://tower.example.com/api/v1/chat/channels/chn_demo_general/messages",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: outsiderCookie },
        body: JSON.stringify({
          body: "Cross-channel thread hijack attempt",
          threadRootId: "cmsg_demo_2",
        }),
      },
    );
    expect(crossThread.status).toBe(400);

    // 4. Huddle creation (POST /api/v1/meetings with private channelId) MUST enforce channel write ACL (403)
    const rogueHuddle = await api.request("https://tower.example.com/api/v1/meetings", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: outsiderCookie },
      body: JSON.stringify({
        title: "Unauthorized Private Huddle",
        channelId: "chn_demo_ops",
      }),
    });
    expect(rogueHuddle.status).toBe(403);
    const opsCh = await chatRepo.getChannelById("chn_demo_ops");
    expect(opsCh?.activeHuddleId).toBeNull();

    // 5. GET /api/v1/meetings MUST NOT return unrelated private meetings hosted by another user
    const privateMtg = await calRepo.createMeetingRoom({
      title: "Executive Private Sync",
      hostUserId: "usr_demo_admin",
      allowGuests: false,
    });
    const outsiderMtgsRes = await api.request("https://tower.example.com/api/v1/meetings", {
      headers: { Cookie: outsiderCookie },
    });
    expect(outsiderMtgsRes.status).toBe(200);
    const outsiderMtgs = ((await outsiderMtgsRes.json()) as { meetings: Array<{ id: string }> })
      .meetings;
    expect(outsiderMtgs.map((m) => m.id)).not.toContain(privateMtg.id);
  });

  it("SEC-08 & COST-08: blocks display-name admission inheritance, enforces per-participant guestToken + host admit/deny, and prevents double RealtimeKit createMeeting() via lease", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const calRepo = new CalendarMeetingRepository(db);
    let createMeetingCalls = 0;
    const mockRealtimeFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith("/meetings")) {
        createMeetingCalls += 1;
        await new Promise((resolve) => setTimeout(resolve, 30));
        return new Response(
          JSON.stringify({
            success: true,
            data: { id: `rtk-leased-${createMeetingCalls}`, title: "Leased", status: "ACTIVE" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/participants")) {
        return new Response(
          JSON.stringify({
            success: true,
            data: { id: "rtk-part-w6", token: "rtk_media_token_w6" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("Not found", { status: 404 });
    };

    const api = createTowerApi(
      () => ({
        CF_REALTIME_APP_ID: "org_w6_rtk",
        CF_REALTIME_API_TOKEN: "tok_w6_rtk",
      }),
      { db, realtimeFetch: mockRealtimeFetch },
    );

    const lobbyRoom = await calRepo.createMeetingRoom({
      title: "Waiting Room SEC-08",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: true,
      allowGuests: true,
    });

    // 1. Guest A joins -> placed in waiting room with opaque guestToken and NO media token
    const guestAJoin = await api.request(
      `https://tower.example.com/api/v1/meetings/${lobbyRoom.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Alice External" }),
      },
    );
    expect(guestAJoin.status).toBe(200);
    const guestA = (await guestAJoin.json()) as {
      status: string;
      participantId: string;
      guestToken: string;
      joinToken: string | null;
    };
    expect(guestA.status).toBe("waiting");
    expect(guestA.guestToken).toMatch(/^gtok_/);
    expect(guestA.joinToken).toBeNull();

    // 2. Host admits Guest A
    const admitRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${lobbyRoom.id}/participants/${guestA.participantId}/admit`,
      { method: "POST" },
    );
    expect(admitRes.status).toBe(200);
    expect(await admitRes.json()).toMatchObject({ ok: true, status: "admitted" });

    // 3. Impersonator joins with the EXACT SAME displayName ("Alice External") WITHOUT guestA's token -> MUST NOT inherit admission!
    const impersonatorJoin = await api.request(
      `https://tower.example.com/api/v1/meetings/${lobbyRoom.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Alice External" }),
      },
    );
    expect(impersonatorJoin.status).toBe(200);
    const impersonator = (await impersonatorJoin.json()) as {
      status: string;
      participantId: string;
      guestToken: string;
      joinToken: string | null;
    };
    expect(impersonator.status).toBe("waiting");
    expect(impersonator.participantId).not.toBe(guestA.participantId);
    expect(impersonator.guestToken).not.toBe(guestA.guestToken);
    expect(impersonator.joinToken).toBeNull();

    // 4. Guest A polls with their real guestToken -> admitted + receives RealtimeKit media token
    const guestAPoll = await api.request(
      `https://tower.example.com/api/v1/meetings/${lobbyRoom.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Alice External", guestToken: guestA.guestToken }),
      },
    );
    expect(guestAPoll.status).toBe(200);
    const guestAPollJson = (await guestAPoll.json()) as { status: string; joinToken: string };
    expect(guestAPollJson.status).toBe("admitted");
    expect(guestAPollJson.joinToken).toBe("rtk_media_token_w6");

    // 5. Host denies the impersonator -> subsequent poll with impersonator's guestToken returns 403
    const denyRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${lobbyRoom.id}/participants/${impersonator.participantId}/deny`,
      { method: "POST" },
    );
    expect(denyRes.status).toBe(200);
    const deniedPoll = await api.request(
      `https://tower.example.com/api/v1/meetings/${lobbyRoom.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          displayName: "Alice External",
          guestToken: impersonator.guestToken,
        }),
      },
    );
    expect(deniedPoll.status).toBe(403);

    // 6. COST-08: Concurrent first joins on a brand-new open room call upstream createMeeting() ONLY ONCE
    const openRoom = await calRepo.createMeetingRoom({
      title: "Leased Concurrent Room",
      hostUserId: "usr_demo_admin",
      waitingRoomEnabled: false,
      allowGuests: true,
    });
    createMeetingCalls = 0;

    const [c1, c2] = await Promise.all([
      api.request(`https://tower.example.com/api/v1/meetings/${openRoom.id}/guest-join`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Guest One" }),
      }),
      api.request(`https://tower.example.com/api/v1/meetings/${openRoom.id}/guest-join`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Guest Two" }),
      }),
    ]);
    expect(c1.status).toBe(200);
    expect(c2.status).toBe(200);
    expect(createMeetingCalls).toBe(1);
  });

  it("SEC-09: rejects exact-step TOTP replay, rejects recovery-code double-use, and invalidates persisted login tickets after auth_generation bump", async () => {
    const db = createLocalD1Database({ migrate: true });
    const api = createTowerApi(() => ({}), { db });

    const bootRes = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "mfa-w6@acme.io",
        displayName: "MFA W6 Admin",
        password: "InitialStrongPass!2026",
      }),
    });
    expect(bootRes.status).toBe(201);
    const cookie = extractSessionCookie(bootRes);

    // Enroll + confirm TOTP
    const enrollRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/enroll", {
      method: "POST",
      headers: { Cookie: cookie },
    });
    expect(enrollRes.status).toBe(200);
    const { secretBase32, recoveryCodes } = (await enrollRes.json()) as {
      secretBase32: string;
      recoveryCodes: string[];
    };
    const codeNow = await generateTotpCode(base32Decode(secretBase32));
    const confirmRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/confirm", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ code: codeNow }),
    });
    expect(confirmRes.status).toBe(200);

    // Login produces a D1-persisted login ticket
    const login1 = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "mfa-w6@acme.io", password: "InitialStrongPass!2026" }),
    });
    expect(login1.status).toBe(200);
    const { loginTicketId: ticket1 } = (await login1.json()) as { loginTicketId: string };
    const persistedTicket = await db
      .prepare("SELECT id, auth_generation FROM login_tickets WHERE id = ?")
      .bind(ticket1)
      .first<{ id: string; auth_generation: number }>();
    expect(persistedTicket?.id).toBe(ticket1);

    // 1. Exact-step TOTP replay rejected (401)
    const totpReplay = await api.request("https://tower.example.com/api/v1/auth/mfa/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ method: "totp", code: codeNow, loginTicketId: ticket1 }),
    });
    expect(totpReplay.status).toBe(401);

    // 2. Recovery code works ONCE, second use rejected (401)
    const firstRecovery = recoveryCodes[0] ?? "";
    const recUse1 = await api.request("https://tower.example.com/api/v1/auth/mfa/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "recovery_code",
        code: firstRecovery,
        loginTicketId: ticket1,
      }),
    });
    expect(recUse1.status).toBe(200);

    // Start second login for double-use check
    const login2 = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "mfa-w6@acme.io", password: "InitialStrongPass!2026" }),
    });
    const { loginTicketId: ticket2 } = (await login2.json()) as { loginTicketId: string };

    const recUse2 = await api.request("https://tower.example.com/api/v1/auth/mfa/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        method: "recovery_code",
        code: firstRecovery,
        loginTicketId: ticket2,
      }),
    });
    expect(recUse2.status).toBe(401);

    // 3. Password change bumps auth_generation -> existing pending login ticket2 MUST fail (401) even with a fresh unused recovery code
    const pwdChange = await api.request("https://tower.example.com/api/v1/auth/password/change", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        currentPassword: "InitialStrongPass!2026",
        newPassword: "RotatedStrongPass!2026",
      }),
    });
    expect(pwdChange.status).toBe(200);

    const staleTicketVerify = await api.request(
      "https://tower.example.com/api/v1/auth/mfa/verify",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          method: "recovery_code",
          code: recoveryCodes[1] ?? "",
          loginTicketId: ticket2,
        }),
      },
    );
    expect(staleTicketVerify.status).toBe(401);
  });

  it("SEC-11: budget-truncated DLP hold succeeds with policyId: null (zero FK constraint error)", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const api = createTowerApi(
      () => ({ TOWER_DLP_MAX_SCAN_BYTES: "256" }) as Record<string, unknown>,
      { db },
    );

    // Register a non-matching DLP policy so DLP scanning runs
    const polRes = await api.request("https://tower.example.com/api/v1/compliance/dlp/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Unrelated Token Guard",
        verdict: "block",
        rules: [{ id: "r1", type: "literal", pattern: "NEVER-APPEARS-XYZ", action: "block" }],
      }),
    });
    expect(polRes.status).toBe(201);

    // Send a 600-byte payload (> 256 byte budget) -> hits synthetic `system-dlp-budget` match; MUST insert with policy_id = NULL (202)
    const sendRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": "sec11-budget-hold-1" },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["partner@example.org"],
        subject: "Large Report",
        text: "A".repeat(600),
      }),
    });
    expect(sendRes.status).toBe(202);
    const body = (await sendRes.json()) as {
      status: string;
      budgetTruncated: boolean;
      reviewId: string;
    };
    expect(body.status).toBe("awaiting_dlp");
    expect(body.budgetTruncated).toBe(true);

    const row = await db
      .prepare("SELECT id, policy_id, status FROM dlp_reviews WHERE id = ?")
      .bind(body.reviewId)
      .first<{ id: string; policy_id: string | null; status: string }>();
    expect(row).toEqual({ id: body.reviewId, policy_id: null, status: "pending" });
  });

  it("SEC-14: remote-image proxy blocks same-host and *.workers.dev / *.pages.dev while working out-of-the-box for public HTTPS raster images", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01]);
    const fetched: string[] = [];
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      fetched.push(url);
      if (url === "https://cdn.public-example.org/redirect-to-worker") {
        return new Response(null, {
          status: 302,
          headers: { Location: "https://internal-tool.workers.dev/secret.png" },
        });
      }
      return new Response(pngBytes, { status: 200, headers: { "Content-Type": "image/png" } });
    };

    // Default config (zero allowlist env vars needed!)
    const api = createTowerApi(() => ({}), { db, imageFetch: mockFetch });

    // Same-host SSRF blocked (400) before fetch
    const sameHost = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://tower.example.com/favicon.png")}`,
    );
    expect(sameHost.status).toBe(400);

    // *.workers.dev and *.pages.dev blocked (400) before fetch
    const workersDev = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://tower-prod.workers.dev/img.png")}`,
    );
    expect(workersDev.status).toBe(400);

    const pagesDev = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://preview.pages.dev/img.png")}`,
    );
    expect(pagesDev.status).toBe(400);
    expect(fetched).toHaveLength(0);

    // Redirect to *.workers.dev blocked (400)
    const redirWorker = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://cdn.public-example.org/redirect-to-worker")}`,
    );
    expect(redirWorker.status).toBe(400);

    // Valid public HTTPS raster image succeeds out-of-the-box (200)
    const publicImg = await api.request(
      `https://tower.example.com/api/v1/mail/remote-image?url=${encodeURIComponent("https://cdn.public-example.org/banner.png")}`,
    );
    expect(publicImg.status).toBe(200);
    expect(publicImg.headers.get("content-type")).toBe("image/png");
  });

  it("SEC-16: rejects cross-origin cookie-authenticated POST with 403 CSRF_ORIGIN_MISMATCH", async () => {
    const db = createLocalD1Database({ migrate: true });
    const api = createTowerApi(() => ({}), { db });

    const boot = await api.request("https://tower.example.com/api/v1/auth/bootstrap", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "csrf@acme.io",
        displayName: "CSRF Owner",
        password: "CsrfStrongPassword!2026",
      }),
    });
    expect(boot.status).toBe(201);
    const cookie = extractSessionCookie(boot);

    const crossOriginPost = await api.request("https://tower.example.com/api/v1/chat/channels", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: cookie,
        Origin: "https://evil.attacker.example",
      },
      body: JSON.stringify({ name: "Hijacked Channel", kind: "public" }),
    });
    expect(crossOriginPost.status).toBe(403);
    expect(await crossOriginPost.json()).toMatchObject({ code: "CSRF_ORIGIN_MISMATCH" });

    // Same-origin cookie POST succeeds (201)
    const sameOriginPost = await api.request("https://tower.example.com/api/v1/chat/channels", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: cookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({ name: "Legit Channel", kind: "public" }),
    });
    expect(sameOriginPost.status).toBe(201);
  });

  it("NEW-SEC-01 & COST-07: fails closed without BACKUP_BUCKET on bound TOWER_DB, signs v2 manifest with manifestMac, rejects forged/truncated manifests BEFORE fetching any chunks, and verifies incrementally", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    // 1. Bound TOWER_DB without BACKUP_BUCKET -> fail closed 503
    const authRepo = new AuthRepository(db);
    await authRepo.updateUser("usr_demo_admin", {
      passwordHash: await hashPassword("BackupAdminPass!2026"),
    });
    const prodNoBucketApi = createTowerApi(
      () =>
        ({
          TOWER_DB: db,
          TOWER_ENCRYPTION_KEY: "prod-test-encryption-key-32-bytes!",
        }) as Record<string, unknown>,
    );
    const prodLogin = await prodNoBucketApi.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "admin@tower.local", password: "BackupAdminPass!2026" }),
    });
    const prodCookie = extractSessionCookie(prodLogin);
    const noBucketRes = await prodNoBucketApi.request("https://tower.example.com/api/v1/backups", {
      method: "POST",
      headers: { Cookie: prodCookie },
    });
    expect(noBucketRes.status).toBe(503);

    // 2. Valid keyset-paged backup creates MAC-signed v2 manifest & verifies incrementally
    const backupBucket = new MemoryR2Bucket();
    const api = createTowerApi(
      () =>
        ({
          BACKUP_BUCKET: backupBucket,
          TOWER_ENCRYPTION_KEY: "backup-mac-test-encryption-key-32!",
        }) as Record<string, unknown>,
      { db },
    );

    const createRes = await api.request("https://tower.example.com/api/v1/backups", {
      method: "POST",
    });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      backupId: string;
      key: string;
      manifest: ChunkedBackupManifest;
    };
    expect(created.manifest.version).toBe(2);
    expect(created.manifest.manifestMac).toMatch(/^[0-9a-f]{64}$/);
    expect(created.manifest.chunkCount).toBeGreaterThan(0);

    const verifyOk = await api.request("https://tower.example.com/api/v1/backups/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ backupId: created.backupId }),
    });
    expect(verifyOk.status).toBe(200);
    expect(await verifyOk.json()).toMatchObject({ verified: true, backupId: created.backupId });

    // 3. Truncated / forged manifest (dropped trailing chunks) MUST be rejected by MAC BEFORE fetching any chunk object
    const forgedManifest: ChunkedBackupManifest = {
      ...created.manifest,
      chunkCount: 1,
      chunks: created.manifest.chunks.slice(0, 1),
    };
    await backupBucket.put(
      `backups/${created.backupId}/manifest.json`,
      new TextEncoder().encode(JSON.stringify(forgedManifest)),
    );

    const getSpy = vi.spyOn(backupBucket, "get");
    getSpy.mockClear();

    const forgedVerify = await api.request("https://tower.example.com/api/v1/backups/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ backupId: created.backupId }),
    });
    expect(forgedVerify.status).toBe(422);
    expect(await forgedVerify.json()).toMatchObject({ verified: false });

    // Proof that ONLY manifest.json was read and ZERO chunk-*.json objects were fetched
    const fetchedKeys = getSpy.mock.calls.map((call) => call[0]);
    expect(fetchedKeys).toEqual([`backups/${created.backupId}/manifest.json`]);
  });

  it("NEW-SEC-03, NEW-COST-03, NEW-COST-05 & SEC-07: redacts transport secrets, cheap-rejects unsigned/oversized feedback, uses indexed mail_soft_bounces, and ignores unsigned svix-id on Tower HMAC", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const opsRepo = new IdpOpsRepository(db);

    const svixSecret = `whsec_${toBase64("w6-encrypted-transport-secret-32!")}`;
    const towerSecret = "w6-tower-hmac-webhook-secret-32b!";
    const api = createTowerApi(
      () =>
        ({
          TOWER_ENCRYPTION_KEY: "w6-transport-kek-seed-32-bytes!!",
          TOWER_WEBHOOK_SECRET: towerSecret,
        }) as Record<string, unknown>,
      { db },
    );

    // 1. POST /api/v1/transports strips secrets from plaintext config_json and seals into secret_envelope_json
    const createTrn = await api.request("https://tower.example.com/api/v1/transports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Resend Encrypted Secrets",
        kind: "resend",
        dataResidencyAccepted: true,
        config: {
          region: "us-east-1",
          webhookSecret: svixSecret,
          apiKey: "re_live_super_secret_api_key_999",
        },
      }),
    });
    expect(createTrn.status).toBe(201);
    const createdBody = await createTrn.text();
    expect(createdBody).not.toContain(svixSecret);
    expect(createdBody).not.toContain("re_live_super_secret_api_key_999");
    expect(createdBody).not.toContain("secretEnvelopeJson");

    // Verify raw D1 row has zero plaintext secrets in config_json and non-null encrypted secret_envelope_json
    const rawTrn = await db
      .prepare(
        "SELECT config_json, secret_envelope_json FROM outbound_transports WHERE name = 'Resend Encrypted Secrets'",
      )
      .first<{ config_json: string; secret_envelope_json: string | null }>();
    expect(rawTrn?.config_json).not.toContain(svixSecret);
    expect(rawTrn?.config_json).not.toContain("re_live_super_secret_api_key_999");
    expect(rawTrn?.secret_envelope_json).toContain('"ct"');

    // GET /api/v1/transports redacts secrets and exposes only boolean indicators
    const listTrn = await api.request("https://tower.example.com/api/v1/transports");
    expect(listTrn.status).toBe(200);
    const listText = await listTrn.text();
    expect(listText).not.toContain(svixSecret);
    expect(listText).not.toContain("re_live_super_secret_api_key_999");
    expect(listText).not.toContain("secretEnvelopeJson");
    const parsedList = JSON.parse(listText) as {
      transports: Array<{
        name: string;
        hasWebhookSecret: boolean;
        hasCredentials: boolean;
        config: Record<string, unknown>;
      }>;
    };
    const resendView = parsedList.transports.find((t) => t.name === "Resend Encrypted Secrets");
    expect(resendView).toMatchObject({
      hasWebhookSecret: true,
      hasCredentials: true,
      config: { region: "us-east-1" },
    });

    // 2. NEW-COST-03: Oversized (>256 KiB) or missing-signature webhook rejected BEFORE querying D1
    const dbSpy = vi.spyOn(db, "prepare");
    dbSpy.mockClear();

    const oversized = await api.request("https://tower.example.com/webhooks/provider/ses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(300_000),
        "x-tower-signature": "t=1,v1=00",
      },
      body: "{}",
    });
    expect(oversized.status).toBe(413);
    expect(dbSpy).not.toHaveBeenCalled();

    const unsigned = await api.request("https://tower.example.com/webhooks/provider/resend", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(unsigned.status).toBe(401);
    expect(dbSpy).not.toHaveBeenCalled();

    // 3. SEC-07: Unsigned external svix-id header cannot defeat dedup on a Tower HMAC webhook
    const towerBounceBody = JSON.stringify({
      type: "bounce.hard",
      data: { recipient: "hmac-dedup@example.org" },
    });
    const signedTower = await signWebhookPayload(towerBounceBody, towerSecret);

    const firstHmac = await api.request("https://tower.example.com/webhooks/provider/resend", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-tower-signature": signedTower.headerValue,
        "svix-id": "attacker-forged-id-1",
      },
      body: towerBounceBody,
    });
    expect(firstHmac.status).toBe(200);
    expect(await firstHmac.json()).toMatchObject({ processed: 1, deduplicated: 0 });

    // Replaying exact signed payload with a DIFFERENT unsigned svix-id MUST STILL deduplicate!
    const replayDifferentSvixId = await api.request(
      "https://tower.example.com/webhooks/provider/resend",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-tower-signature": signedTower.headerValue,
          "svix-id": "attacker-forged-id-2",
        },
        body: towerBounceBody,
      },
    );
    expect(replayDifferentSvixId.status).toBe(200);
    expect(await replayDifferentSvixId.json()).toMatchObject({ processed: 0, deduplicated: 1 });

    // 4. NEW-COST-05: Soft bounces persist into indexed mail_soft_bounces table and trigger suppression on 5th bounce
    for (let i = 1; i <= 5; i++) {
      const sbPayload = JSON.stringify({
        notificationType: "Bounce",
        bounce: {
          feedbackId: `w6-soft-${i}`,
          bounceType: "Transient",
          timestamp: new Date().toISOString(),
          bouncedRecipients: [{ emailAddress: "indexed-soft@example.org" }],
        },
      });
      const sig = await signWebhookPayload(sbPayload, towerSecret);
      const res = await api.request("https://tower.example.com/webhooks/provider/ses", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-tower-signature": sig.headerValue },
        body: sbPayload,
      });
      expect(res.status).toBe(200);
    }

    const sbCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM mail_soft_bounces WHERE recipient_email = ?")
      .bind("indexed-soft@example.org")
      .first<{ cnt: number }>();
    expect(sbCount?.cnt).toBe(5);
    expect(await opsRepo.isEmailSuppressed("indexed-soft@example.org")).toBe(true);
  });

  it("SEC-02 & SEC-03 (IdP/SCIM): OAuth consent persists audience + mailboxAllowlist, code replay fails, refresh rotation atomic, disabled app invalidates access token, SCIM protects local admin, and group 'admin' does not grant admin role", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);
    const api = createTowerApi(() => ({}), { db });

    // 1. Register an OIDC app allowed to request mail:read
    const appRes = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Wave 6 Mail Client",
        protocol: "oidc",
        clientId: "w6-mail-client",
        redirectUris: ["https://client.example.org/cb"],
        allowedGrants: ["authorization_code", "refresh_token"],
        allowedScopes: ["openid", "profile", "email", "mail:read", "offline_access"],
        mfaPolicy: "optional",
      }),
    });
    expect(appRes.status).toBe(201);
    const createdApp = (await appRes.json()) as { app: { id: string } };

    // 2. OAuth authorize with Tower API scope requires explicit consentApproved: true, then persists audience + mailboxAllowlist
    const verifier = "wave6-closure-pkce-verifier-with-plenty-of-entropy-0123456789";
    const challenge = await computePkceS256Challenge(verifier);
    const unconsentedRes = await api.request("https://tower.example.com/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: "w6-mail-client",
        redirect_uri: "https://client.example.org/cb",
        response_type: "code",
        scope: "openid mail:read offline_access",
        audience: "tower:api",
        mailboxAllowlist: ["mbx_demo_admin"],
        code_challenge: challenge,
        code_challenge_method: "S256",
      }),
    });
    expect(unconsentedRes.status).toBe(403);

    const authzRes = await api.request("https://tower.example.com/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: "w6-mail-client",
        redirect_uri: "https://client.example.org/cb",
        response_type: "code",
        scope: "openid mail:read offline_access",
        audience: "tower:api",
        mailboxAllowlist: ["mbx_demo_admin"],
        consentApproved: true,
        code_challenge: challenge,
        code_challenge_method: "S256",
      }),
    });
    expect(authzRes.status).toBe(200);
    const { code } = (await authzRes.json()) as { code: string };

    // 3. Exchange code once succeeds; replaying the code fails (400)
    const tokenRes1 = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: "w6-mail-client",
        redirect_uri: "https://client.example.org/cb",
        code,
        code_verifier: verifier,
      }),
    });
    expect(tokenRes1.status).toBe(200);
    const tokens1 = (await tokenRes1.json()) as { access_token: string; refresh_token: string };

    const codeReplay = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: "w6-mail-client",
        redirect_uri: "https://client.example.org/cb",
        code,
        code_verifier: verifier,
      }),
    });
    expect(codeReplay.status).toBe(400);

    // 4. Concurrent refresh rotation: only ONE succeeds, second fails
    const [rotA, rotB] = await Promise.all([
      api.request("https://tower.example.com/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ grant_type: "refresh_token", refresh_token: tokens1.refresh_token }),
      }),
      api.request("https://tower.example.com/oauth/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ grant_type: "refresh_token", refresh_token: tokens1.refresh_token }),
      }),
    ]);
    const rotStatuses = [rotA.status, rotB.status].sort();
    expect(rotStatuses).toEqual([200, 400]);

    // 5. Mint a fresh access token (reusing persisted consent), verify mail access works, then disable app -> immediately rejected (401)
    const authz2 = await api.request("https://tower.example.com/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: "w6-mail-client",
        redirect_uri: "https://client.example.org/cb",
        response_type: "code",
        scope: "openid mail:read",
        audience: "tower:api",
        code_challenge: challenge,
        code_challenge_method: "S256",
      }),
    });
    expect(authz2.status).toBe(200);
    const { code: code2 } = (await authz2.json()) as { code: string };
    const tok2Res = await api.request("https://tower.example.com/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        client_id: "w6-mail-client",
        redirect_uri: "https://client.example.org/cb",
        code: code2,
        code_verifier: verifier,
      }),
    });
    expect(tok2Res.status).toBe(200);
    const { access_token: liveToken } = (await tok2Res.json()) as { access_token: string };

    const beforeDisable = await api.request("https://tower.example.com/api/v1/mail/messages", {
      headers: { Authorization: `Bearer ${liveToken}` },
    });
    expect(beforeDisable.status).toBe(200);

    await db
      .prepare("UPDATE idp_applications SET disabled = 1 WHERE id = ?")
      .bind(createdApp.app.id)
      .run();
    const afterDisable = await api.request("https://tower.example.com/api/v1/mail/messages", {
      headers: { Authorization: `Bearer ${liveToken}` },
    });
    expect(afterDisable.status).toBe(401);

    // 6. SEC-03: Dedicated SCIM token cannot deactivate local super_admin (usr_demo_admin)
    const rawScimToken = "twr_scim_dedicated_test_token_wave6_001";
    const scimTokenHash = await sha256Hex(rawScimToken);
    const now = new Date().toISOString();
    await db
      .prepare(
        `INSERT INTO scim_tokens (id, name, token_hash, created_by_user_id, created_at)
         VALUES ('scim_w6_1', 'Wave 6 SCIM Token', ?, 'usr_demo_admin', ?)`,
      )
      .bind(scimTokenHash, now)
      .run();

    const scimPatchAdmin = await api.request(
      "https://tower.example.com/scim/v2/Users/usr_demo_admin",
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${rawScimToken}`,
        },
        body: JSON.stringify({
          schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
          Operations: [{ op: "replace", path: "active", value: false }],
        }),
      },
    );
    expect(scimPatchAdmin.status).toBe(403);

    // 7. SEC-03: Membership in a SCIM group named "admin" MUST NOT grant role "admin"
    const regularUser = await authRepo.createUser({
      email: "group-admin-test@tower.local",
      displayName: "Regular User In Admin Group",
      passwordHash: await hashPassword("GroupUserPass!2026"),
      role: "user",
    });
    const grpRes = await api.request("https://tower.example.com/scim/v2/Groups", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${rawScimToken}`,
      },
      body: JSON.stringify({
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        displayName: "admin",
        members: [{ value: regularUser.id }],
      }),
    });
    expect(grpRes.status).toBe(201);

    const regLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: regularUser.email, password: "GroupUserPass!2026" }),
    });
    const regCookie = extractSessionCookie(regLogin);

    // Still NOT an admin -> 403 on admin overview, and verify stored consent persistence in DB
    const regAdminAttempt = await api.request("https://tower.example.com/api/v1/admin/overview", {
      headers: { Cookie: regCookie },
    });
    expect(regAdminAttempt.status).toBe(403);

    // Verify IdP app consent record exists in D1 when OAuth consent was created
    const consentRow = await opsRepo.getLatestIdpConsent(createdApp.app.id, "usr_demo_admin");
    expect(consentRow).not.toBeNull();
    expect(consentRow?.audience).toBe("tower:api");
    expect(consentRow?.mailboxAllowlist).toEqual(["mbx_demo_admin"]);
  });
});
