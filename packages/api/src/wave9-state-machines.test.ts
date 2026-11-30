import { SCIM_USER_SCHEMA_URN } from "@tower/contracts";
import { generateTotpCode, hashPassword } from "@tower/core";
import {
  AuthRepository,
  CalendarMeetingRepository,
  createLocalD1Database,
  IdpOpsRepository,
  MemoryR2Bucket,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import { base32Decode } from "./context.ts";
import { createTowerApi, ROUTE_POLICY_MANIFEST } from "./index.ts";

async function signWebAuthnAssertionP256(opts: {
  privateKey: CryptoKey;
  challenge: string;
  origin: string;
  rpId: string;
  signCount: number;
  userVerified?: boolean;
}) {
  const clientDataBytes = new TextEncoder().encode(
    JSON.stringify({
      type: "webauthn.get",
      challenge: opts.challenge,
      origin: opts.origin,
      crossOrigin: false,
    }),
  );
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(opts.rpId)),
  );
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  authData[32] = opts.userVerified === false ? 0x01 : 0x05; // UP | UV
  new DataView(authData.buffer).setUint32(33, opts.signCount, false);

  const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
  const signedData = new Uint8Array(authData.length + clientHash.length);
  signedData.set(authData, 0);
  signedData.set(clientHash, authData.length);

  const sigBytes = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, opts.privateKey, signedData),
  );
  return {
    clientDataJSON: toBase64Url(clientDataBytes),
    authenticatorData: toBase64Url(authData),
    signature: toBase64Url(sigBytes),
  };
}

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function extractTotpSecretFromUri(otpauthUri: string): string {
  const match = /[?&]secret=([A-Z2-7]+)/.exec(otpauthUri);
  if (!match?.[1]) throw new Error(`Missing secret in otpauth URI: ${otpauthUri}`);
  return match[1];
}

describe("@tower/api Wave 9 — Explicit State Machines & Pass 5 Closure", () => {
  it("registers Wave 9 routes in ROUTE_POLICY_MANIFEST with zero wildcards", () => {
    const registered = new Map(ROUTE_POLICY_MANIFEST.map((r) => [`${r.method} ${r.path}`, r]));
    expect(registered.get("GET /api/v1/oauth/clients/:clientId/public")?.auth).toBe("public");
    expect(registered.get("POST /api/v1/auth/recovery-email/verify")?.auth).toBe("session");
    for (const route of ROUTE_POLICY_MANIFEST) {
      for (const scope of route.scopes) {
        expect(scope).not.toContain("*");
      }
    }
  });

  it("SEC-15: large >4096-byte SAML POST persists saml_pending_requests, rejects stale session on ForceAuthn, mints fresh sessions on password/TOTP/passkey login, and prevents resume replay (409)", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const user = await authRepo.createUser({
      email: "saml-w9@tower.local",
      displayName: "Wave 9 SAML User",
      passwordHash: await hashPassword("Wave9SamlPass!2026"),
      role: "super_admin",
    });

    await opsRepo.createIdpApp({
      name: "Wave 9 Enterprise SAML SP",
      slug: "w9-saml-sp",
      protocol: "saml2",
      samlEntityId: "https://sp-w9.example.org/metadata",
      samlAcsUrl: "https://sp-w9.example.org/saml/acs",
      mfaPolicy: "optional",
    });

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "w9-sec15-enc-key-material-1234",
      }),
      { db },
    );

    const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9";
    // Build a > 5 KiB SAML AuthnRequest XML with ForceAuthn="true" (well over 4,096 bytes)
    const extensionsPadding = `<samlp:Extensions><ext:SignatureBlob>${"A".repeat(4800)}</ext:SignatureBlob></samlp:Extensions>`;
    const largeForceAuthnXml = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ext="urn:example:ext" ID="_req_w9_large_1" Version="2.0" IssueInstant="2026-11-29T12:00:00Z" ForceAuthn="true" AssertionConsumerServiceURL="https://sp-w9.example.org/saml/acs"><saml:Issuer>https://sp-w9.example.org/metadata</saml:Issuer>${extensionsPadding}</samlp:AuthnRequest>`;
    expect(new TextEncoder().encode(largeForceAuthnXml).byteLength).toBeGreaterThan(4096);

    // 1. Pre-existing session created BEFORE the ForceAuthn request
    const initialLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "Wave9SamlPass!2026" }),
    });
    expect(initialLogin.status).toBe(200);
    const oldSessionCookie = extractSessionCookie(initialLogin);
    const oldSessionId = ((await initialLogin.json()) as { session: { id: string } }).session.id;

    // Backdate old session by 5 seconds to make ordering deterministic
    const oldCreatedAt = new Date(Date.now() - 5_000).toISOString();
    await db
      .prepare("UPDATE sessions SET created_at = ? WHERE id = ?")
      .bind(oldCreatedAt, oldSessionId)
      .run();

    // 2. Large >4096-byte cross-origin POST /saml/sso with ForceAuthn="true" creates saml_pending_requests row
    const postForm = new URLSearchParams({
      SAMLRequest: btoa(largeForceAuthnXml),
      RelayState: "https://sp-w9.example.org/dashboard?tab=security",
    });
    const forcePostRes = await api.request("https://tower.example.com/saml/sso", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: browserAccept,
        Cookie: oldSessionCookie,
        Origin: "https://sp-w9.example.org",
        "Sec-Fetch-Site": "cross-site",
      },
      body: postForm.toString(),
    });
    expect(forcePostRes.status).toBe(302);
    const redirectLoc = forcePostRes.headers.get("location") ?? "";
    expect(redirectLoc).toMatch(/^\/login\?reauth=1&next=/);
    const decodedNext = decodeURIComponent(redirectLoc.slice("/login?reauth=1&next=".length));
    const resumeMatch = /^\/saml\/sso\?resume=(.+)$/.exec(decodedNext);
    expect(resumeMatch?.[1]).toBeTruthy();
    const resumeId = resumeMatch?.[1] ?? "";

    const pendingRow = await authRepo.getActiveSamlPendingRequest(resumeId);
    expect(pendingRow).not.toBeNull();
    expect(pendingRow?.spEntityId).toBe("https://sp-w9.example.org/metadata");
    expect(pendingRow?.forceAuthn).toBe(true);
    expect(pendingRow?.relayState).toBe("https://sp-w9.example.org/dashboard?tab=security");

    // 3. Pre-existing session created BEFORE pending.createdAt MUST be rejected on /saml/sso?resume=<id>
    const staleResumeRes = await api.request(
      `https://tower.example.com/saml/sso?resume=${encodeURIComponent(resumeId)}`,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          Cookie: oldSessionCookie,
        },
      },
    );
    expect(staleResumeRes.status).toBe(401);
    expect(((await staleResumeRes.json()) as { code?: string }).code).toBe("REAUTH_REQUIRED");

    // 4. Fresh password reauthentication while sending old cookie revokes old session & mints brand-new session
    const reauthLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: oldSessionCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({ email: user.email, password: "Wave9SamlPass!2026" }),
    });
    expect(reauthLogin.status).toBe(200);
    const freshCookie1 = extractSessionCookie(reauthLogin);
    const freshSession1Id = ((await reauthLogin.json()) as { session: { id: string } }).session.id;
    expect(freshSession1Id).not.toBe(oldSessionId);

    // Old session was revoked cleanly
    const oldSessionCheck = await api.request("https://tower.example.com/api/v1/auth/me", {
      headers: { Cookie: oldSessionCookie },
    });
    expect(oldSessionCheck.status).toBe(401);

    // Resume with freshly minted session completes cleanly without looping
    const completedResume = await api.request(
      `https://tower.example.com/saml/sso?resume=${encodeURIComponent(resumeId)}`,
      {
        method: "GET",
        headers: {
          Accept: browserAccept,
          Cookie: freshCookie1,
        },
      },
    );
    expect(completedResume.status).toBe(200);
    const autoPostHtml = await completedResume.text();
    expect(autoPostHtml).toContain("SAMLResponse");
    expect(autoPostHtml).toContain("https://sp-w9.example.org/saml/acs");
    expect(autoPostHtml).toContain("https://sp-w9.example.org/dashboard?tab=security");

    // 5. Replaying consumed resumeId returns 409; missing resumeId returns 400
    const replayResume = await api.request(
      `https://tower.example.com/saml/sso?resume=${encodeURIComponent(resumeId)}`,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          Cookie: freshCookie1,
        },
      },
    );
    expect(replayResume.status).toBe(409);

    const missingResume = await api.request("https://tower.example.com/saml/sso?resume=saml_none", {
      method: "GET",
      headers: {
        Accept: "application/json",
        Cookie: freshCookie1,
      },
    });
    expect(missingResume.status).toBe(400);

    // 6. Verify TOTP MFA reauthentication while carrying an existing stale cookie ALSO mints a fresh session
    const enrollRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/enroll", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: freshCookie1,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({}),
    });
    expect(enrollRes.status).toBe(200);
    const { otpauthUri } = (await enrollRes.json()) as { otpauthUri: string };
    const totpSecret = extractTotpSecretFromUri(otpauthUri);

    const confirmCode = await generateTotpCode(base32Decode(totpSecret), Date.now() - 30_000);
    const confirmRes = await api.request("https://tower.example.com/api/v1/auth/mfa/totp/confirm", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: freshCookie1,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({ code: confirmCode }),
    });
    expect(confirmRes.status).toBe(200);

    // Backdate freshSession1 so it's stale before the next ForceAuthn pending request
    await db
      .prepare("UPDATE sessions SET created_at = ? WHERE id = ?")
      .bind(new Date(Date.now() - 10_000).toISOString(), freshSession1Id)
      .run();

    const force2 = await api.request("https://tower.example.com/saml/sso", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: browserAccept,
        Cookie: freshCookie1,
        Origin: "https://sp-w9.example.org",
        "Sec-Fetch-Site": "cross-site",
      },
      body: postForm.toString(),
    });
    expect(force2.status).toBe(302);
    const resumeId2 =
      /^\/saml\/sso\?resume=(.+)$/.exec(
        decodeURIComponent(
          (force2.headers.get("location") ?? "").slice("/login?reauth=1&next=".length),
        ),
      )?.[1] ?? "";
    expect(resumeId2).toBeTruthy();

    // Reauth step 1: password returns loginTicketId while old cookie is still attached
    const mfaStep1 = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: freshCookie1,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({ email: user.email, password: "Wave9SamlPass!2026" }),
    });
    expect(mfaStep1.status).toBe(200);
    const { loginTicketId } = (await mfaStep1.json()) as { loginTicketId: string };
    expect(loginTicketId).toBeTruthy();

    // Reauth step 2: TOTP verify WITH old cookie attached revokes freshSession1 & mints freshSession2
    const nextStepCode = await generateTotpCode(base32Decode(totpSecret), Date.now());
    const mfaStep2 = await api.request("https://tower.example.com/api/v1/auth/login/mfa", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: freshCookie1,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({ method: "totp", code: nextStepCode, loginTicketId }),
    });
    expect(mfaStep2.status).toBe(200);
    const freshCookie2 = extractSessionCookie(mfaStep2);
    const freshSession2Id = ((await mfaStep2.json()) as { session: { id: string } }).session.id;
    expect(freshSession2Id).not.toBe(freshSession1Id);

    const resumeAfterMfa = await api.request(
      `https://tower.example.com/saml/sso?resume=${encodeURIComponent(resumeId2)}&format=json`,
      {
        method: "GET",
        headers: { Cookie: freshCookie2 },
      },
    );
    expect(resumeAfterMfa.status).toBe(200);

    // 7. Verify Passkey authenticate/finish while carrying existing stale cookie mints a fresh session too
    const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]);
    const pubJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
    const credId = toBase64Url(new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2, 1, 9, 8, 7, 6, 5, 4, 3]));
    await authRepo.createPasskey({
      userId: user.id,
      credentialId: credId,
      publicKeyCose: JSON.stringify(pubJwk),
      signCount: 1,
      transports: ["internal"],
      label: "Wave 9 Hardware Key",
    });

    await db
      .prepare("UPDATE sessions SET created_at = ? WHERE id = ?")
      .bind(new Date(Date.now() - 10_000).toISOString(), freshSession2Id)
      .run();

    const force3 = await api.request("https://tower.example.com/saml/sso", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: browserAccept,
        Cookie: freshCookie2,
        Origin: "https://sp-w9.example.org",
        "Sec-Fetch-Site": "cross-site",
      },
      body: postForm.toString(),
    });
    expect(force3.status).toBe(302);
    const resumeId3 =
      /^\/saml\/sso\?resume=(.+)$/.exec(
        decodeURIComponent(
          (force3.headers.get("location") ?? "").slice("/login?reauth=1&next=".length),
        ),
      )?.[1] ?? "";

    const pkBegin = await api.request(
      "https://tower.example.com/api/v1/auth/passkeys/authenticate/begin",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: freshCookie2,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ email: user.email }),
      },
    );
    expect(pkBegin.status).toBe(200);
    const pkBeginJson = (await pkBegin.json()) as {
      challengeId: string;
      options: { challenge: string; rpId: string };
    };

    const signedAssertion = await signWebAuthnAssertionP256({
      privateKey: keyPair.privateKey,
      challenge: pkBeginJson.options.challenge,
      origin: "https://tower.example.com",
      rpId: pkBeginJson.options.rpId,
      signCount: 2,
      userVerified: true,
    });

    const pkFinish = await api.request(
      "https://tower.example.com/api/v1/auth/passkeys/authenticate/finish",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: freshCookie2,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          challengeId: pkBeginJson.challengeId,
          credentialId: credId,
          clientDataJSON: signedAssertion.clientDataJSON,
          authenticatorData: signedAssertion.authenticatorData,
          signature: signedAssertion.signature,
        }),
      },
    );
    expect(pkFinish.status).toBe(200);
    const freshCookie3 = extractSessionCookie(pkFinish);
    const freshSession3Id = ((await pkFinish.json()) as { session: { id: string } }).session.id;
    expect(freshSession3Id).not.toBe(freshSession2Id);

    const resumeAfterPasskey = await api.request(
      `https://tower.example.com/saml/sso?resume=${encodeURIComponent(resumeId3)}&format=json`,
      {
        method: "GET",
        headers: { Cookie: freshCookie3 },
      },
    );
    expect(resumeAfterPasskey.status).toBe(200);
  });

  it("SEC-08 & State Machines: host deny kicks RealtimeKit participant, blocks self-join with 403, and ended meetings reject joins with 409", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);

    const host = await authRepo.createUser({
      email: "host-w9@tower.local",
      displayName: "Host W9",
      passwordHash: await hashPassword("HostW9Pass!2026"),
      role: "super_admin",
    });

    const kickRequests: Array<{ url: string; body: unknown }> = [];
    let mintCalls = 0;

    const mockRealtimeFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "POST" && url.endsWith("/meetings")) {
        return new Response(JSON.stringify({ success: true, data: { id: "rtk_w9_room_1" } }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (method === "POST" && url.includes("/active-session/kick-participants")) {
        const parsedBody = typeof init?.body === "string" ? JSON.parse(init.body) : null;
        kickRequests.push({ url, body: parsedBody });
        return new Response(JSON.stringify({ success: true, data: { kicked: true } }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (method === "POST" && url.includes("/participants")) {
        mintCalls += 1;
        return new Response(
          JSON.stringify({
            success: true,
            data: { id: `rtk_part_${mintCalls}`, token: `rtk_jwt_${mintCalls}` },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ success: true, data: { iceServers: [] } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        CF_REALTIME_APP_ID: "org_w9_rtk",
        CF_REALTIME_API_TOKEN: "tok_w9_rtk",
      }),
      { db, realtimeFetch: mockRealtimeFetch },
    );

    const hostLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: host.email, password: "HostW9Pass!2026" }),
    });
    const hostCookie = extractSessionCookie(hostLogin);

    const room = await calRepo.createMeetingRoom({
      title: "Wave 9 Kick Test Room",
      hostUserId: host.id,
      waitingRoomEnabled: false,
      allowGuests: true,
    });

    // 1. Guest joins directly -> admitted & receives media token, provisioning provider room id
    const guestJoin = await api.request(
      `https://tower.example.com/api/v1/meetings/${room.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Guest To Kick" }),
      },
    );
    expect(guestJoin.status).toBe(200);
    const guestData = (await guestJoin.json()) as {
      participantId: string;
      guestToken: string;
      admissionState: string;
      joinToken: string | null;
    };
    expect(guestData.admissionState).toBe("admitted");
    expect(guestData.joinToken).toBe("rtk_jwt_1");
    expect(mintCalls).toBe(1);

    // Attempting to admit an already admitted participant violates PARTICIPANT_ADMISSION_MACHINE -> 409
    const illegalAdmit = await api.request(
      `https://tower.example.com/api/v1/meetings/${room.id}/participants/${guestData.participantId}/admit`,
      {
        method: "POST",
        headers: {
          Cookie: hostCookie,
          Origin: "https://tower.example.com",
        },
      },
    );
    expect(illegalAdmit.status).toBe(409);

    // 2. Host denies the admitted participant -> updates D1 to 'denied' AND kicks participant on RealtimeKit!
    const denyRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${room.id}/participants/${guestData.participantId}/deny`,
      {
        method: "POST",
        headers: {
          Cookie: hostCookie,
          Origin: "https://tower.example.com",
        },
      },
    );
    expect(denyRes.status).toBe(200);
    const denyJson = (await denyRes.json()) as {
      admissionState: string;
      providerRevoked: boolean;
    };
    expect(denyJson.admissionState).toBe("denied");
    expect(denyJson.providerRevoked).toBe(true);
    expect(kickRequests).toHaveLength(1);
    expect(kickRequests[0]?.url).toContain(
      "/meetings/rtk_w9_room_1/active-session/kick-participants",
    );
    expect(kickRequests[0]?.body).toEqual({
      custom_participant_ids: [guestData.participantId],
    });

    // 3. Subsequent self-join with guestToken is explicitly rejected with 403 by PARTICIPANT_ADMISSION_MACHINE
    const rejoinRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${room.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          displayName: "Guest To Kick",
          guestToken: guestData.guestToken,
        }),
      },
    );
    expect(rejoinRes.status).toBe(403);
    expect(mintCalls).toBe(1);

    // 4. Ended meeting room rejects joins with 409 Conflict via MEETING_ROOM_MACHINE
    await calRepo.updateMeetingStatus(room.id, "ended");
    const endedJoinRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${room.id}/token`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: hostCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ displayName: "Host W9" }),
      },
    );
    expect(endedJoinRes.status).toBe(409);

    const endedGuestRes = await api.request(
      `https://tower.example.com/api/v1/meetings/${room.id}/guest-join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ displayName: "Late Guest" }),
      },
    );
    expect(endedGuestRes.status).toBe(409);
  });

  it("SEC-02: GET /api/v1/oauth/clients/:clientId/public returns server-verified metadata and 404 for unknown/disabled/SAML apps", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);
    const opsRepo = new IdpOpsRepository(db);

    await opsRepo.createIdpApp({
      name: "Verified Telemetry Console",
      slug: "w9-verified-oidc",
      description: "Internal telemetry viewer",
      protocol: "oidc",
      launchUrl: "https://telemetry.example.org",
      clientId: "cid_w9_verified_oidc",
      redirectUris: [
        "https://telemetry.example.org/auth/callback",
        "https://telemetry.example.org/alt/callback",
        "https://staging.telemetry.example.org/callback",
      ],
      allowedScopes: ["openid", "profile", "email", "mail:read"],
      mfaPolicy: "passkey-required",
      assignedGroups: ["role:admin"],
    });

    const disabledApp = await opsRepo.createIdpApp({
      name: "Disabled OIDC App",
      slug: "w9-disabled-oidc",
      protocol: "oidc",
      clientId: "cid_w9_disabled_oidc",
      redirectUris: ["https://disabled.example.org/cb"],
    });
    await db
      .prepare("UPDATE idp_applications SET disabled = 1 WHERE id = ?")
      .bind(disabledApp.id)
      .run();

    await opsRepo.createIdpApp({
      name: "SAML Only App",
      slug: "w9-saml-only",
      protocol: "saml2",
      clientId: "cid_w9_saml_only",
      samlEntityId: "https://saml-only.example.org/meta",
      samlAcsUrl: "https://saml-only.example.org/acs",
    });

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "w9-test-kek-material-0123456789ab",
      }),
      { db },
    );

    // Unauthenticated public lookup succeeds with ONLY safe display metadata
    const okRes = await api.request(
      "https://tower.example.com/api/v1/oauth/clients/cid_w9_verified_oidc/public",
    );
    expect(okRes.status).toBe(200);
    const meta = (await okRes.json()) as Record<string, unknown>;
    expect(meta).toEqual({
      clientId: "cid_w9_verified_oidc",
      name: "Verified Telemetry Console",
      description: "Internal telemetry viewer",
      launchUrl: "https://telemetry.example.org",
      allowedScopes: ["openid", "profile", "email", "mail:read"],
      mfaPolicy: "passkey-required",
      redirectOrigins: ["https://telemetry.example.org", "https://staging.telemetry.example.org"],
    });
    expect(meta.assignedGroups).toBeUndefined();

    // Disabled, unknown, and SAML-only apps return 404
    expect(
      (
        await api.request(
          "https://tower.example.com/api/v1/oauth/clients/cid_w9_disabled_oidc/public",
        )
      ).status,
    ).toBe(404);
    expect(
      (await api.request("https://tower.example.com/api/v1/oauth/clients/cid_unknown_999/public"))
        .status,
    ).toBe(404);
    expect(
      (await api.request("https://tower.example.com/api/v1/oauth/clients/cid_w9_saml_only/public"))
        .status,
    ).toBe(404);
  });

  it("SEC-09: edge_email without SEND_EMAIL binding returns 503 EMAIL_OTP_TRANSPORT_UNAVAILABLE; recovery email verification flips recovery_email_verified = 1", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const user = await authRepo.createUser({
      email: "recovery-w9@tower.local",
      displayName: "Recovery W9 User",
      passwordHash: await hashPassword("RecoveryW9Pass!2026"),
      role: "super_admin",
    });

    // Clear seeded transports and create ONLY an enabled edge_email transport
    await db.prepare("DELETE FROM outbound_transports").run();
    await opsRepo.createOutboundTransport({
      name: "Cloudflare Edge Email",
      kind: "edge_email",
      config: { fromDomain: "tower.local" },
      isDefault: true,
    });

    const sentQueueMessages: Array<{
      type: string;
      challengeId: string;
      to: string;
      textBody: string;
      purpose: string;
    }> = [];
    let bindSendEmail = false;

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "w9-sec09-enc-key-material-1234",
        OUTBOUND_MAIL_QUEUE: {
          async send(msg: {
            type: string;
            challengeId: string;
            to: string;
            textBody: string;
            purpose: string;
          }) {
            sentQueueMessages.push(msg);
          },
        },
        ...(bindSendEmail ? { SEND_EMAIL: { async send() {} } } : {}),
      }),
      { db },
    );

    const loginRes = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: user.email, password: "RecoveryW9Pass!2026" }),
    });
    const cookie = extractSessionCookie(loginRes);

    // 1. Recovery email anti-lockout rule still rejects primary email
    const sameEmailRes = await api.request("https://tower.example.com/api/v1/auth/recovery-email", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: cookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({ recoveryEmail: user.email }),
    });
    expect(sameEmailRes.status).toBe(400);

    // 2. Bind SEND_EMAIL so recovery email verification challenge is dispatched to queue
    bindSendEmail = true;
    const setRecoveryRes = await api.request(
      "https://tower.example.com/api/v1/auth/recovery-email",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ recoveryEmail: "backup-w9@external.example" }),
      },
    );
    expect(setRecoveryRes.status).toBe(200);
    const setRecoveryJson = (await setRecoveryRes.json()) as {
      recoveryEmail: string;
      recoveryEmailVerified: boolean;
      verificationChallengeId: string;
      dispatched: boolean;
    };
    expect(setRecoveryJson.recoveryEmail).toBe("backup-w9@external.example");
    expect(setRecoveryJson.recoveryEmailVerified).toBe(false);
    expect(setRecoveryJson.verificationChallengeId).toBeTruthy();
    expect(setRecoveryJson.dispatched).toBe(true);
    expect(sentQueueMessages).toHaveLength(1);
    expect(sentQueueMessages[0]?.purpose).toBe("recovery_verify");

    const codeMatch = /\b(\d{6})\b/.exec(sentQueueMessages[0]?.textBody ?? "");
    expect(codeMatch?.[1]).toBeTruthy();
    const verificationCode = codeMatch?.[1] ?? "";

    // Before verification: recovery_email_verified is 0
    const beforeVerify = await authRepo.getUserById(user.id);
    expect(beforeVerify?.recoveryEmailVerified).toBe(false);

    // Wrong verification code -> 401
    const wrongVerify = await api.request(
      "https://tower.example.com/api/v1/auth/recovery-email/verify",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          challengeId: setRecoveryJson.verificationChallengeId,
          code: "000000",
        }),
      },
    );
    expect(wrongVerify.status).toBe(401);

    // Correct verification code -> 200 and flips recovery_email_verified = 1
    const okVerify = await api.request(
      "https://tower.example.com/api/v1/auth/recovery-email/verify",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          challengeId: setRecoveryJson.verificationChallengeId,
          code: verificationCode,
        }),
      },
    );
    expect(okVerify.status).toBe(200);
    expect(await okVerify.json()).toMatchObject({
      verified: true,
      recoveryEmail: "backup-w9@external.example",
      recoveryEmailVerified: true,
    });
    const afterVerify = await authRepo.getUserById(user.id);
    expect(afterVerify?.recoveryEmailVerified).toBe(true);

    // 3. Unbind SEND_EMAIL while edge_email transport is STILL enabled -> 503 EMAIL_OTP_TRANSPORT_UNAVAILABLE!
    bindSendEmail = false;
    const unboundRes = await api.request(
      "https://tower.example.com/api/v1/auth/mfa/email-otp/send",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ purpose: "mfa" }),
      },
    );
    expect(unboundRes.status).toBe(503);
    expect(((await unboundRes.json()) as { code?: string }).code).toBe(
      "EMAIL_OTP_TRANSPORT_UNAVAILABLE",
    );

    // 4. Re-bind SEND_EMAIL -> 200 and enqueues
    bindSendEmail = true;
    const boundRes = await api.request("https://tower.example.com/api/v1/auth/mfa/email-otp/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: cookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({ purpose: "mfa" }),
    });
    expect(boundRes.status).toBe(200);
    expect(sentQueueMessages).toHaveLength(2);
  });

  it("Pass 5 SCIM compatibility: DELETE with FK history hides user from default GET /scim/v2/Users and POST /scim/v2/Users reactivates them cleanly (201) while active duplicates still return 409", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const calRepo = new CalendarMeetingRepository(db);

    const admin = await authRepo.createUser({
      email: "scim-admin-w9@tower.local",
      displayName: "SCIM Admin W9",
      passwordHash: await hashPassword("ScimAdminW9!2026"),
      role: "super_admin",
    });

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "w9-test-kek-material-0123456789ab",
      }),
      { db },
    );
    const adminLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: admin.email, password: "ScimAdminW9!2026" }),
    });
    const adminCookie = extractSessionCookie(adminLogin);

    // 1. Provision user via SCIM
    const createRes = await api.request("https://tower.example.com/scim/v2/Users", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        schemas: [SCIM_USER_SCHEMA_URN],
        externalId: "ext_rehire_1",
        userName: "rehire@tower.local",
        displayName: "Original Name",
        emails: [{ value: "rehire@tower.local", primary: true }],
        active: true,
      }),
    });
    expect(createRes.status).toBe(201);
    const createdUser = (await createRes.json()) as { id: string; active: boolean };

    // Duplicate POST while active -> 409 uniqueness
    const dupActiveRes = await api.request("https://tower.example.com/scim/v2/Users", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        schemas: [SCIM_USER_SCHEMA_URN],
        userName: "rehire@tower.local",
        displayName: "Duplicate Active",
        emails: [{ value: "rehire@tower.local", primary: true }],
        active: true,
      }),
    });
    expect(dupActiveRes.status).toBe(409);

    // Attach FK history so DELETE retains row with disabled = 1
    await calRepo.createMeetingRoom({
      title: "Retained History Room",
      hostUserId: createdUser.id,
    });

    const delRes = await api.request(`https://tower.example.com/scim/v2/Users/${createdUser.id}`, {
      method: "DELETE",
      headers: {
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
    });
    expect(delRes.status).toBe(204);

    // 2. Default GET /scim/v2/Users excludes retained-history disabled user
    const listDefault = await api.request(
      `https://tower.example.com/scim/v2/Users?filter=${encodeURIComponent('userName eq "rehire@tower.local"')}`,
      { headers: { Cookie: adminCookie } },
    );
    expect(listDefault.status).toBe(200);
    const listDefaultJson = (await listDefault.json()) as {
      totalResults: number;
      Resources: Array<{ id: string }>;
    };
    expect(listDefaultJson.totalResults).toBe(0);
    expect(listDefaultJson.Resources).toHaveLength(0);

    // ?includeDisabled=true AND filter=active eq false DO return the disabled user
    const listIncludeDisabled = await api.request(
      `https://tower.example.com/scim/v2/Users?includeDisabled=true&filter=${encodeURIComponent('userName eq "rehire@tower.local"')}`,
      { headers: { Cookie: adminCookie } },
    );
    expect(listIncludeDisabled.status).toBe(200);
    expect(
      ((await listIncludeDisabled.json()) as { Resources: Array<{ id: string }> }).Resources,
    ).toHaveLength(1);

    const listInactiveFilter = await api.request(
      `https://tower.example.com/scim/v2/Users?filter=${encodeURIComponent('active eq false and userName eq "rehire@tower.local"')}`,
      { headers: { Cookie: adminCookie } },
    );
    expect(listInactiveFilter.status).toBe(200);
    expect(
      ((await listInactiveFilter.json()) as { Resources: Array<{ id: string }> }).Resources,
    ).toHaveLength(1);

    // 3. Re-provisioning same email via POST /scim/v2/Users reactivates user cleanly (201)
    const reactivateRes = await api.request("https://tower.example.com/scim/v2/Users", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        schemas: [SCIM_USER_SCHEMA_URN],
        externalId: "ext_rehire_2",
        userName: "rehire@tower.local",
        displayName: "Rehired Name",
        emails: [{ value: "rehire@tower.local", primary: true }],
        active: true,
      }),
    });
    expect(reactivateRes.status).toBe(201);
    const reactivated = (await reactivateRes.json()) as {
      id: string;
      displayName: string;
      active: boolean;
      externalId?: string;
    };
    expect(reactivated.id).toBe(createdUser.id);
    expect(reactivated.displayName).toBe("Rehired Name");
    expect(reactivated.active).toBe(true);
    expect(reactivated.externalId).toBe("ext_rehire_2");

    // And now they appear again in default GET /scim/v2/Users
    const listAfterReactivate = await api.request(
      `https://tower.example.com/scim/v2/Users?filter=${encodeURIComponent('userName eq "rehire@tower.local"')}`,
      { headers: { Cookie: adminCookie } },
    );
    expect(
      ((await listAfterReactivate.json()) as { Resources: Array<{ id: string }> }).Resources,
    ).toHaveLength(1);
  });

  it("Pass 5 MEDIUM Cost: backup export failure cleans up all previously written R2 chunk keys (zero orphan chunks)", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const backingBucket = new MemoryR2Bucket();
    let putCount = 0;
    const deletedKeys: string[] = [];

    const flakyBackupBucket = {
      async put(
        key: string,
        value: Parameters<MemoryR2Bucket["put"]>[1],
        options?: Parameters<MemoryR2Bucket["put"]>[2],
      ) {
        putCount += 1;
        // Succeed on first 3 chunks, then fail mid-export on the 4th put
        if (putCount === 4) {
          throw new Error("Simulated R2 write failure mid-backup");
        }
        return backingBucket.put(key, value, options);
      },
      get: (key: string) => backingBucket.get(key),
      head: (key: string) => backingBucket.head(key),
      list: (options?: Parameters<MemoryR2Bucket["list"]>[0]) => backingBucket.list(options),
      async delete(keys: string | string[]) {
        if (Array.isArray(keys)) {
          deletedKeys.push(...keys);
        } else {
          deletedKeys.push(keys);
        }
        return backingBucket.delete(keys);
      },
    } as unknown as R2Bucket;

    const api = createTowerApi(
      () => ({
        TOWER_KEK_PRIMARY: "w9-backup-cleanup-key-material-1234",
        BACKUP_BUCKET: flakyBackupBucket,
      }),
      { db },
    );

    const backupRes = await api.request("https://tower.example.com/api/v1/backups/create", {
      method: "POST",
    });
    expect(backupRes.status).toBe(500);

    // Verify at least 3 chunks were written before failure and ALL of them were deleted
    expect(putCount).toBe(4);
    expect(deletedKeys).toHaveLength(3);
    const remaining = await backingBucket.list({ prefix: "backups/" });
    expect(remaining.objects).toHaveLength(0);
  });

  it("Explicit OUTBOUND_MAIL_MACHINE & DLP_REVIEW_MACHINE invariants: DLP rejection transitions mail & send_job to 'rejected' and terminal review rejects repeat transitions with 409", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const opsRepo = new IdpOpsRepository(db);

    const reviewer = await authRepo.createUser({
      email: "dlp-rev-w9@tower.local",
      displayName: "DLP Reviewer W9",
      passwordHash: await hashPassword("ReviewerW9!2026"),
      role: "dlp_reviewer",
    });

    await opsRepo.createDlpPolicy({
      name: "Wave 9 State Machine DLP Policy",
      verdict: "require-approval",
      rules: [{ id: "w9_fsm_secret", type: "literal", pattern: "TOP-SECRET-FSM-TOKEN" }],
    });

    const api = createTowerApi(
      () => ({
        TOWER_KEK_PRIMARY: "w9-fsm-dlp-key-material-1234",
      }),
      { db },
    );

    const reviewerLogin = await api.request("https://tower.example.com/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: reviewer.email, password: "ReviewerW9!2026" }),
    });
    const reviewerCookie = extractSessionCookie(reviewerLogin);

    // 1. Hold send -> OUTBOUND_MAIL_MACHINE(draft, DLP_HOLD) => awaiting_dlp
    const heldRes = await api.request("https://tower.example.com/api/v1/mail/messages/send", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": "idem-w9-fsm-reject-1",
      },
      body: JSON.stringify({
        mailboxId: "mbx_demo_admin",
        to: ["recipient@external.example"],
        subject: "Wave 9 FSM Hold",
        text: "Contains TOP-SECRET-FSM-TOKEN",
      }),
    });
    expect(heldRes.status).toBe(202);
    const heldJson = (await heldRes.json()) as {
      status: string;
      reviewId: string;
      messageId: string;
      sendJobId: string;
    };
    expect(heldJson.status).toBe("awaiting_dlp");

    // 2. Reject review -> DLP_REVIEW_MACHINE(pending, REJECT) => rejected & OUTBOUND_MAIL_MACHINE(awaiting_dlp, DLP_REJECT) => rejected
    const rejectRes = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${heldJson.reviewId}/decide`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: reviewerCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ decision: "reject", note: "Rejected by FSM" }),
      },
    );
    expect(rejectRes.status).toBe(200);
    const rejectJson = (await rejectRes.json()) as {
      queued: boolean;
      deliveryState: string;
      review: { status: string };
    };
    expect(rejectJson.queued).toBe(false);
    expect(rejectJson.review.status).toBe("rejected");
    expect(rejectJson.deliveryState).toBe("rejected");

    const msgAfter = await db
      .prepare("SELECT status FROM mail_messages WHERE id = ?")
      .bind(heldJson.messageId)
      .first<{ status: string }>();
    const jobAfter = await db
      .prepare("SELECT status FROM mail_send_jobs WHERE id = ?")
      .bind(heldJson.sendJobId)
      .first<{ status: string }>();
    expect(msgAfter?.status).toBe("rejected");
    expect(jobAfter?.status).toBe("rejected");

    // 3. Attempting to approve an already-rejected review fails cleanly with 409 INVALID_STATE_TRANSITION
    const lateApprove = await api.request(
      `https://tower.example.com/api/v1/compliance/dlp/reviews/${heldJson.reviewId}/decide`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: reviewerCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ decision: "approve", note: "Should be blocked" }),
      },
    );
    expect(lateApprove.status).toBe(409);
    const lateJson = (await lateApprove.json()) as { code?: string };
    expect(lateJson.code).toBe("INVALID_STATE_TRANSITION");

    // Linked mail_messages & mail_send_jobs remain 'rejected' (zero mutation)
    const msgStillRejected = await db
      .prepare("SELECT status FROM mail_messages WHERE id = ?")
      .bind(heldJson.messageId)
      .first<{ status: string }>();
    expect(msgStillRejected?.status).toBe("rejected");
  });
});
