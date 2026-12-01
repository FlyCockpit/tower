import { ORPCError } from "@orpc/server";
import type { TowerRouterClient, WorkspaceGroup } from "@tower/contracts";
import { computePkceS256Challenge, hashPassword } from "@tower/core";
import {
  AuthRepository,
  ChatAgentRepository,
  createLocalD1Database,
  MailRepository,
  seedDemoWorkspace,
} from "@tower/db";
import { describe, expect, it } from "vitest";
import { createTowerApi, ROUTE_POLICY_MANIFEST } from "./index.ts";

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = /((?:__Host-)?tower_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) throw new Error(`Missing tower_session cookie in: ${setCookie}`);
  return match[1];
}

function createHttpOrpcClient(options: {
  baseUrl: string;
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  headers?: () => Record<string, string>;
}): TowerRouterClient {
  const makeProxy = (path: string[]): unknown =>
    new Proxy(() => {}, {
      get(_target, prop) {
        if (typeof prop !== "string" || prop === "then") return undefined;
        return makeProxy([...path, prop]);
      },
      async apply(_target, _thisArg, args) {
        const input = args[0];
        const url = `${options.baseUrl.replace(/\/+$/, "")}/${path.join("/")}`;
        const res = await options.fetch(url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(options.headers ? options.headers() : {}),
          },
          body: JSON.stringify(input === undefined ? {} : { json: input }),
        });
        const text = await res.text();
        let parsed: Record<string, unknown> | null = null;
        try {
          parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
        } catch {
          parsed = null;
        }
        const payload =
          parsed && "json" in parsed && typeof parsed.json === "object" && parsed.json !== null
            ? (parsed.json as Record<string, unknown>)
            : parsed;

        if (!res.ok) {
          const code =
            typeof payload?.code === "string" ? payload.code : `HTTP_${String(res.status)}`;
          const message =
            typeof payload?.message === "string"
              ? payload.message
              : typeof payload?.error === "string"
                ? payload.error
                : res.statusText;
          throw new ORPCError(code, {
            status: res.status,
            message,
            data: payload?.data,
            defined: Boolean(payload?.defined),
          });
        }
        return parsed && "json" in parsed ? parsed.json : parsed;
      },
    });

  return makeProxy([]) as TowerRouterClient;
}

async function loginCookie(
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

describe("@tower/api Lane G2 — Groups/Teams oRPC + Explicit OIDC/SAML accessPolicy", () => {
  it("registers all 5 /api/v2/groups* routes in ROUTE_POLICY_MANIFEST with finite non-wildcard scopes and OpenAPI spec", async () => {
    const manifestByKey = new Map(ROUTE_POLICY_MANIFEST.map((r) => [`${r.method} ${r.path}`, r]));
    const expectedRoutes: Array<{ key: string; scopes: readonly string[] }> = [
      { key: "GET /api/v2/groups", scopes: ["contacts:read"] },
      { key: "POST /api/v2/groups", scopes: ["idp:admin"] },
      { key: "PATCH /api/v2/groups/:id", scopes: ["idp:admin"] },
      { key: "PUT /api/v2/groups/:id/members", scopes: ["idp:admin"] },
      { key: "DELETE /api/v2/groups/:id", scopes: ["idp:admin"] },
    ];

    for (const expected of expectedRoutes) {
      const entry = manifestByKey.get(expected.key);
      expect(entry, `Missing manifest entry ${expected.key}`).toBeDefined();
      expect(entry?.scopes).toEqual(expected.scopes);
      for (const scope of entry?.scopes ?? []) {
        expect(scope).not.toContain("*");
      }
    }

    const db = createLocalD1Database({ migrate: true });
    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "groups-openapi-test-kek-0123456789",
      }),
      { db },
    );
    const specRes = await api.request("https://tower.example.com/api/v1/rpc/openapi.json");
    expect(specRes.status).toBe(200);
    const spec = (await specRes.json()) as { paths?: Record<string, Record<string, unknown>> };
    expect(spec.paths?.["/groups"]?.get).toBeDefined();
    expect(spec.paths?.["/groups"]?.post).toBeDefined();
    expect(spec.paths?.["/groups/{id}"]?.patch).toBeDefined();
    expect(spec.paths?.["/groups/{id}"]?.delete).toBeDefined();
    expect(spec.paths?.["/groups/{id}/members"]?.put).toBeDefined();
  });

  it("supports full Groups/Teams CRUD via /rpc/* and /api/v2/groups*, duplicate 409, link validation, RBAC, audit, SCIM & link sync", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const mailRepo = new MailRepository(db);
    const chatRepo = new ChatAgentRepository(db);

    const admin = await authRepo.createUser({
      email: "groups-admin@tower.local",
      displayName: "Groups Admin",
      passwordHash: await hashPassword("GroupsAdmin!2026"),
      role: "super_admin",
    });
    const alice = await authRepo.createUser({
      email: "alice-g2@tower.local",
      displayName: "Alice Member",
      passwordHash: await hashPassword("AliceMember!2026"),
      role: "user",
    });
    const bob = await authRepo.createUser({
      email: "bob-g2@tower.local",
      displayName: "Bob Member",
      passwordHash: await hashPassword("BobMember!2026"),
      role: "user",
    });

    const domain = (await mailRepo.listDomains())[0];
    expect(domain).toBeDefined();
    const dl = await mailRepo.createDistributionList({
      domainId: domain?.id ?? "",
      domainHostname: domain?.hostname ?? "tower.local",
      localPart: "eng-g2",
      displayName: "Engineering DL",
      ownerUserId: admin.id,
    });
    const channel = await chatRepo.createChannel({
      slug: "eng-g2-room",
      name: "Engineering G2 Room",
      kind: "private",
      createdBy: admin.id,
    });
    await chatRepo.addChannelMember(channel.id, admin.id, "owner");

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "groups-teams-test-kek-0123456789abcdef",
      }),
      { db },
    );

    const adminCookie = await loginCookie(api, admin.email, "GroupsAdmin!2026");
    const aliceCookie = await loginCookie(api, alice.email, "AliceMember!2026");

    const anonClient = createHttpOrpcClient({
      baseUrl: "https://tower.example.com/rpc",
      fetch: (url, init) => Promise.resolve(api.request(url, init)),
    });
    const adminClient = createHttpOrpcClient({
      baseUrl: "https://tower.example.com/rpc",
      fetch: (url, init) => Promise.resolve(api.request(url, init)),
      headers: () => ({ Cookie: adminCookie, Origin: "https://tower.example.com" }),
    });
    const aliceClient = createHttpOrpcClient({
      baseUrl: "https://tower.example.com/rpc",
      fetch: (url, init) => Promise.resolve(api.request(url, init)),
      headers: () => ({ Cookie: aliceCookie, Origin: "https://tower.example.com" }),
    });

    // 1. Unauthenticated requests fail closed (401)
    let unauthErr: unknown = null;
    try {
      await anonClient.groups.list();
    } catch (err) {
      unauthErr = err;
    }
    expect(unauthErr).toBeInstanceOf(ORPCError);
    expect((unauthErr as ORPCError<string, unknown>).status).toBe(401);

    const unauthV2 = await api.request("https://tower.example.com/api/v2/groups");
    expect(unauthV2.status).toBe(401);

    // 2. Bogus linkedDistributionListId / linkedChatChannelId rejected (404)
    let bogusDlErr: unknown = null;
    try {
      await adminClient.groups.create({
        displayName: "Bad Link Group",
        linkedDistributionListId: "dl_nonexistent",
      });
    } catch (err) {
      bogusDlErr = err;
    }
    expect(bogusDlErr).toBeInstanceOf(ORPCError);
    expect((bogusDlErr as ORPCError<string, unknown>).code).toBe("NOT_FOUND");
    expect((bogusDlErr as ORPCError<string, unknown>).status).toBe(404);

    let bogusChErr: unknown = null;
    try {
      await adminClient.groups.create({
        displayName: "Bad Channel Group",
        linkedChatChannelId: "ch_nonexistent",
      });
    } catch (err) {
      bogusChErr = err;
    }
    expect(bogusChErr).toBeInstanceOf(ORPCError);
    expect((bogusChErr as ORPCError<string, unknown>).code).toBe("NOT_FOUND");
    expect((bogusChErr as ORPCError<string, unknown>).status).toBe(404);

    // 3. Admin creates group via /rpc/groups/create with linked DL + Chat Channel
    const createdRpc = await adminClient.groups.create({
      displayName: "Core Engineering",
      description: "Core platform engineers",
      memberUserIds: [alice.id],
      linkedDistributionListId: dl.id,
      linkedChatChannelId: channel.id,
    });
    const coreGroup = createdRpc.group;
    expect(coreGroup.displayName).toBe("Core Engineering");
    expect(coreGroup.description).toBe("Core platform engineers");
    expect(coreGroup.memberUserIds).toEqual([alice.id]);
    expect(coreGroup.memberCount).toBe(1);
    expect(coreGroup.linkedDistributionListId).toBe(dl.id);
    expect(coreGroup.linkedChatChannelId).toBe(channel.id);

    // Duplicate display_name returns typed CONFLICT (409)
    let dupErr: unknown = null;
    try {
      await adminClient.groups.create({ displayName: "Core Engineering" });
    } catch (err) {
      dupErr = err;
    }
    expect(dupErr).toBeInstanceOf(ORPCError);
    expect((dupErr as ORPCError<string, unknown>).code).toBe("CONFLICT");
    expect((dupErr as ORPCError<string, unknown>).status).toBe(409);

    // 4. Unified single source of truth: immediately visible in SCIM /scim/v2/Groups AND synced to linked DL & Chat Channel
    const scimRes = await api.request("https://tower.example.com/scim/v2/Groups", {
      headers: { Cookie: adminCookie },
    });
    expect(scimRes.status).toBe(200);
    const scimJson = (await scimRes.json()) as {
      Resources: Array<{ id: string; displayName: string; members?: Array<{ value: string }> }>;
    };
    const scimCore = scimJson.Resources.find((g) => g.id === coreGroup.id);
    expect(scimCore).toBeDefined();
    expect(scimCore?.displayName).toBe("Core Engineering");
    expect(scimCore?.members?.map((m) => m.value)).toEqual([alice.id]);

    const { results: dlMembersAfterCreate } = await db
      .prepare("SELECT member_value FROM distribution_list_members WHERE list_id = ?")
      .bind(dl.id)
      .all<{ member_value: string }>();
    expect(dlMembersAfterCreate.map((r) => r.member_value)).toContain(alice.email);

    const { results: chMembersAfterCreate } = await db
      .prepare("SELECT user_id FROM chat_channel_members WHERE channel_id = ?")
      .bind(channel.id)
      .all<{ user_id: string }>();
    expect(chMembersAfterCreate.map((r) => r.user_id)).toContain(alice.id);

    // 5. RBAC: regular member CAN list groups (for sharing pickers) via /rpc and /api/v2/groups
    const memberRpcList = await aliceClient.groups.list();
    expect(memberRpcList.groups.some((g) => g.id === coreGroup.id)).toBe(true);

    const memberV2List = await api.request("https://tower.example.com/api/v2/groups", {
      headers: { Cookie: aliceCookie },
    });
    expect(memberV2List.status).toBe(200);
    const memberV2ListJson = (await memberV2List.json()) as { groups: WorkspaceGroup[] };
    expect(memberV2ListJson.groups.some((g) => g.id === coreGroup.id)).toBe(true);

    // Regular member gets 403 on create, update, members.set, delete (both /rpc and /api/v2) AND POST /api/v1/idp/apps
    for (const action of [
      () => aliceClient.groups.create({ displayName: "Shadow Group" }),
      () => aliceClient.groups.update({ id: coreGroup.id, description: "Hacked" }),
      () => aliceClient.groups.members.set({ id: coreGroup.id, memberUserIds: [alice.id, bob.id] }),
      () => aliceClient.groups.delete({ id: coreGroup.id }),
    ]) {
      let forbiddenErr: unknown = null;
      try {
        await action();
      } catch (err) {
        forbiddenErr = err;
      }
      expect(forbiddenErr).toBeInstanceOf(ORPCError);
      expect((forbiddenErr as ORPCError<string, unknown>).code).toBe("FORBIDDEN");
      expect((forbiddenErr as ORPCError<string, unknown>).status).toBe(403);
    }

    const memberCreateApp = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: aliceCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        name: "Unauthorized Member App",
        protocol: "oidc",
        redirectUris: ["https://member.example.org/cb"],
      }),
    });
    expect(memberCreateApp.status).toBe(403);

    // 6. Full /api/v2/groups/* REST lifecycle (POST, PATCH, PUT /members, DELETE)
    const v2Create = await api.request("https://tower.example.com/api/v2/groups", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        displayName: "Security Ops",
        description: "SecOps team",
        memberUserIds: [alice.id],
      }),
    });
    expect(v2Create.status).toBe(200);
    const v2CreatedJson = (await v2Create.json()) as { group: WorkspaceGroup };
    expect(v2CreatedJson.group.displayName).toBe("Security Ops");
    expect(v2CreatedJson.group.memberCount).toBe(1);

    // Duplicate via REST returns 409
    const v2Dup = await api.request("https://tower.example.com/api/v2/groups", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({ displayName: "security ops" }),
    });
    expect(v2Dup.status).toBe(409);

    // Update via PATCH /api/v2/groups/:id
    const v2Patch = await api.request(
      `https://tower.example.com/api/v2/groups/${v2CreatedJson.group.id}`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Cookie: adminCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          displayName: "Security Operations",
          description: "Incident response and compliance",
        }),
      },
    );
    expect(v2Patch.status).toBe(200);
    const v2PatchedJson = (await v2Patch.json()) as { group: WorkspaceGroup };
    expect(v2PatchedJson.group.displayName).toBe("Security Operations");
    expect(v2PatchedJson.group.description).toBe("Incident response and compliance");

    // Set members via PUT /api/v2/groups/:id/members on coreGroup -> syncs Bob to DL & Chat Channel
    const v2SetMembers = await api.request(
      `https://tower.example.com/api/v2/groups/${coreGroup.id}/members`,
      {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Cookie: adminCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          memberUserIds: [alice.id, bob.id],
        }),
      },
    );
    expect(v2SetMembers.status).toBe(200);
    const v2MembersJson = (await v2SetMembers.json()) as { group: WorkspaceGroup };
    expect(v2MembersJson.group.memberCount).toBe(2);
    expect(v2MembersJson.group.memberUserIds).toEqual([alice.id, bob.id].sort());

    const { results: dlMembersAfterSet } = await db
      .prepare("SELECT member_value FROM distribution_list_members WHERE list_id = ?")
      .bind(dl.id)
      .all<{ member_value: string }>();
    expect(dlMembersAfterSet.map((r) => r.member_value)).toContain(bob.email);

    const { results: chMembersAfterSet } = await db
      .prepare("SELECT user_id FROM chat_channel_members WHERE channel_id = ?")
      .bind(channel.id)
      .all<{ user_id: string }>();
    expect(chMembersAfterSet.map((r) => r.user_id)).toContain(bob.id);

    // Delete via DELETE /api/v2/groups/:id
    const v2Delete = await api.request(
      `https://tower.example.com/api/v2/groups/${v2CreatedJson.group.id}`,
      {
        method: "DELETE",
        headers: {
          Cookie: adminCookie,
          Origin: "https://tower.example.com",
        },
      },
    );
    expect(v2Delete.status).toBe(200);
    const v2DeleteJson = (await v2Delete.json()) as { deleted: boolean; id: string };
    expect(v2DeleteJson).toEqual({ deleted: true, id: v2CreatedJson.group.id });

    // Audit log recorded all 4 group mutation actions
    const { results: auditRows } = await db
      .prepare(
        "SELECT action, target, outcome FROM audit_log WHERE action LIKE 'groups.%' ORDER BY seq ASC",
      )
      .all<{ action: string; target: string; outcome: string }>();
    const auditActions = auditRows.map((r) => r.action);
    expect(auditActions).toContain("groups.create");
    expect(auditActions).toContain("groups.update");
    expect(auditActions).toContain("groups.members.set");
    expect(auditActions).toContain("groups.delete");
  });

  it("enforces explicit accessPolicy ('restricted' vs 'all_users') on OIDC authorize, SAML SSO, app launcher visibility, and preserves SEC-03 role separation", async () => {
    const db = createLocalD1Database({ migrate: true });
    await seedDemoWorkspace(db);

    const authRepo = new AuthRepository(db);
    const admin = await authRepo.createUser({
      email: "policy-admin@tower.local",
      displayName: "Policy Admin",
      passwordHash: await hashPassword("PolicyAdmin!2026"),
      role: "super_admin",
    });
    const alice = await authRepo.createUser({
      email: "alice-pol@tower.local",
      displayName: "Alice Policy",
      passwordHash: await hashPassword("AlicePolicy!2026"),
      role: "user",
    });
    const bob = await authRepo.createUser({
      email: "bob-pol@tower.local",
      displayName: "Bob Policy",
      passwordHash: await hashPassword("BobPolicy!2026"),
      role: "user",
    });

    const api = createTowerApi(
      () => ({
        TOWER_STRICT_AUTH: "true",
        TOWER_KEK_PRIMARY: "access-policy-test-kek-0123456789abcdef",
      }),
      { db },
    );

    const adminCookie = await loginCookie(api, admin.email, "PolicyAdmin!2026");
    const aliceCookie = await loginCookie(api, alice.email, "AlicePolicy!2026");
    const bobCookie = await loginCookie(api, bob.email, "BobPolicy!2026");

    const adminClient = createHttpOrpcClient({
      baseUrl: "https://tower.example.com/rpc",
      fetch: (url, init) => Promise.resolve(api.request(url, init)),
      headers: () => ({ Cookie: adminCookie, Origin: "https://tower.example.com" }),
    });

    // Create a real workspace group containing ONLY Alice, plus a deceptive group named "admin" containing Bob (SEC-03 test)
    const { group: engGroup } = await adminClient.groups.create({
      displayName: "Engineering Access",
      memberUserIds: [alice.id],
    });
    const { group: spoofAdminGroup } = await adminClient.groups.create({
      displayName: "admin",
      memberUserIds: [bob.id],
    });
    expect(spoofAdminGroup.displayName).toBe("admin");

    const verifier = "g2-pkce-verifier-with-plenty-of-entropy-0123456789abcdef";
    const challenge = await computePkceS256Challenge(verifier);

    async function tryOidcAuthorize(clientId: string, cookie: string) {
      return api.request("https://tower.example.com/oauth/authorize", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          client_id: clientId,
          redirect_uri: "https://app.example.org/cb",
          response_type: "code",
          scope: "openid profile email",
          consentApproved: true,
          code_challenge: challenge,
          code_challenge_method: "S256",
        }),
      });
    }

    async function trySamlSso(entityId: string, acsUrl: string, cookie: string) {
      const samlReq = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req_${Math.random().toString(36).slice(2)}" Version="2.0" AssertionConsumerServiceURL="${acsUrl}"><saml:Issuer>${entityId}</saml:Issuer></samlp:AuthnRequest>`;
      return api.request("https://tower.example.com/saml/sso", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          Cookie: cookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({ SAMLRequest: samlReq }),
      });
    }

    // 1. Create OIDC app with explicit accessPolicy: "restricted" and assignedGroups: []
    const restrictedOidcCreate = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        name: "Restricted OIDC Vault",
        protocol: "oidc",
        clientId: "g2-restricted-oidc",
        redirectUris: ["https://app.example.org/cb"],
        allowedScopes: ["openid", "profile", "email"],
        mfaPolicy: "optional",
        accessPolicy: "restricted",
        assignedGroups: [],
      }),
    });
    expect(restrictedOidcCreate.status).toBe(201);
    const restrictedOidc = (await restrictedOidcCreate.json()) as {
      app: { id: string; accessPolicy: string; assignedGroups: string[] };
    };
    expect(restrictedOidc.app.accessPolicy).toBe("restricted");
    expect(restrictedOidc.app.assignedGroups).toEqual([]);

    // Create SAML app with explicit accessPolicy: "restricted" and assignedGroups: []
    const restrictedSamlCreate = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        name: "Restricted SAML ERP",
        protocol: "saml2",
        launchUrl: "https://erp.example.org",
        samlEntityId: "https://erp.example.org/metadata",
        samlAcsUrl: "https://erp.example.org/acs",
        mfaPolicy: "optional",
        accessPolicy: "restricted",
        assignedGroups: [],
      }),
    });
    expect(restrictedSamlCreate.status).toBe(201);
    const restrictedSaml = (await restrictedSamlCreate.json()) as {
      app: { id: string; accessPolicy: string };
    };
    expect(restrictedSaml.app.accessPolicy).toBe("restricted");

    // 2. Both OIDC and SAML MUST deny even active member (and admin!) when restricted with empty assignedGroups
    const deniedOidcAlice = await tryOidcAuthorize("g2-restricted-oidc", aliceCookie);
    expect(deniedOidcAlice.status).toBe(403);
    const deniedOidcJson = (await deniedOidcAlice.json()) as {
      error: string;
      error_description: string;
    };
    expect(deniedOidcJson.error).toBe("access_denied");
    expect(deniedOidcJson.error_description).toContain("restricted");

    const deniedSamlAlice = await trySamlSso(
      "https://erp.example.org/metadata",
      "https://erp.example.org/acs",
      aliceCookie,
    );
    expect(deniedSamlAlice.status).toBe(403);

    // Non-admin app launcher (/api/v1/idp/apps and /api/v1/workspace) hides restricted-with-no-groups apps
    const aliceAppsBefore = (await (
      await api.request("https://tower.example.com/api/v1/idp/apps", {
        headers: { Cookie: aliceCookie },
      })
    ).json()) as { apps: Array<{ id: string; accessPolicy: string }> };
    expect(aliceAppsBefore.apps.some((a) => a.id === restrictedOidc.app.id)).toBe(false);
    expect(aliceAppsBefore.apps.some((a) => a.id === restrictedSaml.app.id)).toBe(false);

    const aliceWsBefore = (await (
      await api.request("https://tower.example.com/api/v1/workspace", {
        headers: { Cookie: aliceCookie },
      })
    ).json()) as { idpApps: Array<{ id: string; accessPolicy: string }> };
    expect(aliceWsBefore.idpApps.some((a) => a.id === restrictedOidc.app.id)).toBe(false);

    // Admin sees all apps including restricted ones, with accessPolicy serialized
    const adminApps = (await (
      await api.request("https://tower.example.com/api/v1/idp/apps", {
        headers: { Cookie: adminCookie },
      })
    ).json()) as { apps: Array<{ id: string; accessPolicy: string }> };
    expect(adminApps.apps.find((a) => a.id === restrictedOidc.app.id)?.accessPolicy).toBe(
      "restricted",
    );

    // 3. Assign group:<engGroup.id> to both apps -> Alice (member) allowed, Bob (non-member) denied 403
    for (const appId of [restrictedOidc.app.id, restrictedSaml.app.id]) {
      const patchRes = await api.request(`https://tower.example.com/api/v1/idp/apps/${appId}`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Cookie: adminCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          accessPolicy: "restricted",
          assignedGroups: [`group:${engGroup.id}`],
        }),
      });
      expect(patchRes.status).toBe(200);
      const patchedJson = (await patchRes.json()) as {
        app: { accessPolicy: string; assignedGroups: string[] };
      };
      expect(patchedJson.app.accessPolicy).toBe("restricted");
      expect(patchedJson.app.assignedGroups).toEqual([`group:${engGroup.id}`]);
    }

    expect((await tryOidcAuthorize("g2-restricted-oidc", aliceCookie)).status).toBe(200);
    expect((await tryOidcAuthorize("g2-restricted-oidc", bobCookie)).status).toBe(403);
    expect(
      (
        await trySamlSso(
          "https://erp.example.org/metadata",
          "https://erp.example.org/acs",
          aliceCookie,
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await trySamlSso(
          "https://erp.example.org/metadata",
          "https://erp.example.org/acs",
          bobCookie,
        )
      ).status,
    ).toBe(403);

    // Alice now sees the assigned app in /api/v1/idp/apps and /api/v1/workspace; Bob does not
    const aliceAppsAfter = (await (
      await api.request("https://tower.example.com/api/v1/idp/apps", {
        headers: { Cookie: aliceCookie },
      })
    ).json()) as { apps: Array<{ id: string; accessPolicy: string }> };
    expect(aliceAppsAfter.apps.find((a) => a.id === restrictedOidc.app.id)?.accessPolicy).toBe(
      "restricted",
    );

    const bobAppsAfter = (await (
      await api.request("https://tower.example.com/api/v1/idp/apps", {
        headers: { Cookie: bobCookie },
      })
    ).json()) as { apps: Array<{ id: string }> };
    expect(bobAppsAfter.apps.some((a) => a.id === restrictedOidc.app.id)).toBe(false);

    // 4. Switching app to accessPolicy: "all_users" with assignedGroups: [] allows Bob too
    const openOidcPatch = await api.request(
      `https://tower.example.com/api/v1/idp/apps/${restrictedOidc.app.id}`,
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Cookie: adminCookie,
          Origin: "https://tower.example.com",
        },
        body: JSON.stringify({
          accessPolicy: "all_users",
          assignedGroups: [],
        }),
      },
    );
    expect(openOidcPatch.status).toBe(200);
    expect(
      ((await openOidcPatch.json()) as { app: { accessPolicy: string } }).app.accessPolicy,
    ).toBe("all_users");

    expect((await tryOidcAuthorize("g2-restricted-oidc", bobCookie)).status).toBe(200);
    expect((await tryOidcAuthorize("g2-restricted-oidc", aliceCookie)).status).toBe(200);

    // 5. Creating an app with accessPolicy: "all_users" directly (or omitted with assignedGroups: []) allows all active users
    const openSamlCreate = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        name: "Open SAML Wiki",
        protocol: "saml2",
        launchUrl: "https://wiki.example.org",
        samlEntityId: "https://wiki.example.org/metadata",
        samlAcsUrl: "https://wiki.example.org/acs",
        mfaPolicy: "optional",
        accessPolicy: "all_users",
        assignedGroups: [],
      }),
    });
    expect(openSamlCreate.status).toBe(201);
    expect(
      ((await openSamlCreate.json()) as { app: { accessPolicy: string } }).app.accessPolicy,
    ).toBe("all_users");
    expect(
      (
        await trySamlSso(
          "https://wiki.example.org/metadata",
          "https://wiki.example.org/acs",
          bobCookie,
        )
      ).status,
    ).toBe(200);

    // 6. SEC-03 check: group literally named "admin" with regular member Bob CANNOT satisfy role:admin!
    const adminOnlyOidcCreate = await api.request("https://tower.example.com/api/v1/idp/apps", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: adminCookie,
        Origin: "https://tower.example.com",
      },
      body: JSON.stringify({
        name: "Admin Console OIDC",
        protocol: "oidc",
        clientId: "g2-admin-only-oidc",
        redirectUris: ["https://app.example.org/cb"],
        allowedScopes: ["openid", "profile", "email"],
        mfaPolicy: "optional",
        assignedGroups: ["role:admin"],
      }),
    });
    expect(adminOnlyOidcCreate.status).toBe(201);
    expect(
      ((await adminOnlyOidcCreate.json()) as { app: { accessPolicy: string } }).app.accessPolicy,
    ).toBe("restricted");

    // Bob is in the SCIM group named "admin" but has role "user" -> MUST be denied (403)
    expect((await tryOidcAuthorize("g2-admin-only-oidc", bobCookie)).status).toBe(403);
    // Real admin -> allowed (200)
    expect((await tryOidcAuthorize("g2-admin-only-oidc", adminCookie)).status).toBe(200);
  });
});
