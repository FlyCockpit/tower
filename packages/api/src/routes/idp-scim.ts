import {
  isSafeHttpsUrl,
  isValidRedirectUri,
  SCIM_GROUP_SCHEMA_URN,
  SCIM_USER_SCHEMA_URN,
  scimGroupSchema,
  scimPatchOpSchema,
  scimUserSchema,
  type TowerScope,
} from "@tower/contracts";
import {
  assertSafeSamlXml,
  buildJwks,
  buildSamlIdpMetadataXml,
  buildSamlResponseXml,
  constantTimeEqual,
  openAesGcmText,
  parseSamlAuthnRequest,
  SamlXmlError,
  type SealedEnvelope,
  sha256Hex,
  signOidcJwt,
  verifyPkceS256,
} from "@tower/core";
import { createId, type IdpApplicationRecord, nowIso, type UserRecord } from "@tower/db";
import type { Context, Hono } from "hono";
import { z } from "zod";
import {
  type ActorContext,
  generateOpaqueToken,
  getScopesForRole,
  hasScope,
  isAdminOrOwner,
  mapIdpAppToView,
  notifySessionRevoked,
  requireInteractiveSession,
  resolveAuthorizedMailbox,
  type TowerRepositories,
  type TowerRuntime,
  unauthorizedResponse,
  VALID_SCOPE_SET,
} from "../context.ts";

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

const SAML_MAX_DECOMPRESSED_BYTES = 64 * 1024;
const SAML_PENDING_TTL_SECONDS = 600;
const SCIM_MAX_MEMBERS_PER_GROUP = 100;
const SCIM_IN_CLAUSE_CHUNK_SIZE = 49;

function isBrowserHtmlRequest(c: Context): boolean {
  const format = (c.req.query("format") ?? "").trim().toLowerCase();
  if (format === "json" || format === "xml") return false;
  const accept = (c.req.header("Accept") ?? "").toLowerCase();
  const htmlIdx = accept.indexOf("text/html");
  if (htmlIdx < 0) return false;
  const jsonIdx = accept.indexOf("application/json");
  const xmlIdx = accept.indexOf("application/xml");
  const samlXmlIdx = accept.indexOf("application/samlassertion+xml");
  return (
    (jsonIdx < 0 || htmlIdx < jsonIdx) &&
    (xmlIdx < 0 || htmlIdx < xmlIdx) &&
    (samlXmlIdx < 0 || htmlIdx < samlXmlIdx)
  );
}

function utf8ToBase64(input: string): string {
  const bytes = utf8Encoder.encode(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function decodeBase64ToBytes(input: string): Uint8Array<ArrayBuffer> | null {
  const cleaned = input.replace(/\s+/g, "");
  if (!cleaned) return null;
  let binary: string;
  try {
    binary = atob(cleaned);
  } catch {
    try {
      const normalized = cleaned.replace(/-/g, "+").replace(/_/g, "/");
      const padLen = (4 - (normalized.length % 4)) % 4;
      binary = atob(normalized + "=".repeat(padLen));
    } catch {
      return null;
    }
  }
  const buf = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i) & 0xff;
  }
  return bytes;
}

async function inflateRawWithLimit(
  compressed: Uint8Array<ArrayBuffer>,
  maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; tooLarge: boolean }> {
  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const writePromise = (async () => {
    try {
      await writer.write(compressed);
      await writer.close();
    } catch {
      // Expected if input is not raw-deflate or reader cancels early on byte-limit overflow
    }
  })();

  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        await writePromise;
        return { ok: false, tooLarge: true };
      }
      chunks.push(value);
    }
    await writePromise;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { ok: true, bytes: out };
  } catch {
    await reader.cancel().catch(() => {});
    await writePromise;
    return { ok: false, tooLarge: false };
  } finally {
    reader.releaseLock();
  }
}

async function decodeSamlRequestXml(
  rawRequest: string,
  isRedirectBinding: boolean,
): Promise<{ ok: true; xml: string } | { ok: false; status: 400 | 413; error: string }> {
  const trimmed = rawRequest.trim();
  if (trimmed.length > SAML_MAX_DECOMPRESSED_BYTES * 2) {
    return { ok: false, status: 413, error: "SAMLRequest exceeds maximum allowed size" };
  }
  if (trimmed.startsWith("<")) {
    if (utf8Encoder.encode(trimmed).byteLength > SAML_MAX_DECOMPRESSED_BYTES) {
      return { ok: false, status: 413, error: "SAMLRequest exceeds 64 KiB limit" };
    }
    return { ok: true, xml: trimmed };
  }

  const decodedBytes = decodeBase64ToBytes(trimmed);
  if (!decodedBytes) {
    return { ok: false, status: 400, error: "Malformed base64 SAMLRequest" };
  }

  if (isRedirectBinding) {
    const inflated = await inflateRawWithLimit(decodedBytes, SAML_MAX_DECOMPRESSED_BYTES);
    if (inflated.ok) {
      const text = utf8Decoder.decode(inflated.bytes).trim();
      if (text.startsWith("<")) {
        return { ok: true, xml: text };
      }
    } else if (inflated.tooLarge) {
      return {
        ok: false,
        status: 413,
        error: "Decompressed SAMLRequest exceeds 64 KiB limit",
      };
    }
  }

  if (decodedBytes.byteLength > SAML_MAX_DECOMPRESSED_BYTES) {
    return { ok: false, status: 413, error: "SAMLRequest exceeds 64 KiB limit" };
  }
  return { ok: true, xml: utf8Decoder.decode(decodedBytes) };
}

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function buildSamlAutoPostHtml(input: {
  destination: string;
  samlResponseBase64: string;
  relayState: string;
}): string {
  const escapedAction = escapeHtmlAttr(input.destination);
  const escapedSaml = escapeHtmlAttr(input.samlResponseBase64);
  const relayInput = input.relayState
    ? `\n    <input type="hidden" name="RelayState" value="${escapeHtmlAttr(input.relayState)}" />`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Completing SAML Sign-In</title>
</head>
<body>
  <form id="saml-post-form" method="post" action="${escapedAction}">
    <input type="hidden" name="SAMLResponse" value="${escapedSaml}" />${relayInput}
    <noscript><p>JavaScript is disabled. Click Continue to complete sign-in.</p></noscript>
    <button type="submit">Continue</button>
  </form>
  <script>document.getElementById("saml-post-form").submit();</script>
</body>
</html>`;
}

const RESERVED_ROLE_SELECTORS = new Set<string>([
  "super_admin",
  "owner",
  "admin",
  "admins",
  "mail_admin",
  "helpdesk",
  "compliance_manager",
  "hold_manager",
  "dsar_operator",
  "dlp_reviewer",
  "service",
]);

function isProtectedAdminRole(role: string): boolean {
  const norm = role.trim().toLowerCase();
  return norm === "super_admin" || norm === "owner" || norm === "admin";
}

function isSafeSamlAcsUrl(value: string, devDemoAllowed: boolean): boolean {
  if (isSafeHttpsUrl(value, { requirePort443: false })) {
    return true;
  }
  if (!devDemoAllowed) return false;
  try {
    const parsed = new URL(value);
    if (parsed.username !== "" || parsed.password !== "") return false;
    if (parsed.protocol !== "http:") return false;
    const host = parsed.hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1";
  } catch {
    return false;
  }
}

const oauthConsentSchema = z.object({
  appId: z.string().trim().min(1).max(64).optional(),
  clientId: z.string().trim().min(1).max(128).optional(),
  client_id: z.string().trim().min(1).max(128).optional(),
  scopes: z.array(z.string().trim().min(1).max(64)).min(1).max(32),
  audience: z.string().trim().max(256).optional(),
  resource: z.string().trim().max(256).optional(),
  mailboxAllowlist: z.array(z.string().trim().min(1).max(64)).max(200).optional(),
  mailboxIds: z.array(z.string().trim().min(1).max(64)).max(200).optional(),
});

const createIdpAppSchema = z.object({
  name: z.string().trim().min(1).max(120),
  slug: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9][a-z0-9-]*$/)
    .optional(),
  description: z.string().max(400).default(""),
  protocol: z.enum(["oidc", "saml2"]),
  launchUrl: z.string().url().max(2048).default("https://app.example.com"),
  clientId: z.string().trim().min(3).max(128).optional(),
  redirectUris: z.array(z.string().url().max(2048)).max(20).default([]),
  allowedGrants: z
    .array(z.enum(["authorization_code", "refresh_token", "client_credentials"]))
    .min(1)
    .default(["authorization_code", "refresh_token"]),
  allowedScopes: z
    .array(z.string().min(1).max(64))
    .min(1)
    .default(["openid", "profile", "email", "offline_access"]),
  samlAcsUrl: z.string().url().max(2048).optional(),
  samlEntityId: z.string().trim().min(3).max(512).optional(),
  mfaPolicy: z.enum(["optional", "mfa-required", "passkey-required"]).default("mfa-required"),
  assignedGroups: z.array(z.string().min(1).max(64)).max(50).default([]),
  serviceUserId: z.string().trim().min(1).max(64).optional(),
});

const updateIdpAppSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  description: z.string().max(400).optional(),
  launchUrl: z.string().url().max(2048).optional(),
  redirectUris: z.array(z.string().url().max(2048)).max(20).optional(),
  allowedGrants: z
    .array(z.enum(["authorization_code", "refresh_token", "client_credentials"]))
    .min(1)
    .optional(),
  allowedScopes: z.array(z.string().min(1).max(64)).min(1).optional(),
  samlAcsUrl: z.string().url().max(2048).nullable().optional(),
  samlEntityId: z.string().trim().min(3).max(512).nullable().optional(),
  mfaPolicy: z.enum(["optional", "mfa-required", "passkey-required"]).optional(),
  assignedGroups: z.array(z.string().min(1).max(64)).max(50).optional(),
  serviceUserId: z.string().trim().min(1).max(64).nullable().optional(),
  disabled: z.boolean().optional(),
});

function extractClientCredentials(
  c: Context,
  params: Record<string, string>,
): { clientId: string; clientSecret: string } {
  const authHeader = c.req.header("Authorization") ?? "";
  if (authHeader.startsWith("Basic ")) {
    try {
      const decoded = atob(authHeader.slice(6).trim());
      const colon = decoded.indexOf(":");
      if (colon > 0) {
        return {
          clientId: decodeURIComponent(decoded.slice(0, colon)),
          clientSecret: decodeURIComponent(decoded.slice(colon + 1)),
        };
      }
    } catch {
      // Ignore malformed Basic header; fall back to params
    }
  }
  return {
    clientId: params.client_id ?? "",
    clientSecret: params.client_secret ?? "",
  };
}

async function verifyStoredClientSecret(
  runtime: TowerRuntime,
  appId: string,
  storedEnvelopeJson: string | null,
  providedSecret: string,
): Promise<boolean> {
  if (!storedEnvelopeJson || !providedSecret) return false;
  try {
    const parsed = JSON.parse(storedEnvelopeJson) as Record<string, unknown>;
    if (typeof parsed.hash === "string" && parsed.hash.length > 0) {
      const providedHash = await sha256Hex(providedSecret);
      return constantTimeEqual(utf8Encoder.encode(providedHash), utf8Encoder.encode(parsed.hash));
    }
    if (parsed.v === 1 && typeof parsed.ct === "string" && typeof parsed.iv === "string") {
      const encKey = await runtime.getEncryptionKey();
      const plain = await openAesGcmText(
        encKey,
        parsed as unknown as SealedEnvelope,
        `idp_client_secret:${appId}`,
      );
      return constantTimeEqual(utf8Encoder.encode(providedSecret), utf8Encoder.encode(plain));
    }
    return false;
  } catch {
    return false;
  }
}

async function enforceAppPolicyForActor(
  repos: TowerRepositories,
  actor: ActorContext,
  appRecord: IdpApplicationRecord,
): Promise<{ ok: true } | { ok: false; status: 403; error: string; description: string }> {
  if (appRecord.assignedGroups.length > 0) {
    const { results: groupRows } = await repos.db
      .prepare(
        `SELECT g.id, g.display_name
         FROM scim_groups g
         INNER JOIN scim_group_members m ON m.group_id = g.id
         WHERE m.user_id = ?`,
      )
      .bind(actor.user.id)
      .all<{ id: string; display_name: string }>();

    // SEC-03: Strictly separate role selectors from SCIM group selectors so a SCIM group
    // named "admin", "admins", or "owner" can NEVER impersonate a workspace role.
    const principalRoles = new Set<string>([actor.user.role.trim().toLowerCase()]);
    if (isAdminOrOwner(actor)) {
      principalRoles.add("admins");
      principalRoles.add("admin");
    }
    const principalGroupIds = new Set<string>();
    const principalGroupNames = new Set<string>();
    for (const g of groupRows) {
      principalGroupIds.add(g.id.toLowerCase());
      principalGroupNames.add(g.display_name.trim().toLowerCase());
    }
    const principalUserId = actor.user.id.toLowerCase();

    const assigned = appRecord.assignedGroups.some((rawSelector) => {
      const sel = rawSelector.trim().toLowerCase();
      if (!sel) return false;
      if (sel.startsWith("role:")) {
        return principalRoles.has(sel.slice(5));
      }
      if (sel.startsWith("group:")) {
        const target = sel.slice(6);
        return principalGroupIds.has(target) || principalGroupNames.has(target);
      }
      if (sel.startsWith("user:")) {
        return principalUserId === sel.slice(5);
      }
      if (RESERVED_ROLE_SELECTORS.has(sel)) {
        return principalRoles.has(sel);
      }
      return principalUserId === sel || principalGroupIds.has(sel) || principalGroupNames.has(sel);
    });
    if (!assigned) {
      return {
        ok: false,
        status: 403,
        error: "access_denied",
        description: "User is not assigned to this application",
      };
    }
  }

  const methods = actor.mfaMethods;
  if (appRecord.mfaPolicy === "passkey-required") {
    if (!methods.includes("hwk") && !methods.includes("passkey")) {
      return {
        ok: false,
        status: 403,
        error: "access_denied",
        description: "Passkey authentication is required for this application",
      };
    }
  } else if (appRecord.mfaPolicy === "mfa-required") {
    const hasMfa =
      methods.includes("hwk") ||
      methods.includes("passkey") ||
      methods.includes("otp") ||
      methods.includes("email") ||
      methods.includes("mfa");
    if (!hasMfa) {
      return {
        ok: false,
        status: 403,
        error: "access_denied",
        description: "Multi-factor authentication is required for this application",
      };
    }
  }

  return { ok: true };
}

async function parseFormOrJson(c: Context): Promise<Record<string, string>> {
  const ct = (c.req.header("Content-Type") ?? "").toLowerCase();
  if (ct.includes("application/json")) {
    const raw = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(raw)) {
      if (v !== undefined && v !== null) out[k] = String(v);
    }
    return out;
  }
  const text = await c.req.text();
  const params = new URLSearchParams(text);
  const out: Record<string, string> = {};
  for (const [k, v] of params.entries()) {
    out[k] = v;
  }
  return out;
}

async function parseAuthorizePayload(c: Context): Promise<{
  params: Record<string, string>;
  mailboxAllowlist: string[] | undefined;
  consentApproved: boolean | undefined;
}> {
  if (c.req.method === "GET") {
    const sp = new URL(c.req.url).searchParams;
    const params: Record<string, string> = {};
    for (const [k, v] of sp.entries()) {
      params[k] = v;
    }
    const rawMbx =
      sp.get("mailbox_allowlist") ?? sp.get("mailboxAllowlist") ?? sp.get("mailboxIds");
    const mailboxAllowlist = rawMbx
      ? rawMbx
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;
    return { params, mailboxAllowlist, consentApproved: undefined };
  }

  const ct = (c.req.header("Content-Type") ?? "").toLowerCase();
  if (ct.includes("application/json")) {
    const raw = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const params: Record<string, string> = {};
    for (const [k, v] of Object.entries(raw)) {
      if (v !== undefined && v !== null && !Array.isArray(v) && typeof v !== "object") {
        params[k] = String(v);
      }
    }
    const rawMbx = raw.mailboxAllowlist ?? raw.mailbox_allowlist ?? raw.mailboxIds;
    let mailboxAllowlist: string[] | undefined;
    if (Array.isArray(rawMbx)) {
      mailboxAllowlist = rawMbx
        .map((v) => String(v).trim())
        .filter((v) => v.length > 0 && v.length <= 64);
    } else if (typeof rawMbx === "string" && rawMbx.trim()) {
      mailboxAllowlist = rawMbx
        .split(",")
        .map((v) => v.trim())
        .filter(Boolean);
    }
    const rawApproved = raw.consentApproved ?? raw.consent_approved;
    const consentApproved =
      typeof rawApproved === "boolean"
        ? rawApproved
        : rawApproved === "true"
          ? true
          : rawApproved === "false"
            ? false
            : undefined;
    return { params, mailboxAllowlist, consentApproved };
  }

  const params = await parseFormOrJson(c);
  const rawMbx = params.mailboxAllowlist ?? params.mailbox_allowlist ?? params.mailboxIds ?? "";
  const mailboxAllowlist = rawMbx
    ? rawMbx
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined;
  const rawApproved = params.consentApproved ?? params.consent_approved;
  const consentApproved =
    rawApproved === "true" ? true : rawApproved === "false" ? false : undefined;
  return { params, mailboxAllowlist, consentApproved };
}

async function intersectAuthorizedMailboxes(
  repos: TowerRepositories,
  actor: ActorContext,
  requestedIds: readonly string[],
): Promise<string[]> {
  const uniqueRequested = Array.from(new Set(requestedIds.map((id) => id.trim()).filter(Boolean)));
  const verified: string[] = [];
  for (const mbxId of uniqueRequested) {
    const resolved = await resolveAuthorizedMailbox(repos, actor, mbxId, "read");
    if (resolved.mailbox && !verified.includes(resolved.mailbox.id)) {
      verified.push(resolved.mailbox.id);
    }
  }
  return verified;
}

function formatScimUser(user: UserRecord, origin: string, externalId?: string | null) {
  return {
    schemas: [SCIM_USER_SCHEMA_URN],
    id: user.id,
    ...(externalId ? { externalId } : {}),
    userName: user.email,
    displayName: user.displayName,
    emails: [{ value: user.email, type: "work", primary: true }],
    active: !user.disabled,
    meta: {
      resourceType: "User",
      created: user.createdAt,
      lastModified: user.updatedAt,
      location: `${origin}/scim/v2/Users/${user.id}`,
      version: `W/"${user.authGeneration}-${user.updatedAt}"`,
    },
  };
}

async function resolveScimAuth(
  c: Context,
  runtime: TowerRuntime,
  repos: TowerRepositories,
): Promise<{ actor: ActorContext } | { status: 401 | 403; detail: string }> {
  const actor = await runtime.resolveActor(c, repos, { allowScim: true });
  if (!actor) return { status: 401, detail: "Unauthorized" };
  if (actor.kind === "scim") return { actor };
  if ((actor.kind === "session" || actor.kind === "demo") && isAdminOrOwner(actor)) {
    return { actor };
  }
  if (actor.kind === "api_key" && isAdminOrOwner(actor) && hasScope(actor, "scim:provision")) {
    return { actor };
  }
  return { status: 403, detail: "Forbidden: SCIM token or admin role required" };
}

function scimErrorResponse(c: Context, status: 400 | 401 | 403 | 404 | 409, detail: string) {
  return c.json(
    {
      schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
      status: String(status),
      detail,
    },
    status,
  );
}

export function registerIdpScimRoutes(app: Hono, runtime: TowerRuntime): void {
  // ============================================================================
  // OIDC Provider Discovery & JWKS
  // ============================================================================

  app.get("/.well-known/openid-configuration", (c) => {
    const origin = new URL(c.req.url).origin;
    return c.json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      userinfo_endpoint: `${origin}/oauth/userinfo`,
      jwks_uri: `${origin}/.well-known/jwks.json`,
      revocation_endpoint: `${origin}/oauth/revoke`,
      introspection_endpoint: `${origin}/oauth/introspect`,
      end_session_endpoint: `${origin}/oauth/logout`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
      code_challenge_methods_supported: ["S256"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"],
      scopes_supported: ["openid", "profile", "email", "groups", "roles", "offline_access"],
      acr_values_supported: ["urn:tower:acr:basic", "urn:tower:acr:mfa", "urn:tower:acr:passkey"],
      amr_values_supported: ["pwd", "hwk", "otp", "email"],
    });
  });

  const handleJwks = async (c: Context) => {
    const keys = await runtime.getPublishablePublicJwks();
    return c.json(buildJwks(keys));
  };

  app.get("/.well-known/jwks.json", handleJwks);
  app.get("/oauth/jwks", handleJwks);

  // ============================================================================
  // OAuth 2.1 Public Client Metadata & Explicit Consent Persistence (SEC-02)
  // ============================================================================

  app.get("/api/v1/oauth/clients/:clientId/public", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const clientId = (c.req.param("clientId") ?? "").trim();
    if (!clientId || clientId.length > 128) {
      return c.json({ error: "Invalid clientId" }, 400);
    }

    const appRecord = await repos.ops.getIdpAppByClientId(clientId);
    if (!appRecord || appRecord.disabled || appRecord.protocol !== "oidc") {
      return c.json({ error: "OAuth client not found" }, 404);
    }

    const redirectOrigins = Array.from(
      new Set(
        appRecord.redirectUris
          .map((uri) => {
            try {
              return new URL(uri).origin;
            } catch {
              return null;
            }
          })
          .filter((origin): origin is string => Boolean(origin)),
      ),
    );

    return c.json({
      clientId: appRecord.clientId ?? clientId,
      name: appRecord.name,
      description: appRecord.description,
      launchUrl: appRecord.launchUrl,
      allowedScopes: appRecord.allowedScopes,
      mfaPolicy: appRecord.mfaPolicy,
      redirectOrigins,
    });
  });

  app.post("/api/v1/oauth/consent", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 database is required for OAuth consent" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveSession(actor)) {
      await runtime.appendAudit(repos, actor, "idp.oauth.consent", "non_interactive", "denied");
      return c.json(
        { error: "Interactive browser session is required to grant OAuth consent" },
        403,
      );
    }

    const parsed = oauthConsentSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid OAuth consent payload", details: parsed.error.flatten() },
        400,
      );
    }

    const appRecord = parsed.data.appId
      ? await repos.ops.getIdpAppById(parsed.data.appId)
      : await repos.ops.getIdpAppByClientId(parsed.data.clientId ?? parsed.data.client_id ?? "");
    if (
      !appRecord ||
      appRecord.disabled ||
      appRecord.protocol !== "oidc" ||
      !appRecord.allowedGrants.includes("authorization_code")
    ) {
      return c.json({ error: "unauthorized_client" }, 400);
    }

    const policy = await enforceAppPolicyForActor(repos, actor, appRecord);
    if (!policy.ok) {
      await runtime.appendAudit(
        repos,
        actor,
        "idp.oauth.consent",
        `app:${appRecord.id}`,
        "denied",
        {
          reason: policy.description,
        },
      );
      return c.json({ error: policy.error, error_description: policy.description }, policy.status);
    }

    const requestedScopes = Array.from(new Set(parsed.data.scopes));
    const effectiveAllowedScopes = new Set<string>(appRecord.allowedScopes);
    if (appRecord.allowedGrants.includes("refresh_token")) {
      effectiveAllowedScopes.add("offline_access");
    }

    for (const scope of requestedScopes) {
      if (scope.includes("*") || !effectiveAllowedScopes.has(scope)) {
        return c.json(
          { error: "invalid_scope", error_description: `Scope not allowed for client: ${scope}` },
          400,
        );
      }
      if (VALID_SCOPE_SET.has(scope) && !hasScope(actor, scope as TowerScope)) {
        return c.json(
          {
            error: "access_denied",
            error_description: `User does not hold requested scope: ${scope}`,
          },
          403,
        );
      }
    }

    const origin = new URL(c.req.url).origin;
    const hasTowerScope = requestedScopes.some((s) => VALID_SCOPE_SET.has(s));
    const rawAudience = (parsed.data.audience ?? parsed.data.resource ?? "").trim();
    const audience =
      hasTowerScope && (rawAudience === origin || rawAudience === "tower:api")
        ? rawAudience
        : (appRecord.clientId ?? appRecord.id);

    const requestedMailboxes = parsed.data.mailboxAllowlist ?? parsed.data.mailboxIds ?? [];
    const verifiedMailboxes = await intersectAuthorizedMailboxes(repos, actor, requestedMailboxes);

    const consent = await repos.auth.recordIdpConsent({
      appId: appRecord.id,
      userId: actor.user.id,
      scopes: requestedScopes,
      audience,
      mailboxAllowlist: verifiedMailboxes,
    });

    await runtime.appendAudit(repos, actor, "idp.oauth.consent", `app:${appRecord.id}`, "ok", {
      consentId: consent.id,
      scopeCount: consent.scopes.length,
      mailboxCount: consent.mailboxAllowlist.length,
    });

    return c.json({ consent }, 201);
  });

  // ============================================================================
  // OIDC Authorize (PKCE S256 mandatory + persisted consent)
  // ============================================================================

  const handleAuthorize = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 database is required for OIDC authorize" }, 503);

    const reqUrl = new URL(c.req.url);
    const isGetBrowserHtml = c.req.method === "GET" && isBrowserHtmlRequest(c);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) {
      if (isGetBrowserHtml) {
        const nextPath = `${reqUrl.pathname}${reqUrl.search}`;
        return c.redirect(`/login?next=${encodeURIComponent(nextPath)}`, 302);
      }
      return c.json({ error: "login_required" }, 401);
    }
    if (!requireInteractiveSession(actor)) {
      await runtime.appendAudit(repos, actor, "idp.oauth.authorize", "non_interactive", "denied");
      if (isGetBrowserHtml) {
        const nextPath = `${reqUrl.pathname}${reqUrl.search}`;
        return c.redirect(`/login?next=${encodeURIComponent(nextPath)}`, 302);
      }
      return c.json(
        {
          error: "access_denied",
          error_description: "Interactive browser session is required for authorization",
        },
        403,
      );
    }

    const {
      params,
      mailboxAllowlist: requestedMailboxes,
      consentApproved,
    } = await parseAuthorizePayload(c);

    if (consentApproved === false) {
      return c.json({ error: "access_denied", error_description: "User denied consent" }, 403);
    }

    const clientId = params.client_id ?? "";
    const redirectUri = params.redirect_uri ?? "";
    const responseType = params.response_type ?? "code";
    const scopeStr = params.scope ?? "openid profile email";
    const state = params.state ?? "";
    const nonce = params.nonce ?? null;
    const codeChallenge = params.code_challenge ?? "";
    const codeChallengeMethod = params.code_challenge_method ?? "";

    if (responseType !== "code") {
      return c.json({ error: "unsupported_response_type" }, 400);
    }
    if (!codeChallenge || codeChallengeMethod !== "S256") {
      return c.json(
        {
          error: "invalid_request",
          error_description: "PKCE with code_challenge_method=S256 is required",
        },
        400,
      );
    }

    const appRecord = await repos.ops.getIdpAppByClientId(clientId);
    if (
      !appRecord ||
      appRecord.disabled ||
      appRecord.protocol !== "oidc" ||
      !appRecord.allowedGrants.includes("authorization_code")
    ) {
      return c.json({ error: "unauthorized_client" }, 400);
    }
    if (!appRecord.redirectUris.includes(redirectUri)) {
      return c.json({ error: "invalid_redirect_uri" }, 400);
    }

    const policy = await enforceAppPolicyForActor(repos, actor, appRecord);
    if (!policy.ok) {
      await runtime.appendAudit(
        repos,
        actor,
        "idp.oauth.authorize",
        `app:${appRecord.id}`,
        "denied",
        {
          reason: policy.description,
        },
      );
      return c.json({ error: policy.error, error_description: policy.description }, policy.status);
    }

    const requestedScopes = Array.from(
      new Set(
        scopeStr
          .split(/\s+/)
          .map((s) => s.trim())
          .filter(Boolean),
      ),
    );
    if (requestedScopes.length === 0) {
      return c.json(
        { error: "invalid_scope", error_description: "At least one scope is required" },
        400,
      );
    }

    const effectiveAllowedScopes = new Set<string>(appRecord.allowedScopes);
    if (appRecord.allowedGrants.includes("refresh_token")) {
      effectiveAllowedScopes.add("offline_access");
    }

    for (const scope of requestedScopes) {
      if (scope.includes("*") || !effectiveAllowedScopes.has(scope)) {
        await runtime.appendAudit(
          repos,
          actor,
          "idp.oauth.authorize",
          `app:${appRecord.id}`,
          "denied",
          { reason: "disallowed_scope", scope },
        );
        return c.json(
          { error: "invalid_scope", error_description: `Scope not allowed for client: ${scope}` },
          400,
        );
      }
      if (VALID_SCOPE_SET.has(scope) && !hasScope(actor, scope as TowerScope)) {
        await runtime.appendAudit(
          repos,
          actor,
          "idp.oauth.authorize",
          `app:${appRecord.id}`,
          "denied",
          { reason: "scope_not_held_by_user", scope },
        );
        return c.json(
          {
            error: "access_denied",
            error_description: `User does not hold requested scope: ${scope}`,
          },
          403,
        );
      }
    }

    const origin = new URL(c.req.url).origin;
    const hasTowerScope = requestedScopes.some((s) => VALID_SCOPE_SET.has(s));
    const rawAudience = (params.audience ?? params.resource ?? "").trim();
    const targetAudience =
      hasTowerScope && (rawAudience === origin || rawAudience === "tower:api")
        ? rawAudience
        : (appRecord.clientId ?? appRecord.id);

    // SEC-02: Require persisted user consent (or explicit POST consent approval) before minting an auth code
    const existingConsent = await repos.auth.getLatestIdpConsent(appRecord.id, actor.user.id);
    const existingCoversScopes =
      existingConsent !== null &&
      requestedScopes.every((s) => existingConsent.scopes.includes(s)) &&
      (!rawAudience || existingConsent.audience === targetAudience);

    let resolvedConsentId: string;
    let resolvedAudience: string;
    let resolvedMailboxAllowlist: string[];

    if (c.req.method === "POST" && consentApproved === true) {
      const verifiedMailboxes = await intersectAuthorizedMailboxes(
        repos,
        actor,
        requestedMailboxes ?? [],
      );
      const recorded = await repos.auth.recordIdpConsent({
        appId: appRecord.id,
        userId: actor.user.id,
        scopes: requestedScopes,
        audience: targetAudience,
        mailboxAllowlist: verifiedMailboxes,
      });
      resolvedConsentId = recorded.id;
      resolvedAudience = recorded.audience || targetAudience;
      resolvedMailboxAllowlist = recorded.mailboxAllowlist;
    } else if (existingCoversScopes && existingConsent) {
      resolvedConsentId = existingConsent.id;
      resolvedAudience = existingConsent.audience || targetAudience;
      if (requestedMailboxes !== undefined) {
        const verifiedRequested = await intersectAuthorizedMailboxes(
          repos,
          actor,
          requestedMailboxes,
        );
        resolvedMailboxAllowlist = verifiedRequested.filter((id) =>
          existingConsent.mailboxAllowlist.includes(id),
        );
      } else {
        resolvedMailboxAllowlist = [...existingConsent.mailboxAllowlist];
      }
    } else if (c.req.method === "POST" && !hasTowerScope) {
      // Standard OIDC interactive POST consent submission: persist explicit consent row
      const recorded = await repos.auth.recordIdpConsent({
        appId: appRecord.id,
        userId: actor.user.id,
        scopes: requestedScopes,
        audience: targetAudience,
        mailboxAllowlist: [],
      });
      resolvedConsentId = recorded.id;
      resolvedAudience = recorded.audience || targetAudience;
      resolvedMailboxAllowlist = [];
    } else {
      if (isGetBrowserHtml) {
        return c.redirect(`/oauth-consent${reqUrl.search}`, 302);
      }
      await runtime.appendAudit(
        repos,
        actor,
        "idp.oauth.authorize",
        `app:${appRecord.id}`,
        "denied",
        { reason: "consent_required" },
      );
      return c.json(
        {
          error: "consent_required",
          error_description:
            "Explicit user consent is required before issuing an authorization code",
        },
        403,
      );
    }

    const amr = actor.mfaMethods.length > 0 ? actor.mfaMethods : ["pwd"];
    const acr = amr.includes("hwk")
      ? "urn:tower:acr:passkey"
      : amr.includes("otp") || amr.includes("email")
        ? "urn:tower:acr:mfa"
        : "urn:tower:acr:basic";

    const rawCode = generateOpaqueToken("ac", 24);
    const codeHash = await sha256Hex(rawCode);
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
    const sessionCreatedMs = actor.session ? Date.parse(actor.session.createdAt) : Number.NaN;
    const authTime =
      Number.isFinite(sessionCreatedMs) && sessionCreatedMs > 0
        ? Math.floor(sessionCreatedMs / 1000)
        : Math.floor(Date.now() / 1000);

    await repos.auth.createIdpAuthCode({
      appId: appRecord.id,
      userId: actor.user.id,
      codeHash,
      redirectUri,
      scopes: requestedScopes,
      audience: resolvedAudience,
      mailboxAllowlist: resolvedMailboxAllowlist,
      consentId: resolvedConsentId,
      codeChallenge,
      codeChallengeMethod: "S256",
      nonce,
      authTime,
      amr,
      acr,
      expiresAt,
    });

    await runtime.appendAudit(repos, actor, "idp.oauth.authorize", `app:${appRecord.id}`, "ok", {
      consentId: resolvedConsentId,
    });

    const accept = (c.req.header("Accept") ?? "").toLowerCase();
    if (c.req.method === "POST" || (!isGetBrowserHtml && accept.includes("application/json"))) {
      return c.json({
        code: rawCode,
        state,
        redirect_uri: redirectUri,
        consentId: resolvedConsentId,
      });
    }

    const target = new URL(redirectUri);
    target.searchParams.set("code", rawCode);
    if (state) target.searchParams.set("state", state);
    return c.redirect(target.toString(), 302);
  };

  app.get("/oauth/authorize", handleAuthorize);
  app.post("/oauth/authorize", handleAuthorize);

  // ============================================================================
  // OIDC Token Endpoint (authorization_code + refresh_token rotation + client_credentials)
  // ============================================================================

  app.post("/oauth/token", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "server_error" }, 503);

    const origin = new URL(c.req.url).origin;
    const params = await parseFormOrJson(c);
    const grantType = params.grant_type ?? "";
    const keyPair = await runtime.getSigningKeyPair();
    const { clientId: authClientId, clientSecret } = extractClientCredentials(c, params);

    if (grantType === "authorization_code") {
      const code = params.code ?? "";
      const redirectUri = params.redirect_uri ?? "";
      const clientId = authClientId;
      const codeVerifier = params.code_verifier ?? "";

      if (!code || !codeVerifier) {
        return c.json(
          { error: "invalid_request", error_description: "code and code_verifier are required" },
          400,
        );
      }

      // SEC-02: Non-destructive lookup FIRST; validate client, redirect_uri, secret, expiry, and PKCE
      // BEFORE atomically consuming the authorization code.
      const now = nowIso();
      const authCode = await repos.auth.getIdpAuthCodeByHash(await sha256Hex(code));
      if (!authCode || authCode.consumedAt || authCode.expiresAt <= now) {
        return c.json(
          { error: "invalid_grant", error_description: "Invalid, expired, or consumed code" },
          400,
        );
      }

      const appRecord = await repos.ops.getIdpAppById(authCode.appId);
      if (
        !appRecord ||
        appRecord.disabled ||
        (appRecord.clientId && clientId !== appRecord.clientId)
      ) {
        return c.json({ error: "invalid_client" }, 401);
      }

      const secretRow = await repos.db
        .prepare("SELECT client_secret_envelope_json FROM idp_applications WHERE id = ?")
        .bind(appRecord.id)
        .first<{ client_secret_envelope_json: string | null }>();
      if (secretRow?.client_secret_envelope_json) {
        const secretValid = await verifyStoredClientSecret(
          runtime,
          appRecord.id,
          secretRow.client_secret_envelope_json,
          clientSecret,
        );
        if (!secretValid) {
          return c.json({ error: "invalid_client" }, 401);
        }
      }

      if (!redirectUri || authCode.redirectUri !== redirectUri) {
        return c.json({ error: "invalid_grant", error_description: "redirect_uri mismatch" }, 400);
      }

      const pkceValid = await verifyPkceS256(codeVerifier, authCode.codeChallenge);
      if (!pkceValid) {
        return c.json(
          { error: "invalid_grant", error_description: "PKCE verification failed" },
          400,
        );
      }

      const user = await repos.auth.getUserById(authCode.userId);
      if (!user || user.disabled) {
        return c.json({ error: "invalid_grant" }, 400);
      }

      const consumed = await repos.auth.consumeIdpAuthCodeByIdAtomic(authCode.id, now);
      if (!consumed) {
        return c.json(
          { error: "invalid_grant", error_description: "Authorization code already consumed" },
          400,
        );
      }

      const familyId = createId("fam");
      const rawAccess = generateOpaqueToken("at", 24);
      const nowSec = Math.floor(Date.now() / 1000);
      const accessExp = new Date((nowSec + 3600) * 1000).toISOString();
      const refreshExp = new Date((nowSec + 7 * 24 * 3600) * 1000).toISOString();
      const hasTowerScope = authCode.scopes.some((s) => VALID_SCOPE_SET.has(s));
      const requestedAudience = (params.audience ?? params.resource ?? "").trim();
      const accessAudience = authCode.audience
        ? authCode.audience
        : hasTowerScope && (requestedAudience === origin || requestedAudience === "tower:api")
          ? requestedAudience
          : (appRecord.clientId ?? appRecord.id);

      await repos.ops.createToken({
        appId: appRecord.id,
        userId: user.id,
        tokenType: "access",
        tokenHash: await sha256Hex(rawAccess),
        familyId,
        audience: accessAudience,
        scopes: authCode.scopes,
        mailboxAllowlist: authCode.mailboxAllowlist,
        expiresAt: accessExp,
      });

      // SEC-02: Issue a refresh token ONLY when offline_access is in the granted scopes
      let rawRefresh: string | undefined;
      if (
        authCode.scopes.includes("offline_access") &&
        appRecord.allowedGrants.includes("refresh_token")
      ) {
        rawRefresh = generateOpaqueToken("rt", 24);
        await repos.ops.createToken({
          appId: appRecord.id,
          userId: user.id,
          tokenType: "refresh",
          tokenHash: await sha256Hex(rawRefresh),
          familyId,
          audience: accessAudience,
          scopes: authCode.scopes,
          mailboxAllowlist: authCode.mailboxAllowlist,
          expiresAt: refreshExp,
        });
      }

      // NEW-SEC-04: Filter OIDC ID token claims strictly by granted scopes
      const grantedScopeSet = new Set(authCode.scopes);
      let userGroupNames: string[] | undefined;
      if (grantedScopeSet.has("groups")) {
        const { results: grpRows } = await repos.db
          .prepare(
            `SELECT g.display_name
             FROM scim_groups g
             INNER JOIN scim_group_members m ON m.group_id = g.id
             WHERE m.user_id = ?
             ORDER BY g.display_name ASC`,
          )
          .bind(user.id)
          .all<{ display_name: string }>();
        userGroupNames = grpRows.map((r) => r.display_name);
      }

      let idToken: string | undefined;
      if (grantedScopeSet.has("openid")) {
        idToken = await signOidcJwt(
          {
            iss: origin,
            sub: user.id,
            aud: appRecord.clientId ?? appRecord.id,
            exp: nowSec + 3600,
            iat: nowSec,
            auth_time: authCode.authTime,
            amr: authCode.amr,
            acr: authCode.acr,
            ...(authCode.nonce ? { nonce: authCode.nonce } : {}),
            ...(grantedScopeSet.has("email") ? { email: user.email, email_verified: true } : {}),
            ...(grantedScopeSet.has("profile")
              ? {
                  name: user.displayName,
                  preferred_username: user.email.split("@")[0] ?? user.email,
                }
              : {}),
            ...(grantedScopeSet.has("roles") ? { roles: [user.role] } : {}),
            ...(userGroupNames ? { groups: userGroupNames } : {}),
          },
          keyPair.privateJwk,
        );
      }

      return c.json({
        token_type: "Bearer",
        access_token: rawAccess,
        expires_in: 3600,
        ...(rawRefresh ? { refresh_token: rawRefresh } : {}),
        ...(idToken ? { id_token: idToken } : {}),
        scope: authCode.scopes.join(" "),
      });
    }

    if (grantType === "refresh_token") {
      const refreshToken = params.refresh_token ?? "";
      if (!refreshToken) return c.json({ error: "invalid_request" }, 400);

      const tokenHash = await sha256Hex(refreshToken);
      const existing = await repos.ops.getTokenByHash(tokenHash);
      if (existing?.tokenType !== "refresh") {
        return c.json({ error: "invalid_grant" }, 400);
      }

      const appRecord = await repos.ops.getIdpAppById(existing.appId);
      if (!appRecord || appRecord.disabled || !appRecord.allowedGrants.includes("refresh_token")) {
        await repos.ops.revokeTokenFamily(existing.familyId);
        return c.json({ error: "invalid_grant" }, 400);
      }

      // SEC-02: Authenticate confidential clients and verify client_id matches token's app
      const secretRow = await repos.db
        .prepare("SELECT client_secret_envelope_json FROM idp_applications WHERE id = ?")
        .bind(appRecord.id)
        .first<{ client_secret_envelope_json: string | null }>();
      if (secretRow?.client_secret_envelope_json) {
        if (!authClientId || (appRecord.clientId && authClientId !== appRecord.clientId)) {
          return c.json({ error: "invalid_client" }, 401);
        }
        const secretValid = await verifyStoredClientSecret(
          runtime,
          appRecord.id,
          secretRow.client_secret_envelope_json,
          clientSecret,
        );
        if (!secretValid) {
          return c.json({ error: "invalid_client" }, 401);
        }
      } else if (authClientId && appRecord.clientId && authClientId !== appRecord.clientId) {
        return c.json({ error: "invalid_client" }, 401);
      }

      // Replay detection: if already rotated or revoked, revoke ENTIRE token family!
      if (existing.rotatedToId || existing.revokedAt) {
        const revokedCount = await repos.ops.revokeTokenFamily(existing.familyId);
        await repos.ops.appendAuditLog({
          actorPseudonym: `user:${existing.userId}`,
          action: "idp.token.replay_detected",
          target: `family:${existing.familyId}`,
          outcome: "denied",
          metadata: { revokedCount },
        });
        return c.json(
          {
            error: "invalid_grant",
            error_description: "Refresh token replay detected; entire token family revoked",
          },
          400,
        );
      }

      const now = nowIso();
      if (existing.expiresAt <= now) {
        return c.json({ error: "invalid_grant", error_description: "Refresh token expired" }, 400);
      }

      const user = await repos.auth.getUserById(existing.userId);
      if (!user || user.disabled) {
        await repos.ops.revokeTokenFamily(existing.familyId);
        return c.json({ error: "invalid_grant" }, 400);
      }

      // SEC-02: Single atomic D1 batch rotates old refresh token AND conditionally inserts replacement
      // access + refresh tokens so concurrent replay can NEVER leave orphaned replacement tokens active.
      const rawAccess = generateOpaqueToken("at", 24);
      const rawNextRefresh = generateOpaqueToken("rt", 24);
      const nowSec = Math.floor(Date.now() / 1000);
      const accessExp = new Date((nowSec + 3600) * 1000).toISOString();
      const refreshExp = new Date((nowSec + 7 * 24 * 3600) * 1000).toISOString();
      const [accessHash, nextRefreshHash] = await Promise.all([
        sha256Hex(rawAccess),
        sha256Hex(rawNextRefresh),
      ]);

      const rotation = await repos.ops.rotateAndInsertIdpTokensAtomic(
        existing.id,
        {
          appId: existing.appId,
          userId: user.id,
          sessionId: existing.sessionId,
          tokenType: "access",
          tokenHash: accessHash,
          familyId: existing.familyId,
          audience: existing.audience,
          scopes: existing.scopes,
          mailboxAllowlist: existing.mailboxAllowlist,
          expiresAt: accessExp,
        },
        {
          appId: existing.appId,
          userId: user.id,
          sessionId: existing.sessionId,
          tokenType: "refresh",
          tokenHash: nextRefreshHash,
          familyId: existing.familyId,
          audience: existing.audience,
          scopes: existing.scopes,
          mailboxAllowlist: existing.mailboxAllowlist,
          expiresAt: refreshExp,
        },
        now,
      );
      if (!rotation.rotated) {
        const revokedCount = await repos.ops.revokeTokenFamily(existing.familyId);
        await repos.ops.appendAuditLog({
          actorPseudonym: `user:${existing.userId}`,
          action: "idp.token.replay_detected",
          target: `family:${existing.familyId}`,
          outcome: "denied",
          metadata: { revokedCount },
        });
        return c.json(
          {
            error: "invalid_grant",
            error_description: "Refresh token replay detected; entire token family revoked",
          },
          400,
        );
      }

      return c.json({
        token_type: "Bearer",
        access_token: rawAccess,
        expires_in: 3600,
        refresh_token: rawNextRefresh,
        scope: existing.scopes.join(" "),
      });
    }

    if (grantType === "client_credentials") {
      if (!authClientId || !clientSecret) {
        return c.json(
          {
            error: "invalid_client",
            error_description: "Confidential client_id and client_secret are required",
          },
          401,
        );
      }

      const appRecord = await repos.ops.getIdpAppByClientId(authClientId);
      if (
        !appRecord ||
        appRecord.disabled ||
        appRecord.protocol !== "oidc" ||
        !appRecord.allowedGrants.includes("client_credentials")
      ) {
        return c.json({ error: "invalid_client" }, 401);
      }

      const rawMeta = await repos.db
        .prepare(
          "SELECT client_secret_envelope_json, claim_mappings_json FROM idp_applications WHERE id = ?",
        )
        .bind(appRecord.id)
        .first<{ client_secret_envelope_json: string | null; claim_mappings_json: string }>();

      const secretOk = await verifyStoredClientSecret(
        runtime,
        appRecord.id,
        rawMeta?.client_secret_envelope_json ?? null,
        clientSecret,
      );
      if (!secretOk) {
        await runtime.appendAudit(
          repos,
          null,
          "idp.oauth.client_credentials",
          `app:${appRecord.id}`,
          "denied",
          {
            reason: "invalid_client_secret",
          },
        );
        return c.json({ error: "invalid_client" }, 401);
      }

      let claimMappings: Record<string, unknown> = {};
      try {
        claimMappings = JSON.parse(rawMeta?.claim_mappings_json ?? "{}") as Record<string, unknown>;
      } catch {
        claimMappings = {};
      }

      const serviceUserId =
        typeof claimMappings.service_user_id === "string"
          ? claimMappings.service_user_id.trim()
          : typeof claimMappings.serviceUserId === "string"
            ? claimMappings.serviceUserId.trim()
            : "";

      if (!serviceUserId) {
        await runtime.appendAudit(
          repos,
          null,
          "idp.oauth.client_credentials",
          `app:${appRecord.id}`,
          "denied",
          {
            reason: "missing_service_principal",
          },
        );
        return c.json(
          {
            error: "unsupported_grant_type",
            error_description:
              "client_credentials requires an explicitly bound service account principal",
          },
          400,
        );
      }

      const serviceUser = await repos.auth.getUserById(serviceUserId);
      if (!serviceUser || serviceUser.disabled) {
        return c.json(
          { error: "invalid_client", error_description: "Service principal unavailable" },
          401,
        );
      }
      if (isProtectedAdminRole(serviceUser.role)) {
        await runtime.appendAudit(
          repos,
          null,
          "idp.oauth.client_credentials",
          `app:${appRecord.id}`,
          "denied",
          { reason: "admin_service_principal_forbidden" },
        );
        return c.json(
          {
            error: "access_denied",
            error_description: "client_credentials cannot impersonate an owner or admin account",
          },
          403,
        );
      }

      const requestedScopes = Array.from(
        new Set(
          (params.scope ?? appRecord.allowedScopes.join(" "))
            .split(/\s+/)
            .map((s) => s.trim())
            .filter(Boolean),
        ),
      );
      if (requestedScopes.length === 0) {
        return c.json({ error: "invalid_scope" }, 400);
      }

      const allowedSet = new Set(appRecord.allowedScopes);
      const serviceRoleScopes = getScopesForRole(serviceUser.role);
      for (const scope of requestedScopes) {
        if (scope.includes("*") || !allowedSet.has(scope)) {
          return c.json(
            { error: "invalid_scope", error_description: `Scope not allowed: ${scope}` },
            400,
          );
        }
        if (VALID_SCOPE_SET.has(scope) && !serviceRoleScopes.has(scope)) {
          return c.json(
            {
              error: "access_denied",
              error_description: `Service principal lacks scope: ${scope}`,
            },
            403,
          );
        }
      }

      const rawAccess = generateOpaqueToken("at", 24);
      const nowSec = Math.floor(Date.now() / 1000);
      const requestedAudience = (params.audience ?? params.resource ?? "").trim();
      const audience =
        requestedAudience === origin || requestedAudience === "tower:api"
          ? requestedAudience
          : (appRecord.clientId ?? appRecord.id);

      await repos.ops.createToken({
        appId: appRecord.id,
        userId: serviceUser.id,
        tokenType: "access",
        tokenHash: await sha256Hex(rawAccess),
        audience,
        scopes: requestedScopes,
        expiresAt: new Date((nowSec + 3600) * 1000).toISOString(),
      });

      return c.json({
        token_type: "Bearer",
        access_token: rawAccess,
        expires_in: 3600,
        scope: requestedScopes.join(" "),
      });
    }

    return c.json({ error: "unsupported_grant_type" }, 400);
  });

  // GET /oauth/userinfo
  app.get("/oauth/userinfo", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "server_error" }, 503);

    const actor = await runtime.resolveActor(c, repos, {
      rejectCookie: true,
      allowRpOidcToken: true,
    });
    if (actor?.kind !== "oauth" || !actor.scopes.has("openid")) {
      return c.json({ error: "invalid_token" }, 401);
    }

    return c.json({
      sub: actor.user.id,
      ...(actor.scopes.has("email") ? { email: actor.user.email, email_verified: true } : {}),
      ...(actor.scopes.has("profile") ? { name: actor.user.displayName } : {}),
      ...(actor.scopes.has("roles") || actor.scopes.has("profile")
        ? { roles: [actor.user.role] }
        : {}),
    });
  });

  // POST /oauth/revoke (RFC 7009)
  app.post("/oauth/revoke", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ revoked: true });

    const params = await parseFormOrJson(c);
    const token = params.token ?? "";
    if (token) {
      const record = await repos.ops.getTokenByHash(await sha256Hex(token));
      if (record) {
        if (record.tokenType === "refresh") {
          await repos.ops.revokeTokenFamily(record.familyId);
        } else {
          await repos.db
            .prepare("UPDATE idp_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
            .bind(nowIso(), record.id)
            .run();
        }
      }
    }
    return c.json({ revoked: true });
  });

  // POST /oauth/introspect (RFC 7662 — requires client authentication or admin session)
  app.post("/oauth/introspect", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ active: false });

    const params = await parseFormOrJson(c);
    const { clientId: authClientId, clientSecret } = extractClientCredentials(c, params);

    let introspectingApp: IdpApplicationRecord | null = null;
    let isAdminCaller = false;

    if (authClientId && clientSecret) {
      const candidateApp = await repos.ops.getIdpAppByClientId(authClientId);
      if (!candidateApp || candidateApp.disabled) {
        return c.json({ error: "invalid_client", active: false }, 401);
      }
      const secretRow = await repos.db
        .prepare("SELECT client_secret_envelope_json FROM idp_applications WHERE id = ?")
        .bind(candidateApp.id)
        .first<{ client_secret_envelope_json: string | null }>();
      const secretOk = await verifyStoredClientSecret(
        runtime,
        candidateApp.id,
        secretRow?.client_secret_envelope_json ?? null,
        clientSecret,
      );
      if (!secretOk) {
        return c.json({ error: "invalid_client", active: false }, 401);
      }
      introspectingApp = candidateApp;
    } else {
      const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: false });
      if (actor && requireInteractiveSession(actor) && isAdminOrOwner(actor)) {
        isAdminCaller = true;
      } else {
        return c.json({ error: "invalid_client", active: false }, 401);
      }
    }

    const token = params.token ?? "";
    if (!token) return c.json({ active: false });

    const record = await repos.ops.getTokenByHash(await sha256Hex(token));
    const now = nowIso();
    if (!record || record.revokedAt || record.expiresAt <= now) {
      return c.json({ active: false });
    }

    // NEW-SEC-04: Enforce client/audience scoping so one RP cannot introspect another client's tokens
    if (!isAdminCaller && introspectingApp) {
      const matchesCaller =
        record.appId === introspectingApp.id ||
        record.audience === introspectingApp.id ||
        (introspectingApp.clientId !== null && record.audience === introspectingApp.clientId);
      if (!matchesCaller) {
        return c.json({ active: false });
      }
    }

    const tokenApp = await repos.ops.getIdpAppById(record.appId);
    if (!tokenApp || tokenApp.disabled) {
      return c.json({ active: false });
    }
    const tokenUser = await repos.auth.getUserById(record.userId);
    if (!tokenUser || tokenUser.disabled) {
      return c.json({ active: false });
    }

    return c.json({
      active: true,
      sub: record.userId,
      aud: record.audience,
      client_id: tokenApp.clientId ?? tokenApp.id,
      scope: record.scopes.join(" "),
      token_type: record.tokenType === "access" ? "Bearer" : "refresh_token",
      exp: Math.floor(Date.parse(record.expiresAt) / 1000),
      iat: Math.floor(Date.parse(record.createdAt) / 1000),
    });
  });

  // GET /api/v1/idp/apps, POST /api/v1/idp/apps, PATCH & DELETE /api/v1/idp/apps/:id
  app.get("/api/v1/idp/apps", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ apps: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const apps = await repos.ops.listIdpApps();
    if (isAdminOrOwner(actor)) {
      return c.json({ apps: apps.map(mapIdpAppToView) });
    }
    const visible: IdpApplicationRecord[] = [];
    for (const a of apps) {
      if (a.disabled) continue;
      if (a.assignedGroups.length === 0) {
        visible.push(a);
        continue;
      }
      const policy = await enforceAppPolicyForActor(repos, actor, { ...a, mfaPolicy: "optional" });
      if (policy.ok) visible.push(a);
    }
    return c.json({ apps: visible.map(mapIdpAppToView) });
  });

  app.post("/api/v1/idp/apps", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "idp:admin")) {
      return c.json({ error: "Admin role and idp:admin scope required" }, 403);
    }

    const parsed = createIdpAppSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid IdP app payload", details: parsed.error.flatten() }, 400);
    }

    for (const uri of parsed.data.redirectUris) {
      if (!isValidRedirectUri(uri)) {
        return c.json({ error: `Invalid redirect URI: ${uri}` }, 400);
      }
    }

    for (const scope of parsed.data.allowedScopes) {
      if (scope.includes("*")) {
        return c.json({ error: `Wildcard scope rejected: ${scope}` }, 400);
      }
    }

    if (
      parsed.data.samlAcsUrl &&
      !isSafeSamlAcsUrl(parsed.data.samlAcsUrl, runtime.isDemoAllowed())
    ) {
      return c.json({ error: "SAML ACS URL must be a safe HTTPS URL" }, 400);
    }

    // SEC-03: Configuring client_credentials or serviceUserId requires an interactive admin session
    // and can NEVER bind to an owner/admin/super_admin human account.
    if (
      parsed.data.allowedGrants.includes("client_credentials") ||
      parsed.data.serviceUserId !== undefined
    ) {
      if (!requireInteractiveSession(actor) || !isAdminOrOwner(actor)) {
        return c.json(
          {
            error:
              "Interactive admin session is required to configure client_credentials or service principals",
          },
          403,
        );
      }
    }

    if (parsed.data.serviceUserId) {
      const svcUser = await repos.auth.getUserById(parsed.data.serviceUserId);
      if (!svcUser || svcUser.disabled) {
        return c.json({ error: "Invalid or disabled serviceUserId" }, 400);
      }
      if (isProtectedAdminRole(svcUser.role)) {
        return c.json(
          {
            error:
              "serviceUserId cannot bind to an owner or admin account; use a dedicated service principal",
          },
          403,
        );
      }
    }

    const slug =
      parsed.data.slug ??
      `${parsed.data.name
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-|-$/g, "")}-${createId("s").slice(-6)}`;
    const clientId =
      parsed.data.protocol === "oidc"
        ? (parsed.data.clientId ?? `tower_${createId("cid").slice(4, 18)}`)
        : null;

    let rawClientSecret: string | undefined;
    let clientSecretEnvelopeJson: string | null = null;
    if (
      parsed.data.protocol === "oidc" &&
      parsed.data.allowedGrants.includes("client_credentials")
    ) {
      rawClientSecret = generateOpaqueToken("cs", 24);
      clientSecretEnvelopeJson = JSON.stringify({
        v: 1,
        hash: await sha256Hex(rawClientSecret),
      });
    }

    const created = await repos.ops.createIdpApp({
      name: parsed.data.name,
      slug,
      description: parsed.data.description,
      protocol: parsed.data.protocol,
      launchUrl: parsed.data.launchUrl,
      clientId,
      clientSecretEnvelopeJson,
      redirectUris: parsed.data.redirectUris,
      allowedGrants: parsed.data.allowedGrants,
      allowedScopes: parsed.data.allowedScopes,
      samlAcsUrl: parsed.data.samlAcsUrl ?? null,
      samlEntityId: parsed.data.samlEntityId ?? null,
      mfaPolicy: parsed.data.mfaPolicy,
      assignedGroups: parsed.data.assignedGroups,
    });

    if (parsed.data.serviceUserId) {
      await repos.db
        .prepare("UPDATE idp_applications SET claim_mappings_json = ?, updated_at = ? WHERE id = ?")
        .bind(JSON.stringify({ service_user_id: parsed.data.serviceUserId }), nowIso(), created.id)
        .run();
    }

    await runtime.appendAudit(repos, actor, "idp.apps.create", `app:${created.id}`);
    return c.json(
      {
        app: mapIdpAppToView(created),
        clientId: created.clientId,
        ...(rawClientSecret ? { clientSecret: rawClientSecret } : {}),
        raw: created,
      },
      201,
    );
  });

  app.patch("/api/v1/idp/apps/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "idp:admin")) {
      return c.json({ error: "Admin role and idp:admin scope required" }, 403);
    }

    const appId = c.req.param("id");
    const existing = await repos.ops.getIdpAppById(appId);
    if (!existing) return c.json({ error: "IdP application not found" }, 404);

    const parsed = updateIdpAppSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid IdP app patch", details: parsed.error.flatten() }, 400);
    }

    if (parsed.data.redirectUris) {
      for (const uri of parsed.data.redirectUris) {
        if (!isValidRedirectUri(uri)) {
          return c.json({ error: `Invalid redirect URI: ${uri}` }, 400);
        }
      }
    }

    if (parsed.data.allowedScopes) {
      for (const scope of parsed.data.allowedScopes) {
        if (scope.includes("*")) {
          return c.json({ error: `Wildcard scope rejected: ${scope}` }, 400);
        }
      }
    }

    if (
      parsed.data.samlAcsUrl &&
      !isSafeSamlAcsUrl(parsed.data.samlAcsUrl, runtime.isDemoAllowed())
    ) {
      return c.json({ error: "SAML ACS URL must be a safe HTTPS URL" }, 400);
    }

    const nextGrants = parsed.data.allowedGrants ?? existing.allowedGrants;
    if (
      (parsed.data.allowedGrants?.includes("client_credentials") &&
        !existing.allowedGrants.includes("client_credentials")) ||
      parsed.data.serviceUserId !== undefined
    ) {
      if (!requireInteractiveSession(actor) || !isAdminOrOwner(actor)) {
        return c.json(
          {
            error:
              "Interactive admin session is required to configure client_credentials or service principals",
          },
          403,
        );
      }
    }

    if (parsed.data.serviceUserId) {
      const svcUser = await repos.auth.getUserById(parsed.data.serviceUserId);
      if (!svcUser || svcUser.disabled) {
        return c.json({ error: "Invalid or disabled serviceUserId" }, 400);
      }
      if (isProtectedAdminRole(svcUser.role)) {
        return c.json(
          {
            error:
              "serviceUserId cannot bind to an owner or admin account; use a dedicated service principal",
          },
          403,
        );
      }
    }

    const now = nowIso();
    await repos.db
      .prepare(
        `UPDATE idp_applications SET
           name = ?,
           description = ?,
           launch_url = ?,
           redirect_uris_json = ?,
           allowed_grants_json = ?,
           allowed_scopes_json = ?,
           saml_acs_url = ?,
           saml_entity_id = ?,
           mfa_policy = ?,
           assigned_groups_json = ?,
           disabled = ?,
           updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        parsed.data.name ?? existing.name,
        parsed.data.description ?? existing.description,
        parsed.data.launchUrl ?? existing.launchUrl,
        JSON.stringify(parsed.data.redirectUris ?? existing.redirectUris),
        JSON.stringify(nextGrants),
        JSON.stringify(parsed.data.allowedScopes ?? existing.allowedScopes),
        parsed.data.samlAcsUrl !== undefined ? parsed.data.samlAcsUrl : existing.samlAcsUrl,
        parsed.data.samlEntityId !== undefined ? parsed.data.samlEntityId : existing.samlEntityId,
        parsed.data.mfaPolicy ?? existing.mfaPolicy,
        JSON.stringify(parsed.data.assignedGroups ?? existing.assignedGroups),
        (parsed.data.disabled ?? existing.disabled) ? 1 : 0,
        now,
        appId,
      )
      .run();

    if (parsed.data.serviceUserId !== undefined) {
      const currentMeta = await repos.db
        .prepare("SELECT claim_mappings_json FROM idp_applications WHERE id = ?")
        .bind(appId)
        .first<{ claim_mappings_json: string }>();
      let mappings: Record<string, unknown> = {};
      try {
        mappings = JSON.parse(currentMeta?.claim_mappings_json ?? "{}") as Record<string, unknown>;
      } catch {
        mappings = {};
      }
      if (parsed.data.serviceUserId === null) {
        delete mappings.service_user_id;
        delete mappings.serviceUserId;
      } else {
        mappings.service_user_id = parsed.data.serviceUserId;
      }
      await repos.db
        .prepare("UPDATE idp_applications SET claim_mappings_json = ?, updated_at = ? WHERE id = ?")
        .bind(JSON.stringify(mappings), now, appId)
        .run();
    }

    const updated = (await repos.ops.getIdpAppById(appId)) ?? existing;
    await runtime.appendAudit(repos, actor, "idp.apps.update", `app:${appId}`);
    return c.json({ app: mapIdpAppToView(updated), raw: updated });
  });

  app.delete("/api/v1/idp/apps/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!isAdminOrOwner(actor) || !hasScope(actor, "idp:admin")) {
      return c.json({ error: "Admin role and idp:admin scope required" }, 403);
    }

    const appId = c.req.param("id");
    const res = await repos.db
      .prepare("DELETE FROM idp_applications WHERE id = ?")
      .bind(appId)
      .run();
    if ((res.meta.changes ?? 0) === 0) {
      return c.json({ error: "IdP application not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "idp.apps.delete", `app:${appId}`);
    return c.json({ ok: true, deletedId: appId });
  });

  // ============================================================================
  // SAML 2.0 Identity Provider
  // ============================================================================

  app.get("/saml/metadata", async (c) => {
    const url = new URL(c.req.url);
    const origin = url.origin;
    const certPem = await runtime.getSigningX509CertPem(url.hostname);
    const xml = buildSamlIdpMetadataXml({
      entityId: `${origin}/saml/metadata`,
      ssoRedirectUrl: `${origin}/saml/sso`,
      ssoPostUrl: `${origin}/saml/sso`,
      sloUrl: `${origin}/saml/slo`,
      signingCertificatesBase64: [certPem],
    });
    return c.text(xml, 200, { "Content-Type": "application/samlmetadata+xml; charset=utf-8" });
  });

  const handleSamlSso = async (c: Context) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const reqUrl = new URL(c.req.url);
    const origin = reqUrl.origin;
    const browserHtml = isBrowserHtmlRequest(c);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    const resumeId = c.req.method === "GET" ? (reqUrl.searchParams.get("resume") ?? "").trim() : "";

    let spEntityId: string;
    let destination: string;
    let inResponseTo: string;
    let relayState: string;
    let matchedSp: IdpApplicationRecord;
    let pendingIdToConsume: string | null = null;

    if (resumeId) {
      // SEC-15: Resume a persisted SAML AuthnRequest after login or ForceAuthn reauthentication
      const pending = await repos.auth.getActiveSamlPendingRequest(resumeId);
      if (!pending) {
        const existingRow = await repos.db
          .prepare("SELECT consumed_at FROM saml_pending_requests WHERE id = ?")
          .bind(resumeId)
          .first<{ consumed_at: string | null }>();
        if (existingRow?.consumed_at) {
          return c.json(
            {
              error: "SAML pending request has already been consumed",
              code: "SAML_PENDING_REPLAY",
            },
            409,
          );
        }
        return c.json({ error: "SAML pending request is missing or expired" }, 400);
      }

      const resumeNextPath = `/saml/sso?resume=${pending.id}`;
      const loginRedirectUrl = `/login?${pending.forceAuthn ? "reauth=1&" : ""}next=${encodeURIComponent(resumeNextPath)}`;

      if (!actor || !requireInteractiveSession(actor)) {
        if (actor) {
          await runtime.appendAudit(repos, actor, "idp.saml.sso", "non_interactive", "denied");
        }
        if (browserHtml) {
          return c.redirect(loginRedirectUrl, 302);
        }
        if (!actor) return c.json({ error: "Unauthorized" }, 401);
        return c.json({ error: "Interactive browser session required for SAML SSO" }, 403);
      }

      if (pending.forceAuthn) {
        const sessionCreatedMs = actor.session ? Date.parse(actor.session.createdAt) : Number.NaN;
        const pendingCreatedMs = Date.parse(pending.createdAt);
        const satisfiedForceAuthn =
          Number.isFinite(sessionCreatedMs) &&
          Number.isFinite(pendingCreatedMs) &&
          sessionCreatedMs >= pendingCreatedMs;
        if (!satisfiedForceAuthn) {
          await runtime.appendAudit(
            repos,
            actor,
            "idp.saml.sso",
            `sp:${pending.spEntityId}`,
            "denied",
            { reason: "force_authn_reauth_required", resumeId: pending.id },
          );
          if (browserHtml) {
            return c.redirect(loginRedirectUrl, 302);
          }
          return c.json(
            {
              error: "Fresh authentication required for ForceAuthn",
              code: "REAUTH_REQUIRED",
              resumeId: pending.id,
              reauthUrl: loginRedirectUrl,
              redirectTo: loginRedirectUrl,
            },
            401,
          );
        }
      }

      const apps = await repos.ops.listIdpApps();
      const sp = apps.find((a) => a.protocol === "saml2" && a.samlEntityId === pending.spEntityId);
      if (!sp) {
        await runtime.appendAudit(
          repos,
          actor,
          "idp.saml.sso",
          `sp:${pending.spEntityId}`,
          "denied",
          { reason: "unregistered_sp" },
        );
        return c.json({ error: "SAML Service Provider is not registered" }, 403);
      }
      if (sp.disabled) {
        await runtime.appendAudit(repos, actor, "idp.saml.sso", `app:${sp.id}`, "denied", {
          reason: "disabled_sp",
        });
        return c.json({ error: "SAML Service Provider is disabled" }, 403);
      }
      if (!sp.samlAcsUrl || sp.samlAcsUrl !== pending.acsUrl) {
        return c.json({ error: "Registered SAML Service Provider ACS URL mismatch" }, 400);
      }
      if (!isSafeSamlAcsUrl(sp.samlAcsUrl, runtime.isDemoAllowed())) {
        await runtime.appendAudit(repos, actor, "idp.saml.sso", `app:${sp.id}`, "denied", {
          reason: "unsafe_acs_url",
        });
        return c.json({ error: "Configured SAML ACS URL failed safety validation" }, 400);
      }

      matchedSp = sp;
      spEntityId = pending.spEntityId;
      destination = pending.acsUrl;
      inResponseTo = pending.requestId;
      relayState = pending.relayState;
      pendingIdToConsume = pending.id;
    } else {
      const hasInteractiveSession = Boolean(actor && requireInteractiveSession(actor));
      if (!hasInteractiveSession && !browserHtml) {
        if (actor) {
          await runtime.appendAudit(repos, actor, "idp.saml.sso", "non_interactive", "denied");
        }
        if (!actor) return c.json({ error: "Unauthorized" }, 401);
        return c.json({ error: "Interactive browser session required for SAML SSO" }, 403);
      }

      const params =
        c.req.method === "POST"
          ? await parseFormOrJson(c)
          : Object.fromEntries(reqUrl.searchParams.entries());

      const rawRequest = params.SAMLRequest ?? params.samlRequest ?? "";
      relayState = params.RelayState ?? params.relayState ?? "";
      if (!rawRequest) {
        return c.json({ error: "Missing SAMLRequest parameter" }, 400);
      }

      // SEC-15: Decode HTTP-Redirect DEFLATE-raw (64 KiB decompressed cap) or plain base64/XML SAMLRequest
      const decodedSaml = await decodeSamlRequestXml(rawRequest, c.req.method === "GET");
      if (!decodedSaml.ok) {
        return c.json({ error: decodedSaml.error }, decodedSaml.status);
      }
      const xmlRequest = decodedSaml.xml;

      let parsedReq: ReturnType<typeof parseSamlAuthnRequest>;
      try {
        assertSafeSamlXml(xmlRequest);
        parsedReq = parseSamlAuthnRequest(xmlRequest);
      } catch (err) {
        const msg = err instanceof SamlXmlError ? err.message : "Invalid SAML AuthnRequest XML";
        await runtime.appendAudit(repos, actor, "idp.saml.sso", "invalid_xml", "denied", {
          reason: msg,
        });
        return c.json({ error: msg }, 400);
      }

      const apps = await repos.ops.listIdpApps();
      const sp = apps.find((a) => a.protocol === "saml2" && a.samlEntityId === parsedReq.issuer);
      if (!sp) {
        await runtime.appendAudit(
          repos,
          actor,
          "idp.saml.sso",
          `sp:${parsedReq.issuer}`,
          "denied",
          {
            reason: "unregistered_sp",
          },
        );
        return c.json({ error: "SAML Service Provider is not registered" }, 403);
      }
      if (sp.disabled) {
        await runtime.appendAudit(repos, actor, "idp.saml.sso", `app:${sp.id}`, "denied", {
          reason: "disabled_sp",
        });
        return c.json({ error: "SAML Service Provider is disabled" }, 403);
      }
      if (!sp.samlAcsUrl) {
        return c.json({ error: "Registered SAML Service Provider has no configured ACS URL" }, 400);
      }
      if (!isSafeSamlAcsUrl(sp.samlAcsUrl, runtime.isDemoAllowed())) {
        await runtime.appendAudit(repos, actor, "idp.saml.sso", `app:${sp.id}`, "denied", {
          reason: "unsafe_acs_url",
        });
        return c.json({ error: "Configured SAML ACS URL failed safety validation" }, 400);
      }
      if (
        parsedReq.assertionConsumerServiceUrl &&
        parsedReq.assertionConsumerServiceUrl !== sp.samlAcsUrl
      ) {
        await runtime.appendAudit(repos, actor, "idp.saml.sso", `app:${sp.id}`, "denied", {
          reason: "acs_url_mismatch",
        });
        return c.json(
          { error: "AssertionConsumerServiceURL does not match registered SP ACS URL" },
          400,
        );
      }

      // SEC-15: Persist SAML request in D1 (`saml_pending_requests`, 10-minute TTL) whenever
      // login or ForceAuthn fresh reauthentication is required (works for arbitrarily large POST payloads)
      if (!hasInteractiveSession) {
        if (actor) {
          await runtime.appendAudit(repos, actor, "idp.saml.sso", "non_interactive", "denied");
        }
        const pending = await repos.auth.createSamlPendingRequest({
          spEntityId: parsedReq.issuer,
          acsUrl: sp.samlAcsUrl,
          requestId: parsedReq.id,
          relayState,
          forceAuthn: parsedReq.forceAuthn,
          ttlSeconds: SAML_PENDING_TTL_SECONDS,
        });
        const resumePath = `/saml/sso?resume=${pending.id}`;
        const loginUrl = `/login?${parsedReq.forceAuthn ? "reauth=1&" : ""}next=${encodeURIComponent(resumePath)}`;
        return c.redirect(loginUrl, 302);
      }

      if (parsedReq.forceAuthn) {
        await runtime.appendAudit(repos, actor, "idp.saml.sso", `app:${sp.id}`, "denied", {
          reason: "force_authn_reauth_required",
        });
        const pending = await repos.auth.createSamlPendingRequest({
          spEntityId: parsedReq.issuer,
          acsUrl: sp.samlAcsUrl,
          requestId: parsedReq.id,
          relayState,
          forceAuthn: true,
          ttlSeconds: SAML_PENDING_TTL_SECONDS,
        });
        const resumePath = `/saml/sso?resume=${pending.id}`;
        const reauthUrl = `/login?reauth=1&next=${encodeURIComponent(resumePath)}`;
        if (browserHtml) {
          return c.redirect(reauthUrl, 302);
        }
        return c.json(
          {
            error: "Fresh authentication required for ForceAuthn",
            code: "REAUTH_REQUIRED",
            resumeId: pending.id,
            reauthUrl,
            redirectTo: reauthUrl,
          },
          401,
        );
      }

      matchedSp = sp;
      spEntityId = parsedReq.issuer;
      destination = sp.samlAcsUrl;
      inResponseTo = parsedReq.id;
    }

    if (!actor || !requireInteractiveSession(actor)) {
      return c.json({ error: "Unauthorized" }, 401);
    }

    const policy = await enforceAppPolicyForActor(repos, actor, matchedSp);
    if (!policy.ok) {
      await runtime.appendAudit(repos, actor, "idp.saml.sso", `app:${matchedSp.id}`, "denied", {
        reason: policy.description,
      });
      return c.json({ error: policy.description }, policy.status);
    }

    if (pendingIdToConsume) {
      const consumed = await repos.auth.consumeSamlPendingRequestAtomic(pendingIdToConsume);
      if (!consumed) {
        return c.json(
          {
            error: "SAML pending request has already been consumed",
            code: "SAML_PENDING_REPLAY",
          },
          409,
        );
      }
    }

    const keyPair = await runtime.getSigningKeyPair();
    const authnContextClassRef = actor.mfaMethods.includes("hwk")
      ? "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI"
      : "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";

    const built = await buildSamlResponseXml({
      issuer: `${origin}/saml/metadata`,
      audience: spEntityId,
      destination,
      inResponseTo,
      nameId: actor.user.email,
      email: actor.user.email,
      displayName: actor.user.displayName,
      groups: [actor.user.role],
      authnContextClassRef,
      signingKey: keyPair.privateJwk,
    });

    await runtime.appendAudit(repos, actor, "idp.saml.sso", `sp:${spEntityId}`);

    const format = (c.req.query("format") ?? "").trim().toLowerCase();
    const accept = (c.req.header("Accept") ?? "").toLowerCase();
    const samlResponseBase64 = utf8ToBase64(built.xml);

    if (
      format === "json" ||
      (format !== "xml" && format !== "html" && !browserHtml && accept.includes("application/json"))
    ) {
      return c.json({
        responseId: built.responseId,
        assertionId: built.assertionId,
        destination,
        relayState,
        samlResponseXml: built.xml,
        samlResponseBase64,
      });
    }

    const wantsBrowserHtml = format === "html" || browserHtml;

    if (wantsBrowserHtml) {
      const acsOrigin = new URL(destination).origin;
      const html = buildSamlAutoPostHtml({
        destination,
        samlResponseBase64,
        relayState,
      });
      return c.body(html, 200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": `default-src 'none'; script-src 'unsafe-inline'; form-action ${acsOrigin}`,
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
      });
    }

    return c.text(built.xml, 200, {
      "Content-Type": "application/samlassertion+xml; charset=utf-8",
    });
  };

  app.get("/saml/sso", handleSamlSso);
  app.post("/saml/sso", handleSamlSso);

  // ============================================================================
  // SCIM 2.0 Provisioning (Users & Groups)
  // ============================================================================

  app.get("/scim/v2/Users", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }

    const origin = new URL(c.req.url).origin;
    const filter = (c.req.query("filter") ?? "").trim();
    const includeDisabledParam = (c.req.query("includeDisabled") ?? "").trim().toLowerCase();
    const includeDisabled = includeDisabledParam === "true" || includeDisabledParam === "1";
    const startIndex = Math.max(Number.parseInt(c.req.query("startIndex") ?? "1", 10) || 1, 1);
    const count = Math.min(
      Math.max(Number.parseInt(c.req.query("count") ?? "100", 10) || 100, 1),
      100,
    );
    const offset = startIndex - 1;

    // NEW-COST-06: Push SCIM userName / externalId / displayName / active eq filters into indexed SQL queries
    const userNameMatch = /\buserName\s+eq\s+"([^"]+)"/i.exec(filter);
    const externalIdMatch = /\bexternalId\s+eq\s+"([^"]+)"/i.exec(filter);
    const displayNameMatch = /\bdisplayName\s+eq\s+"([^"]+)"/i.exec(filter);
    const activeMatch = /\bactive\s+eq\s+(true|false|"true"|"false")/i.exec(filter);

    const whereClauses: string[] = [];
    const filterParams: unknown[] = [];
    if (activeMatch?.[1]) {
      const wantActive = activeMatch[1].replace(/"/g, "").toLowerCase() === "true";
      whereClauses.push("disabled = ?");
      filterParams.push(wantActive ? 0 : 1);
    } else if (!includeDisabled) {
      // Exclude soft-deleted / retained-history disabled users from default SCIM listings
      whereClauses.push("disabled = 0");
    }
    if (userNameMatch?.[1]) {
      // users.email is always normalized to lowercase on write and has a UNIQUE index
      whereClauses.push("email = ?");
      filterParams.push(userNameMatch[1].trim().toLowerCase());
    }
    if (externalIdMatch?.[1]) {
      const extVal = externalIdMatch[1].trim();
      whereClauses.push("(id = ? OR json_extract(custom_metadata_json, '$.scimExternalId') = ?)");
      filterParams.push(extVal, extVal);
    }
    if (displayNameMatch?.[1]) {
      whereClauses.push("display_name = ?");
      filterParams.push(displayNameMatch[1].trim());
    }

    const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(" AND ")}` : "";
    const countRow = await repos.db
      .prepare(`SELECT COUNT(*) AS cnt FROM users ${whereSql}`)
      .bind(...filterParams)
      .first<{ cnt: number }>();
    const totalResults = countRow?.cnt ?? 0;

    const { results: userRows } = await repos.db
      .prepare(
        `SELECT id, email, display_name, password_hash, avatar_url, recovery_email,
                recovery_email_verified, role, disabled, idp_managed, auth_generation,
                directory_opt_in, directory_fields_json, custom_metadata_json, created_at, updated_at
         FROM users
         ${whereSql}
         ORDER BY created_at ASC
         LIMIT ? OFFSET ?`,
      )
      .bind(...filterParams, count, offset)
      .all<{
        id: string;
        email: string;
        display_name: string;
        password_hash: string | null;
        avatar_url: string | null;
        recovery_email: string | null;
        recovery_email_verified: number;
        role: UserRecord["role"];
        disabled: number;
        idp_managed: number;
        auth_generation: number;
        directory_opt_in: number;
        directory_fields_json: string;
        custom_metadata_json: string;
        created_at: string;
        updated_at: string;
      }>();

    const resources = userRows.map((row) => {
      let extId: string | null = null;
      try {
        const meta = JSON.parse(row.custom_metadata_json) as Record<string, unknown>;
        if (typeof meta.scimExternalId === "string" && meta.scimExternalId.trim()) {
          extId = meta.scimExternalId.trim();
        }
      } catch {
        extId = null;
      }
      const userRec: UserRecord = {
        id: row.id,
        email: row.email,
        displayName: row.display_name,
        passwordHash: row.password_hash,
        avatarUrl: row.avatar_url,
        recoveryEmail: row.recovery_email,
        recoveryEmailVerified: row.recovery_email_verified === 1,
        role: row.role,
        disabled: row.disabled === 1,
        idpManaged: row.idp_managed === 1,
        authGeneration: row.auth_generation,
        directoryOptIn: row.directory_opt_in === 1,
        directoryFields: {},
        createdAt: row.created_at,
        updatedAt: row.updated_at,
      };
      return formatScimUser(userRec, origin, extId);
    });

    return c.json({
      schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
      totalResults,
      startIndex,
      itemsPerPage: resources.length,
      Resources: resources,
    });
  });

  app.post("/scim/v2/Users", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }
    const { actor } = scimAuth;

    const parsed = scimUserSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return scimErrorResponse(c, 400, "Invalid SCIM User payload");
    }

    const email = (parsed.data.emails[0]?.value ?? parsed.data.userName).trim().toLowerCase();
    const displayName =
      parsed.data.displayName ||
      parsed.data.name?.formatted ||
      [parsed.data.name?.givenName, parsed.data.name?.familyName].filter(Boolean).join(" ") ||
      email.split("@")[0] ||
      email;

    const existing = await repos.auth.getUserByEmail(email);
    if (existing) {
      if (
        !existing.disabled ||
        (isProtectedAdminRole(existing.role) &&
          (!existing.idpManaged || actor.kind === "scim" || actor.kind === "api_key"))
      ) {
        return c.json(
          {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
            status: "409",
            scimType: "uniqueness",
            detail: "User already exists",
          },
          409,
        );
      }

      // Pass 5 compatibility: Reactivate retained-history soft-deleted users cleanly on SCIM re-provision
      const reactivated = await repos.auth.reactivateUserForScim(existing.id, { displayName });
      if (!reactivated) {
        return c.json(
          {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
            status: "409",
            scimType: "uniqueness",
            detail: "User already exists",
          },
          409,
        );
      }
      if (parsed.data.externalId) {
        await repos.db
          .prepare("UPDATE users SET custom_metadata_json = ?, updated_at = ? WHERE id = ?")
          .bind(
            JSON.stringify({ scimExternalId: parsed.data.externalId }),
            nowIso(),
            reactivated.id,
          )
          .run();
      }
      if (!parsed.data.active) {
        await repos.auth.updateUser(reactivated.id, { disabled: true });
      }

      await runtime.appendAudit(repos, actor, "scim.users.reactivate", `user:${reactivated.id}`);
      const origin = new URL(c.req.url).origin;
      const loaded = (await repos.auth.getUserById(reactivated.id)) ?? reactivated;
      const body = formatScimUser(loaded, origin, parsed.data.externalId ?? null);
      c.header("ETag", body.meta.version);
      return c.json(body, 201);
    }

    const created = await repos.auth.createUser({
      email,
      displayName,
      idpManaged: true,
    });
    if (parsed.data.externalId) {
      await repos.db
        .prepare("UPDATE users SET custom_metadata_json = ?, updated_at = ? WHERE id = ?")
        .bind(JSON.stringify({ scimExternalId: parsed.data.externalId }), nowIso(), created.id)
        .run();
    }
    if (!parsed.data.active) {
      await repos.auth.updateUser(created.id, { disabled: true });
    }

    await runtime.appendAudit(repos, actor, "scim.users.create", `user:${created.id}`);
    const origin = new URL(c.req.url).origin;
    const loaded = (await repos.auth.getUserById(created.id)) ?? created;
    const body = formatScimUser(loaded, origin, parsed.data.externalId ?? null);
    c.header("ETag", body.meta.version);
    return c.json(body, 201);
  });

  app.get("/scim/v2/Users/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }

    const user = await repos.auth.getUserById(c.req.param("id"));
    if (!user) {
      return scimErrorResponse(c, 404, "Not found");
    }
    const body = formatScimUser(user, new URL(c.req.url).origin);
    c.header("ETag", body.meta.version);
    return c.json(body);
  });

  app.patch("/scim/v2/Users/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }
    const { actor } = scimAuth;

    const userId = c.req.param("id");
    const existing = await repos.auth.getUserById(userId);
    if (!existing) {
      return scimErrorResponse(c, 404, "Not found");
    }

    const parsed = scimPatchOpSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return scimErrorResponse(c, 400, "Invalid PatchOp");
    }

    let nextDisplayName = existing.displayName;
    let nextDisabled = existing.disabled;

    for (const op of parsed.data.Operations) {
      const path = (op.path ?? "").toLowerCase();
      if (op.op === "replace" || op.op === "add") {
        if (path === "active" && typeof op.value === "boolean") {
          nextDisabled = !op.value;
        } else if (path === "displayname" && typeof op.value === "string") {
          nextDisplayName = op.value;
        } else if (!path && typeof op.value === "object" && op.value !== null) {
          const obj = op.value as Record<string, unknown>;
          if (typeof obj.active === "boolean") nextDisabled = !obj.active;
          if (typeof obj.displayName === "string") nextDisplayName = obj.displayName;
        }
      }
    }

    // SEC-03: SCIM provisioning cannot deactivate locally managed owner/admin accounts
    // (nor can programmatic SCIM tokens/API keys deactivate owner/admin accounts)
    if (
      nextDisabled &&
      isProtectedAdminRole(existing.role) &&
      (!existing.idpManaged || actor.kind === "scim" || actor.kind === "api_key")
    ) {
      await runtime.appendAudit(repos, actor, "scim.users.patch", `user:${userId}`, "denied", {
        reason: "protected_admin_account",
      });
      return scimErrorResponse(
        c,
        403,
        "SCIM provisioning cannot deactivate locally managed owner or admin accounts",
      );
    }

    // SEC-03: Atomic deactivation disables user + bumps auth_generation + revokes all 7 credential classes in ONE D1 batch
    if (nextDisabled) {
      const activeSessions = await repos.auth.listActiveSessions(userId);
      if (nextDisplayName !== existing.displayName) {
        await repos.auth.updateUser(userId, { displayName: nextDisplayName });
      }
      await repos.auth.disableUserAndRevokeAllCredentials(userId);
      const env = runtime.getEnv();
      await Promise.all(activeSessions.map((s) => notifySessionRevoked(env, userId, s.id)));
    } else {
      await repos.auth.updateUser(userId, {
        displayName: nextDisplayName,
        disabled: false,
      });
    }

    const updated = (await repos.auth.getUserById(userId)) ?? existing;
    await runtime.appendAudit(repos, actor, "scim.users.patch", `user:${userId}`, "ok", {
      disabled: updated.disabled,
    });

    const body = formatScimUser(updated, new URL(c.req.url).origin);
    c.header("ETag", body.meta.version);
    return c.json(body);
  });

  app.put("/scim/v2/Users/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }
    const { actor } = scimAuth;

    const userId = c.req.param("id");
    const existing = await repos.auth.getUserById(userId);
    if (!existing) {
      return scimErrorResponse(c, 404, "Not found");
    }

    const parsed = scimUserSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return scimErrorResponse(c, 400, "Invalid SCIM User payload");
    }

    const nextDisabled = !parsed.data.active;
    const nextDisplayName =
      parsed.data.displayName ||
      parsed.data.name?.formatted ||
      [parsed.data.name?.givenName, parsed.data.name?.familyName].filter(Boolean).join(" ") ||
      existing.displayName;

    if (
      nextDisabled &&
      isProtectedAdminRole(existing.role) &&
      (!existing.idpManaged || actor.kind === "scim" || actor.kind === "api_key")
    ) {
      await runtime.appendAudit(repos, actor, "scim.users.put", `user:${userId}`, "denied", {
        reason: "protected_admin_account",
      });
      return scimErrorResponse(
        c,
        403,
        "SCIM provisioning cannot deactivate locally managed owner or admin accounts",
      );
    }

    if (parsed.data.externalId) {
      await repos.db
        .prepare("UPDATE users SET custom_metadata_json = ?, updated_at = ? WHERE id = ?")
        .bind(JSON.stringify({ scimExternalId: parsed.data.externalId }), nowIso(), userId)
        .run();
    }

    // SEC-03: Atomic deactivation disables user + revokes all 7 credential classes in ONE D1 batch
    if (nextDisabled) {
      const activeSessions = await repos.auth.listActiveSessions(userId);
      if (nextDisplayName !== existing.displayName) {
        await repos.auth.updateUser(userId, { displayName: nextDisplayName });
      }
      await repos.auth.disableUserAndRevokeAllCredentials(userId);
      const env = runtime.getEnv();
      await Promise.all(activeSessions.map((s) => notifySessionRevoked(env, userId, s.id)));
    } else {
      await repos.auth.updateUser(userId, {
        displayName: nextDisplayName,
        disabled: false,
      });
    }

    const updated = (await repos.auth.getUserById(userId)) ?? existing;
    await runtime.appendAudit(repos, actor, "scim.users.put", `user:${userId}`, "ok", {
      disabled: updated.disabled,
    });

    const body = formatScimUser(updated, new URL(c.req.url).origin, parsed.data.externalId ?? null);
    c.header("ETag", body.meta.version);
    return c.json(body);
  });

  app.delete("/scim/v2/Users/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }
    const { actor } = scimAuth;

    const userId = c.req.param("id");
    const existing = await repos.auth.getUserById(userId);
    if (!existing) return scimErrorResponse(c, 404, "Not found");

    // SEC-03: SCIM provisioning cannot delete locally managed owner/admin accounts
    if (
      isProtectedAdminRole(existing.role) &&
      (!existing.idpManaged || actor.kind === "scim" || actor.kind === "api_key")
    ) {
      await runtime.appendAudit(repos, actor, "scim.users.delete", `user:${userId}`, "denied", {
        reason: "protected_admin_account",
      });
      return scimErrorResponse(
        c,
        403,
        "SCIM provisioning cannot delete locally managed owner or admin accounts",
      );
    }

    const activeSessions = await repos.auth.listActiveSessions(userId);
    await repos.auth.disableUserAndRevokeAllCredentials(userId);
    const env = runtime.getEnv();
    await Promise.all(activeSessions.map((s) => notifySessionRevoked(env, userId, s.id)));

    let hardDeleted = false;
    try {
      await repos.db.prepare("DELETE FROM users WHERE id = ?").bind(userId).run();
      hardDeleted = true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!/FOREIGN KEY constraint failed|SQLITE_CONSTRAINT_FOREIGNKEY/i.test(msg)) {
        throw err;
      }
      // SEC-03: User owns historical mail/audit/compliance records; keep user atomically
      // disabled with all credentials revoked and return 204 No Content cleanly.
    }

    await runtime.appendAudit(repos, actor, "scim.users.delete", `user:${userId}`, "ok", {
      hardDeleted,
    });
    return c.body(null, 204);
  });

  app.get("/scim/v2/Groups", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }

    const origin = new URL(c.req.url).origin;
    const filter = (c.req.query("filter") ?? "").trim();
    const startIndex = Math.max(Number.parseInt(c.req.query("startIndex") ?? "1", 10) || 1, 1);
    const count = Math.min(
      Math.max(Number.parseInt(c.req.query("count") ?? "100", 10) || 100, 1),
      100,
    );
    const offset = startIndex - 1;
    const excludedAttributes = new Set(
      (c.req.query("excludedAttributes") ?? "")
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean),
    );
    const excludeMembers = excludedAttributes.has("members");

    // NEW-COST-06: Indexed SQL-pushed SCIM group filters (display_name UNIQUE, external_id UNIQUE)
    const displayNameMatch = /\bdisplayName\s+eq\s+"([^"]+)"/i.exec(filter);
    const externalIdMatch = /\bexternalId\s+eq\s+"([^"]+)"/i.exec(filter);

    const whereClauses: string[] = [];
    const filterParams: unknown[] = [];
    if (displayNameMatch?.[1]) {
      whereClauses.push("display_name = ?");
      filterParams.push(displayNameMatch[1].trim());
    }
    if (externalIdMatch?.[1]) {
      whereClauses.push("external_id = ?");
      filterParams.push(externalIdMatch[1].trim());
    }
    const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(" AND ")}` : "";

    const countRow = await repos.db
      .prepare(`SELECT COUNT(*) AS cnt FROM scim_groups ${whereSql}`)
      .bind(...filterParams)
      .first<{ cnt: number }>();
    const totalResults = countRow?.cnt ?? 0;

    const { results: groups } = await repos.db
      .prepare(
        `SELECT id, external_id, display_name, etag, created_at, updated_at
         FROM scim_groups
         ${whereSql}
         ORDER BY display_name ASC
         LIMIT ? OFFSET ?`,
      )
      .bind(...filterParams, count, offset)
      .all<{
        id: string;
        external_id: string | null;
        display_name: string;
        etag: string;
        created_at: string;
        updated_at: string;
      }>();

    // NEW-COST-06: Cap SCIM group member expansion strictly at <= 100 members per group per page
    // and chunk IN (...) queries at <= 49 group IDs (+1 cap bind = <= 50 binds per query)
    const membersByGroup = new Map<string, Array<{ value: string; type: "User" }>>();
    if (groups.length > 0 && !excludeMembers) {
      const groupIds = groups.map((g) => g.id);
      for (let i = 0; i < groupIds.length; i += SCIM_IN_CLAUSE_CHUNK_SIZE) {
        const chunk = groupIds.slice(i, i + SCIM_IN_CLAUSE_CHUNK_SIZE);
        const placeholders = chunk.map(() => "?").join(",");
        const { results: memberRows } = await repos.db
          .prepare(
            `SELECT group_id, user_id
             FROM (
               SELECT group_id, user_id,
                      ROW_NUMBER() OVER (PARTITION BY group_id ORDER BY user_id ASC) AS rn
               FROM scim_group_members
               WHERE group_id IN (${placeholders})
             )
             WHERE rn <= ?`,
          )
          .bind(...chunk, SCIM_MAX_MEMBERS_PER_GROUP)
          .all<{ group_id: string; user_id: string }>();

        for (const m of memberRows) {
          const list = membersByGroup.get(m.group_id) ?? [];
          if (list.length < SCIM_MAX_MEMBERS_PER_GROUP) {
            list.push({ value: m.user_id, type: "User" });
            membersByGroup.set(m.group_id, list);
          }
        }
      }
    }

    const resources = groups.map((g) => ({
      schemas: [SCIM_GROUP_SCHEMA_URN],
      id: g.id,
      ...(g.external_id ? { externalId: g.external_id } : {}),
      displayName: g.display_name,
      ...(excludeMembers ? {} : { members: membersByGroup.get(g.id) ?? [] }),
      meta: {
        resourceType: "Group",
        created: g.created_at,
        lastModified: g.updated_at,
        location: `${origin}/scim/v2/Groups/${g.id}`,
        version: g.etag,
      },
    }));

    return c.json({
      schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
      totalResults,
      startIndex,
      itemsPerPage: resources.length,
      Resources: resources,
    });
  });

  app.post("/scim/v2/Groups", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }
    const { actor } = scimAuth;

    const parsed = scimGroupSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return scimErrorResponse(c, 400, "Invalid SCIM Group");
    }

    const id = createId("grp");
    const now = nowIso();
    const etag = `W/"${createId("etag")}"`;
    await repos.db
      .prepare(
        `INSERT INTO scim_groups (id, external_id, display_name, etag, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(id, parsed.data.externalId ?? null, parsed.data.displayName, etag, now, now)
      .run();

    const memberIds = Array.from(new Set(parsed.data.members.map((m) => m.value)));
    if (memberIds.length > 0) {
      const validUserIds = new Set<string>();
      for (let i = 0; i < memberIds.length; i += SCIM_IN_CLAUSE_CHUNK_SIZE) {
        const chunk = memberIds.slice(i, i + SCIM_IN_CLAUSE_CHUNK_SIZE);
        const placeholders = chunk.map(() => "?").join(",");
        const { results } = await repos.db
          .prepare(`SELECT id FROM users WHERE id IN (${placeholders})`)
          .bind(...chunk)
          .all<{ id: string }>();
        for (const r of results) validUserIds.add(r.id);
      }
      const insertStmts = Array.from(validUserIds).map((uid) =>
        repos.db
          .prepare(
            "INSERT OR IGNORE INTO scim_group_members (group_id, user_id, added_at) VALUES (?, ?, ?)",
          )
          .bind(id, uid, now),
      );
      if (insertStmts.length > 0) {
        await repos.db.batch(insertStmts);
      }
    }

    await runtime.appendAudit(repos, actor, "scim.groups.create", `group:${id}`);
    const origin = new URL(c.req.url).origin;
    c.header("ETag", etag);
    return c.json(
      {
        schemas: [SCIM_GROUP_SCHEMA_URN],
        id,
        ...(parsed.data.externalId ? { externalId: parsed.data.externalId } : {}),
        displayName: parsed.data.displayName,
        members: parsed.data.members,
        meta: {
          resourceType: "Group",
          created: now,
          lastModified: now,
          location: `${origin}/scim/v2/Groups/${id}`,
          version: etag,
        },
      },
      201,
    );
  });
}
