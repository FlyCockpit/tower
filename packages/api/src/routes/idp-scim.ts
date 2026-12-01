import {
  collectionGrantSchema,
  createUpstreamSsoBindingSchema,
  isSafeHttpsUrl,
  isValidRedirectUri,
  PRESET_ROLES,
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
  buildUpstreamOidcAuthUrl,
  buildUpstreamSamlAuthnRequest,
  computeAddressHmac,
  constantTimeEqual,
  discoverOidcProvider,
  escapeXml,
  generatePkcePair,
  parseAndVerifyUpstreamSamlResponse,
  parseSamlAuthnRequest,
  SamlXmlError,
  sealAesGcm,
  sha256Hex,
  signOidcJwt,
  UpstreamSsoError,
  verifyPkceS256,
  verifyUpstreamOidcIdToken,
} from "@tower/core";
import {
  createId,
  type IdpApplicationRecord,
  nowIso,
  type ScimGroupRecord,
  type UpstreamSsoProviderRecord,
  type UserRecord,
} from "@tower/db";
import type { Context, Hono } from "hono";
import { z } from "zod";
import {
  type ActorContext,
  clearSessionCookie,
  extractTrustedClientIp,
  generateOpaqueToken,
  getScopesForRole,
  hasScope,
  isAdminOrOwner,
  mapIdpAppToView,
  notifySessionRevoked,
  readRequestTextWithLimit,
  requireInteractiveAdmin,
  requireInteractiveSession,
  resolveAuthorizedMailbox,
  SESSION_TTL_SECONDS,
  setSessionCookie,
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
const UPSTREAM_SSO_MAX_BODY_BYTES = 256 * 1024;
const UPSTREAM_OIDC_MAX_JWKS_KEYS = 32;
const SCIM_PATCH_MAX_BODY_BYTES = 256 * 1024;
const SCIM_PATCH_MAX_MEMBER_CHANGES = 200;
const UPSTREAM_SSO_TX_COOKIE_NAME = "tower_sso_tx";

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
  collectionGrants: z.record(z.string(), z.enum(["read", "write"])).optional(),
  calendarGrants: z.array(collectionGrantSchema).max(100).optional(),
  addressBookGrants: z.array(collectionGrantSchema).max(100).optional(),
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
  clientType: z.enum(["confidential", "public"]).optional(),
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
  accessPolicy: z.enum(["all_users", "restricted"]).optional(),
  assignedGroups: z.array(z.string().min(1).max(64)).max(50).default([]),
  serviceUserId: z.string().trim().min(1).max(64).optional(),
});

const updateIdpAppSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  description: z.string().max(400).optional(),
  clientType: z.enum(["confidential", "public"]).optional(),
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
  accessPolicy: z.enum(["all_users", "restricted"]).optional(),
  assignedGroups: z.array(z.string().min(1).max(64)).max(50).optional(),
  serviceUserId: z.string().trim().min(1).max(64).nullable().optional(),
  disabled: z.boolean().optional(),
  enabled: z.boolean().optional(),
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
      const plain = await runtime.openWithKekRing(storedEnvelopeJson, `idp_client_secret:${appId}`);
      return constantTimeEqual(utf8Encoder.encode(providedSecret), utf8Encoder.encode(plain));
    }
    return false;
  } catch {
    return false;
  }
}

export function resolveAppAccessPolicy(
  appRecord: Pick<IdpApplicationRecord, "accessPolicy" | "assignedGroups">,
): "all_users" | "restricted" {
  if (appRecord.accessPolicy === "restricted" || appRecord.accessPolicy === "all_users") {
    return appRecord.accessPolicy;
  }
  return appRecord.assignedGroups.length > 0 ? "restricted" : "all_users";
}

export function serializeIdpAppView(
  app: IdpApplicationRecord & { clientType?: "confidential" | "public" },
) {
  return {
    ...mapIdpAppToView(app),
    accessPolicy: resolveAppAccessPolicy(app),
  };
}

export async function enforceAppPolicyForActor(
  repos: TowerRepositories,
  actor: ActorContext,
  appRecord: IdpApplicationRecord,
): Promise<{ ok: true } | { ok: false; status: 403; error: string; description: string }> {
  const isRestricted = appRecord.accessPolicy === "restricted";
  if (isRestricted && appRecord.assignedGroups.length === 0) {
    return {
      ok: false,
      status: 403,
      error: "access_denied",
      description: "This application is restricted and has no assigned groups, roles, or users",
    };
  }

  if (isRestricted || appRecord.assignedGroups.length > 0) {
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

function normalizeCollectionGrantsRecord(
  mapInput?: Record<string, "read" | "write">,
  calendarGrants?: Array<{ collectionId: string; access: "read" | "write" }>,
  addressBookGrants?: Array<{ collectionId: string; access: "read" | "write" }>,
): Record<string, "read" | "write"> {
  const out: Record<string, "read" | "write"> = {};
  if (mapInput) {
    for (const [key, val] of Object.entries(mapInput)) {
      const id = key.trim();
      if (id && (val === "read" || val === "write")) {
        out[id] = val;
      }
    }
  }
  for (const item of [...(calendarGrants ?? []), ...(addressBookGrants ?? [])]) {
    const id = item.collectionId.trim();
    if (id && (item.access === "read" || item.access === "write")) {
      out[id] = item.access;
    }
  }
  return out;
}

function intersectCollectionGrantMaps(
  base: Record<string, "read" | "write">,
  bound: Record<string, "read" | "write">,
): Record<string, "read" | "write"> {
  const out: Record<string, "read" | "write"> = {};
  for (const [id, level] of Object.entries(base)) {
    const boundLevel = bound[id];
    if (!boundLevel) continue;
    out[id] = level === "write" && boundLevel === "write" ? "write" : "read";
  }
  return out;
}

async function intersectAuthorizedCollections(
  repos: TowerRepositories,
  actor: ActorContext,
  requested: Record<string, "read" | "write">,
): Promise<Record<string, "read" | "write">> {
  const entries = Object.entries(requested);
  if (entries.length === 0) return {};

  const { results: userGroups } = await repos.db
    .prepare("SELECT group_id FROM scim_group_members WHERE user_id = ?")
    .bind(actor.user.id)
    .all<{ group_id: string }>();
  const groupIds = new Set(userGroups.map((r) => r.group_id));

  const verified: Record<string, "read" | "write"> = {};
  for (const [collectionId, reqAccess] of entries) {
    // Check calendars
    const cal = await repos.db
      .prepare("SELECT id, owner_user_id FROM calendars WHERE id = ? LIMIT 1")
      .bind(collectionId)
      .first<{ id: string; owner_user_id: string }>();
    if (cal) {
      if (cal.owner_user_id === actor.user.id) {
        verified[cal.id] = reqAccess;
        continue;
      }
      const { results: calGrants } = await repos.db
        .prepare(
          "SELECT grantee_type, grantee_id, permission FROM calendar_grants WHERE calendar_id = ?",
        )
        .bind(cal.id)
        .all<{ grantee_type: string; grantee_id: string; permission: string }>();
      let maxLevel: "read" | "write" | null = null;
      for (const g of calGrants) {
        const matches =
          (g.grantee_type === "user" && g.grantee_id === actor.user.id) ||
          (g.grantee_type === "group" && groupIds.has(g.grantee_id));
        if (!matches) continue;
        if (g.permission === "write") maxLevel = "write";
        else if (g.permission === "read" && maxLevel !== "write") maxLevel = "read";
      }
      if (maxLevel) {
        verified[cal.id] = reqAccess === "write" && maxLevel === "write" ? "write" : "read";
      }
      continue;
    }

    // Check address_books
    const ab = await repos.db
      .prepare("SELECT id, owner_user_id FROM address_books WHERE id = ? LIMIT 1")
      .bind(collectionId)
      .first<{ id: string; owner_user_id: string }>();
    if (ab) {
      if (ab.owner_user_id === actor.user.id) {
        verified[ab.id] = reqAccess;
        continue;
      }
      const { results: abGrants } = await repos.db
        .prepare(
          "SELECT grantee_type, grantee_id, permission FROM address_book_grants WHERE address_book_id = ?",
        )
        .bind(ab.id)
        .all<{ grantee_type: string; grantee_id: string; permission: string }>();
      let maxLevel: "read" | "write" | null = null;
      for (const g of abGrants) {
        const matches =
          (g.grantee_type === "user" && g.grantee_id === actor.user.id) ||
          (g.grantee_type === "group" && groupIds.has(g.grantee_id));
        if (!matches) continue;
        if (g.permission === "write") maxLevel = "write";
        else if (g.permission === "read" && maxLevel !== "write") maxLevel = "read";
      }
      if (maxLevel) {
        verified[ab.id] = reqAccess === "write" && maxLevel === "write" ? "write" : "read";
      }
    }
  }
  return verified;
}

async function parseAuthorizePayload(c: Context): Promise<{
  params: Record<string, string>;
  mailboxAllowlist: string[] | undefined;
  collectionGrants: Record<string, "read" | "write"> | undefined;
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
    return {
      params,
      mailboxAllowlist,
      collectionGrants: undefined,
      consentApproved: undefined,
    };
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

    const rawGrantsObj = raw.collectionGrants ?? raw.collection_grants;
    const rawCalGrants = raw.calendarGrants;
    const rawAbGrants = raw.addressBookGrants;
    let collectionGrants: Record<string, "read" | "write"> | undefined;
    if (
      (rawGrantsObj && typeof rawGrantsObj === "object" && !Array.isArray(rawGrantsObj)) ||
      Array.isArray(rawCalGrants) ||
      Array.isArray(rawAbGrants)
    ) {
      const mapCandidate =
        rawGrantsObj && typeof rawGrantsObj === "object" && !Array.isArray(rawGrantsObj)
          ? (rawGrantsObj as Record<string, "read" | "write">)
          : undefined;
      const parseGrantArr = (arr: unknown) =>
        Array.isArray(arr)
          ? arr
              .filter(
                (item): item is { collectionId: string; access: "read" | "write" } =>
                  Boolean(item) &&
                  typeof item === "object" &&
                  typeof (item as Record<string, unknown>).collectionId === "string" &&
                  ((item as Record<string, unknown>).access === "read" ||
                    (item as Record<string, unknown>).access === "write"),
              )
              .map((item) => ({ collectionId: item.collectionId, access: item.access }))
          : undefined;
      collectionGrants = normalizeCollectionGrantsRecord(
        mapCandidate,
        parseGrantArr(rawCalGrants),
        parseGrantArr(rawAbGrants),
      );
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
    return { params, mailboxAllowlist, collectionGrants, consentApproved };
  }

  const params = await parseFormOrJson(c);
  const rawMbx = params.mailboxAllowlist ?? params.mailbox_allowlist ?? params.mailboxIds ?? "";
  const mailboxAllowlist = rawMbx
    ? rawMbx
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : undefined;
  let collectionGrants: Record<string, "read" | "write"> | undefined;
  const rawGrantsStr = params.collectionGrants ?? params.collection_grants ?? "";
  if (rawGrantsStr) {
    try {
      const parsedObj = JSON.parse(rawGrantsStr) as Record<string, "read" | "write">;
      if (parsedObj && typeof parsedObj === "object" && !Array.isArray(parsedObj)) {
        collectionGrants = normalizeCollectionGrantsRecord(parsedObj);
      }
    } catch {
      // Ignore malformed JSON string
    }
  }
  const rawApproved = params.consentApproved ?? params.consent_approved;
  const consentApproved =
    rawApproved === "true" ? true : rawApproved === "false" ? false : undefined;
  return { params, mailboxAllowlist, collectionGrants, consentApproved };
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

function scimErrorResponse(c: Context, status: 400 | 401 | 403 | 404 | 409 | 413, detail: string) {
  return c.json(
    {
      schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
      status: String(status),
      detail,
    },
    status,
  );
}

async function readResponseTextWithLimit(
  response: Response,
  maxBytes: number,
): Promise<{ ok: true; text: string } | { ok: false; error: string }> {
  const contentLength = response.headers.get("content-length");
  if (contentLength !== null) {
    const declared = Number.parseInt(contentLength, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      return { ok: false, error: `Upstream response exceeds ${maxBytes} byte limit` };
    }
  }

  if (response.body) {
    const reader = response.body.getReader();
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
          return { ok: false, error: `Upstream response exceeds ${maxBytes} byte limit` };
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const combined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { ok: true, text: utf8Decoder.decode(combined) };
  }

  const buf = await response.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    return { ok: false, error: `Upstream response exceeds ${maxBytes} byte limit` };
  }
  return { ok: true, text: utf8Decoder.decode(buf) };
}

function getCookieValue(c: Context, name: string): string | null {
  const raw = c.req.header("Cookie");
  if (!raw) return null;
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    if (key === name) {
      const value = part.slice(eq + 1).trim();
      if (!value) return null;
      try {
        return decodeURIComponent(value);
      } catch {
        return value;
      }
    }
  }
  return null;
}

function isHttpsRequest(c: Context): boolean {
  try {
    return new URL(c.req.url).protocol === "https:";
  } catch {
    return true;
  }
}

function setUpstreamSsoTxCookie(
  c: Context,
  txNonce: string,
  opts: { path: string; crossSitePost: boolean },
): void {
  const https = isHttpsRequest(c);
  const sameSite =
    opts.crossSitePost && https
      ? "SameSite=None; Secure"
      : https
        ? "SameSite=Lax; Secure"
        : "SameSite=Lax";
  c.header(
    "Set-Cookie",
    `${UPSTREAM_SSO_TX_COOKIE_NAME}=${encodeURIComponent(txNonce)}; Path=${opts.path}; HttpOnly; ${sameSite}; Max-Age=600`,
    { append: true },
  );
}

function clearUpstreamSsoTxCookie(
  c: Context,
  opts: { path: string; crossSitePost: boolean },
): void {
  const https = isHttpsRequest(c);
  const sameSite =
    opts.crossSitePost && https
      ? "SameSite=None; Secure"
      : https
        ? "SameSite=Lax; Secure"
        : "SameSite=Lax";
  c.header(
    "Set-Cookie",
    `${UPSTREAM_SSO_TX_COOKIE_NAME}=; Path=${opts.path}; HttpOnly; ${sameSite}; Max-Age=0`,
    { append: true },
  );
}

function hasForbiddenRedirectChars(raw: string): boolean {
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || code === 0x5c) {
      return true;
    }
  }
  return false;
}

async function resolveSafePostLogoutRedirect(
  reqOrigin: string,
  rawUri: string,
  state: string,
  repos: TowerRepositories | null,
  clientId?: string,
  allowRegisteredApps = true,
): Promise<string | null> {
  const trimmed = rawUri.trim();
  if (!trimmed || hasForbiddenRedirectChars(trimmed)) {
    return null;
  }

  // Relative same-origin path: parse against reqOrigin and always return an absolute URL
  if (trimmed.startsWith("/")) {
    if (trimmed.startsWith("//")) return null;
    try {
      const target = new URL(trimmed, reqOrigin);
      if (target.origin !== reqOrigin || target.pathname.startsWith("//")) {
        return null;
      }
      if (state) target.searchParams.set("state", state);
      return target.toString();
    } catch {
      return null;
    }
  }

  // Absolute URL
  let parsedTarget: URL;
  try {
    parsedTarget = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsedTarget.username !== "" || parsedTarget.password !== "") {
    return null;
  }
  if (parsedTarget.origin === reqOrigin) {
    if (state) parsedTarget.searchParams.set("state", state);
    return parsedTarget.toString();
  }

  if (!allowRegisteredApps || !repos || !isValidRedirectUri(trimmed)) {
    return null;
  }

  const apps = clientId
    ? (() => {
        // Defer to single-app lookup below
        return null;
      })()
    : await repos.ops.listIdpApps();

  const candidateApps: IdpApplicationRecord[] = [];
  if (clientId) {
    const appRec = await repos.ops.getIdpAppByClientId(clientId);
    if (appRec && !appRec.disabled) candidateApps.push(appRec);
  } else if (apps) {
    for (const a of apps) {
      if (!a.disabled) candidateApps.push(a);
    }
  }

  for (const appRec of candidateApps) {
    const registeredUris = new Set<string>([...appRec.redirectUris, appRec.launchUrl]);
    // Also honor optional post_logout_redirect_uris stored in claim_mappings_json
    const metaRow = await repos.db
      .prepare("SELECT claim_mappings_json FROM idp_applications WHERE id = ?")
      .bind(appRec.id)
      .first<{ claim_mappings_json: string }>();
    if (metaRow?.claim_mappings_json) {
      try {
        const meta = JSON.parse(metaRow.claim_mappings_json) as Record<string, unknown>;
        const extra = meta.post_logout_redirect_uris ?? meta.postLogoutRedirectUris;
        if (Array.isArray(extra)) {
          for (const item of extra) {
            if (typeof item === "string" && item.trim()) {
              registeredUris.add(item.trim());
            }
          }
        }
      } catch {
        // Ignore malformed metadata
      }
    }

    for (const candidate of registeredUris) {
      try {
        const candidateUrl = new URL(candidate);
        if (candidateUrl.href === parsedTarget.href) {
          if (state) parsedTarget.searchParams.set("state", state);
          return parsedTarget.toString();
        }
      } catch {
        // Ignore invalid registered URI
      }
    }
  }

  return null;
}

function buildLogoutConfirmHtml(opts: {
  action: string;
  title: string;
  hiddenFields: Record<string, string>;
}): string {
  const inputs = Object.entries(opts.hiddenFields)
    .filter(([, v]) => v.length > 0)
    .map(
      ([k, v]) =>
        `    <input type="hidden" name="${escapeHtmlAttr(k)}" value="${escapeHtmlAttr(v)}" />`,
    )
    .join("\n");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${escapeHtmlAttr(opts.title)}</title>
</head>
<body>
  <main>
    <h1>${escapeHtmlAttr(opts.title)}</h1>
    <p>Confirm that you want to sign out of your session.</p>
    <form method="post" action="${escapeHtmlAttr(opts.action)}">
${inputs}
      <button type="submit">Sign out</button>
    </form>
  </main>
</body>
</html>`;
}

const MCP_PROTECTED_RESOURCE_SCOPES = [
  "mcp:access",
  "mail:read",
  "mail:write",
  "mail:send",
  "chat:read",
  "chat:write",
  "calendar:read",
  "calendar:write",
  "contacts:read",
  "contacts:write",
  "meetings:read",
  "meetings:write",
  "offline_access",
] as const;

const OIDC_AND_TOWER_SCOPES = [
  "openid",
  "profile",
  "email",
  "groups",
  "roles",
  "offline_access",
  "mcp:access",
  "mail:read",
  "mail:write",
  "mail:send",
  "chat:read",
  "chat:write",
  "calendar:read",
  "calendar:write",
  "calendar:invite",
  "contacts:read",
  "contacts:write",
  "meetings:read",
  "meetings:write",
  "jmap:access",
  "dav:access",
] as const;

const DAV_PROTECTED_RESOURCE_SCOPES = [
  "dav:access",
  "calendar:read",
  "calendar:write",
  "contacts:read",
  "contacts:write",
  "offline_access",
] as const;

const API_V1_PROTECTED_RESOURCE_SCOPES = [
  "mail:read",
  "mail:write",
  "mail:send",
  "chat:read",
  "chat:write",
  "calendar:read",
  "calendar:write",
  "calendar:invite",
  "contacts:read",
  "contacts:write",
  "meetings:read",
  "meetings:write",
  "jmap:access",
  "dav:access",
  "offline_access",
] as const;

function resolveOAuthTargetAudience(
  rawAudience: string,
  origin: string,
  hasTowerScope: boolean,
  defaultAudience: string,
): string {
  const trimmed = rawAudience.trim().replace(/\/+$/, "");
  const normalizedOrigin = origin.trim().replace(/\/+$/, "");
  const mcpResource = `${normalizedOrigin}/mcp`;
  const davResource = `${normalizedOrigin}/dav`;
  const apiV1Resource = `${normalizedOrigin}/api/v1`;
  if (trimmed === mcpResource || trimmed === "mcp") {
    return mcpResource;
  }
  if (trimmed === davResource || trimmed === "dav") {
    return davResource;
  }
  if (trimmed === apiV1Resource || trimmed === "api/v1" || trimmed === "public_api") {
    return apiV1Resource;
  }
  if (
    hasTowerScope &&
    (trimmed === normalizedOrigin ||
      trimmed === `${normalizedOrigin}/api` ||
      trimmed === "tower:api")
  ) {
    return trimmed;
  }
  return defaultAudience;
}

function sanitizeRelativeRedirectPath(raw: string | undefined | null): string {
  const trimmed = (raw ?? "").trim();
  if (!trimmed?.startsWith("/") || trimmed.startsWith("//") || trimmed.includes("\\")) {
    return "/";
  }
  return trimmed;
}

function isValidPemCert(pem: string): boolean {
  const trimmed = pem.trim();
  return (
    trimmed.length >= 64 &&
    trimmed.includes("-----BEGIN CERTIFICATE-----") &&
    trimmed.includes("-----END CERTIFICATE-----")
  );
}

const createUpstreamSsoProviderSchema = z.object({
  name: z.string().trim().min(1).max(120),
  protocol: z.enum(["oidc", "saml2"]),
  issuerUrl: z.string().trim().url().max(2048),
  clientId: z.string().trim().min(1).max(256).optional(),
  clientSecret: z.string().min(1).max(1024).optional(),
  jwksUri: z.string().trim().url().max(2048).optional(),
  samlMetadataXml: z.string().max(131_072).optional(),
  samlCerts: z.array(z.string().trim().min(32).max(16_384)).max(8).optional(),
  pinnedCertificatesPem: z.array(z.string().trim().min(32).max(16_384)).max(8).optional(),
  enabled: z.boolean().default(true),
  autoProvision: z.boolean().default(false),
});

const updateUpstreamSsoProviderSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  issuerUrl: z.string().trim().url().max(2048).optional(),
  clientId: z.string().trim().min(1).max(256).nullable().optional(),
  clientSecret: z.string().min(1).max(1024).nullable().optional(),
  jwksUri: z.string().trim().url().max(2048).nullable().optional(),
  samlMetadataXml: z.string().max(131_072).nullable().optional(),
  samlCerts: z.array(z.string().trim().min(32).max(16_384)).max(8).optional(),
  pinnedCertificatesPem: z.array(z.string().trim().min(32).max(16_384)).max(8).optional(),
  enabled: z.boolean().optional(),
  autoProvision: z.boolean().optional(),
});

const createScimTokenSchema = z.object({
  name: z.string().trim().min(1).max(120),
  expiresInDays: z.number().int().min(1).max(730).optional(),
  expiresAt: z.string().datetime({ offset: true }).optional(),
});

const SCIM_FORBIDDEN_ROLES = new Set<string>(["super_admin", "mail_admin", "owner", "admin"]);

const createScimMappingSchema = z.object({
  scimGroupId: z.string().trim().min(1).max(64),
  targetType: z.enum(["role", "mailbox", "channel", "idp_app", "calendar", "address_book"]),
  targetId: z.string().trim().min(1).max(128),
  permission: z.string().trim().min(1).max(64).default("read"),
});

function toSafeUpstreamProviderView(provider: UpstreamSsoProviderRecord) {
  return {
    id: provider.id,
    name: provider.name,
    protocol: provider.protocol,
    issuerUrl: provider.issuerUrl,
    clientId: provider.clientId,
    hasClientSecret: Boolean(provider.clientSecretEnvelopeJson),
    jwksUri: provider.jwksUri,
    hasSamlMetadataXml: Boolean(provider.samlMetadataXml),
    samlCerts: provider.samlCerts,
    enabled: provider.enabled,
    autoProvision: provider.autoProvision,
    createdAt: provider.createdAt,
    updatedAt: provider.updatedAt,
  };
}

function extractSamlSsoLocationFromMetadata(metadataXml: string | null): string | null {
  if (!metadataXml) return null;
  const match =
    /<(?:[A-Za-z0-9_-]+:)?SingleSignOnService\b[^>]*\bLocation\s*=\s*(?:"([^"]+)"|'([^']+)')/i.exec(
      metadataXml,
    );
  const candidate = (match?.[1] ?? match?.[2] ?? "").trim();
  if (candidate && isSafeHttpsUrl(candidate, { requirePort443: false })) {
    return candidate;
  }
  return null;
}

async function resolveOrProvisionUpstreamUser(
  repos: TowerRepositories,
  provider: UpstreamSsoProviderRecord,
  identity: {
    sub: string;
    email?: string;
    displayName?: string;
    emailVerified?: boolean;
  },
): Promise<
  | { ok: true; user: UserRecord; provisioned: boolean }
  | { ok: false; status: 400 | 403 | 409; error: string }
> {
  const externalSubject = identity.sub.trim();
  const normalizedEmail = (identity.email ?? "").trim().toLowerCase();

  // 1. Exact (provider_id, external_subject) binding lookup first
  const binding = await repos.auth.findUpstreamBinding(provider.id, externalSubject);
  if (binding) {
    const user = await repos.auth.getUserById(binding.userId);
    if (!user || user.disabled) {
      return { ok: false, status: 403, error: "Linked user account is disabled or unavailable" };
    }
    await repos.auth.upsertUpstreamBinding({
      providerId: provider.id,
      userId: user.id,
      externalSubject,
      externalEmail: normalizedEmail || binding.externalEmail,
    });
    return { ok: true, user, provisioned: false };
  }

  // 2. No existing binding — require autoProvision (NEVER auto-link to an existing user by email!)
  if (!provider.autoProvision) {
    return {
      ok: false,
      status: 403,
      error: "No linked account found and auto-provisioning is disabled for this SSO provider",
    };
  }

  if (provider.protocol === "oidc" && identity.emailVerified !== true) {
    return {
      ok: false,
      status: 403,
      error:
        "Upstream OIDC provider must assert email_verified=true before provisioning an account",
    };
  }

  if (!normalizedEmail?.includes("@")) {
    return {
      ok: false,
      status: 400,
      error: "Upstream SSO assertion did not include a valid email address for provisioning",
    };
  }

  // Never auto-link a new (providerId, externalSubject) to an existing account by email alone
  const existingByEmail = await repos.auth.getUserByEmail(normalizedEmail);
  if (existingByEmail) {
    return {
      ok: false,
      status: 403,
      error:
        "An account with this email already exists and is not linked to this SSO provider; explicit account linking is required",
    };
  }

  const displayName = identity.displayName?.trim() || normalizedEmail.split("@")[0] || "SSO User";
  let createdUser: UserRecord;
  try {
    createdUser = await repos.auth.createUser({
      email: normalizedEmail,
      displayName,
      idpManaged: true,
      role: "user",
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/UNIQUE constraint failed|SQLITE_CONSTRAINT/i.test(msg)) {
      return {
        ok: false,
        status: 403,
        error:
          "An account with this email already exists and is not linked to this SSO provider; explicit account linking is required",
      };
    }
    throw err;
  }
  await repos.auth.upsertUpstreamBinding({
    providerId: provider.id,
    userId: createdUser.id,
    externalSubject,
    externalEmail: normalizedEmail,
  });
  return { ok: true, user: createdUser, provisioned: true };
}

async function mintUpstreamSsoSession(
  c: Context,
  runtime: TowerRuntime,
  repos: TowerRepositories,
  user: UserRecord,
  mfaMethods: string[],
) {
  const env = runtime.getEnv();
  const rawSessionToken = generateOpaqueToken("ses");
  const tokenHash = await sha256Hex(rawSessionToken);
  const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
  const session = await repos.auth.createSession({
    userId: user.id,
    tokenHash,
    authGeneration: user.authGeneration,
    mfaMethods: Array.from(new Set(mfaMethods.length > 0 ? mfaMethods : ["sso"])),
    userAgent: c.req.header("User-Agent") ?? "",
    ipAddress: c.req.header("CF-Connecting-IP") ?? "127.0.0.1",
    expiresAt,
  });
  setSessionCookie(c, rawSessionToken, SESSION_TTL_SECONDS, env);
  return session;
}

function formatScimGroup(group: ScimGroupRecord, origin: string) {
  return {
    schemas: [SCIM_GROUP_SCHEMA_URN],
    id: group.id,
    ...(group.externalId ? { externalId: group.externalId } : {}),
    displayName: group.displayName,
    members: group.members.map((uid) => ({ value: uid, type: "User" as const })),
    meta: {
      resourceType: "Group",
      created: group.createdAt,
      lastModified: group.updatedAt,
      location: `${origin}/scim/v2/Groups/${group.id}`,
      version: group.etag,
    },
  };
}

async function filterValidUserIds(
  repos: TowerRepositories,
  candidateIds: readonly string[],
): Promise<string[]> {
  const uniqueIds = Array.from(new Set(candidateIds.map((id) => id.trim()).filter(Boolean)));
  if (uniqueIds.length === 0) return [];
  const validUserIds = new Set<string>();
  for (let i = 0; i < uniqueIds.length; i += SCIM_IN_CLAUSE_CHUNK_SIZE) {
    const chunk = uniqueIds.slice(i, i + SCIM_IN_CLAUSE_CHUNK_SIZE);
    const placeholders = chunk.map(() => "?").join(",");
    const { results } = await repos.db
      .prepare(`SELECT id FROM users WHERE id IN (${placeholders})`)
      .bind(...chunk)
      .all<{ id: string }>();
    for (const r of results) validUserIds.add(r.id);
  }
  return Array.from(validUserIds);
}

function extractMemberIdsFromPatchValue(value: unknown): string[] {
  if (typeof value === "string" && value.trim()) {
    return [value.trim()];
  }
  if (Array.isArray(value)) {
    const ids: string[] = [];
    for (const item of value) {
      if (typeof item === "string" && item.trim()) {
        ids.push(item.trim());
      } else if (
        item &&
        typeof item === "object" &&
        typeof (item as Record<string, unknown>).value === "string"
      ) {
        const val = String((item as Record<string, unknown>).value).trim();
        if (val) ids.push(val);
      }
    }
    return ids;
  }
  if (value && typeof value === "object") {
    const val = (value as Record<string, unknown>).value;
    if (typeof val === "string" && val.trim()) {
      return [val.trim()];
    }
  }
  return [];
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
      scopes_supported: [...OIDC_AND_TOWER_SCOPES],
      acr_values_supported: ["urn:tower:acr:basic", "urn:tower:acr:mfa", "urn:tower:acr:passkey"],
      amr_values_supported: ["pwd", "hwk", "otp", "email"],
    });
  });

  // RFC 9728 OAuth 2.0 Protected Resource Metadata (Remote MCP)
  const handleProtectedResourceMetadata = (c: Context) => {
    const origin = new URL(c.req.url).origin;
    c.header("Cache-Control", "public, max-age=300");
    return c.json({
      resource: `${origin}/mcp`,
      resource_name: "Cockpit Tower Remote MCP",
      authorization_servers: [origin],
      scopes_supported: [...MCP_PROTECTED_RESOURCE_SCOPES],
      bearer_methods_supported: ["header"],
    });
  };

  app.get("/.well-known/oauth-protected-resource", handleProtectedResourceMetadata);
  app.get("/.well-known/oauth-protected-resource/mcp", handleProtectedResourceMetadata);

  app.get("/.well-known/oauth-protected-resource/dav", (c) => {
    const origin = new URL(c.req.url).origin;
    c.header("Cache-Control", "public, max-age=300");
    return c.json({
      resource: `${origin}/dav`,
      resource_name: "Cockpit Tower CalDAV / CardDAV",
      authorization_servers: [origin],
      scopes_supported: [...DAV_PROTECTED_RESOURCE_SCOPES],
      bearer_methods_supported: ["header"],
    });
  });

  app.get("/.well-known/oauth-protected-resource/api/v1", (c) => {
    const origin = new URL(c.req.url).origin;
    c.header("Cache-Control", "public, max-age=300");
    return c.json({
      resource: `${origin}/api/v1`,
      resource_name: "Cockpit Tower API v1",
      authorization_servers: [origin],
      scopes_supported: [...API_V1_PROTECTED_RESOURCE_SCOPES],
      bearer_methods_supported: ["header"],
    });
  });

  // RFC 8414 OAuth 2.0 Authorization Server Metadata
  app.get("/.well-known/oauth-authorization-server", (c) => {
    const origin = new URL(c.req.url).origin;
    c.header("Cache-Control", "public, max-age=300");
    return c.json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      revocation_endpoint: `${origin}/oauth/revoke`,
      introspection_endpoint: `${origin}/oauth/introspect`,
      jwks_uri: `${origin}/.well-known/jwks.json`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
      code_challenge_methods_supported: ["S256"],
      scopes_supported: [...OIDC_AND_TOWER_SCOPES],
      token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
    });
  });

  // OIDC End-Session / Logout
  // GET /oauth/logout NEVER mutates or revokes the browser session (CSRF defense);
  // it validates any post_logout_redirect_uri and renders a safe confirmation form (or 405 for JSON).
  app.get("/oauth/logout", async (c) => {
    const repos = await runtime.getRepos();
    const reqUrl = new URL(c.req.url);
    const postLogoutUri = (reqUrl.searchParams.get("post_logout_redirect_uri") ?? "").trim();
    const state = (reqUrl.searchParams.get("state") ?? "").trim();
    const clientId = (reqUrl.searchParams.get("client_id") ?? "").trim();

    let validatedRedirect = "";
    if (postLogoutUri) {
      const safeRedirect = await resolveSafePostLogoutRedirect(
        reqUrl.origin,
        postLogoutUri,
        "",
        repos,
        clientId || undefined,
      );
      if (!safeRedirect) {
        return c.json({ error: "invalid_post_logout_redirect_uri" }, 400);
      }
      validatedRedirect = safeRedirect;
    }

    const accept = (c.req.header("Accept") ?? "").toLowerCase();
    if (accept.includes("application/json") && !isBrowserHtmlRequest(c)) {
      c.header("Allow", "POST");
      return c.json({ error: "POST required to end session", code: "METHOD_NOT_ALLOWED" }, 405);
    }

    const html = buildLogoutConfirmHtml({
      action: "/oauth/logout",
      title: "Sign out of Cockpit Tower",
      hiddenFields: {
        post_logout_redirect_uri: validatedRedirect,
        state,
        client_id: clientId,
      },
    });
    return c.body(html, 200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; form-action 'self'",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
    });
  });

  // POST /oauth/logout (CSRF-protected by exact-origin middleware in index.ts)
  app.post("/oauth/logout", async (c) => {
    const repos = await runtime.getRepos();
    const env = runtime.getEnv();
    const reqUrl = new URL(c.req.url);
    const params = await parseFormOrJson(c);

    if (repos) {
      const actor = await runtime.resolveActor(c, repos);
      if (actor?.session) {
        await repos.auth.revokeSession(actor.session.id, actor.user.id);
        await notifySessionRevoked(env, actor.user.id, actor.session.id);
        await runtime.appendAudit(repos, actor, "idp.oauth.logout", `session:${actor.session.id}`);
      }
    }
    clearSessionCookie(c, env);

    const postLogoutUri = (params.post_logout_redirect_uri ?? "").trim();
    const state = (params.state ?? "").trim();
    const clientId = (params.client_id ?? "").trim();
    if (postLogoutUri) {
      const safeRedirect = await resolveSafePostLogoutRedirect(
        reqUrl.origin,
        postLogoutUri,
        state,
        repos,
        clientId || undefined,
      );
      if (!safeRedirect) {
        return c.json({ error: "invalid_post_logout_redirect_uri" }, 400);
      }
      return c.redirect(safeRedirect, 302);
    }

    if (isBrowserHtmlRequest(c)) {
      return c.redirect(`${reqUrl.origin}/login`, 302);
    }
    return c.json({ ok: true });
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
    const audience = resolveOAuthTargetAudience(
      rawAudience,
      origin,
      hasTowerScope,
      appRecord.clientId ?? appRecord.id,
    );

    const requestedMailboxes = parsed.data.mailboxAllowlist ?? parsed.data.mailboxIds ?? [];
    const verifiedMailboxes = await intersectAuthorizedMailboxes(repos, actor, requestedMailboxes);
    const requestedCollections = normalizeCollectionGrantsRecord(
      parsed.data.collectionGrants,
      parsed.data.calendarGrants,
      parsed.data.addressBookGrants,
    );
    const verifiedCollections = await intersectAuthorizedCollections(
      repos,
      actor,
      requestedCollections,
    );

    const consent = await repos.auth.recordIdpConsent({
      appId: appRecord.id,
      userId: actor.user.id,
      scopes: requestedScopes,
      audience,
      mailboxAllowlist: verifiedMailboxes,
      collectionGrants: verifiedCollections,
    });

    await runtime.appendAudit(repos, actor, "idp.oauth.consent", `app:${appRecord.id}`, "ok", {
      consentId: consent.id,
      scopeCount: consent.scopes.length,
      mailboxCount: consent.mailboxAllowlist.length,
      collectionGrantCount: Object.keys(consent.collectionGrants).length,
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
      collectionGrants: requestedCollectionGrants,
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
    const targetAudience = resolveOAuthTargetAudience(
      rawAudience,
      origin,
      hasTowerScope,
      appRecord.clientId ?? appRecord.id,
    );

    // SEC-02: Require persisted user consent (or explicit POST consent approval) before minting an auth code
    const existingConsent = await repos.auth.getLatestIdpConsent(appRecord.id, actor.user.id);
    const existingCoversScopes =
      existingConsent !== null &&
      requestedScopes.every((s) => existingConsent.scopes.includes(s)) &&
      (!rawAudience || existingConsent.audience === targetAudience);

    let resolvedConsentId: string;
    let resolvedAudience: string;
    let resolvedMailboxAllowlist: string[];
    let resolvedCollectionGrants: Record<string, "read" | "write">;

    if (c.req.method === "POST" && consentApproved === true) {
      const verifiedMailboxes = await intersectAuthorizedMailboxes(
        repos,
        actor,
        requestedMailboxes ?? [],
      );
      const verifiedCollections = await intersectAuthorizedCollections(
        repos,
        actor,
        requestedCollectionGrants ?? {},
      );
      const recorded = await repos.auth.recordIdpConsent({
        appId: appRecord.id,
        userId: actor.user.id,
        scopes: requestedScopes,
        audience: targetAudience,
        mailboxAllowlist: verifiedMailboxes,
        collectionGrants: verifiedCollections,
      });
      resolvedConsentId = recorded.id;
      resolvedAudience = recorded.audience || targetAudience;
      resolvedMailboxAllowlist = recorded.mailboxAllowlist;
      resolvedCollectionGrants = recorded.collectionGrants;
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
      if (requestedCollectionGrants !== undefined) {
        const verifiedRequestedCollections = await intersectAuthorizedCollections(
          repos,
          actor,
          requestedCollectionGrants,
        );
        resolvedCollectionGrants = intersectCollectionGrantMaps(
          verifiedRequestedCollections,
          existingConsent.collectionGrants,
        );
      } else {
        resolvedCollectionGrants = { ...existingConsent.collectionGrants };
      }
    } else if (c.req.method === "POST" && !hasTowerScope) {
      // Standard OIDC interactive POST consent submission: persist explicit consent row
      const recorded = await repos.auth.recordIdpConsent({
        appId: appRecord.id,
        userId: actor.user.id,
        scopes: requestedScopes,
        audience: targetAudience,
        mailboxAllowlist: [],
        collectionGrants: {},
      });
      resolvedConsentId = recorded.id;
      resolvedAudience = recorded.audience || targetAudience;
      resolvedMailboxAllowlist = [];
      resolvedCollectionGrants = {};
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
      collectionGrants: resolvedCollectionGrants,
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

      const clientType = await repos.auth.getIdpAppClientType(appRecord.id);
      const secretRow = await repos.db
        .prepare("SELECT client_secret_envelope_json FROM idp_applications WHERE id = ?")
        .bind(appRecord.id)
        .first<{ client_secret_envelope_json: string | null }>();
      const requiresClientSecret =
        clientType === "confidential" || Boolean(secretRow?.client_secret_envelope_json);
      if (requiresClientSecret) {
        if (!secretRow?.client_secret_envelope_json || !clientSecret) {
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
        : resolveOAuthTargetAudience(
            requestedAudience,
            origin,
            hasTowerScope,
            appRecord.clientId ?? appRecord.id,
          );

      // Re-intersect with live consent so narrowed/revoked consents cannot be bypassed via in-flight codes
      const liveCodeConsent = await repos.auth.getLatestConsentForAppUser(
        appRecord.id,
        user.id,
        accessAudience,
      );
      if (liveCodeConsent?.revokedAt) {
        return c.json({ error: "invalid_grant", error_description: "OAuth consent revoked" }, 400);
      }
      const effectiveCodeScopes = liveCodeConsent
        ? authCode.scopes.filter((s) => liveCodeConsent.scopes.includes(s))
        : authCode.scopes;
      const effectiveCodeMailboxes = liveCodeConsent
        ? authCode.mailboxAllowlist.filter((m) => liveCodeConsent.mailboxAllowlist.includes(m))
        : authCode.mailboxAllowlist;
      const effectiveCodeCollectionGrants = liveCodeConsent
        ? intersectCollectionGrantMaps(authCode.collectionGrants, liveCodeConsent.collectionGrants)
        : authCode.collectionGrants;
      if (effectiveCodeScopes.length === 0) {
        return c.json(
          { error: "invalid_grant", error_description: "OAuth consent narrowed to empty scopes" },
          400,
        );
      }

      await repos.auth.createIdpToken({
        appId: appRecord.id,
        userId: user.id,
        tokenType: "access",
        tokenHash: await sha256Hex(rawAccess),
        familyId,
        audience: accessAudience,
        scopes: effectiveCodeScopes,
        mailboxAllowlist: effectiveCodeMailboxes,
        collectionGrants: effectiveCodeCollectionGrants,
        expiresAt: accessExp,
      });

      // SEC-02: Issue a refresh token ONLY when offline_access is in the granted scopes
      let rawRefresh: string | undefined;
      if (
        effectiveCodeScopes.includes("offline_access") &&
        appRecord.allowedGrants.includes("refresh_token")
      ) {
        rawRefresh = generateOpaqueToken("rt", 24);
        await repos.auth.createIdpToken({
          appId: appRecord.id,
          userId: user.id,
          tokenType: "refresh",
          tokenHash: await sha256Hex(rawRefresh),
          familyId,
          audience: accessAudience,
          scopes: effectiveCodeScopes,
          mailboxAllowlist: effectiveCodeMailboxes,
          collectionGrants: effectiveCodeCollectionGrants,
          expiresAt: refreshExp,
        });
      }

      // NEW-SEC-04: Filter OIDC ID token claims strictly by granted scopes
      const grantedScopeSet = new Set(effectiveCodeScopes);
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
        scope: effectiveCodeScopes.join(" "),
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
      const clientType = await repos.auth.getIdpAppClientType(appRecord.id);
      const secretRow = await repos.db
        .prepare("SELECT client_secret_envelope_json FROM idp_applications WHERE id = ?")
        .bind(appRecord.id)
        .first<{ client_secret_envelope_json: string | null }>();
      const requiresClientSecret =
        clientType === "confidential" || Boolean(secretRow?.client_secret_envelope_json);
      if (requiresClientSecret) {
        if (
          !authClientId ||
          (appRecord.clientId && authClientId !== appRecord.clientId) ||
          !secretRow?.client_secret_envelope_json ||
          !clientSecret
        ) {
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

      // Enforce live OAuth consent narrowing & revocation on every refresh rotation
      const liveConsent = await repos.auth.getLatestConsentForAppUser(
        existing.appId,
        user.id,
        existing.audience,
      );
      if (liveConsent?.revokedAt) {
        await repos.ops.revokeTokenFamily(existing.familyId);
        return c.json({ error: "invalid_grant", error_description: "OAuth consent revoked" }, 400);
      }
      const effectiveScopes = liveConsent
        ? existing.scopes.filter((s) => liveConsent.scopes.includes(s))
        : existing.scopes;
      const effectiveMailboxes = liveConsent
        ? existing.mailboxAllowlist.filter((m) => liveConsent.mailboxAllowlist.includes(m))
        : existing.mailboxAllowlist;
      const existingCollectionGrants = await repos.auth.getIdpTokenCollectionGrants(existing.id);
      const effectiveCollectionGrants = liveConsent
        ? intersectCollectionGrantMaps(existingCollectionGrants, liveConsent.collectionGrants)
        : existingCollectionGrants;
      if (effectiveScopes.length === 0 || !effectiveScopes.includes("offline_access")) {
        await repos.ops.revokeTokenFamily(existing.familyId);
        return c.json(
          { error: "invalid_grant", error_description: "OAuth consent no longer permits refresh" },
          400,
        );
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

      const rotation = await repos.auth.rotateAndInsertIdpTokensAtomic(
        existing.id,
        {
          appId: existing.appId,
          userId: user.id,
          sessionId: existing.sessionId,
          tokenType: "access",
          tokenHash: accessHash,
          familyId: existing.familyId,
          audience: existing.audience,
          scopes: effectiveScopes,
          mailboxAllowlist: effectiveMailboxes,
          collectionGrants: effectiveCollectionGrants,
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
          scopes: effectiveScopes,
          mailboxAllowlist: effectiveMailboxes,
          collectionGrants: effectiveCollectionGrants,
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
        scope: effectiveScopes.join(" "),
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
      const audience = resolveOAuthTargetAudience(
        requestedAudience,
        origin,
        true,
        appRecord.clientId ?? appRecord.id,
      );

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

    let userGroupNames: string[] | undefined;
    if (actor.scopes.has("groups")) {
      const { results: grpRows } = await repos.db
        .prepare(
          `SELECT g.display_name
           FROM scim_groups g
           INNER JOIN scim_group_members m ON m.group_id = g.id
           WHERE m.user_id = ?
           ORDER BY g.display_name ASC`,
        )
        .bind(actor.user.id)
        .all<{ display_name: string }>();
      userGroupNames = grpRows.map((r) => r.display_name);
    }

    return c.json({
      sub: actor.user.id,
      ...(actor.scopes.has("email") ? { email: actor.user.email, email_verified: true } : {}),
      ...(actor.scopes.has("profile") ? { name: actor.user.displayName } : {}),
      ...(actor.scopes.has("roles") || actor.scopes.has("profile")
        ? { roles: [actor.user.role] }
        : {}),
      ...(userGroupNames ? { groups: userGroupNames } : {}),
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
    if (
      isAdminOrOwner(actor) &&
      (requireInteractiveSession(actor) || hasScope(actor, "idp:admin"))
    ) {
      return c.json({ apps: apps.map(serializeIdpAppView) });
    }
    const visible: IdpApplicationRecord[] = [];
    for (const a of apps) {
      if (a.disabled) continue;
      if (a.accessPolicy !== "restricted" && a.assignedGroups.length === 0) {
        visible.push(a);
        continue;
      }
      const policy = await enforceAppPolicyForActor(repos, actor, { ...a, mfaPolicy: "optional" });
      if (policy.ok) visible.push(a);
    }
    return c.json({ apps: visible.map(serializeIdpAppView) });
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

    if (
      parsed.data.protocol === "oidc" &&
      parsed.data.clientType === "public" &&
      parsed.data.allowedGrants.includes("client_credentials")
    ) {
      return c.json(
        { error: "Public OAuth clients cannot enable the client_credentials grant" },
        400,
      );
    }

    const effectiveClientType: "confidential" | "public" =
      parsed.data.protocol === "oidc"
        ? (parsed.data.clientType ??
          (parsed.data.allowedGrants.includes("client_credentials") ? "confidential" : "public"))
        : "confidential";

    let rawClientSecret: string | undefined;
    let clientSecretEnvelopeJson: string | null = null;
    if (parsed.data.protocol === "oidc" && effectiveClientType === "confidential") {
      rawClientSecret = generateOpaqueToken("cs", 24);
      clientSecretEnvelopeJson = JSON.stringify({
        v: 1,
        hash: await sha256Hex(rawClientSecret),
      });
    }

    const resolvedAccessPolicy: "all_users" | "restricted" =
      parsed.data.accessPolicy ??
      (parsed.data.assignedGroups.length > 0 ? "restricted" : "all_users");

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
      accessPolicy: resolvedAccessPolicy,
      assignedGroups: parsed.data.assignedGroups,
    });

    await repos.auth.setIdpAppClientType(created.id, effectiveClientType);

    if (parsed.data.serviceUserId) {
      await repos.db
        .prepare("UPDATE idp_applications SET claim_mappings_json = ?, updated_at = ? WHERE id = ?")
        .bind(JSON.stringify({ service_user_id: parsed.data.serviceUserId }), nowIso(), created.id)
        .run();
    }

    await runtime.appendAudit(repos, actor, "idp.apps.create", `app:${created.id}`, "ok", {
      accessPolicy: resolvedAccessPolicy,
    });
    return c.json(
      {
        app: serializeIdpAppView({ ...created, clientType: effectiveClientType }),
        clientId: created.clientId,
        clientType: effectiveClientType,
        ...(rawClientSecret ? { clientSecret: rawClientSecret } : {}),
        raw: { ...created, clientType: effectiveClientType },
      },
      201,
    );
  });

  // POST /api/v1/idp/apps/:id/rotate-secret
  app.post("/api/v1/idp/apps/:id/rotate-secret", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor) || !hasScope(actor, "idp:admin")) {
      return c.json({ error: "Interactive admin session and idp:admin scope required" }, 403);
    }

    const appId = c.req.param("id");
    const existing = await repos.ops.getIdpAppById(appId);
    if (!existing) return c.json({ error: "IdP application not found" }, 404);
    if (existing.protocol !== "oidc") {
      return c.json(
        { error: "Client secret rotation is only supported for OIDC applications" },
        400,
      );
    }

    const currentClientType = await repos.auth.getIdpAppClientType(appId);
    if (currentClientType === "public") {
      return c.json({ error: "Public OAuth clients do not have a client secret" }, 400);
    }

    const newClientSecret = generateOpaqueToken("cs", 24);
    const envelopeJson = JSON.stringify({
      v: 1,
      hash: await sha256Hex(newClientSecret),
    });
    const rotated = await repos.auth.rotateIdpAppClientSecret(appId, envelopeJson);
    if (!rotated) return c.json({ error: "IdP application not found" }, 404);

    await runtime.appendAudit(repos, actor, "idp.apps.rotate_secret", `app:${appId}`);
    return c.json({
      ok: true,
      appId,
      clientId: existing.clientId,
      clientSecret: newClientSecret,
    });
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

    const currentClientType = await repos.auth.getIdpAppClientType(appId);
    const nextClientType = parsed.data.clientType ?? currentClientType;
    if (nextClientType === "public" && nextGrants.includes("client_credentials")) {
      return c.json(
        { error: "Public OAuth clients cannot enable the client_credentials grant" },
        400,
      );
    }

    const existingSecretRow = await repos.db
      .prepare("SELECT client_secret_envelope_json FROM idp_applications WHERE id = ?")
      .bind(appId)
      .first<{ client_secret_envelope_json: string | null }>();
    let provisionedClientSecret: string | undefined;
    let nextClientSecretEnvelopeJson = existingSecretRow?.client_secret_envelope_json ?? null;
    if (
      existing.protocol === "oidc" &&
      nextClientType === "confidential" &&
      !nextClientSecretEnvelopeJson
    ) {
      provisionedClientSecret = generateOpaqueToken("cs", 24);
      nextClientSecretEnvelopeJson = JSON.stringify({
        v: 1,
        hash: await sha256Hex(provisionedClientSecret),
      });
    }

    const nextDisabled =
      parsed.data.disabled !== undefined
        ? parsed.data.disabled
        : parsed.data.enabled !== undefined
          ? !parsed.data.enabled
          : existing.disabled;
    const nextAssignedGroups =
      parsed.data.assignedGroups !== undefined
        ? parsed.data.assignedGroups
        : parsed.data.accessPolicy === "all_users"
          ? []
          : existing.assignedGroups;
    const nextAccessPolicy: "all_users" | "restricted" =
      parsed.data.accessPolicy !== undefined
        ? parsed.data.accessPolicy
        : parsed.data.assignedGroups !== undefined && parsed.data.assignedGroups.length > 0
          ? "restricted"
          : resolveAppAccessPolicy(existing);

    const now = nowIso();
    const updateAppStmt = repos.db
      .prepare(
        `UPDATE idp_applications SET
           name = ?,
           description = ?,
           client_type = ?,
           client_secret_envelope_json = ?,
           launch_url = ?,
           redirect_uris_json = ?,
           allowed_grants_json = ?,
           allowed_scopes_json = ?,
           saml_acs_url = ?,
           saml_entity_id = ?,
           mfa_policy = ?,
           access_policy = ?,
           assigned_groups_json = ?,
           disabled = ?,
           updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        parsed.data.name ?? existing.name,
        parsed.data.description ?? existing.description,
        nextClientType,
        nextClientSecretEnvelopeJson,
        parsed.data.launchUrl ?? existing.launchUrl,
        JSON.stringify(parsed.data.redirectUris ?? existing.redirectUris),
        JSON.stringify(nextGrants),
        JSON.stringify(parsed.data.allowedScopes ?? existing.allowedScopes),
        parsed.data.samlAcsUrl !== undefined ? parsed.data.samlAcsUrl : existing.samlAcsUrl,
        parsed.data.samlEntityId !== undefined ? parsed.data.samlEntityId : existing.samlEntityId,
        parsed.data.mfaPolicy ?? existing.mfaPolicy,
        nextAccessPolicy,
        JSON.stringify(nextAssignedGroups),
        nextDisabled ? 1 : 0,
        now,
        appId,
      );

    let revokedTokens = 0;
    let revokedAuthCodes = 0;
    if (nextDisabled) {
      const batchRes = await repos.db.batch([
        updateAppStmt,
        repos.db
          .prepare("UPDATE idp_tokens SET revoked_at = ? WHERE app_id = ? AND revoked_at IS NULL")
          .bind(now, appId),
        repos.db
          .prepare(
            "UPDATE idp_auth_codes SET consumed_at = ? WHERE app_id = ? AND consumed_at IS NULL",
          )
          .bind(now, appId),
      ]);
      revokedTokens = batchRes[1]?.meta.changes ?? 0;
      revokedAuthCodes = batchRes[2]?.meta.changes ?? 0;
    } else {
      await updateAppStmt.run();
    }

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
    await runtime.appendAudit(repos, actor, "idp.apps.update", `app:${appId}`, "ok", {
      disabled: updated.disabled,
      accessPolicy: updated.accessPolicy,
      revokedTokens,
      revokedAuthCodes,
      provisionedClientSecret: Boolean(provisionedClientSecret),
    });
    return c.json({
      app: serializeIdpAppView({ ...updated, clientType: nextClientType }),
      raw: { ...updated, clientType: nextClientType },
      ...(provisionedClientSecret ? { clientSecret: provisionedClientSecret } : {}),
      ...(nextDisabled ? { revokedTokens, revokedAuthCodes } : {}),
    });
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

  // SAML 2.0 Service Provider Metadata (for configuring Tower as an SP against an external IdP)
  const handleSamlSpMetadata = async (c: Context) => {
    const reqUrl = new URL(c.req.url);
    const origin = reqUrl.origin;
    const providerIdParam = (
      c.req.param("providerId") ??
      reqUrl.searchParams.get("providerId") ??
      ""
    ).trim();
    const entityId = `${origin}/saml/metadata`;

    let acsLocations: string[] = [];
    if (providerIdParam) {
      const repos = await runtime.getRepos();
      if (!repos) return c.json({ error: "D1 unavailable" }, 503);
      const provider = await repos.auth.getUpstreamProvider(providerIdParam);
      if (provider?.protocol !== "saml2") {
        return c.json({ error: "Upstream SAML provider not found" }, 404);
      }
      acsLocations = [`${origin}/saml/sso/${provider.id}/acs`];
    } else {
      const repos = await runtime.getRepos();
      if (repos) {
        const samlProviders = (await repos.auth.listUpstreamProviders(true)).filter(
          (p) => p.protocol === "saml2",
        );
        if (samlProviders.length > 0) {
          acsLocations = samlProviders.map((p) => `${origin}/saml/sso/${p.id}/acs`);
        }
      }
      if (acsLocations.length === 0) {
        acsLocations = [`${origin}/saml/sso/{providerId}/acs`];
      }
    }

    const acsElements = acsLocations.map(
      (loc, idx) =>
        `    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${escapeXml(loc)}" index="${idx}"${idx === 0 ? ' isDefault="true"' : ""}/>`,
    );

    const xml = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${escapeXml(entityId)}">`,
      '  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">',
      "    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>",
      "    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>",
      ...acsElements,
      "  </md:SPSSODescriptor>",
      "</md:EntityDescriptor>",
    ].join("\n");
    return c.text(xml, 200, { "Content-Type": "application/samlmetadata+xml; charset=utf-8" });
  };

  app.get("/saml/sp/metadata", handleSamlSpMetadata);
  app.get("/saml/sp/metadata/:providerId", handleSamlSpMetadata);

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
    const signingCertificatePem = await runtime.getSigningX509CertPem(reqUrl.hostname);
    const { results: samlGroupRows } = await repos.db
      .prepare(
        `SELECT g.display_name
         FROM scim_groups g
         INNER JOIN scim_group_members m ON m.group_id = g.id
         WHERE m.user_id = ?
         ORDER BY g.display_name ASC`,
      )
      .bind(actor.user.id)
      .all<{ display_name: string }>();
    const samlGroups =
      samlGroupRows.length > 0 ? samlGroupRows.map((r) => r.display_name) : [actor.user.role];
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
      groups: samlGroups,
      authnContextClassRef,
      signingKey: keyPair.privateJwk,
      signingCertificatePem,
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

  // SAML 2.0 Single Logout
  // GET /saml/slo NEVER revokes the browser session (CSRF defense); renders confirmation form or 405.
  app.get("/saml/slo", async (c) => {
    const reqUrl = new URL(c.req.url);
    const rawRelayState = (
      reqUrl.searchParams.get("RelayState") ??
      reqUrl.searchParams.get("relayState") ??
      ""
    ).trim();

    let safeRelayState = "";
    if (rawRelayState) {
      const resolved = await resolveSafePostLogoutRedirect(
        reqUrl.origin,
        rawRelayState,
        "",
        null,
        undefined,
        false,
      );
      if (resolved) {
        safeRelayState = resolved;
      }
    }

    const accept = (c.req.header("Accept") ?? "").toLowerCase();
    if (accept.includes("application/json") && !isBrowserHtmlRequest(c)) {
      c.header("Allow", "POST");
      return c.json(
        { error: "POST required for SAML Single Logout", code: "METHOD_NOT_ALLOWED" },
        405,
      );
    }

    const html = buildLogoutConfirmHtml({
      action: "/saml/slo",
      title: "Sign out (SAML Single Logout)",
      hiddenFields: {
        RelayState: safeRelayState,
      },
    });
    return c.body(html, 200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; form-action 'self'",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
    });
  });

  // POST /saml/slo (CSRF-protected by exact-origin middleware in index.ts)
  app.post("/saml/slo", async (c) => {
    const repos = await runtime.getRepos();
    const env = runtime.getEnv();
    const reqUrl = new URL(c.req.url);
    const params = await parseFormOrJson(c);

    if (repos) {
      const actor = await runtime.resolveActor(c, repos);
      if (actor?.session) {
        await repos.auth.revokeSession(actor.session.id, actor.user.id);
        await notifySessionRevoked(env, actor.user.id, actor.session.id);
        await runtime.appendAudit(repos, actor, "idp.saml.slo", `session:${actor.session.id}`);
      }
    }
    clearSessionCookie(c, env);

    const relayState = (params.RelayState ?? params.relayState ?? "").trim();
    if (relayState) {
      const safeTarget = await resolveSafePostLogoutRedirect(
        reqUrl.origin,
        relayState,
        "",
        null,
        undefined,
        false,
      );
      if (safeTarget) {
        return c.redirect(safeTarget, 302);
      }
    }
    if (isBrowserHtmlRequest(c)) {
      return c.redirect(`${reqUrl.origin}/login`, 302);
    }
    return c.json({ ok: true });
  });

  // ============================================================================
  // Upstream Enterprise SSO (Admin CRUD + OIDC SP + SAML 2.0 SP)
  // ============================================================================

  app.get("/api/v1/admin/upstream-sso", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const providers = await repos.auth.listUpstreamProviders();
    return c.json({ providers: providers.map(toSafeUpstreamProviderView) });
  });

  app.post("/api/v1/admin/upstream-sso", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const parsed = createUpstreamSsoProviderSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid upstream SSO provider payload", details: parsed.error.flatten() },
        400,
      );
    }

    if (!isSafeHttpsUrl(parsed.data.issuerUrl, { requirePort443: false })) {
      return c.json({ error: "issuerUrl must be a safe public HTTPS URL" }, 400);
    }
    if (parsed.data.jwksUri && !isSafeHttpsUrl(parsed.data.jwksUri, { requirePort443: false })) {
      return c.json({ error: "jwksUri must be a safe public HTTPS URL" }, 400);
    }

    const samlCerts = parsed.data.samlCerts ?? parsed.data.pinnedCertificatesPem ?? [];
    if (parsed.data.protocol === "oidc") {
      if (!parsed.data.clientId) {
        return c.json({ error: "clientId is required for OIDC upstream providers" }, 400);
      }
    } else {
      if (samlCerts.length === 0) {
        return c.json(
          { error: "At least one pinned X.509 PEM certificate is required for SAML 2.0 providers" },
          400,
        );
      }
      for (const cert of samlCerts) {
        if (!isValidPemCert(cert)) {
          return c.json({ error: "Invalid PEM-encoded X.509 certificate in samlCerts" }, 400);
        }
      }
      if (parsed.data.samlMetadataXml) {
        try {
          assertSafeSamlXml(parsed.data.samlMetadataXml, 131_072);
        } catch (err) {
          return c.json(
            { error: err instanceof Error ? err.message : "Unsafe SAML metadata XML" },
            400,
          );
        }
      }
    }

    const providerId = createId("usp");
    let clientSecretEnvelopeJson: string | null = null;
    if (parsed.data.clientSecret) {
      const encKey = await runtime.getEncryptionKey();
      const sealed = await sealAesGcm(
        encKey,
        "kek_v1",
        parsed.data.clientSecret,
        `upstream_sso:${providerId}`,
      );
      clientSecretEnvelopeJson = JSON.stringify(sealed);
    }

    const created = await repos.auth.createUpstreamProvider({
      id: providerId,
      name: parsed.data.name,
      protocol: parsed.data.protocol,
      issuerUrl: parsed.data.issuerUrl,
      clientId: parsed.data.clientId ?? null,
      clientSecretEnvelopeJson,
      jwksUri: parsed.data.jwksUri ?? null,
      samlMetadataXml: parsed.data.samlMetadataXml ?? null,
      samlCerts,
      enabled: parsed.data.enabled,
      autoProvision: parsed.data.autoProvision,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "admin.upstream_sso.create",
      `provider:${created.id}`,
      "ok",
      {
        protocol: created.protocol,
        autoProvision: created.autoProvision,
      },
    );

    return c.json({ provider: toSafeUpstreamProviderView(created) }, 201);
  });

  app.patch("/api/v1/admin/upstream-sso/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const providerId = c.req.param("id");
    const existing = await repos.auth.getUpstreamProvider(providerId);
    if (!existing) {
      return c.json({ error: "Upstream SSO provider not found" }, 404);
    }

    const parsed = updateUpstreamSsoProviderSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid upstream SSO provider update", details: parsed.error.flatten() },
        400,
      );
    }

    if (
      parsed.data.issuerUrl &&
      !isSafeHttpsUrl(parsed.data.issuerUrl, { requirePort443: false })
    ) {
      return c.json({ error: "issuerUrl must be a safe public HTTPS URL" }, 400);
    }
    if (parsed.data.jwksUri && !isSafeHttpsUrl(parsed.data.jwksUri, { requirePort443: false })) {
      return c.json({ error: "jwksUri must be a safe public HTTPS URL" }, 400);
    }

    const nextSamlCerts = parsed.data.samlCerts ?? parsed.data.pinnedCertificatesPem;
    if (nextSamlCerts !== undefined) {
      if (existing.protocol === "saml2" && nextSamlCerts.length === 0) {
        return c.json(
          { error: "At least one pinned X.509 PEM certificate is required for SAML 2.0 providers" },
          400,
        );
      }
      for (const cert of nextSamlCerts) {
        if (!isValidPemCert(cert)) {
          return c.json({ error: "Invalid PEM-encoded X.509 certificate in samlCerts" }, 400);
        }
      }
    }

    if (parsed.data.samlMetadataXml) {
      try {
        assertSafeSamlXml(parsed.data.samlMetadataXml, 131_072);
      } catch (err) {
        return c.json(
          { error: err instanceof Error ? err.message : "Unsafe SAML metadata XML" },
          400,
        );
      }
    }

    let clientSecretEnvelopeJson: string | null | undefined;
    if (parsed.data.clientSecret === null) {
      clientSecretEnvelopeJson = null;
    } else if (typeof parsed.data.clientSecret === "string") {
      const encKey = await runtime.getEncryptionKey();
      const sealed = await sealAesGcm(
        encKey,
        "kek_v1",
        parsed.data.clientSecret,
        `upstream_sso:${providerId}`,
      );
      clientSecretEnvelopeJson = JSON.stringify(sealed);
    }

    const updated = await repos.auth.updateUpstreamProvider(providerId, {
      name: parsed.data.name,
      issuerUrl: parsed.data.issuerUrl,
      clientId: parsed.data.clientId,
      clientSecretEnvelopeJson,
      jwksUri: parsed.data.jwksUri,
      samlMetadataXml: parsed.data.samlMetadataXml,
      samlCerts: nextSamlCerts,
      enabled: parsed.data.enabled,
      autoProvision: parsed.data.autoProvision,
    });
    if (!updated) {
      return c.json({ error: "Upstream SSO provider not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "admin.upstream_sso.update", `provider:${providerId}`);
    return c.json({ provider: toSafeUpstreamProviderView(updated) });
  });

  app.delete("/api/v1/admin/upstream-sso/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const providerId = c.req.param("id");
    const deleted = await repos.auth.deleteUpstreamProvider(providerId);
    if (!deleted) {
      return c.json({ error: "Upstream SSO provider not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "admin.upstream_sso.delete", `provider:${providerId}`);
    return c.json({ ok: true, deletedId: providerId });
  });

  // Upstream SSO Group Bindings CRUD: GET/POST/DELETE /api/v1/admin/upstream-sso/:id/bindings
  app.get("/api/v1/admin/upstream-sso/:id/bindings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const providerId = c.req.param("id");
    const provider = await repos.auth.getUpstreamProvider(providerId);
    if (!provider) {
      return c.json({ error: "Upstream SSO provider not found" }, 404);
    }

    const bindings = await repos.auth.listUpstreamGroupBindings(providerId);
    return c.json({ bindings });
  });

  app.post("/api/v1/admin/upstream-sso/:id/bindings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const providerId = c.req.param("id");
    const provider = await repos.auth.getUpstreamProvider(providerId);
    if (!provider) {
      return c.json({ error: "Upstream SSO provider not found" }, 404);
    }

    const parsed = createUpstreamSsoBindingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid upstream SSO binding payload", details: parsed.error.flatten() },
        400,
      );
    }

    if (
      parsed.data.targetType === "role" &&
      !(PRESET_ROLES as readonly string[]).includes(parsed.data.targetId)
    ) {
      return c.json({ error: `Invalid target role: ${parsed.data.targetId}` }, 400);
    }

    try {
      const binding = await repos.auth.createUpstreamGroupBinding({
        providerId,
        externalGroup: parsed.data.externalGroup,
        targetType: parsed.data.targetType,
        targetId: parsed.data.targetId,
        accessLevel: parsed.data.accessLevel,
      });

      await runtime.appendAudit(
        repos,
        actor,
        "admin.upstream_sso.bindings.create",
        `binding:${binding.id}`,
        "ok",
        {
          providerId,
          externalGroup: binding.externalGroup,
          targetType: binding.targetType,
          targetId: binding.targetId,
        },
      );
      return c.json({ binding }, 201);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE constraint failed|SQLITE_CONSTRAINT/i.test(msg)) {
        return c.json({ error: "Upstream SSO group binding already exists" }, 409);
      }
      throw err;
    }
  });

  app.delete("/api/v1/admin/upstream-sso/:id/bindings/:bindingId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const providerId = c.req.param("id");
    const bindingId = c.req.param("bindingId");
    const deleted = await repos.auth.deleteUpstreamGroupBinding(providerId, bindingId);
    if (!deleted) {
      return c.json({ error: "Upstream SSO group binding not found" }, 404);
    }

    await runtime.appendAudit(
      repos,
      actor,
      "admin.upstream_sso.bindings.delete",
      `binding:${bindingId}`,
      "ok",
      { providerId },
    );
    return c.json({ ok: true, deletedId: bindingId });
  });

  // Public OIDC SP Start: GET /oauth/sso/:providerId/start
  app.get("/oauth/sso/:providerId/start", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const providerId = c.req.param("providerId");
    const env = runtime.getEnv();
    const clientIp = extractTrustedClientIp(c, env) ?? "unknown";
    const ipProviderLimit = runtime.reserveLoginAttempt(
      `sso_start:ip:${clientIp}:${providerId}`,
      20,
      5 * 60_000,
    );
    const ipGlobalLimit = runtime.reserveLoginAttempt(`sso_start:ip:${clientIp}`, 40, 5 * 60_000);
    if (!ipProviderLimit.allowed || !ipGlobalLimit.allowed) {
      return c.json(
        { error: "Too many SSO sign-in attempts. Please try again later.", code: "RATE_LIMITED" },
        429,
      );
    }

    const provider = await repos.auth.getUpstreamProvider(providerId);
    if (!provider?.enabled || provider.protocol !== "oidc" || !provider.clientId) {
      return c.json({ error: "Upstream OIDC provider not found or disabled" }, 404);
    }

    const fetchImpl = runtime.getImageFetch();
    let discovery: Awaited<ReturnType<typeof discoverOidcProvider>>;
    try {
      discovery = await discoverOidcProvider(provider.issuerUrl, fetchImpl);
    } catch (err) {
      return c.json(
        {
          error: err instanceof UpstreamSsoError ? err.message : "OIDC provider discovery failed",
          code: "UPSTREAM_OIDC_DISCOVERY_FAILED",
        },
        502,
      );
    }

    await repos.auth.pruneExpiredUpstreamSsoStates();

    const pkce = await generatePkcePair();
    const rawState = generateOpaqueToken("st", 24);
    const txNonce = generateOpaqueToken("tx", 24);
    const nonce = generateOpaqueToken("nc", 24);
    const stateHash = await sha256Hex(`oidc:${provider.id}:${rawState}:${txNonce}`);
    const redirectAfter = sanitizeRelativeRedirectPath(
      c.req.query("next") ?? c.req.query("redirect"),
    );
    const expiresAt = new Date(Date.now() + 10 * 60_000).toISOString();

    await repos.auth.createUpstreamSsoState({
      providerId: provider.id,
      protocol: "oidc",
      stateHash,
      nonce,
      codeVerifier: pkce.verifier,
      redirectAfter,
      expiresAt,
    });

    const origin = new URL(c.req.url).origin;
    const callbackPath = `/oauth/sso/${provider.id}/callback`;
    const redirectUri = `${origin}${callbackPath}`;
    let authUrl: string;
    try {
      authUrl = buildUpstreamOidcAuthUrl({
        authorizationEndpoint: discovery.authorization_endpoint,
        clientId: provider.clientId,
        redirectUri,
        state: rawState,
        nonce,
        codeChallenge: pkce.challenge,
        scopes: ["openid", "profile", "email"],
      });
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : "Failed to build OIDC authorization URL" },
        400,
      );
    }

    setUpstreamSsoTxCookie(c, txNonce, { path: callbackPath, crossSitePost: false });
    return c.redirect(authUrl, 302);
  });

  // Public OIDC SP Callback: GET /oauth/sso/:providerId/callback
  app.get("/oauth/sso/:providerId/callback", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const providerId = c.req.param("providerId");
    const provider = await repos.auth.getUpstreamProvider(providerId);
    if (!provider?.enabled || provider.protocol !== "oidc" || !provider.clientId) {
      return c.json({ error: "Upstream OIDC provider not found or disabled" }, 404);
    }

    const url = new URL(c.req.url);
    const callbackPath = `/oauth/sso/${provider.id}/callback`;
    const errParam = url.searchParams.get("error");
    if (errParam) {
      return c.json(
        {
          error: "upstream_sso_error",
          error_description: url.searchParams.get("error_description") ?? errParam,
        },
        400,
      );
    }

    const code = (url.searchParams.get("code") ?? "").trim();
    const state = (url.searchParams.get("state") ?? "").trim();
    if (!code || !state) {
      return c.json({ error: "Missing code or state parameter" }, 400);
    }

    // Bind callback to the originating browser transaction cookie BEFORE consuming DB state
    const txNonce = getCookieValue(c, UPSTREAM_SSO_TX_COOKIE_NAME);
    if (!txNonce) {
      await runtime.appendAudit(
        repos,
        null,
        "auth.sso.oidc.callback",
        `provider:${provider.id}`,
        "denied",
        { reason: "missing_tx_cookie" },
      );
      return c.json({ error: "Missing SSO browser transaction cookie" }, 401);
    }

    const boundStateHash = await sha256Hex(`oidc:${provider.id}:${state}:${txNonce}`);
    const ssoState = await repos.auth.consumeUpstreamSsoState(boundStateHash);
    if (!ssoState || ssoState.providerId !== provider.id || ssoState.protocol !== "oidc") {
      await runtime.appendAudit(
        repos,
        null,
        "auth.sso.oidc.callback",
        `provider:${provider.id}`,
        "denied",
        {
          reason: "invalid_or_expired_state",
        },
      );
      return c.json({ error: "Invalid, expired, or already used SSO state" }, 401);
    }

    const fetchImpl = runtime.getImageFetch();
    let discovery: Awaited<ReturnType<typeof discoverOidcProvider>>;
    try {
      discovery = await discoverOidcProvider(provider.issuerUrl, fetchImpl);
    } catch (err) {
      return c.json(
        {
          error: err instanceof UpstreamSsoError ? err.message : "OIDC discovery failed",
          code: "UPSTREAM_OIDC_DISCOVERY_FAILED",
        },
        502,
      );
    }

    let clientSecret: string | null = null;
    if (provider.clientSecretEnvelopeJson) {
      try {
        clientSecret = await runtime.openWithKekRing(
          provider.clientSecretEnvelopeJson,
          `upstream_sso:${provider.id}`,
        );
      } catch {
        return c.json({ error: "Failed to decrypt upstream OIDC client secret" }, 503);
      }
    }

    const origin = url.origin;
    const redirectUri = `${origin}${callbackPath}`;
    const tokenForm = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: provider.clientId,
      code_verifier: ssoState.codeVerifier,
    });
    if (clientSecret) {
      tokenForm.set("client_secret", clientSecret);
    }

    let tokenResponse: Response;
    try {
      tokenResponse = await fetchImpl(discovery.token_endpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
        body: tokenForm.toString(),
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      });
    } catch {
      return c.json({ error: "Failed to exchange authorization code with upstream IdP" }, 502);
    }

    if (!tokenResponse.ok) {
      await tokenResponse.body?.cancel().catch(() => {});
      return c.json(
        { error: `Upstream token exchange failed (HTTP ${tokenResponse.status})` },
        401,
      );
    }

    const boundedTokenBody = await readResponseTextWithLimit(
      tokenResponse,
      UPSTREAM_SSO_MAX_BODY_BYTES,
    );
    if (!boundedTokenBody.ok) {
      return c.json({ error: boundedTokenBody.error }, 502);
    }

    let tokenJson: { id_token?: unknown } | null = null;
    try {
      tokenJson = JSON.parse(boundedTokenBody.text) as { id_token?: unknown };
    } catch {
      tokenJson = null;
    }
    const idToken = typeof tokenJson?.id_token === "string" ? tokenJson.id_token.trim() : "";
    if (!idToken) {
      return c.json({ error: "Upstream IdP token response did not include an id_token" }, 401);
    }

    const jwksUrl = provider.jwksUri || discovery.jwks_uri;
    if (!isSafeHttpsUrl(jwksUrl, { requirePort443: false })) {
      return c.json({ error: "Upstream JWKS URI failed SSRF safety validation" }, 400);
    }

    let jwksResponse: Response;
    try {
      jwksResponse = await fetchImpl(jwksUrl, {
        method: "GET",
        headers: { Accept: "application/json" },
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      });
    } catch {
      return c.json({ error: "Failed to fetch upstream JWKS" }, 502);
    }
    if (!jwksResponse.ok) {
      await jwksResponse.body?.cancel().catch(() => {});
      return c.json({ error: `Upstream JWKS fetch failed (HTTP ${jwksResponse.status})` }, 502);
    }

    const boundedJwksBody = await readResponseTextWithLimit(
      jwksResponse,
      UPSTREAM_SSO_MAX_BODY_BYTES,
    );
    if (!boundedJwksBody.ok) {
      return c.json({ error: boundedJwksBody.error }, 502);
    }

    let jwks: { keys?: JsonWebKey[] } | null = null;
    try {
      jwks = JSON.parse(boundedJwksBody.text) as { keys?: JsonWebKey[] };
    } catch {
      jwks = null;
    }
    if (!jwks || !Array.isArray(jwks.keys)) {
      return c.json({ error: "Upstream JWKS payload is invalid" }, 502);
    }
    if (jwks.keys.length > UPSTREAM_OIDC_MAX_JWKS_KEYS) {
      return c.json(
        {
          error: `Upstream JWKS exceeds maximum allowed key count (${UPSTREAM_OIDC_MAX_JWKS_KEYS})`,
        },
        502,
      );
    }

    let verified: Awaited<ReturnType<typeof verifyUpstreamOidcIdToken>>;
    try {
      verified = await verifyUpstreamOidcIdToken({
        idToken,
        jwks: { keys: jwks.keys },
        expectedIssuer: discovery.issuer,
        expectedAudience: provider.clientId,
        expectedNonce: ssoState.nonce,
      });
    } catch (err) {
      await runtime.appendAudit(
        repos,
        null,
        "auth.sso.oidc.callback",
        `provider:${provider.id}`,
        "denied",
        {
          reason: err instanceof Error ? err.message : "id_token_verification_failed",
        },
      );
      return c.json(
        {
          error: err instanceof UpstreamSsoError ? err.message : "ID token verification failed",
          code: "INVALID_ID_TOKEN",
        },
        401,
      );
    }

    const resolved = await resolveOrProvisionUpstreamUser(repos, provider, {
      sub: verified.sub,
      email: verified.email,
      displayName: verified.name,
      emailVerified: verified.emailVerified,
    });
    if (!resolved.ok) {
      await runtime.appendAudit(
        repos,
        null,
        "auth.sso.oidc.callback",
        `provider:${provider.id}`,
        "denied",
        {
          reason: resolved.error,
        },
      );
      return c.json({ error: resolved.error }, resolved.status);
    }

    const amr = verified.amr && verified.amr.length > 0 ? [...verified.amr, "sso"] : ["sso"];
    const session = await mintUpstreamSsoSession(c, runtime, repos, resolved.user, amr);
    clearUpstreamSsoTxCookie(c, { path: callbackPath, crossSitePost: false });
    await runtime.appendAudit(
      repos,
      {
        kind: "session",
        user: resolved.user,
        session,
        scopes: new Set(),
        mailboxAllowlist: null,
        collectionGrants: null,
        mfaMethods: session.mfaMethods,
      },
      "auth.sso.oidc.login",
      `provider:${provider.id}`,
      "ok",
      { provisioned: resolved.provisioned },
    );

    return c.redirect(sanitizeRelativeRedirectPath(ssoState.redirectAfter), 302);
  });

  // Public SAML 2.0 SP Start: GET /saml/sso/:providerId/start
  app.get("/saml/sso/:providerId/start", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const providerId = c.req.param("providerId");
    const env = runtime.getEnv();
    const clientIp = extractTrustedClientIp(c, env) ?? "unknown";
    const ipProviderLimit = runtime.reserveLoginAttempt(
      `sso_start:ip:${clientIp}:${providerId}`,
      20,
      5 * 60_000,
    );
    const ipGlobalLimit = runtime.reserveLoginAttempt(`sso_start:ip:${clientIp}`, 40, 5 * 60_000);
    if (!ipProviderLimit.allowed || !ipGlobalLimit.allowed) {
      return c.json(
        { error: "Too many SSO sign-in attempts. Please try again later.", code: "RATE_LIMITED" },
        429,
      );
    }

    const provider = await repos.auth.getUpstreamProvider(providerId);
    if (!provider?.enabled || provider.protocol !== "saml2") {
      return c.json({ error: "Upstream SAML provider not found or disabled" }, 404);
    }

    const origin = new URL(c.req.url).origin;
    const acsPath = `/saml/sso/${provider.id}/acs`;
    const acsUrl = `${origin}${acsPath}`;
    const destination =
      extractSamlSsoLocationFromMetadata(provider.samlMetadataXml) ?? provider.issuerUrl;
    const requestId = `_${createId("srq").replace(/[^A-Za-z0-9._-]/g, "")}`;
    const rawRelayState = generateOpaqueToken("rs", 24);
    const txNonce = generateOpaqueToken("tx", 24);
    const redirectAfter = sanitizeRelativeRedirectPath(
      c.req.query("next") ?? c.req.query("redirect"),
    );

    let built: ReturnType<typeof buildUpstreamSamlAuthnRequest>;
    try {
      built = buildUpstreamSamlAuthnRequest({
        id: requestId,
        issuer: `${origin}/saml/metadata`,
        acsUrl,
        destination,
      });
    } catch (err) {
      return c.json(
        {
          error:
            err instanceof UpstreamSsoError ? err.message : "Failed to build SAML AuthnRequest",
        },
        400,
      );
    }

    await repos.auth.pruneExpiredUpstreamSsoStates();

    await repos.auth.createUpstreamSsoState({
      providerId: provider.id,
      protocol: "saml2",
      stateHash: await sha256Hex(`saml2:${provider.id}:${rawRelayState}:${txNonce}`),
      nonce: requestId,
      codeVerifier: "",
      redirectAfter,
      expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
    });

    setUpstreamSsoTxCookie(c, txNonce, { path: acsPath, crossSitePost: true });
    const redirectUrl = new URL(built.redirectUrl);
    redirectUrl.searchParams.set("RelayState", rawRelayState);
    return c.redirect(redirectUrl.toString(), 302);
  });

  // Public SAML 2.0 SP ACS: POST /saml/sso/:providerId/acs
  app.post("/saml/sso/:providerId/acs", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const providerId = c.req.param("providerId");
    const provider = await repos.auth.getUpstreamProvider(providerId);
    if (!provider?.enabled || provider.protocol !== "saml2" || provider.samlCerts.length === 0) {
      return c.json({ error: "Upstream SAML provider not found or misconfigured" }, 404);
    }

    // Stream-bound ACS request body BEFORE parsing or base64 decoding (<= 256 KiB)
    const boundedBody = await readRequestTextWithLimit(c.req.raw, UPSTREAM_SSO_MAX_BODY_BYTES);
    if (!boundedBody.ok) {
      return c.json({ error: boundedBody.error, code: "PAYLOAD_TOO_LARGE" }, 413);
    }

    const ct = (c.req.header("Content-Type") ?? "").toLowerCase();
    const params: Record<string, string> = {};
    if (ct.includes("application/json")) {
      try {
        const raw = JSON.parse(boundedBody.text) as Record<string, unknown>;
        if (raw && typeof raw === "object" && !Array.isArray(raw)) {
          for (const [k, v] of Object.entries(raw)) {
            if (v !== undefined && v !== null) params[k] = String(v);
          }
        }
      } catch {
        return c.json({ error: "Malformed JSON payload" }, 400);
      }
    } else {
      const formParams = new URLSearchParams(boundedBody.text);
      for (const [k, v] of formParams.entries()) {
        params[k] = v;
      }
    }

    const samlResponseBase64 = (params.SAMLResponse ?? params.samlResponse ?? "").trim();
    const relayState = (params.RelayState ?? params.relayState ?? "").trim();
    if (!samlResponseBase64) {
      return c.json({ error: "Missing SAMLResponse parameter" }, 400);
    }
    if (!relayState) {
      return c.json({ error: "Missing RelayState for SP-initiated SAML ACS" }, 400);
    }

    // Bind ACS to the originating browser transaction cookie BEFORE consuming DB state
    const txNonce = getCookieValue(c, UPSTREAM_SSO_TX_COOKIE_NAME);
    if (!txNonce) {
      await runtime.appendAudit(
        repos,
        null,
        "auth.sso.saml.acs",
        `provider:${provider.id}`,
        "denied",
        { reason: "missing_tx_cookie" },
      );
      return c.json({ error: "Missing SSO browser transaction cookie" }, 401);
    }

    const boundStateHash = await sha256Hex(`saml2:${provider.id}:${relayState}:${txNonce}`);
    const ssoState = await repos.auth.consumeUpstreamSsoState(boundStateHash);
    if (!ssoState || ssoState.providerId !== provider.id || ssoState.protocol !== "saml2") {
      await runtime.appendAudit(
        repos,
        null,
        "auth.sso.saml.acs",
        `provider:${provider.id}`,
        "denied",
        {
          reason: "invalid_or_replayed_relay_state",
        },
      );
      return c.json({ error: "Invalid, expired, or already used SAML RelayState" }, 401);
    }

    const origin = new URL(c.req.url).origin;
    const acsPath = `/saml/sso/${provider.id}/acs`;
    const expectedAcsUrl = `${origin}${acsPath}`;
    const expectedAudience = `${origin}/saml/metadata`;

    let verified: Awaited<ReturnType<typeof parseAndVerifyUpstreamSamlResponse>>;
    try {
      verified = await parseAndVerifyUpstreamSamlResponse({
        samlResponseBase64,
        expectedAcsUrl,
        expectedAudience,
        expectedInResponseTo: ssoState.nonce || undefined,
        pinnedCertsPem: provider.samlCerts,
      });
    } catch (err) {
      await runtime.appendAudit(
        repos,
        null,
        "auth.sso.saml.acs",
        `provider:${provider.id}`,
        "denied",
        {
          reason: err instanceof Error ? err.message : "saml_verification_failed",
        },
      );
      return c.json(
        {
          error:
            err instanceof UpstreamSsoError ? err.message : "SAML response verification failed",
          code: "INVALID_SAML_RESPONSE",
        },
        401,
      );
    }

    const resolved = await resolveOrProvisionUpstreamUser(repos, provider, {
      sub: verified.nameId,
      email: verified.email,
      displayName: verified.displayName,
      emailVerified: true,
    });
    if (!resolved.ok) {
      await runtime.appendAudit(
        repos,
        null,
        "auth.sso.saml.acs",
        `provider:${provider.id}`,
        "denied",
        {
          reason: resolved.error,
        },
      );
      return c.json({ error: resolved.error }, resolved.status);
    }

    const session = await mintUpstreamSsoSession(c, runtime, repos, resolved.user, ["sso"]);
    clearUpstreamSsoTxCookie(c, { path: acsPath, crossSitePost: true });
    await runtime.appendAudit(
      repos,
      {
        kind: "session",
        user: resolved.user,
        session,
        scopes: new Set(),
        mailboxAllowlist: null,
        collectionGrants: null,
        mfaMethods: session.mfaMethods,
      },
      "auth.sso.saml.login",
      `provider:${provider.id}`,
      "ok",
      { provisioned: resolved.provisioned },
    );

    return c.redirect(sanitizeRelativeRedirectPath(ssoState.redirectAfter), 302);
  });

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
        isBootstrapAdmin: false,
        mfaRequired: false,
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
    // Enforce GDPR erased-address reservation on SCIM user provisioning
    let isErasedReserved = await repos.ops.isAddressErasedReserved(await sha256Hex(email));
    if (!isErasedReserved) {
      try {
        const ring = await runtime.getEncryptionKeyRing();
        for (const key of ring.keys) {
          if (await repos.ops.isAddressErasedReserved(await computeAddressHmac(email, key))) {
            isErasedReserved = true;
            break;
          }
        }
      } catch {
        // Ignore if KEK unavailable; sha256 check above already ran
      }
    }
    if (isErasedReserved) {
      await runtime.appendAudit(repos, actor, "scim.users.create", "erased_reserved", "denied", {
        reason: "address_erased_reserved",
      });
      return c.json(
        {
          schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"],
          status: "409",
          scimType: "uniqueness",
          code: "ADDRESS_ERASED_RESERVED",
          detail: "Email address is reserved due to GDPR erasure",
        },
        409,
      );
    }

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

    const boundedBody = await readRequestTextWithLimit(c.req.raw, SCIM_PATCH_MAX_BODY_BYTES);
    if (!boundedBody.ok) {
      return scimErrorResponse(c, 413, boundedBody.error);
    }
    let rawJson: unknown = null;
    try {
      rawJson = JSON.parse(boundedBody.text);
    } catch {
      rawJson = null;
    }

    const parsed = scimGroupSchema.safeParse(rawJson);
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

    await repos.auth.reconcileScimGrantsForGroup(id, actor.user.id);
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

  // GET /scim/v2/Groups/:id
  app.get("/scim/v2/Groups/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }

    const groupId = c.req.param("id");
    const group = await repos.auth.getScimGroupById(groupId);
    if (!group) {
      return scimErrorResponse(c, 404, "Group not found");
    }

    const origin = new URL(c.req.url).origin;
    const body = formatScimGroup(group, origin);
    c.header("ETag", group.etag);
    return c.json(body);
  });

  // PUT /scim/v2/Groups/:id
  app.put("/scim/v2/Groups/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }
    const { actor } = scimAuth;

    const groupId = c.req.param("id");
    const existing = await repos.auth.getScimGroupById(groupId);
    if (!existing) {
      return scimErrorResponse(c, 404, "Group not found");
    }

    const boundedBody = await readRequestTextWithLimit(c.req.raw, SCIM_PATCH_MAX_BODY_BYTES);
    if (!boundedBody.ok) {
      return scimErrorResponse(c, 413, boundedBody.error);
    }
    let rawJson: unknown = null;
    try {
      rawJson = JSON.parse(boundedBody.text);
    } catch {
      rawJson = null;
    }

    const parsed = scimGroupSchema.safeParse(rawJson);
    if (!parsed.success) {
      return scimErrorResponse(c, 400, "Invalid SCIM Group payload");
    }

    const validMembers = await filterValidUserIds(
      repos,
      parsed.data.members.map((m) => m.value),
    );
    const updated = await repos.auth.updateScimGroup(groupId, {
      displayName: parsed.data.displayName,
      externalId: parsed.data.externalId ?? null,
      members: validMembers,
    });
    if (!updated) {
      return scimErrorResponse(c, 404, "Group not found");
    }

    await repos.auth.reconcileScimGrantsForGroup(groupId, actor.user.id, existing.members);
    await runtime.appendAudit(repos, actor, "scim.groups.put", `group:${groupId}`);
    const origin = new URL(c.req.url).origin;
    const body = formatScimGroup(updated, origin);
    c.header("ETag", updated.etag);
    return c.json(body);
  });

  // PATCH /scim/v2/Groups/:id
  app.patch("/scim/v2/Groups/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }
    const { actor } = scimAuth;

    const groupId = c.req.param("id");
    const existing = await repos.auth.getScimGroupById(groupId);
    if (!existing) {
      return scimErrorResponse(c, 404, "Group not found");
    }

    // Stream-bound PATCH body BEFORE JSON parsing (<= 256 KiB)
    const boundedBody = await readRequestTextWithLimit(c.req.raw, SCIM_PATCH_MAX_BODY_BYTES);
    if (!boundedBody.ok) {
      return scimErrorResponse(c, 413, boundedBody.error);
    }
    let rawJson: unknown = null;
    try {
      rawJson = JSON.parse(boundedBody.text);
    } catch {
      rawJson = null;
    }

    const parsed = scimPatchOpSchema.safeParse(rawJson);
    if (!parsed.success) {
      return scimErrorResponse(c, 400, "Invalid SCIM PatchOp payload");
    }

    let nextDisplayName: string | undefined;
    let nextExternalId: string | null | undefined;
    let replaceMembers: string[] | undefined;
    const addMembers: string[] = [];
    const removeMembers: string[] = [];
    let cumulativeMemberChanges = 0;

    for (const op of parsed.data.Operations) {
      const rawPath = (op.path ?? "").trim();
      const lowerPath = rawPath.toLowerCase();

      const memberFilterMatch = /^members\[value\s+eq\s+"([^"]+)"\]$/i.exec(rawPath);
      if (memberFilterMatch?.[1]) {
        if (op.op === "remove") {
          cumulativeMemberChanges += 1;
          if (cumulativeMemberChanges > SCIM_PATCH_MAX_MEMBER_CHANGES) {
            return scimErrorResponse(
              c,
              400,
              `SCIM group PATCH exceeds maximum of ${SCIM_PATCH_MAX_MEMBER_CHANGES} member changes per request`,
            );
          }
          removeMembers.push(memberFilterMatch[1].trim());
        }
        continue;
      }

      if (lowerPath === "displayname") {
        if (
          (op.op === "replace" || op.op === "add") &&
          typeof op.value === "string" &&
          op.value.trim()
        ) {
          nextDisplayName = op.value.trim();
        }
      } else if (lowerPath === "externalid") {
        if (op.op === "remove") {
          nextExternalId = null;
        } else if ((op.op === "replace" || op.op === "add") && typeof op.value === "string") {
          nextExternalId = op.value.trim() || null;
        }
      } else if (lowerPath === "members") {
        if (op.op === "replace") {
          const ids = extractMemberIdsFromPatchValue(op.value);
          cumulativeMemberChanges += ids.length;
          if (cumulativeMemberChanges > SCIM_PATCH_MAX_MEMBER_CHANGES) {
            return scimErrorResponse(
              c,
              400,
              `SCIM group PATCH exceeds maximum of ${SCIM_PATCH_MAX_MEMBER_CHANGES} member changes per request`,
            );
          }
          replaceMembers = ids;
        } else if (op.op === "add") {
          const ids = extractMemberIdsFromPatchValue(op.value);
          cumulativeMemberChanges += ids.length;
          if (cumulativeMemberChanges > SCIM_PATCH_MAX_MEMBER_CHANGES) {
            return scimErrorResponse(
              c,
              400,
              `SCIM group PATCH exceeds maximum of ${SCIM_PATCH_MAX_MEMBER_CHANGES} member changes per request`,
            );
          }
          addMembers.push(...ids);
        } else if (op.op === "remove") {
          const toRemove = extractMemberIdsFromPatchValue(op.value);
          if (toRemove.length > 0) {
            cumulativeMemberChanges += toRemove.length;
            if (cumulativeMemberChanges > SCIM_PATCH_MAX_MEMBER_CHANGES) {
              return scimErrorResponse(
                c,
                400,
                `SCIM group PATCH exceeds maximum of ${SCIM_PATCH_MAX_MEMBER_CHANGES} member changes per request`,
              );
            }
            removeMembers.push(...toRemove);
          } else {
            replaceMembers = [];
          }
        }
      } else if (
        !lowerPath &&
        op.value &&
        typeof op.value === "object" &&
        !Array.isArray(op.value)
      ) {
        const obj = op.value as Record<string, unknown>;
        if (typeof obj.displayName === "string" && obj.displayName.trim()) {
          nextDisplayName = obj.displayName.trim();
        }
        if (typeof obj.externalId === "string") {
          nextExternalId = obj.externalId.trim() || null;
        }
        if (obj.members !== undefined) {
          const ids = extractMemberIdsFromPatchValue(obj.members);
          cumulativeMemberChanges += ids.length;
          if (cumulativeMemberChanges > SCIM_PATCH_MAX_MEMBER_CHANGES) {
            return scimErrorResponse(
              c,
              400,
              `SCIM group PATCH exceeds maximum of ${SCIM_PATCH_MAX_MEMBER_CHANGES} member changes per request`,
            );
          }
          if (op.op === "replace") {
            replaceMembers = ids;
          } else if (op.op === "add") {
            addMembers.push(...ids);
          } else if (op.op === "remove") {
            removeMembers.push(...ids);
          }
        }
      }
    }

    const patch: {
      displayName?: string;
      externalId?: string | null;
      members?: string[];
      addMembers?: string[];
      removeMembers?: string[];
    } = {};

    if (nextDisplayName !== undefined) patch.displayName = nextDisplayName;
    if (nextExternalId !== undefined) patch.externalId = nextExternalId;
    if (replaceMembers !== undefined) {
      const merged = new Set(await filterValidUserIds(repos, [...replaceMembers, ...addMembers]));
      for (const rem of removeMembers) merged.delete(rem);
      patch.members = Array.from(merged);
    } else {
      if (addMembers.length > 0) {
        patch.addMembers = await filterValidUserIds(repos, addMembers);
      }
      if (removeMembers.length > 0) {
        patch.removeMembers = removeMembers;
      }
    }

    const updated = await repos.auth.updateScimGroup(groupId, patch);
    if (!updated) {
      return scimErrorResponse(c, 404, "Group not found");
    }

    await repos.auth.reconcileScimGrantsForGroup(groupId, actor.user.id, existing.members);
    await runtime.appendAudit(repos, actor, "scim.groups.patch", `group:${groupId}`);
    const origin = new URL(c.req.url).origin;
    const body = formatScimGroup(updated, origin);
    c.header("ETag", updated.etag);
    return c.json(body);
  });

  // DELETE /scim/v2/Groups/:id
  app.delete("/scim/v2/Groups/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const scimAuth = await resolveScimAuth(c, runtime, repos);
    if ("status" in scimAuth) {
      return scimErrorResponse(c, scimAuth.status, scimAuth.detail);
    }
    const { actor } = scimAuth;

    const groupId = c.req.param("id");
    const deleted = await repos.auth.deleteScimGroup(groupId);
    if (!deleted) {
      return scimErrorResponse(c, 404, "Group not found");
    }

    await runtime.appendAudit(repos, actor, "scim.groups.delete", `group:${groupId}`);
    return c.body(null, 204);
  });

  // ============================================================================
  // SCIM 2.0 Admin Tokens & Group Mappings
  // ============================================================================

  // GET /api/v1/admin/scim/tokens
  app.get("/api/v1/admin/scim/tokens", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const tokens = await repos.auth.listScimTokens();
    return c.json({
      tokens: tokens.map((t) => ({
        id: t.id,
        name: t.name,
        createdByUserId: t.createdByUserId,
        expiresAt: t.expiresAt,
        revokedAt: t.revokedAt,
        lastUsedAt: t.lastUsedAt,
        createdAt: t.createdAt,
      })),
    });
  });

  // POST /api/v1/admin/scim/tokens
  app.post("/api/v1/admin/scim/tokens", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const parsed = createScimTokenSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid SCIM token payload", details: parsed.error.flatten() }, 400);
    }

    const rawToken = generateOpaqueToken("scim", 24);
    const tokenHash = await sha256Hex(rawToken);
    const expiresAt =
      parsed.data.expiresAt ??
      (parsed.data.expiresInDays
        ? new Date(Date.now() + parsed.data.expiresInDays * 86_400_000).toISOString()
        : null);

    const created = await repos.auth.createScimToken({
      name: parsed.data.name,
      tokenHash,
      createdByUserId: actor.user.id,
      expiresAt,
    });

    await runtime.appendAudit(repos, actor, "admin.scim.tokens.create", `scim_token:${created.id}`);
    return c.json(
      {
        token: rawToken,
        scimToken: {
          id: created.id,
          name: created.name,
          createdByUserId: created.createdByUserId,
          expiresAt: created.expiresAt,
          revokedAt: created.revokedAt,
          lastUsedAt: created.lastUsedAt,
          createdAt: created.createdAt,
        },
      },
      201,
    );
  });

  // DELETE /api/v1/admin/scim/tokens/:id
  app.delete("/api/v1/admin/scim/tokens/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const tokenId = c.req.param("id");
    const revoked = await repos.auth.revokeScimToken(tokenId);
    if (!revoked) {
      return c.json({ error: "SCIM token not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "admin.scim.tokens.revoke", `scim_token:${tokenId}`);
    return c.json({ ok: true, revokedId: tokenId });
  });

  // GET /api/v1/admin/scim/mappings
  app.get("/api/v1/admin/scim/mappings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const mappings = await repos.auth.listScimGroupMappings();
    return c.json({ mappings });
  });

  // POST /api/v1/admin/scim/mappings
  app.post("/api/v1/admin/scim/mappings", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const parsed = createScimMappingSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json(
        { error: "Invalid SCIM group mapping payload", details: parsed.error.flatten() },
        400,
      );
    }

    const group = await repos.auth.getScimGroupById(parsed.data.scimGroupId);
    if (!group) {
      return c.json({ error: "SCIM group not found" }, 404);
    }

    if (
      parsed.data.targetType === "role" &&
      SCIM_FORBIDDEN_ROLES.has(parsed.data.targetId.trim().toLowerCase())
    ) {
      await runtime.appendAudit(
        repos,
        actor,
        "admin.scim.mappings.create",
        `role:${parsed.data.targetId.trim().toLowerCase()}`,
        "denied",
        {
          scimGroupId: parsed.data.scimGroupId,
          reason: "privileged_role_scim_forbidden",
        },
      );
      return c.json(
        {
          error: "SCIM group mappings cannot assign super_admin or mail_admin roles",
          code: "PRIVILEGED_ROLE_SCIM_FORBIDDEN",
        },
        403,
      );
    }

    try {
      const mapping = await repos.auth.createScimGroupMapping(parsed.data);
      if (
        mapping.targetType === "role" ||
        mapping.targetType === "mailbox" ||
        mapping.targetType === "calendar" ||
        mapping.targetType === "address_book"
      ) {
        await repos.auth.reconcileScimGrantsForGroup(mapping.scimGroupId, actor.user.id);
      }
      await runtime.appendAudit(
        repos,
        actor,
        "admin.scim.mappings.create",
        `mapping:${mapping.id}`,
        "ok",
        {
          scimGroupId: mapping.scimGroupId,
          targetType: mapping.targetType,
          targetId: mapping.targetId,
        },
      );
      return c.json({ mapping }, 201);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE constraint failed|SQLITE_CONSTRAINT/i.test(msg)) {
        return c.json({ error: "SCIM group mapping already exists" }, 409);
      }
      throw err;
    }
  });

  // DELETE /api/v1/admin/scim/mappings/:id
  app.delete("/api/v1/admin/scim/mappings/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!requireInteractiveAdmin(actor)) {
      return c.json({ error: "Interactive admin session required" }, 403);
    }

    const mappingId = c.req.param("id");
    const deleted = await repos.auth.deleteScimGroupMapping(mappingId);
    if (!deleted) {
      return c.json({ error: "SCIM group mapping not found" }, 404);
    }

    await runtime.appendAudit(repos, actor, "admin.scim.mappings.delete", `mapping:${mappingId}`);
    return c.json({ ok: true, deletedId: mappingId });
  });
}
