import { z } from "zod";

/**
 * Finite, explicit programmatic scopes (zero wildcards).
 * Every API route and credential must reference a subset of this finite list.
 */
export const TOWER_SCOPES = [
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
  "domains:manage",
  "agents:manage",
  "idp:admin",
  "mcp:access",
  "jmap:access",
  "dav:access",
  "transactional:send",
  "transactional:read",
  "webhooks:manage",
  "compliance:read",
  "compliance:review",
  "scim:provision",
  "backups:manage",
] as const;

export type TowerScope = (typeof TOWER_SCOPES)[number];

export const towerScopeSchema = z.enum(TOWER_SCOPES);

export const PRESET_ROLES = [
  "user",
  "helpdesk",
  "mail_admin",
  "super_admin",
  "compliance_manager",
  "hold_manager",
  "dsar_operator",
  "dlp_reviewer",
] as const;

export type PresetRole = (typeof PRESET_ROLES)[number];

export const presetRoleSchema = z.enum(PRESET_ROLES);

export const MAIL_LIMITS = {
  maxRawMessageBytes: 25 * 1024 * 1024,
  maxHeaderBytes: 2 * 1024 * 1024,
  maxMimeParts: 100,
  maxMimeDepth: 20,
  maxAttachments: 10,
  maxAttachmentBytes: 10 * 1024 * 1024,
  maxTotalAttachmentsBytes: 20 * 1024 * 1024,
  maxRecipients: 50,
  maxSubjectLength: 998,
  maxBodyLength: 200_000,
  maxInlineBodyBytes: 256 * 1024,
  maxSignatureLength: 10_000,
  maxReferencesChain: 30,
  maxBulkActionItems: 100,
  maxLabelsPerMailbox: 200,
  maxSearchQueryBytes: 4 * 1024,
  maxMcpPayloadBytes: 256 * 1024,
  maxPushSubscriptionsPerUser: 20,
  maxConsecutiveAgentTurns: 5,
  maxAgentApiKeysPerUser: 25,
  maxAgentApiKeyLifetimeDays: 730,
  maxRotationOverlapHours: 168,
  maxWebhooksPerOrg: 50,
  maxTransactionalAccounts: 1000,
  maxTransactionalTokenDays: 366,
  maxAddressBooksPerMailbox: 50,
  maxCardsPerAddressBook: 50_000,
  maxDistributionListMembers: 50,
  maxDistributionListDepth: 8,
  maxDlpPoliciesPerScope: 32,
  maxDlpRulesPerPolicy: 16,
  minQuotaBytes: 1024 * 1024,
  maxQuotaBytes: 1024 ** 5,
  defaultQuotaBytes: 10 * 1024 ** 3,
} as const;

export const ALLOWED_PUSH_HOST_SUFFIXES = [
  "fcm.googleapis.com",
  "android.googleapis.com",
  "updates.push.services.mozilla.com",
  "web.push.apple.com",
  "push.apple.com",
  "notify.windows.com",
] as const;

const FORBIDDEN_HOST_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa"] as const;

export function isPrivateOrReservedIpv4(hostname: string): boolean {
  const parts = hostname.split(".").map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return false;
  }
  const [a = 0, b = 0, c = 0] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

/**
 * Validates that a URL is a publicly routable HTTPS URL with SSRF guardrails.
 * When `requirePort443` is true (default), only default/443 port is accepted.
 */
export function isSafeHttpsUrl(value: string, options: { requirePort443?: boolean } = {}): boolean {
  const requirePort443 = options.requirePort443 ?? true;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== "https:") return false;
  if (url.username !== "" || url.password !== "") return false;
  if (requirePort443 && url.port !== "" && url.port !== "443") return false;
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (host.length === 0) return false;
  if (host === "localhost") return false;
  if (FORBIDDEN_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))) return false;
  if (host.startsWith("[") || host.endsWith("]") || host.includes(":")) return false;
  if (!host.includes(".")) return false;
  if (isPrivateOrReservedIpv4(host)) return false;
  return true;
}

/**
 * Validates HTTPS-only port 443 SSRF-safe webhook destination URLs.
 */
export function isSafeWebhookUrl(value: string): boolean {
  return isSafeHttpsUrl(value, { requirePort443: true });
}

/**
 * Validates OAuth 2.1 / OIDC redirect URIs:
 * - Public HTTPS URLs (SSRF-safe), OR
 * - RFC 8252 loopback IP literals (`http://127.0.0.1[:port]/...` or `http://[::1][:port]/...`).
 */
export function isValidRedirectUri(value: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.username !== "" || url.password !== "") return false;
  if (url.hash !== "") return false;
  if (url.protocol === "https:") {
    return isSafeHttpsUrl(value, { requirePort443: false });
  }
  if (url.protocol === "http:") {
    const host = url.hostname.toLowerCase();
    return host === "127.0.0.1" || host === "[::1]";
  }
  return false;
}

export function isAllowedPushEndpoint(value: string): boolean {
  if (!isSafeHttpsUrl(value, { requirePort443: true })) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  return ALLOWED_PUSH_HOST_SUFFIXES.some(
    (suffix) => host === suffix || host.endsWith(`.${suffix}`),
  );
}

export const pushSubscriptionSchema = z.object({
  endpoint: z
    .string()
    .url()
    .max(2048)
    .refine(isAllowedPushEndpoint, "Push endpoint must be a valid HTTPS browser push service URL."),
  keys: z.object({
    p256dh: z.string().min(16).max(128),
    auth: z.string().min(8).max(64),
  }),
});

export type PushSubscriptionInput = z.infer<typeof pushSubscriptionSchema>;

export const idSchema = z.string().min(1).max(64);
export const isoDateTimeSchema = z
  .string()
  .datetime({ offset: true })
  .transform((val) => new Date(val).toISOString());
export const hexColorSchema = z
  .string()
  .regex(/^#[0-9a-fA-F]{6}$/, "Color must be a 6-digit hex value (e.g. #4f46e5)");
export const domainNameSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(3)
  .max(253)
  .regex(
    /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/,
    "Must be a valid fully qualified domain name",
  );
export const localPartSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(1)
  .max(64)
  .regex(
    /^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?$/,
    "Local part must be lowercase alphanumeric with optional ., _, +, -",
  );
export const idempotencyKeySchema = z
  .string()
  .min(8)
  .max(128)
  .regex(/^[A-Za-z0-9._:-]+$/, "Idempotency key contains invalid characters");
export const etagSchema = z.string().min(1).max(128);

export function isValidCidr(value: string): boolean {
  const slashIdx = value.indexOf("/");
  if (slashIdx <= 0 || slashIdx !== value.lastIndexOf("/")) return false;
  const addr = value.slice(0, slashIdx);
  const prefixRaw = value.slice(slashIdx + 1);
  if (!/^\d{1,3}$/.test(prefixRaw)) return false;
  const prefix = Number.parseInt(prefixRaw, 10);

  // IPv4 CIDR
  const ipv4Parts = addr.split(".");
  if (ipv4Parts.length === 4) {
    const validOctets = ipv4Parts.every(
      (part) => /^\d{1,3}$/.test(part) && Number.parseInt(part, 10) <= 255,
    );
    return validOctets && prefix >= 0 && prefix <= 32;
  }

  // IPv6 CIDR (basic structural validation)
  if (addr.includes(":") && /^[0-9a-fA-F:]+$/.test(addr) && !addr.includes(":::")) {
    const doubleColons = addr.split("::").length - 1;
    if (doubleColons > 1) return false;
    const groups = addr.split(":").filter((g) => g.length > 0);
    if (doubleColons === 0 && groups.length !== 8) return false;
    if (doubleColons === 1 && groups.length > 7) return false;
    if (groups.some((g) => g.length > 4)) return false;
    return prefix >= 0 && prefix <= 128;
  }

  return false;
}

export const cidrSchema = z
  .string()
  .trim()
  .max(64)
  .refine(isValidCidr, "Must be a valid IPv4 or IPv6 CIDR block");

export const cursorPaginationSchema = z.object({
  cursor: z.string().min(1).max(256).optional(),
  limit: z.number().int().min(1).max(100).default(50),
});

export type CursorPaginationInput = z.infer<typeof cursorPaginationSchema>;
