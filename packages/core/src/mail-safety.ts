/**
 * Clean-room RFC 5322 header safety and fail-closed email HTML sanitization.
 */

function hasForbiddenHeaderControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if ((code <= 0x1f && code !== 0x09) || code === 0x7f) {
      return true;
    }
  }
  return false;
}

const FORBIDDEN_OUTBOUND_HEADERS = new Set([
  "bcc",
  "received",
  "return-path",
  "authentication-results",
  "dkim-signature",
]);

export function assertSafeHeaderValue(name: string, value: string): void {
  const lower = name.trim().toLowerCase();
  if (
    FORBIDDEN_OUTBOUND_HEADERS.has(lower) ||
    lower.startsWith("arc-") ||
    lower.startsWith("resent-") ||
    lower.startsWith("x-spam-")
  ) {
    throw new Error(`Header "${name}" is not permitted in outbound composition`);
  }
  if (hasForbiddenHeaderControlChar(value)) {
    throw new Error(`Header "${name}" contains forbidden control characters`);
  }
  if (value.length > 998) {
    throw new Error(`Header "${name}" exceeds RFC 5322 998-octet line limit`);
  }
}

export interface SanitizedEmailHtml {
  html: string;
  hasRemoteImages: boolean;
  strippedTrackingPixels: number;
}

const DANGEROUS_BLOCK_TAGS =
  /<\s*(script|style|iframe|object|embed|form|svg|math|meta|link|base|noscript|template)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi;
const DANGEROUS_VOID_TAGS =
  /<\s*(script|style|iframe|object|embed|input|button|select|textarea|meta|link|base|svg)\b[^>]*\/?>/gi;
const EVENT_HANDLER_ATTRS = /\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi;
const UNSAFE_URL_ATTRS =
  /\s+(href|src|action|formaction)\s*=\s*(?:"\s*(?:javascript|vbscript|data:text\/html)[^"]*"|'\s*(?:javascript|vbscript|data:text\/html)[^']*'|\s*(?:javascript|vbscript|data:text\/html)[^\s>]*)/gi;
const IMG_SRC_ATTR_RE = /(?:^|\s)src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i;
const IMG_SRC_REMOVE_RE = /(?:^|\s)src\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi;
const INERT_REMOTE_SRC_ATTRS_RE =
  /(?:^|\s)(?:data-tower-remote-src|data-blocked-remote-src)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi;
const ALT_ATTR_RE = /(?:^|\s)alt\s*=/i;

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function parseSafeHttpsImageUrl(raw: string): string | null {
  const decoded = raw.replace(/&amp;/gi, "&").trim();
  if (!/^https:\/\//i.test(decoded)) return null;
  for (let i = 0; i < decoded.length; i++) {
    const code = decoded.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return null;
  }
  try {
    const parsed = new URL(decoded);
    if (parsed.protocol !== "https:" || !parsed.hostname) return null;
    if (parsed.username || parsed.password) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Strips active elements, event handlers, unsafe URL schemes, and common <= 1x1 tracking pixels.
 * External `https://` image `src` attributes are blocked by default and preserved in the inert
 * `data-tower-remote-src` attribute so the UI can opt in to proxying them through Tower.
 * Non-HTTPS schemes (`http://`, `javascript:`, `vbscript:`, `data:`) are stripped completely.
 * Designed to pair with a sandboxed iframe in the browser for defense in depth.
 */
export function sanitizeEmailHtml(rawHtml: string): SanitizedEmailHtml {
  let strippedTrackingPixels = 0;
  let hasRemoteImages = false;

  let cleaned = rawHtml
    .replace(DANGEROUS_BLOCK_TAGS, "")
    .replace(DANGEROUS_VOID_TAGS, "")
    .replace(EVENT_HANDLER_ATTRS, "")
    .replace(UNSAFE_URL_ATTRS, "");

  // Strip <= 1x1 open-tracking pixels and block remote images safely (SEC-14)
  cleaned = cleaned.replace(/<img\b([^>]*)>/gi, (_full, rawAttrs: string) => {
    const attrs = rawAttrs.replace(/\s*\/\s*$/, "").replace(INERT_REMOTE_SRC_ATTRS_RE, "");
    const isTinyWidth = /\bwidth\s*=\s*["']?\s*[01](?:px)?\s*["']?/i.test(attrs);
    const isTinyHeight = /\bheight\s*=\s*["']?\s*[01](?:px)?\s*["']?/i.test(attrs);
    const isHidden = /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\D|$)/i.test(
      attrs,
    );
    if ((isTinyWidth && isTinyHeight) || isHidden) {
      strippedTrackingPixels += 1;
      return "";
    }

    const srcMatch = IMG_SRC_ATTR_RE.exec(attrs);
    if (!srcMatch) {
      return `<img${attrs}>`;
    }

    const rawSrc = (srcMatch[1] ?? srcMatch[2] ?? srcMatch[3] ?? "").trim();
    if (/^cid:/i.test(rawSrc)) {
      return `<img${attrs}>`;
    }

    const withoutSrc = attrs.replace(IMG_SRC_REMOVE_RE, "");
    const altSuffix = ALT_ATTR_RE.test(withoutSrc) ? "" : ' alt="[Remote image blocked]"';

    if (/^https:\/\//i.test(rawSrc)) {
      const safeHttpsUrl = parseSafeHttpsImageUrl(rawSrc);
      if (safeHttpsUrl) {
        hasRemoteImages = true;
        return `<img${withoutSrc} data-blocked-remote-src="1" data-tower-remote-src="${escapeHtmlAttr(safeHttpsUrl)}"${altSuffix}>`;
      }
      return `<img${withoutSrc}>`;
    }

    if (/^http:\/\//i.test(rawSrc)) {
      hasRemoteImages = true;
      return `<img${withoutSrc} data-blocked-remote-src="1"${altSuffix}>`;
    }

    // Strip javascript:, vbscript:, data:, and any other non-cid/non-HTTPS image src completely
    return `<img${withoutSrc}>`;
  });

  // Force safe link targets
  cleaned = cleaned.replace(/<a\b([^>]*)>/gi, (_full, attrs: string) => {
    const withoutTargetRel = attrs
      .replace(/\btarget\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "")
      .replace(/\brel\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "");
    return `<a${withoutTargetRel} target="_blank" rel="noopener noreferrer">`;
  });

  return {
    html: cleaned.trim(),
    hasRemoteImages,
    strippedTrackingPixels,
  };
}

/** Alias for `sanitizeEmailHtml`. */
export const sanitizeMailHtml = sanitizeEmailHtml;

/**
 * Normalizes an email address for unified collision matching (lowercase, strip +tag and dots in local part).
 */
export function normalizeCollisionAddress(email: string): string {
  const trimmed = email.trim().toLowerCase();
  const at = trimmed.lastIndexOf("@");
  if (at <= 0) return trimmed;
  const localRaw = trimmed.slice(0, at);
  const domain = trimmed.slice(at + 1);
  const withoutPlus = localRaw.split("+")[0] ?? localRaw;
  const withoutDots = withoutPlus.replace(/\./g, "");
  return `${withoutDots}@${domain}`;
}
