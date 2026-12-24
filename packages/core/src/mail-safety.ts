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

function escapeHtmlAttr(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function parseSafeHttpsImageUrl(decoded: string): string | null {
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
const NAMED_ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: "\u00a0",
  tab: "\t",
  newline: "\n",
  colon: ":",
};

function decodeHtmlEntities(input: string): string {
  let out = "";
  let i = 0;
  while (i < input.length) {
    const ch = input.charAt(i);
    if (ch !== "&") {
      out += ch;
      i += 1;
      continue;
    }
    let j = i + 1;
    if (j < input.length && input.charAt(j) === "#") {
      j += 1;
      let hex = false;
      if (j < input.length && (input.charAt(j) === "x" || input.charAt(j) === "X")) {
        hex = true;
        j += 1;
      }
      const digitsStart = j;
      while (j < input.length) {
        const c = input.charAt(j);
        const isDigit = hex ? /[0-9a-fA-F]/.test(c) : c >= "0" && c <= "9";
        if (!isDigit) break;
        j += 1;
      }
      if (j > digitsStart) {
        const num = Number.parseInt(input.slice(digitsStart, j), hex ? 16 : 10);
        if (input.charAt(j) === ";") j += 1;
        if (Number.isFinite(num) && num >= 0 && num <= 0x10ffff) {
          out += String.fromCodePoint(num);
        } else {
          out += input.slice(i, j);
        }
        i = j;
        continue;
      }
      out += ch;
      i += 1;
      continue;
    }
    const nameStart = j;
    while (j < input.length) {
      const c = input.charAt(j);
      if (!((c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9"))) break;
      j += 1;
    }
    if (j > nameStart) {
      const name = input.slice(nameStart, j).toLowerCase();
      const replacement = NAMED_ENTITIES[name];
      if (replacement !== undefined) {
        if (input.charAt(j) === ";") j += 1;
        out += replacement;
        i = j;
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

function decodeEntitiesRepeated(input: string): string {
  let current = input;
  for (let round = 0; round < 3; round++) {
    const next = decodeHtmlEntities(current);
    if (next === current) break;
    current = next;
  }
  return current;
}

function stripControlsForSchemeCheck(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code > 0x20 && code !== 0x7f) out += value.charAt(i);
  }
  return out.toLowerCase();
}

function schemeOf(checkValue: string): string | null {
  for (let i = 0; i < checkValue.length; i++) {
    const ch = checkValue.charAt(i);
    if (ch === ":") return checkValue.slice(0, i);
    if (ch === "/" || ch === "?" || ch === "#") return null;
  }
  return null;
}

function isAllowedAnchorHref(decodedValue: string): boolean {
  const check = stripControlsForSchemeCheck(decodeEntitiesRepeated(decodedValue));
  if (
    check.startsWith("javascript:") ||
    check.startsWith("vbscript:") ||
    check.startsWith("data:")
  ) {
    return false;
  }
  const scheme = schemeOf(check);
  if (scheme === null) return true;
  return scheme === "http" || scheme === "https" || scheme === "mailto" || scheme === "tel";
}

function isHtmlSpace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
}

function isAsciiLetterAt(input: string, index: number): boolean {
  if (index >= input.length) return false;
  const code = input.charCodeAt(index);
  return (code > 64 && code < 91) || (code > 96 && code < 123);
}

const DROP_WITH_CONTENT_TAGS = new Set([
  "script",
  "style",
  "iframe",
  "object",
  "svg",
  "math",
  "form",
  "noscript",
  "template",
  "title",
  "textarea",
  "xmp",
  "noembed",
  "noframes",
  "plaintext",
]);

const DROP_TAG_ONLY = new Set([
  "meta",
  "embed",
  "link",
  "base",
  "input",
  "button",
  "select",
  "keygen",
  "isindex",
  "frame",
  "frameset",
  "applet",
  "portal",
  "fencedframe",
  "image",
]);

const VOID_ALLOWED_TAGS = new Set(["br", "hr", "img", "col"]);

const ALLOWED_TAGS = new Set([
  "p",
  "div",
  "span",
  "font",
  "center",
  "blockquote",
  "pre",
  "code",
  "br",
  "hr",
  "b",
  "strong",
  "i",
  "em",
  "u",
  "s",
  "strike",
  "small",
  "big",
  "sub",
  "sup",
  "mark",
  "abbr",
  "cite",
  "q",
  "time",
  "a",
  "img",
  "table",
  "thead",
  "tbody",
  "tfoot",
  "tr",
  "td",
  "th",
  "caption",
  "colgroup",
  "col",
  "ul",
  "ol",
  "li",
  "dl",
  "dt",
  "dd",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "address",
  "article",
  "section",
  "nav",
  "header",
  "footer",
  "main",
  "figure",
  "figcaption",
  "picture",
  "details",
  "summary",
]);

const GLOBAL_ATTRS = new Set([
  "class",
  "style",
  "title",
  "lang",
  "dir",
  "align",
  "valign",
  "width",
  "height",
  "bgcolor",
  "color",
  "face",
  "size",
  "colspan",
  "rowspan",
  "headers",
  "scope",
  "abbr",
  "span",
  "cellpadding",
  "cellspacing",
  "border",
  "cellpadding",
  "valign",
]);

const ANCHOR_ATTRS = new Set(["href", "name"]);
const IMG_ATTRS = new Set(["alt", "title", "width", "height", "align", "border"]);

const ALLOWED_STYLE_PROPERTIES = new Set([
  "color",
  "background-color",
  "font-family",
  "font-size",
  "font-weight",
  "font-style",
  "font-variant",
  "text-align",
  "text-decoration",
  "text-decoration-color",
  "text-decoration-line",
  "text-decoration-style",
  "text-indent",
  "text-transform",
  "line-height",
  "letter-spacing",
  "word-spacing",
  "white-space",
  "word-break",
  "word-wrap",
  "overflow-wrap",
  "direction",
  "margin",
  "margin-top",
  "margin-right",
  "margin-bottom",
  "margin-left",
  "padding",
  "padding-top",
  "padding-right",
  "padding-bottom",
  "padding-left",
  "border",
  "border-top",
  "border-right",
  "border-bottom",
  "border-left",
  "border-width",
  "border-top-width",
  "border-right-width",
  "border-bottom-width",
  "border-left-width",
  "border-style",
  "border-top-style",
  "border-right-style",
  "border-bottom-style",
  "border-left-style",
  "border-color",
  "border-top-color",
  "border-right-color",
  "border-bottom-color",
  "border-left-color",
  "border-radius",
  "border-top-left-radius",
  "border-top-right-radius",
  "border-bottom-right-radius",
  "border-bottom-left-radius",
  "border-collapse",
  "border-spacing",
  "width",
  "max-width",
  "min-width",
  "height",
  "max-height",
  "min-height",
  "box-sizing",
  "display",
  "vertical-align",
  "list-style-type",
  "opacity",
  "table-layout",
  "text-overflow",
  "overflow",
  "overflow-x",
  "overflow-y",
]);

function isCssHexDigit(ch: string): boolean {
  const code = ch.charCodeAt(0);
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function isCssWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f";
}

interface DecodedCssText {
  decoded: string;
  hasInvalidEscape: boolean;
  hasUnclosedQuote: boolean;
}

/**
 * Strips CSS comments outside quoted strings and decodes CSS Syntax Level 3
 * backslash escapes in a single O(N) pass.
 */
function decodeCssText(input: string): DecodedCssText {
  let out = "";
  let quote: "" | "'" | '"' = "";
  let hasInvalidEscape = false;
  let i = 0;

  while (i < input.length) {
    const ch = input.charAt(i);
    if (quote === "" && ch === "/" && i + 1 < input.length && input.charAt(i + 1) === "*") {
      const end = input.indexOf("*/", i + 2);
      out += " ";
      i = end === -1 ? input.length : end + 2;
      continue;
    }
    if (ch === "\\") {
      if (i + 1 >= input.length) {
        hasInvalidEscape = true;
        out += "\\";
        i += 1;
        continue;
      }
      const next = input.charAt(i + 1);
      if (next === "\r" || next === "\n" || next === "\f") {
        if (quote !== "") {
          i += next === "\r" && input.charAt(i + 2) === "\n" ? 3 : 2;
        } else {
          hasInvalidEscape = true;
          out += "\\";
          i += 1;
        }
        continue;
      }
      if (isCssHexDigit(next)) {
        let j = i + 1;
        while (j < input.length && j - (i + 1) < 6 && isCssHexDigit(input.charAt(j))) {
          j += 1;
        }
        const cp = Number.parseInt(input.slice(i + 1, j), 16);
        if (j < input.length) {
          const after = input.charAt(j);
          if (after === "\r" && input.charAt(j + 1) === "\n") {
            j += 2;
          } else if (isCssWhitespace(after)) {
            j += 1;
          }
        }
        if (cp === 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
          out += "\ufffd";
        } else {
          out += String.fromCodePoint(cp);
        }
        i = j;
        continue;
      }
      out += next;
      i += 2;
      continue;
    }
    if (quote !== "") {
      if (ch === quote) quote = "";
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    }
    out += ch;
    i += 1;
  }

  return { decoded: out, hasInvalidEscape, hasUnclosedQuote: quote !== "" };
}

function splitStyleDeclarations(rawStyle: string): string[] {
  const declarations: string[] = [];
  let quote: "" | "'" | '"' = "";
  let parenDepth = 0;
  let start = 0;
  let i = 0;

  while (i < rawStyle.length) {
    const ch = rawStyle.charAt(i);
    if (quote === "" && ch === "/" && i + 1 < rawStyle.length && rawStyle.charAt(i + 1) === "*") {
      const end = rawStyle.indexOf("*/", i + 2);
      i = end === -1 ? rawStyle.length : end + 2;
      continue;
    }
    if (ch === "\\" && i + 1 < rawStyle.length) {
      i += 2;
      continue;
    }
    if (quote !== "") {
      if (ch === quote) quote = "";
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      i += 1;
      continue;
    }
    if (ch === "(") {
      parenDepth += 1;
      i += 1;
      continue;
    }
    if (ch === ")" && parenDepth > 0) {
      parenDepth -= 1;
      i += 1;
      continue;
    }
    if (ch === ";" && parenDepth === 0) {
      declarations.push(rawStyle.slice(start, i));
      start = i + 1;
      i += 1;
      continue;
    }
    i += 1;
  }
  if (start < rawStyle.length) {
    declarations.push(rawStyle.slice(start));
  }
  return declarations;
}

function findStyleDeclarationColon(decl: string): number {
  let quote: "" | "'" | '"' = "";
  let parenDepth = 0;
  let i = 0;

  while (i < decl.length) {
    const ch = decl.charAt(i);
    if (quote === "" && ch === "/" && i + 1 < decl.length && decl.charAt(i + 1) === "*") {
      const end = decl.indexOf("*/", i + 2);
      i = end === -1 ? decl.length : end + 2;
      continue;
    }
    if (ch === "\\" && i + 1 < decl.length) {
      i += 2;
      continue;
    }
    if (quote !== "") {
      if (ch === quote) quote = "";
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      i += 1;
      continue;
    }
    if (ch === "(") {
      parenDepth += 1;
      i += 1;
      continue;
    }
    if (ch === ")" && parenDepth > 0) {
      parenDepth -= 1;
      i += 1;
      continue;
    }
    if (ch === ":" && parenDepth === 0) {
      return i;
    }
    i += 1;
  }
  return -1;
}

function cssValueReferencesRemoteUrl(decodedValue: string, rawValue: string): boolean {
  const hasRemoteRef = (candidate: string): boolean => {
    const compact = stripControlsForSchemeCheck(candidate);
    const hasLoader =
      compact.includes("url(") ||
      compact.includes("image-set(") ||
      compact.includes("cross-fade(") ||
      compact.includes("image(") ||
      compact.includes("src(") ||
      compact.includes("@import");
    if (!hasLoader) return false;
    return (
      compact.includes("http://") ||
      compact.includes("https://") ||
      compact.includes("url(//") ||
      compact.includes('url("//') ||
      compact.includes("url('//") ||
      compact.includes('image-set("//') ||
      compact.includes("image-set('//")
    );
  };
  return hasRemoteRef(decodedValue) || hasRemoteRef(rawValue);
}

function isForbiddenCssValue(decodedValue: string): boolean {
  const compact = stripControlsForSchemeCheck(decodedValue);
  if (
    compact.includes("url(") ||
    compact.includes("image-set(") ||
    compact.includes("cross-fade(") ||
    compact.includes("element(") ||
    compact.includes("image(") ||
    compact.includes("src(") ||
    compact.includes("expression(") ||
    compact.includes("@import") ||
    compact.includes("javascript:") ||
    compact.includes("vbscript:") ||
    compact.includes("data:") ||
    compact.includes("-moz-binding") ||
    compact.includes("behavior:")
  ) {
    return true;
  }
  for (let i = 0; i < decodedValue.length; i++) {
    const ch = decodedValue.charAt(i);
    const code = decodedValue.charCodeAt(i);
    if (
      ch === ";" ||
      ch === "\\" ||
      ch === "{" ||
      ch === "}" ||
      ch === "<" ||
      ch === ">" ||
      (code <= 0x1f && code !== 0x09 && code !== 0x0a && code !== 0x0d) ||
      code === 0x7f
    ) {
      return true;
    }
  }
  return false;
}

interface SanitizedStyleResult {
  style: string | null;
  hasRemoteImages: boolean;
}

function sanitizeStyleAttribute(decodedStyle: string): SanitizedStyleResult {
  let hasRemoteImages = false;
  const kept: string[] = [];

  for (const rawDecl of splitStyleDeclarations(decodedStyle)) {
    const colonIdx = findStyleDeclarationColon(rawDecl);
    if (colonIdx === -1) {
      const fullDecoded = decodeCssText(rawDecl);
      if (cssValueReferencesRemoteUrl(fullDecoded.decoded, rawDecl)) {
        hasRemoteImages = true;
      }
      continue;
    }

    const rawProp = rawDecl.slice(0, colonIdx);
    const rawVal = rawDecl.slice(colonIdx + 1);
    const propDecoded = decodeCssText(rawProp);
    const valDecoded = decodeCssText(rawVal);

    if (cssValueReferencesRemoteUrl(valDecoded.decoded, rawVal)) {
      hasRemoteImages = true;
    }

    const prop = propDecoded.decoded.trim().toLowerCase();
    if (
      prop.length === 0 ||
      propDecoded.hasInvalidEscape ||
      propDecoded.hasUnclosedQuote ||
      prop.includes("\\") ||
      !ALLOWED_STYLE_PROPERTIES.has(prop)
    ) {
      continue;
    }

    const val = valDecoded.decoded.trim();
    if (
      val.length === 0 ||
      valDecoded.hasInvalidEscape ||
      valDecoded.hasUnclosedQuote ||
      isForbiddenCssValue(val)
    ) {
      continue;
    }

    kept.push(`${prop}: ${val}`);
  }

  return {
    style: kept.length > 0 ? kept.join("; ") : null,
    hasRemoteImages,
  };
}

function stripCssImportant(value: string): string {
  const trimmed = value.trim();
  if (!trimmed.endsWith("important")) return trimmed;
  const beforeImportant = trimmed.slice(0, -9).trimEnd();
  if (beforeImportant.endsWith("!")) {
    return beforeImportant.slice(0, -1).trim();
  }
  return trimmed;
}

function isHiddenStyle(decodedStyle: string): boolean {
  for (const rawDecl of splitStyleDeclarations(decodedStyle)) {
    const colonIdx = findStyleDeclarationColon(rawDecl);
    if (colonIdx === -1) continue;
    const prop = decodeCssText(rawDecl.slice(0, colonIdx)).decoded.trim().toLowerCase();
    const val = stripCssImportant(decodeCssText(rawDecl.slice(colonIdx + 1)).decoded.toLowerCase());
    if (prop === "display" && val === "none") return true;
    if (prop === "visibility" && val === "hidden") return true;
    if (prop === "opacity") {
      if (/^[0-9]+(\.[0-9]+)?$/.test(val) || /^\.[0-9]+$/.test(val)) {
        const parsedOpacity = Number(val);
        if (Number.isFinite(parsedOpacity) && parsedOpacity === 0) return true;
      }
    }
  }
  return false;
}

function parsePixelSize(value: string | undefined): number | null {
  if (value === undefined) return null;
  const trimmed = value.trim().toLowerCase();
  const numeric = trimmed.endsWith("px") ? trimmed.slice(0, -2).trim() : trimmed;
  if (!/^[0-9]+(\.[0-9]+)?$/.test(numeric)) return null;
  const parsedSize = Number(numeric);
  return Number.isFinite(parsedSize) ? parsedSize : null;
}

interface ParsedAttr {
  name: string;
  value: string;
}
function findTagClose(input: string, from: number, tagName: string): number {
  let i = from;
  while (i < input.length) {
    const ltIndex = input.indexOf("<", i);
    if (ltIndex === -1) return input.length;
    let j = ltIndex + 1;
    if (j < input.length && input.charAt(j) === "/") j += 1;
    let matched = true;
    for (let k = 0; k < tagName.length; k++) {
      if (j + k >= input.length || input.charAt(j + k).toLowerCase() !== tagName.charAt(k)) {
        matched = false;
        break;
      }
    }
    if (matched) {
      const after = j + tagName.length;
      if (after >= input.length) return input.length;
      const ch = input.charAt(after);
      if (isHtmlSpace(ch) || ch === "/" || ch === ">") {
        const gtIndex = input.indexOf(">", after);
        return gtIndex === -1 ? input.length : gtIndex + 1;
      }
    }
    i = ltIndex + 1;
  }
  return input.length;
}
/**
 * Strips active elements, event handlers, unsafe URL schemes, and common &lt;= 1x1 tracking pixels.
 * A single-pass O(N) allowlist tokenizer: only allowlisted tag/attribute names with freshly
 * escaped values are ever emitted, so attacker markup can never re-form into an emitted tag.
 * External `https://` image `src` attributes are blocked by default and preserved in the inert
 * `data-tower-remote-src` attribute so the UI can opt in to proxying them through Tower.
 * Non-HTTPS schemes (`http://`, `javascript:`, `vbscript:`, `data:`) are stripped completely
 * for images. Designed to pair with a sandboxed iframe in the browser for defense in depth.
 */
export function sanitizeEmailHtml(rawHtml: string): SanitizedEmailHtml {
  let strippedTrackingPixels = 0;
  let hasRemoteImages = false;
  const out: string[] = [];
  const length = rawHtml.length;
  let i = 0;

  const appendAttr = (parts: string[], name: string, decodedValue: string): void => {
    parts.push(" " + name + '="' + escapeHtmlAttr(decodedValue) + '"');
  };

  while (i < length) {
    const ltIndex = rawHtml.indexOf("<", i);
    if (ltIndex === -1) {
      out.push(rawHtml.slice(i).replace(/>/g, "&gt;"));
      i = length;
      break;
    }
    if (ltIndex > i) {
      out.push(rawHtml.slice(i, ltIndex).replace(/>/g, "&gt;"));
      i = ltIndex;
    }
    const next = i + 1 < length ? rawHtml.charAt(i + 1) : "";
    if (next === "!") {
      if (rawHtml.startsWith("<!--", i)) {
        const endComment = rawHtml.indexOf("-->", i + 4);
        i = endComment === -1 ? length : endComment + 3;
      } else if (rawHtml.startsWith("<![CDATA[", i)) {
        const endCdata = rawHtml.indexOf("]]>", i + 9);
        i = endCdata === -1 ? length : endCdata + 3;
      } else {
        const endBang = rawHtml.indexOf(">", i + 2);
        i = endBang === -1 ? length : endBang + 1;
      }
      continue;
    }
    if (next === "?") {
      const endPi = rawHtml.indexOf(">", i + 2);
      i = endPi === -1 ? length : endPi + 1;
      continue;
    }
    if (next === "/") {
      let j = i + 2;
      const nameStart = j;
      while (j < length) {
        const ch = rawHtml.charAt(j);
        if (isHtmlSpace(ch) || ch === "/" || ch === ">") break;
        j += 1;
      }
      const closeName = rawHtml.slice(nameStart, j).toLowerCase();
      const gtIndex = rawHtml.indexOf(">", j);
      i = gtIndex === -1 ? length : gtIndex + 1;
      if (ALLOWED_TAGS.has(closeName) && !VOID_ALLOWED_TAGS.has(closeName)) {
        out.push("</" + closeName + ">");
      }
      continue;
    }
    if (!isAsciiLetterAt(rawHtml, i + 1)) {
      out.push("&lt;");
      i += 1;
      continue;
    }
    let j = i + 1;
    const tagStart = j;
    while (j < length) {
      const ch = rawHtml.charAt(j);
      if (isHtmlSpace(ch) || ch === "/" || ch === ">") break;
      j += 1;
    }
    const tagName = rawHtml.slice(tagStart, j).toLowerCase();
    const attrs: ParsedAttr[] = [];
    const seenAttrs = new Set<string>();
    let selfClosing = false;
    let tagClosed = false;
    while (j < length) {
      while (j < length) {
        const ch = rawHtml.charAt(j);
        // Detect the self-closing slash before skipping stray slashes:
        // consuming the slash here first would leave selfClosing forever
        // false, so drop-with-content tags would swallow the rest of the
        // message through EOF.
        if (ch === "/" && j + 1 < length && rawHtml.charAt(j + 1) === ">") {
          selfClosing = true;
          tagClosed = true;
          j += 2;
          break;
        }
        if (isHtmlSpace(ch) || ch === "/") {
          j += 1;
          continue;
        }
        break;
      }
      if (tagClosed || j >= length) break;
      const ch = rawHtml.charAt(j);
      if (ch === ">") {
        j += 1;
        tagClosed = true;
        break;
      }
      if (ch === "/" && j + 1 < length && rawHtml.charAt(j + 1) === ">") {
        selfClosing = true;
        tagClosed = true;
        j += 2;
        break;
      }
      const attrStart = j;
      while (j < length) {
        const c = rawHtml.charAt(j);
        if (isHtmlSpace(c) || c === "/" || c === ">" || c === "=") break;
        j += 1;
      }
      const attrName = rawHtml.slice(attrStart, j).toLowerCase();
      while (j < length && isHtmlSpace(rawHtml.charAt(j))) j += 1;
      let attrValue = "";
      if (j < length && rawHtml.charAt(j) === "=") {
        j += 1;
        while (j < length && isHtmlSpace(rawHtml.charAt(j))) j += 1;
        if (j < length && (rawHtml.charAt(j) === '"' || rawHtml.charAt(j) === "'")) {
          const quote = rawHtml.charAt(j);
          j += 1;
          const valueStart = j;
          const quoteIndex = rawHtml.indexOf(quote, j);
          if (quoteIndex === -1) {
            attrValue = rawHtml.slice(valueStart);
            j = length;
          } else {
            attrValue = rawHtml.slice(valueStart, quoteIndex);
            j = quoteIndex + 1;
          }
        } else {
          const valueStart = j;
          while (j < length) {
            const c = rawHtml.charAt(j);
            if (isHtmlSpace(c) || c === ">") break;
            j += 1;
          }
          attrValue = rawHtml.slice(valueStart, j);
        }
      }
      if (attrName.length > 0 && !seenAttrs.has(attrName)) {
        seenAttrs.add(attrName);
        attrs.push({ name: attrName, value: attrValue });
      }
    }
    if (!tagClosed) {
      i = length;
      break;
    }
    i = j;
    if (DROP_WITH_CONTENT_TAGS.has(tagName)) {
      if (!selfClosing) {
        i = findTagClose(rawHtml, i, tagName);
      }
      continue;
    }
    if (DROP_TAG_ONLY.has(tagName)) {
      continue;
    }
    if (!ALLOWED_TAGS.has(tagName)) {
      continue;
    }
    const decodedByName = new Map<string, string>();
    for (const attr of attrs) {
      decodedByName.set(attr.name, decodeHtmlEntities(attr.value));
    }
    if (tagName === "img") {
      const widthSize = parsePixelSize(decodedByName.get("width"));
      const heightSize = parsePixelSize(decodedByName.get("height"));
      const styleForPixel = decodedByName.get("style");
      const tinyPixel =
        widthSize !== null && heightSize !== null && widthSize <= 1 && heightSize <= 1;
      const hiddenPixel = styleForPixel !== undefined && isHiddenStyle(styleForPixel);
      if (tinyPixel || hiddenPixel) {
        strippedTrackingPixels += 1;
        continue;
      }
      const parts: string[] = ["<img"];
      for (const attr of attrs) {
        const name = attr.name;
        if (name === "src") continue;
        const decoded = decodedByName.get(name) ?? "";
        if (name === "alt") {
          appendAttr(parts, "alt", decoded);
        } else if (IMG_ATTRS.has(name)) {
          appendAttr(parts, name, decoded);
        } else if (name === "class") {
          appendAttr(parts, "class", decoded);
        } else if (name === "style") {
          const sanitizedStyle = sanitizeStyleAttribute(decoded);
          if (sanitizedStyle.hasRemoteImages) hasRemoteImages = true;
          if (sanitizedStyle.style !== null) appendAttr(parts, "style", sanitizedStyle.style);
        }
      }
      const hasAlt = decodedByName.has("alt");
      const rawSrc = decodedByName.get("src");
      if (rawSrc !== undefined) {
        const trimmedSrc = rawSrc.trim();
        const checkSrc = stripControlsForSchemeCheck(decodeEntitiesRepeated(trimmedSrc));
        if (checkSrc.startsWith("cid:")) {
          appendAttr(parts, "src", trimmedSrc);
        } else if (checkSrc.startsWith("https://")) {
          const safeHttpsUrl = parseSafeHttpsImageUrl(trimmedSrc);
          if (safeHttpsUrl !== null) {
            hasRemoteImages = true;
            parts.push(' data-blocked-remote-src="1"');
            appendAttr(parts, "data-tower-remote-src", safeHttpsUrl);
          }
        } else if (checkSrc.startsWith("http://")) {
          hasRemoteImages = true;
          parts.push(' data-blocked-remote-src="1"');
        }
      }
      const isBlockedRemote = parts.some((part) => part.includes("data-blocked-remote-src"));
      if (isBlockedRemote && !hasAlt) {
        parts.push(' alt="[Remote image blocked]"');
      }
      parts.push(">");
      out.push(parts.join(""));
      continue;
    }
    const parts: string[] = ["<" + tagName];
    for (const attr of attrs) {
      const name = attr.name;
      if (name.startsWith("on")) continue;
      if (name === "srcdoc" || name === "formaction" || name === "action") continue;
      if (name === "xlink:href" || name === "srcset" || name === "background") continue;
      if (name === "poster" || name === "ping") continue;
      if (name.startsWith("data-")) continue;
      const decoded = decodedByName.get(name) ?? "";
      if (tagName === "a") {
        if (name === "href") {
          if (isAllowedAnchorHref(decoded)) appendAttr(parts, "href", decoded.trim());
          continue;
        }
        if (name === "target" || name === "rel") continue;
        if (name === "style") {
          const sanitizedStyle = sanitizeStyleAttribute(decoded);
          if (sanitizedStyle.hasRemoteImages) hasRemoteImages = true;
          if (sanitizedStyle.style !== null) appendAttr(parts, "style", sanitizedStyle.style);
          continue;
        }
        if (ANCHOR_ATTRS.has(name) || GLOBAL_ATTRS.has(name)) {
          appendAttr(parts, name, decoded);
        }
        continue;
      }
      if (name === "href" || name === "src") continue;
      if (name === "style") {
        const sanitizedStyle = sanitizeStyleAttribute(decoded);
        if (sanitizedStyle.hasRemoteImages) hasRemoteImages = true;
        if (sanitizedStyle.style !== null) appendAttr(parts, "style", sanitizedStyle.style);
        continue;
      }
      if (GLOBAL_ATTRS.has(name)) {
        appendAttr(parts, name, decoded);
      }
    }
    if (tagName === "a") {
      parts.push(' target="_blank" rel="noopener noreferrer"');
    }
    parts.push(">");
    out.push(parts.join(""));
    if (selfClosing && !VOID_ALLOWED_TAGS.has(tagName)) {
      out.push("</" + tagName + ">");
    }
  }

  return {
    html: out.join("").trim(),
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
