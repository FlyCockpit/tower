export function nowIso(): string {
  return new Date().toISOString();
}

export function createId(prefix: string): string {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, "")}`;
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Unified address collision key per Clean-Room Spec Module A.1:
 * lowercases local part & domain, strips `+tag`, and strips dots from local part.
 */
export function normalizeCollisionKey(localPart: string, domainHostname: string): string {
  const loweredLocal = localPart.trim().toLowerCase();
  const plusIdx = loweredLocal.indexOf("+");
  const withoutTag = plusIdx >= 0 ? loweredLocal.slice(0, plusIdx) : loweredLocal;
  const canonicalLocal = withoutTag.replace(/\./g, "");
  const canonicalDomain = domainHostname.trim().toLowerCase().replace(/\.$/, "");
  return `${canonicalLocal}@${canonicalDomain}`;
}

export function parseJson<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function toBool(value: unknown): boolean {
  return value === true || value === 1 || value === "1";
}

export function fromBool(value: boolean): number {
  return value ? 1 : 0;
}
