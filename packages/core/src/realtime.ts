/**
 * Clean-room Cloudflare Realtime (RealtimeKit + Managed Anycast TURN / Calls) integration.
 * Pure Web Crypto / standard fetch; server-side credentials are never leaked to clients.
 */

const decoder = new TextDecoder();

export const REALTIME_TIMEOUT_MS = 10_000;
export const REALTIME_MAX_RESPONSE_BYTES = 64 * 1024;
export const MIN_TURN_TTL_SECONDS = 60;
export const MAX_TURN_TTL_SECONDS = 86_400;
export const DEFAULT_TURN_TTL_SECONDS = 3_600;

const SAFE_PATH_SEGMENT = /^[A-Za-z0-9._-]{1,128}$/;

export interface RealtimeIceServer {
  urls: string | string[];
  username?: string;
  credential?: string;
}

export interface CreateRealtimeMeetingInput {
  title: string;
  preferredRegion?: string;
  recordOnStart?: boolean;
}

export interface RealtimeMeetingResult {
  meetingId: string;
  title: string;
  status: string;
  createdAt: string;
}

export interface MintParticipantTokenInput {
  meetingId: string;
  participantName: string;
  customParticipantId: string;
  presetName: string;
  avatarUrl?: string;
}

export interface RealtimeParticipantTokenResult {
  participantId: string;
  token: string;
  presetName: string;
  meetingId: string;
}

export interface GetIceServersOptions {
  ttlSeconds?: number;
}

export interface KickRealtimeParticipantResult {
  revoked: boolean;
  status: number;
  detail?: string;
}

export interface RealtimeProvider {
  createMeeting(input: CreateRealtimeMeetingInput): Promise<RealtimeMeetingResult>;
  mintParticipantToken(input: MintParticipantTokenInput): Promise<RealtimeParticipantTokenResult>;
  getIceServers(options?: GetIceServersOptions): Promise<RealtimeIceServer[]>;
  kickParticipant?(
    providerMeetingId: string,
    participantIdOrCustomId: string,
  ): Promise<KickRealtimeParticipantResult>;
}

export interface CloudflareTurnConfig {
  turnTokenId: string;
  apiToken: string;
  defaultTtlSeconds?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface CloudflareTurnCredentialsResult {
  iceServers: RealtimeIceServer[];
  ttlSeconds: number;
  expiresAt: string;
}

export type RealtimeKitAuthConfig =
  | {
      kind: "basic";
      organizationId: string;
      apiKey: string;
    }
  | {
      kind: "bearer";
      apiToken: string;
    };

export interface RealtimeKitProviderConfig {
  auth: RealtimeKitAuthConfig;
  /**
   * Optional Cloudflare accountId + appId for Cloudflare API v4 RealtimeKit endpoints.
   * When omitted, uses the fixed `https://api.realtime.cloudflare.com/v2` endpoint.
   */
  accountId?: string;
  appId?: string;
  turn?: CloudflareTurnConfig;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

function assertSafeSegment(value: string, label: string): string {
  const trimmed = value.trim();
  if (!SAFE_PATH_SEGMENT.test(trimmed)) {
    throw new Error(`Invalid ${label}: contains disallowed characters or length`);
  }
  return trimmed;
}

function encodeBasicAuth(username: string, password: string): string {
  const raw = `${username}:${password}`;
  const bytes = new TextEncoder().encode(raw);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return `Basic ${btoa(binary)}`;
}

async function readBoundedText(
  response: Response,
  maxBytes = REALTIME_MAX_RESPONSE_BYTES,
): Promise<string> {
  if (!response.body) {
    const buf = await response.arrayBuffer();
    return decoder.decode(new Uint8Array(buf).subarray(0, maxBytes));
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        await reader.cancel();
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return decoder.decode(merged);
}

function parseJsonRecord(text: string): Record<string, unknown> | null {
  if (!text.trim()) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function buildRealtimeKitBaseUrl(config: RealtimeKitProviderConfig): string {
  if (config.accountId || config.appId) {
    if (!config.accountId || !config.appId) {
      throw new Error("Both accountId and appId must be provided together for Cloudflare v4 mode");
    }
    const accountId = assertSafeSegment(config.accountId, "accountId");
    const appId = assertSafeSegment(config.appId, "appId");
    return `https://api.cloudflare.com/client/v4/accounts/${accountId}/realtime/kit/${appId}`;
  }
  return "https://api.realtime.cloudflare.com/v2";
}

function buildAuthHeader(auth: RealtimeKitAuthConfig): string {
  if (auth.kind === "basic") {
    if (!auth.organizationId.trim() || !auth.apiKey.trim()) {
      throw new Error("RealtimeKit basic auth requires non-empty organizationId and apiKey");
    }
    return encodeBasicAuth(auth.organizationId, auth.apiKey);
  }
  if (!auth.apiToken.trim()) {
    throw new Error("RealtimeKit bearer auth requires non-empty apiToken");
  }
  return `Bearer ${auth.apiToken}`;
}

function extractDataObject(json: Record<string, unknown> | null): Record<string, unknown> | null {
  if (!json) return null;
  if (json.data && typeof json.data === "object" && !Array.isArray(json.data)) {
    return json.data as Record<string, unknown>;
  }
  if (json.result && typeof json.result === "object" && !Array.isArray(json.result)) {
    return json.result as Record<string, unknown>;
  }
  return json;
}

function normalizeIceServers(raw: unknown): RealtimeIceServer[] {
  const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
  const servers: RealtimeIceServer[] = [];
  for (const item of list) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    const urls = record.urls;
    const validUrls =
      typeof urls === "string"
        ? urls
        : Array.isArray(urls) && urls.every((u) => typeof u === "string")
          ? (urls as string[])
          : null;
    if (!validUrls) continue;
    servers.push({
      urls: validUrls,
      ...(typeof record.username === "string" ? { username: record.username } : {}),
      ...(typeof record.credential === "string" ? { credential: record.credential } : {}),
    });
  }
  return servers;
}

/**
 * Generates short-lived ICE/TURN credentials from the Cloudflare Calls Managed Anycast TURN API.
 * Strictly enforces `ttlSeconds` within [60, 86400], fixed HTTPS endpoint, `redirect: "manual"` (rejecting 3xx), and 10s timeout.
 */
export async function fetchCloudflareTurnCredentials(
  config: CloudflareTurnConfig,
  options: GetIceServersOptions = {},
): Promise<CloudflareTurnCredentialsResult> {
  const turnTokenId = assertSafeSegment(config.turnTokenId, "turnTokenId");
  if (!config.apiToken.trim()) {
    throw new Error("Cloudflare TURN apiToken must not be empty");
  }

  const ttlSeconds = options.ttlSeconds ?? config.defaultTtlSeconds ?? DEFAULT_TURN_TTL_SECONDS;
  if (
    !Number.isInteger(ttlSeconds) ||
    ttlSeconds < MIN_TURN_TTL_SECONDS ||
    ttlSeconds > MAX_TURN_TTL_SECONDS
  ) {
    throw new RangeError(
      `ttlSeconds must be an integer between ${MIN_TURN_TTL_SECONDS} and ${MAX_TURN_TTL_SECONDS}`,
    );
  }

  const endpoint = `https://rtc.live.cloudflare.com/v1/turn/keys/${turnTokenId}/credentials/generate-ice-servers`;
  const timeoutMs = Math.min(config.timeoutMs ?? REALTIME_TIMEOUT_MS, REALTIME_TIMEOUT_MS);
  const fetchImpl = config.fetchImpl ?? fetch;

  const response = await fetchImpl(endpoint, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${config.apiToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ ttl: ttlSeconds }),
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
  });

  const bodyText = await readBoundedText(response);
  if (!response.ok) {
    throw new Error(`Cloudflare TURN credential request failed with HTTP ${response.status}`);
  }

  const json = parseJsonRecord(bodyText);
  const iceServers = normalizeIceServers(json?.iceServers);
  if (iceServers.length === 0) {
    throw new Error("Cloudflare TURN API returned no valid ICE servers");
  }

  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
  return {
    iceServers,
    ttlSeconds,
    expiresAt,
  };
}

/**
 * Creates a server-side Cloudflare RealtimeKit provider implementing `RealtimeProvider`.
 * Calls `POST /meetings` and `POST /meetings/:id/participants` with a 10s timeout and zero secret leakage.
 */
export function createRealtimeKitProvider(config: RealtimeKitProviderConfig): RealtimeProvider {
  const baseUrl = buildRealtimeKitBaseUrl(config);
  const authorizationHeader = buildAuthHeader(config.auth);
  const timeoutMs = Math.min(config.timeoutMs ?? REALTIME_TIMEOUT_MS, REALTIME_TIMEOUT_MS);
  const fetchImpl = config.fetchImpl ?? fetch;

  async function requestJson(
    path: string,
    payload: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const response = await fetchImpl(`${baseUrl}${path}`, {
      method: "POST",
      headers: {
        Authorization: authorizationHeader,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(payload),
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });

    const bodyText = await readBoundedText(response);
    if (!response.ok) {
      // Never include raw credentials or upstream auth headers in error messages
      throw new Error(`Cloudflare RealtimeKit API error (HTTP ${response.status})`);
    }

    const json = parseJsonRecord(bodyText);
    const data = extractDataObject(json);
    if (!data) {
      throw new Error("Cloudflare RealtimeKit API returned invalid JSON payload");
    }
    return data;
  }

  return {
    async createMeeting(input: CreateRealtimeMeetingInput): Promise<RealtimeMeetingResult> {
      const title = input.title.trim();
      if (!title || title.length > 200) {
        throw new Error("Meeting title must be between 1 and 200 characters");
      }

      const data = await requestJson("/meetings", {
        title,
        ...(input.preferredRegion ? { preferred_region: input.preferredRegion } : {}),
        record_on_start: input.recordOnStart === true,
      });

      const meetingId = typeof data.id === "string" ? data.id : "";
      if (!meetingId) {
        throw new Error("Cloudflare RealtimeKit createMeeting response missing meeting id");
      }

      return {
        meetingId,
        title: typeof data.title === "string" ? data.title : title,
        status: typeof data.status === "string" ? data.status : "ACTIVE",
        createdAt: typeof data.created_at === "string" ? data.created_at : new Date().toISOString(),
      };
    },

    async mintParticipantToken(
      input: MintParticipantTokenInput,
    ): Promise<RealtimeParticipantTokenResult> {
      const meetingId = assertSafeSegment(input.meetingId, "meetingId");
      const participantName = input.participantName.trim();
      const customParticipantId = input.customParticipantId.trim();
      const presetName = input.presetName.trim();

      if (!participantName || !customParticipantId || !presetName) {
        throw new Error("participantName, customParticipantId, and presetName are required");
      }

      const data = await requestJson(`/meetings/${meetingId}/participants`, {
        name: participantName,
        custom_participant_id: customParticipantId,
        preset_name: presetName,
        ...(input.avatarUrl ? { picture: input.avatarUrl } : {}),
      });

      const participantId = typeof data.id === "string" ? data.id : customParticipantId;
      const token = typeof data.token === "string" ? data.token : "";
      if (!token) {
        throw new Error("Cloudflare RealtimeKit mintParticipantToken response missing token");
      }

      // Return strictly client-safe participant token fields; never include server credentials.
      return {
        participantId,
        token,
        presetName,
        meetingId,
      };
    },

    async getIceServers(options?: GetIceServersOptions): Promise<RealtimeIceServer[]> {
      if (!config.turn) {
        return [];
      }
      const result = await fetchCloudflareTurnCredentials(config.turn, options);
      return result.iceServers;
    },

    async kickParticipant(
      providerMeetingId: string,
      participantIdOrCustomId: string,
    ): Promise<KickRealtimeParticipantResult> {
      return kickRealtimeParticipant(config, providerMeetingId, participantIdOrCustomId, fetchImpl);
    },
  };
}

/**
 * SEC-08: Kicks/revokes a participant from an active Cloudflare RealtimeKit session.
 * Calls `POST /meetings/:id/active-session/kick-participants` with `custom_participant_ids`.
 * Gracefully handles HTTP 404 (no active session yet, e.g., when denying a waiting-room
 * participant) so host deny succeeds cleanly without leaking credentials.
 */
export async function kickRealtimeParticipant(
  config: RealtimeKitProviderConfig,
  providerMeetingId: string,
  participantIdOrCustomId: string,
  fetchImpl?: typeof fetch,
): Promise<KickRealtimeParticipantResult> {
  const meetingId = assertSafeSegment(providerMeetingId, "providerMeetingId");
  const participantId = participantIdOrCustomId.trim();
  if (!participantId || participantId.length > 256) {
    throw new Error("participantIdOrCustomId must be between 1 and 256 characters");
  }

  const baseUrl = buildRealtimeKitBaseUrl(config);
  const authorizationHeader = buildAuthHeader(config.auth);
  const timeoutMs = Math.min(config.timeoutMs ?? REALTIME_TIMEOUT_MS, REALTIME_TIMEOUT_MS);
  const activeFetch = fetchImpl ?? config.fetchImpl ?? fetch;

  let response: Response;
  try {
    response = await activeFetch(
      `${baseUrl}/meetings/${meetingId}/active-session/kick-participants`,
      {
        method: "POST",
        headers: {
          Authorization: authorizationHeader,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          custom_participant_ids: [participantId],
        }),
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      },
    );
  } catch {
    return {
      revoked: false,
      status: 0,
      detail: "Cloudflare RealtimeKit kick request failed due to network error or timeout",
    };
  }

  // Drain bounded body to keep workerd / fetch connection pool clean; never echo raw upstream secrets.
  await readBoundedText(response);

  if (response.ok) {
    return {
      revoked: true,
      status: response.status,
    };
  }

  if (response.status === 404) {
    return {
      revoked: true,
      status: 404,
      detail: "No active RealtimeKit session exists yet for this meeting",
    };
  }

  return {
    revoked: false,
    status: response.status,
    detail: `Cloudflare RealtimeKit kick request failed (HTTP ${response.status})`,
  };
}
