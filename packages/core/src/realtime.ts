/**
 * Clean-room Cloudflare Realtime (RealtimeKit + Managed Anycast TURN / Calls +
 * Recordings + Webhook Verification + Workers AI Whisper Transcription) integration.
 * Pure Web Crypto / standard fetch; server-side credentials are never leaked to clients.
 */

import { constantTimeEqual } from "./crypto.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const REALTIME_TIMEOUT_MS = 10_000;
export const REALTIME_MAX_RESPONSE_BYTES = 64 * 1024;
export const MIN_TURN_TTL_SECONDS = 60;
export const MAX_TURN_TTL_SECONDS = 86_400;
export const DEFAULT_TURN_TTL_SECONDS = 3_600;
export const WHISPER_TRANSCRIPTION_MODEL = "@cf/openai/whisper-large-v3-turbo" as const;
export const WHISPER_MAX_AUDIO_BYTES = 25 * 1024 * 1024;
const BASE64_CHUNK_BYTES = 3 * 4_096; // 12 KiB exact multiple of 3 bytes for lossless chunked btoa()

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

export interface StartRealtimeRecordingInput {
  meetingId: string;
  audioOnly?: boolean;
  fileNamePrefix?: string;
  maxSeconds?: number;
  storageConfig?: Record<string, unknown>;
}

export interface StartRealtimeRecordingResult {
  recordingId: string;
  status: string;
  meetingId: string;
}

export interface StopRealtimeRecordingResult {
  recordingId: string;
  status: string;
}

/**
 * Starts a server-side Cloudflare RealtimeKit recording via `POST /recordings`.
 * Enforces `redirect: "manual"` (explicitly rejecting 3xx) and 10s timeout with zero secret leakage.
 */
export async function startRealtimeRecording(
  config: RealtimeKitProviderConfig,
  input: StartRealtimeRecordingInput,
  fetchImpl?: typeof fetch,
): Promise<StartRealtimeRecordingResult> {
  const meetingId = assertSafeSegment(input.meetingId, "meetingId");
  if (
    input.maxSeconds !== undefined &&
    (!Number.isInteger(input.maxSeconds) || input.maxSeconds < 1)
  ) {
    throw new RangeError("maxSeconds must be a positive integer");
  }

  const baseUrl = buildRealtimeKitBaseUrl(config);
  const authorizationHeader = buildAuthHeader(config.auth);
  const timeoutMs = Math.min(config.timeoutMs ?? REALTIME_TIMEOUT_MS, REALTIME_TIMEOUT_MS);
  const activeFetch = fetchImpl ?? config.fetchImpl ?? fetch;

  const payload: Record<string, unknown> = {
    meeting_id: meetingId,
    ...(input.audioOnly !== undefined ? { audio_only: input.audioOnly } : {}),
    ...(input.fileNamePrefix !== undefined ? { file_name_prefix: input.fileNamePrefix } : {}),
    ...(input.maxSeconds !== undefined ? { max_seconds: input.maxSeconds } : {}),
    ...(input.storageConfig !== undefined ? { storage_config: input.storageConfig } : {}),
  };

  const response = await activeFetch(`${baseUrl}/recordings`, {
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
  if (response.redirected || (response.status >= 300 && response.status < 400)) {
    throw new Error(
      `Cloudflare RealtimeKit recording request rejected redirect (HTTP ${response.status})`,
    );
  }
  if (!response.ok) {
    throw new Error(`Cloudflare RealtimeKit recording request failed (HTTP ${response.status})`);
  }

  const data = extractDataObject(parseJsonRecord(bodyText));
  if (!data) {
    throw new Error("Cloudflare RealtimeKit startRecording returned invalid JSON payload");
  }

  const recordingId =
    typeof data.id === "string" && data.id
      ? data.id
      : typeof data.recording_id === "string" && data.recording_id
        ? data.recording_id
        : "";
  if (!recordingId) {
    throw new Error("Cloudflare RealtimeKit startRecording response missing recording id");
  }

  const status = typeof data.status === "string" && data.status ? data.status : "INVOKED";
  const resolvedMeetingId =
    typeof data.meeting_id === "string" && data.meeting_id ? data.meeting_id : meetingId;

  return {
    recordingId,
    status,
    meetingId: resolvedMeetingId,
  };
}

/**
 * Stops an active Cloudflare RealtimeKit recording via `PUT /recordings/:id` with `{ action: "stop" }`.
 * Validates `providerRecordingId` against path traversal and rejects 3xx/non-2xx without leaking secrets.
 */
export async function stopRealtimeRecording(
  config: RealtimeKitProviderConfig,
  providerRecordingId: string,
  fetchImpl?: typeof fetch,
): Promise<StopRealtimeRecordingResult> {
  const recordingId = assertSafeSegment(providerRecordingId, "providerRecordingId");
  const baseUrl = buildRealtimeKitBaseUrl(config);
  const authorizationHeader = buildAuthHeader(config.auth);
  const timeoutMs = Math.min(config.timeoutMs ?? REALTIME_TIMEOUT_MS, REALTIME_TIMEOUT_MS);
  const activeFetch = fetchImpl ?? config.fetchImpl ?? fetch;

  const response = await activeFetch(`${baseUrl}/recordings/${recordingId}`, {
    method: "PUT",
    headers: {
      Authorization: authorizationHeader,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ action: "stop" }),
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
  });

  const bodyText = await readBoundedText(response);
  if (response.redirected || (response.status >= 300 && response.status < 400)) {
    throw new Error(
      `Cloudflare RealtimeKit stop recording rejected redirect (HTTP ${response.status})`,
    );
  }
  if (!response.ok) {
    throw new Error(`Cloudflare RealtimeKit stop recording failed (HTTP ${response.status})`);
  }

  const data = extractDataObject(parseJsonRecord(bodyText));
  const resolvedId =
    typeof data?.id === "string" && data.id
      ? data.id
      : typeof data?.recording_id === "string" && data.recording_id
        ? data.recording_id
        : recordingId;
  const status = typeof data?.status === "string" && data.status ? data.status : "STOPPING";

  return {
    recordingId: resolvedId,
    status,
  };
}

function toArrayBufferBytes(input: Uint8Array | string): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    const encoded = encoder.encode(input);
    const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
    out.set(encoded);
    return out;
  }
  const out = new Uint8Array(new ArrayBuffer(input.byteLength));
  out.set(input);
  return out;
}

function encodeBase64Chunked(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let offset = 0; offset < bytes.byteLength; offset += BASE64_CHUNK_BYTES) {
    const end = Math.min(offset + BASE64_CHUNK_BYTES, bytes.byteLength);
    const chars = new Array<string>(end - offset);
    for (let i = offset; i < end; i++) {
      chars[i - offset] = String.fromCharCode(bytes[i] ?? 0);
    }
    parts.push(btoa(chars.join("")));
  }
  return parts.join("");
}

/**
 * Verifies a Cloudflare RealtimeKit webhook HMAC-SHA256 signature in constant time using Web Crypto.
 * Supports hex or base64 digests with an optional `sha256=` prefix; fails closed on empty secret/header.
 */
export async function verifyRealtimeKitWebhookSignature(
  rawBody: Uint8Array | string,
  signatureHeader: string | null | undefined,
  secret: string,
): Promise<boolean> {
  if (!secret?.trim()) {
    return false;
  }
  if (!signatureHeader?.trim()) {
    return false;
  }

  let candidate = signatureHeader.trim();
  if (/^sha256=/i.test(candidate)) {
    candidate = candidate.slice(7).trim();
  }
  if (!candidate) {
    return false;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    toArrayBufferBytes(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, toArrayBufferBytes(rawBody)));

  if (/^[0-9a-f]{64}$/i.test(candidate)) {
    const expectedHex = Array.from(digest)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    return constantTimeEqual(encoder.encode(candidate.toLowerCase()), encoder.encode(expectedHex));
  }

  if (/^[A-Za-z0-9+/]{43}=?$/.test(candidate)) {
    const expectedB64 = encodeBase64Chunked(digest);
    const target = candidate.length === 43 ? expectedB64.slice(0, 43) : expectedB64;
    return constantTimeEqual(encoder.encode(candidate), encoder.encode(target));
  }

  return false;
}

export interface WorkersAiBinding {
  run: (model: string, input: Record<string, unknown>) => Promise<unknown>;
}

export interface WhisperTranscriptionOptions {
  language?: string;
  prompt?: string;
  maxBytes?: number;
}

export interface WhisperTranscriptSegment {
  start: number;
  end: number;
  text: string;
}

export interface WhisperTranscriptionResult {
  model: typeof WHISPER_TRANSCRIPTION_MODEL;
  text: string;
  wordCount: number;
  language: string | null;
  segments: WhisperTranscriptSegment[];
}

/**
 * Transcribes bounded audio bytes via Cloudflare Workers AI `@cf/openai/whisper-large-v3-turbo`.
 * Enforces a hard audio size cap (default 25 MiB) and encodes base64 in chunks without call-stack overflow.
 */
export async function transcribeAudioWithWhisper(
  ai: WorkersAiBinding,
  audioBytes: Uint8Array,
  options: WhisperTranscriptionOptions = {},
): Promise<WhisperTranscriptionResult> {
  const requestedMax = options.maxBytes ?? WHISPER_MAX_AUDIO_BYTES;
  if (!Number.isInteger(requestedMax) || requestedMax <= 0) {
    throw new RangeError("maxBytes must be a positive integer");
  }
  const hardCap = Math.min(requestedMax, WHISPER_MAX_AUDIO_BYTES);
  if (audioBytes.byteLength === 0) {
    throw new Error("Audio payload must not be empty");
  }
  if (audioBytes.byteLength > hardCap) {
    throw new RangeError(
      `Audio payload exceeds maximum allowed size (${audioBytes.byteLength} > ${hardCap} bytes)`,
    );
  }

  const base64Audio = encodeBase64Chunked(audioBytes);
  const language = options.language?.trim();
  const prompt = options.prompt?.trim();

  const rawResult = await ai.run(WHISPER_TRANSCRIPTION_MODEL, {
    audio: base64Audio,
    ...(language ? { language } : {}),
    ...(prompt ? { initial_prompt: prompt } : {}),
  });

  if (typeof rawResult === "string") {
    const trimmed = rawResult.trim();
    return {
      model: WHISPER_TRANSCRIPTION_MODEL,
      text: trimmed,
      wordCount: trimmed ? trimmed.split(/\s+/).filter(Boolean).length : 0,
      language: null,
      segments: [],
    };
  }

  const topRecord =
    rawResult !== null && typeof rawResult === "object" && !Array.isArray(rawResult)
      ? (rawResult as Record<string, unknown>)
      : {};
  const record =
    typeof topRecord.text !== "string" &&
    topRecord.result !== null &&
    typeof topRecord.result === "object" &&
    !Array.isArray(topRecord.result)
      ? (topRecord.result as Record<string, unknown>)
      : topRecord;

  const segments: WhisperTranscriptSegment[] = [];
  if (Array.isArray(record.segments)) {
    for (const item of record.segments) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const seg = item as Record<string, unknown>;
      if (typeof seg.text !== "string") continue;
      const segText = seg.text.trim();
      const start = typeof seg.start === "number" && Number.isFinite(seg.start) ? seg.start : 0;
      const end = typeof seg.end === "number" && Number.isFinite(seg.end) ? seg.end : start;
      segments.push({ start, end, text: segText });
    }
  }

  const rawText = typeof record.text === "string" ? record.text.trim() : "";
  const text =
    rawText ||
    segments
      .map((s) => s.text)
      .filter(Boolean)
      .join(" ")
      .trim();

  const reportedWordCount =
    typeof record.word_count === "number" && Number.isFinite(record.word_count)
      ? record.word_count
      : typeof record.wordCount === "number" && Number.isFinite(record.wordCount)
        ? record.wordCount
        : null;
  const wordCount =
    reportedWordCount !== null && reportedWordCount >= 0
      ? Math.floor(reportedWordCount)
      : text
        ? text.split(/\s+/).filter(Boolean).length
        : 0;

  let detectedLanguage: string | null = null;
  if (typeof record.language === "string" && record.language.trim()) {
    detectedLanguage = record.language.trim();
  } else if (
    record.transcription_info !== null &&
    typeof record.transcription_info === "object" &&
    !Array.isArray(record.transcription_info)
  ) {
    const info = record.transcription_info as Record<string, unknown>;
    if (typeof info.language === "string" && info.language.trim()) {
      detectedLanguage = info.language.trim();
    }
  }

  return {
    model: WHISPER_TRANSCRIPTION_MODEL,
    text,
    wordCount,
    language: detectedLanguage,
    segments,
  };
}
