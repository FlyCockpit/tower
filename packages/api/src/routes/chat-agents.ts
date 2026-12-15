import {
  CHAT_MEDIA_LIMITS,
  type ChatAttachmentView,
  createAgentIdentityCredentialSchema,
  createAgentIdentitySchema,
  createChatChannelSchema,
  editChatMessageSchema,
  inviteAgentToChannelSchema,
  isSafeWebhookUrl,
  postChatMessageSchema,
  type TowerScope,
  updateAgentIdentitySchema,
} from "@tower/contracts";
import { openAesGcmText, type SealedEnvelope, sha256Hex, signWebhookPayload } from "@tower/core";
import {
  type AgentCredentialRecord,
  type ChatChannelWithAgents,
  type ChatMessageRecord,
  createId,
  normalizeCollisionKey,
  nowIso,
  type TowerEnvBindings,
  toChatAttachmentView,
} from "@tower/db";
import type { Hono } from "hono";
import { z } from "zod";
import {
  assertAgentNotPaused,
  authorizeChannelAccess,
  enforceAgentPostingPolicy,
} from "../chat-policy.ts";
import {
  type ActorContext,
  generateOpaqueToken,
  hasScope,
  isAdminOrOwner,
  mapAgentToView,
  mapChannelToView,
  mapChatMessageToView,
  type TowerRepositories,
  type TowerRuntime,
  unauthorizedResponse,
  VALID_SCOPE_SET,
} from "../context.ts";
import {
  getRawMediaBucket,
  INLINE_SAFE_MIME_TYPES,
  sanitizeDownloadFilename,
  sha256HexBytes,
  sniffMediaMime,
  streamR2MediaResponse,
  validateStagedChatAttachments,
} from "./media-utils.ts";

const DEFAULT_AGENT_CREDENTIAL_SCOPES: readonly TowerScope[] = [
  "chat:read",
  "chat:write",
  "mcp:access",
];

const updateChatChannelBodySchema = z.object({
  name: z.string().trim().min(1).max(80).optional(),
  topic: z.string().max(250).optional(),
  description: z.string().max(1000).optional(),
  archived: z.boolean().optional(),
  postingPolicy: z.enum(["all", "moderators"]).optional(),
});

interface ChatRoomHubBinding {
  idFromName(name: string): DurableObjectId;
  get(id: DurableObjectId): {
    fetch(input: string | Request, init?: RequestInit): Promise<Response>;
  };
}

/**
 * Best-effort fire-and-forget broadcast to the channel's `CHAT_ROOM_HUB` Durable Object.
 * Safely no-ops when the DO binding is absent (e.g. unit tests or local preview).
 */
function broadcastToChatRoomHub(
  env: TowerEnvBindings,
  channelId: string,
  event: Record<string, unknown>,
): void {
  if (!channelId) return;
  try {
    const candidate = (env as Record<string, unknown>).CHAT_ROOM_HUB as
      | Partial<ChatRoomHubBinding>
      | undefined;
    if (
      !candidate ||
      typeof candidate.idFromName !== "function" ||
      typeof candidate.get !== "function"
    ) {
      return;
    }
    const stub = candidate.get(candidate.idFromName(channelId));
    if (!stub || typeof stub.fetch !== "function") return;
    void stub
      .fetch("https://chat-room-hub.internal/broadcast", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(event),
      })
      .catch(() => {});
  } catch {
    // Never break HTTP responses when CHAT_ROOM_HUB is unbound or unreachable
  }
}

async function fanOutChatMessageToLinkedMeetings(
  env: TowerEnvBindings,
  repos: TowerRepositories,
  channel: { id: string; slug: string; name: string; kind: "public" | "private" | "dm" },
  message: Record<string, unknown>,
): Promise<void> {
  const hub = (env as Record<string, unknown>).MEETING_ROOM_HUB as
    | Partial<ChatRoomHubBinding>
    | undefined;
  if (!hub || typeof hub.idFromName !== "function" || typeof hub.get !== "function") {
    return;
  }
  try {
    const meetingIds = await repos.cal.listActiveMeetingIdsForChannel(channel.id);
    if (meetingIds.length === 0) return;
    const channelSummary = {
      id: channel.id,
      slug: channel.slug,
      name: channel.name,
      kind: channel.kind,
    };
    const idFromName = hub.idFromName.bind(hub);
    const getStub = hub.get.bind(hub);
    await Promise.all(
      meetingIds.map((meetingId) => {
        const stub = getStub(idFromName(meetingId));
        if (!stub || typeof stub.fetch !== "function") return Promise.resolve();
        return stub
          .fetch("https://meeting-hub.internal/broadcast", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              type: "meeting.chat.message",
              meetingId,
              channelId: channel.id,
              channel: channelSummary,
              message,
            }),
          })
          .catch(() => {});
      }),
    );
  } catch {
    // Best-effort realtime fan-out
  }
}

/**
 * Best-effort eviction call to the channel's `CHAT_ROOM_HUB` Durable Object so any live
 * WebSocket connections held by a removed channel member are immediately closed.
 */
async function evictUserFromChatRoomHub(
  env: TowerEnvBindings,
  channelId: string,
  userId: string,
): Promise<void> {
  if (!channelId || !userId) return;
  try {
    const candidate = (env as Record<string, unknown>).CHAT_ROOM_HUB as
      | Partial<ChatRoomHubBinding>
      | undefined;
    if (
      !candidate ||
      typeof candidate.idFromName !== "function" ||
      typeof candidate.get !== "function"
    ) {
      return;
    }
    const stub = candidate.get(candidate.idFromName(channelId));
    if (!stub || typeof stub.fetch !== "function") return;
    await stub
      .fetch("https://chat-room-hub.internal/__internal/evict-user", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ channelId, userId }),
      })
      .catch(() => {});
  } catch {
    // Never break HTTP responses when CHAT_ROOM_HUB is unbound or unreachable
  }
}

async function resolveMailboxByAddress(
  repos: TowerRepositories,
  address: string,
): Promise<{ id: string; ownerUserId: string; address: string } | null> {
  const trimmed = address.trim().toLowerCase();
  const atIdx = trimmed.indexOf("@");
  if (atIdx <= 0 || atIdx === trimmed.length - 1) return null;
  const localPart = trimmed.slice(0, atIdx);
  const hostname = trimmed.slice(atIdx + 1);
  const collisionKey = normalizeCollisionKey(localPart, hostname);

  const direct = await repos.db
    .prepare(
      `SELECT m.id, m.owner_user_id, m.local_part, d.hostname
       FROM mailboxes m
       INNER JOIN domains d ON d.id = m.domain_id
       WHERE m.collision_key = ?
       LIMIT 1`,
    )
    .bind(collisionKey)
    .first<{ id: string; owner_user_id: string; local_part: string; hostname: string }>();
  if (direct) {
    return {
      id: direct.id,
      ownerUserId: direct.owner_user_id,
      address: `${direct.local_part}@${direct.hostname}`.toLowerCase(),
    };
  }

  const viaAlias = await repos.db
    .prepare(
      `SELECT m.id, m.owner_user_id, m.local_part, d.hostname
       FROM mailbox_aliases a
       INNER JOIN mailboxes m ON m.id = a.mailbox_id
       INNER JOIN domains d ON d.id = m.domain_id
       WHERE a.collision_key = ?
       LIMIT 1`,
    )
    .bind(collisionKey)
    .first<{ id: string; owner_user_id: string; local_part: string; hostname: string }>();
  if (viaAlias) {
    return {
      id: viaAlias.id,
      ownerUserId: viaAlias.owner_user_id,
      address: `${viaAlias.local_part}@${viaAlias.hostname}`.toLowerCase(),
    };
  }

  return null;
}

async function buildMailboxAddressMap(
  repos: TowerRepositories,
  mailboxIds: ReadonlyArray<string | null>,
): Promise<Map<string, string>> {
  const unique = Array.from(new Set(mailboxIds.filter((id): id is string => Boolean(id))));
  const result = new Map<string, string>();
  if (unique.length === 0) return result;
  const placeholders = unique.map(() => "?").join(",");
  const { results } = await repos.db
    .prepare(
      `SELECT m.id, m.local_part, d.hostname
       FROM mailboxes m
       INNER JOIN domains d ON d.id = m.domain_id
       WHERE m.id IN (${placeholders})`,
    )
    .bind(...unique)
    .all<{ id: string; local_part: string; hostname: string }>();
  for (const row of results) {
    result.set(row.id, `${row.local_part}@${row.hostname}`.toLowerCase());
  }
  return result;
}

const addChannelMemberBodySchema = z.object({
  userId: z.string().min(1).max(64),
  role: z.enum(["owner", "moderator", "member"]).default("member"),
});

const rotateAgentCredentialBodySchema = z.object({
  overlapHours: z.number().int().min(0).max(168).default(24),
});

interface AgentWebhookQueueBinding {
  send(message: {
    type: "outbound_webhook";
    url: string;
    event: string;
    deliveryId: string;
    payload: Record<string, unknown>;
    secret: string;
    signature: string;
  }): Promise<void>;
}

function getAgentWebhookQueue(env: TowerEnvBindings): AgentWebhookQueueBinding | null {
  const envRec = env as Record<string, unknown>;
  const candidate = envRec.OUTBOUND_WEBHOOK_QUEUE ?? envRec.WEBHOOK_QUEUE;
  if (
    candidate &&
    typeof candidate === "object" &&
    "send" in candidate &&
    typeof (candidate as { send?: unknown }).send === "function"
  ) {
    return candidate as AgentWebhookQueueBinding;
  }
  return null;
}

function containsAgentHandleMention(text: string, handle: string): boolean {
  const normalizedHandle = handle.trim().toLowerCase().replace(/^@/, "");
  if (!normalizedHandle) return false;
  const escaped = normalizedHandle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`(?:^|[^a-z0-9_.-])@${escaped}(?:$|[^a-z0-9_.-])`, "i");
  return pattern.test(text);
}

async function dispatchAgentMentionWebhooks(
  repos: TowerRepositories,
  runtime: TowerRuntime,
  channel: ChatChannelWithAgents,
  message: ChatMessageRecord,
  mentionedAgentIds: string[],
): Promise<void> {
  if (mentionedAgentIds.length === 0) return;

  const env = runtime.getEnv();
  const queue = getAgentWebhookQueue(env);
  const encKey = await runtime.getEncryptionKey().catch(() => null);
  const now = nowIso();

  for (const agentId of mentionedAgentIds) {
    // Do not self-notify an agent for its own message
    if (message.authorType === "agent" && message.authorId === agentId) continue;

    const agentRow = await repos.db
      .prepare(
        `SELECT id, handle, display_name, sponsor_user_id, paused, transport_mode, webhook_url, webhook_secret_envelope_json
         FROM agent_identities
         WHERE id = ?`,
      )
      .bind(agentId)
      .first<{
        id: string;
        handle: string;
        display_name: string;
        sponsor_user_id: string;
        paused: number;
        transport_mode: string;
        webhook_url: string | null;
        webhook_secret_envelope_json: string | null;
      }>();

    if (
      !agentRow ||
      agentRow.paused === 1 ||
      agentRow.transport_mode !== "webhook" ||
      !agentRow.webhook_url ||
      !isSafeWebhookUrl(agentRow.webhook_url)
    ) {
      continue;
    }

    let secret = await sha256Hex(`${encKey ?? "tower"}:agent_webhook:${agentRow.id}`);
    if (agentRow.webhook_secret_envelope_json && encKey) {
      try {
        const envelope = JSON.parse(agentRow.webhook_secret_envelope_json) as SealedEnvelope;
        if (
          envelope?.v === 1 &&
          typeof envelope.ct === "string" &&
          typeof envelope.iv === "string"
        ) {
          secret = await openAesGcmText(encKey, envelope, `agent_webhook:${agentRow.id}`);
        } else {
          secret = agentRow.webhook_secret_envelope_json;
        }
      } catch {
        // Use derived fallback secret
      }
    }

    const deliveryId = createId("whd");
    const eventPayload: Record<string, unknown> = {
      event: "chat.mention",
      deliveryId,
      timestamp: now,
      channelId: channel.id,
      channelSlug: channel.slug,
      channelName: channel.name,
      agentId: agentRow.id,
      agentHandle: agentRow.handle,
      message: {
        id: message.id,
        threadRootId: message.threadRootId,
        authorId: message.authorId,
        authorName: message.authorName,
        authorHandle: message.authorHandle,
        authorType: message.authorType,
        body: message.body,
        createdAt: message.createdAt,
      },
    };
    const signed = await signWebhookPayload(JSON.stringify(eventPayload), secret, undefined, {
      eventId: deliveryId,
    });

    const subId = `whs_agent_${agentRow.id}`;
    await repos.db
      .prepare(
        `INSERT INTO webhook_subscriptions (
          id, owner_user_id, url, events_json, secret_envelope_json, include_body, mailbox_id, enabled, failure_count, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 1, NULL, 1, 0, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          url = excluded.url,
          enabled = 1,
          updated_at = excluded.updated_at`,
      )
      .bind(
        subId,
        agentRow.sponsor_user_id,
        agentRow.webhook_url,
        JSON.stringify(["chat.mention"]),
        agentRow.webhook_secret_envelope_json ?? "{}",
        now,
        now,
      )
      .run();

    await repos.ops.createWebhookDelivery({
      id: deliveryId,
      subscriptionId: subId,
      eventType: "chat.mention",
      payloadJson: JSON.stringify({
        ...eventPayload,
        signature: signed.headerValue,
      }),
      status: "pending",
    });

    if (queue) {
      try {
        await queue.send({
          type: "outbound_webhook",
          url: agentRow.webhook_url,
          event: "chat.mention",
          deliveryId,
          payload: eventPayload,
          secret,
          signature: signed.headerValue,
        });
      } catch {
        // Delivery row remains pending in D1 for retry
      }
    }
  }
}

function sanitizeAgentCredential(cred: AgentCredentialRecord) {
  return {
    id: cred.id,
    agentId: cred.agentId,
    kind: cred.kind,
    name: cred.name,
    prefix: cred.prefix,
    scopes: cred.scopes,
    expiresAt: cred.expiresAt,
    overlapExpiresAt: cred.overlapExpiresAt ?? null,
    revokedAt: cred.revokedAt,
    lastUsedAt: cred.lastUsedAt,
    createdAt: cred.createdAt,
  };
}

function canManageAgentCredentials(actor: ActorContext, sponsorUserId: string): boolean {
  if (actor.kind === "agent" || actor.agentId) return false;
  return isAdminOrOwner(actor) || actor.user.id === sponsorUserId;
}

async function getVisibleChannelIdSet(
  repos: TowerRepositories,
  actor: ActorContext,
): Promise<Set<string>> {
  const channels = await repos.chat.listChannelsForUser(actor.user.id);
  const visible =
    actor.kind === "agent" && actor.agentId
      ? channels.filter((ch) => ch.agents.some((a) => a.agentId === actor.agentId))
      : channels;
  return new Set(visible.map((ch) => ch.id));
}

const toggleReactionBodySchema = z.object({
  emoji: z.string().trim().min(1).max(64),
});

const pinMessageBodySchema = z.object({
  pinned: z.boolean().optional(),
});

/**
 * Derives mentioned agent IDs strictly on the server by matching `@handle` tokens
 * in `body` against the channel's invited agent roster. Caller-supplied mention lists
 * are never trusted.
 */
function extractMentionedAgentIds(
  body: string,
  agents: ReadonlyArray<{ agentId: string; handle: string }>,
): string[] {
  const matched = new Set<string>();
  const lowerBody = body.toLowerCase();
  for (const agent of agents) {
    const handle = agent.handle.trim().toLowerCase();
    if (!handle) continue;
    const escaped = handle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const pattern = new RegExp(`(^|[^a-z0-9_])@${escaped}(?![a-z0-9_-])`, "i");
    if (pattern.test(lowerBody)) {
      matched.add(agent.agentId);
    }
  }
  return Array.from(matched);
}

function parseOptionalPositiveIntDimension(raw: FormDataEntryValue | null): number | null {
  if (typeof raw !== "string" || raw.trim().length === 0) return null;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(parsed) || parsed <= 0 || parsed > 16_384) {
    return null;
  }
  return parsed;
}

function isUploadedBlob(value: unknown): value is Blob & { name?: string } {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as Blob).arrayBuffer === "function" &&
    typeof (value as Blob).size === "number"
  );
}

export function registerChatAgentRoutes(app: Hono, runtime: TowerRuntime): void {
  // POST /api/v1/chat/channels/:id/attachments
  app.post("/api/v1/chat/channels/:id/attachments", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);

    const channelId = c.req.param("id");
    const authz = await authorizeChannelAccess(repos, actor, channelId, "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    if (actor.kind === "agent" || actor.agentId) {
      const pauseCheck = await assertAgentNotPaused(repos, actor);
      if (!pauseCheck.ok) return c.json({ error: pauseCheck.error }, pauseCheck.status);

      const agentId = actor.agentId;
      if (!agentId) {
        return c.json({ error: "Authenticated agent identity is missing" }, 403);
      }
      const membership = await repos.chat.getAgentChannelMembership(channelId, agentId);
      if (!membership?.canUploadFiles) {
        return c.json({ error: "Agent does not have file upload permission in this channel" }, 403);
      }
    }

    const contentLengthHeader = c.req.header("content-length");
    if (contentLengthHeader) {
      const declaredLen = Number.parseInt(contentLengthHeader, 10);
      if (
        Number.isFinite(declaredLen) &&
        declaredLen > CHAT_MEDIA_LIMITS.maxAttachmentBytes + 1024 * 1024
      ) {
        return c.json(
          {
            error: `Attachment exceeds maximum size of ${CHAT_MEDIA_LIMITS.maxAttachmentBytes} bytes`,
            maxBytes: CHAT_MEDIA_LIMITS.maxAttachmentBytes,
          },
          413,
        );
      }
    }

    const formData = await c.req.formData().catch(() => null);
    if (!formData) {
      return c.json({ error: "Expected multipart/form-data upload" }, 400);
    }

    const fileEntry = formData.get("file");
    if (!isUploadedBlob(fileEntry)) {
      return c.json({ error: "Missing required file field" }, 400);
    }

    if (fileEntry.size <= 0) {
      return c.json({ error: "Attachment file cannot be empty" }, 400);
    }
    if (fileEntry.size > CHAT_MEDIA_LIMITS.maxAttachmentBytes) {
      return c.json(
        {
          error: `Attachment exceeds maximum size of ${CHAT_MEDIA_LIMITS.maxAttachmentBytes} bytes`,
          maxBytes: CHAT_MEDIA_LIMITS.maxAttachmentBytes,
        },
        413,
      );
    }

    const bytes = new Uint8Array(await fileEntry.arrayBuffer());
    if (bytes.byteLength <= 0) {
      return c.json({ error: "Attachment file cannot be empty" }, 400);
    }
    if (bytes.byteLength > CHAT_MEDIA_LIMITS.maxAttachmentBytes) {
      return c.json(
        {
          error: `Attachment exceeds maximum size of ${CHAT_MEDIA_LIMITS.maxAttachmentBytes} bytes`,
          maxBytes: CHAT_MEDIA_LIMITS.maxAttachmentBytes,
        },
        413,
      );
    }

    const rawName =
      typeof fileEntry.name === "string" && fileEntry.name.trim().length > 0
        ? fileEntry.name
        : "attachment";
    const safeFilename = sanitizeDownloadFilename(rawName);
    const width = parseOptionalPositiveIntDimension(formData.get("width"));
    const height = parseOptionalPositiveIntDimension(formData.get("height"));

    const { mimeType, kind } = sniffMediaMime(bytes, fileEntry.type || "", safeFilename);
    const sha256 = await sha256HexBytes(bytes);

    const attachmentId = createId("catt");
    const r2Key = `chat/${channelId}/${attachmentId}`;
    const bucket = getRawMediaBucket(runtime);
    await bucket.put(r2Key, bytes, {
      httpMetadata: { contentType: mimeType },
    });

    const isAgent = actor.kind === "agent" || Boolean(actor.agentId);
    const uploadedById = isAgent && actor.agentId ? actor.agentId : actor.user.id;
    const uploadedByType: "human" | "agent" = isAgent ? "agent" : "human";

    const record = await repos.chat.createChatAttachment({
      id: attachmentId,
      channelId,
      uploadedById,
      uploadedByType,
      r2Key,
      filename: safeFilename,
      mimeType,
      kind,
      sizeBytes: bytes.byteLength,
      width,
      height,
      sha256,
    });

    await runtime.appendAudit(
      repos,
      actor,
      "chat.attachments.upload",
      `channel:${channelId}`,
      "ok",
      {
        attachmentId: record.id,
        kind: record.kind,
        mimeType: record.mimeType,
        sizeBytes: record.sizeBytes,
      },
    );

    return c.json({ attachment: toChatAttachmentView(record) }, 201);
  });

  // GET /api/v1/chat/attachments/:id
  app.get("/api/v1/chat/attachments/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:read")) return c.json({ error: "Missing chat:read scope" }, 403);

    const attachmentId = c.req.param("id");
    const record = await repos.chat.getChatAttachmentById(attachmentId);
    if (!record || record.deletedAt !== null) {
      return c.json({ error: "Attachment not found" }, 404);
    }

    const authz = await authorizeChannelAccess(repos, actor, record.channelId, "read");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const downloadQuery = c.req.query("download");
    const forceDownload = downloadQuery === "1" || downloadQuery === "true";

    return streamR2MediaResponse(getRawMediaBucket(runtime), record.r2Key, c.req.raw, {
      filename: record.filename,
      mimeType: record.mimeType,
      inline: !forceDownload && INLINE_SAFE_MIME_TYPES.has(record.mimeType),
      cacheControl: "private, max-age=31536000, immutable",
    });
  });

  // GET /api/v1/chat/channels
  app.get("/api/v1/chat/channels", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ channels: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:read")) return c.json({ error: "Missing chat:read scope" }, 403);

    const channels = await repos.chat.listChannelsForUser(actor.user.id);
    const visible =
      actor.kind === "agent" && actor.agentId
        ? channels.filter((ch) => ch.agents.some((a) => a.agentId === actor.agentId))
        : channels;
    return c.json({ channels: visible.map(mapChannelToView) });
  });

  // POST /api/v1/chat/channels
  app.post("/api/v1/chat/channels", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);

    const raw = (await c.req.json().catch(() => ({}))) as Record<string, unknown>;
    const derivedSlug =
      typeof raw.slug === "string"
        ? raw.slug
        : typeof raw.name === "string"
          ? raw.name
              .toLowerCase()
              .replace(/[^a-z0-9]+/g, "-")
              .replace(/^-|-$/g, "")
          : "";

    const parsed = createChatChannelSchema.safeParse({ ...raw, slug: derivedSlug });
    if (!parsed.success) {
      return c.json({ error: "Invalid channel payload", details: parsed.error.flatten() }, 400);
    }

    const existing = await repos.chat.getChannelBySlug(parsed.data.slug);
    if (existing) {
      return c.json({ error: `Channel slug "${parsed.data.slug}" already exists` }, 409);
    }

    const created = await repos.chat.createChannel({
      name: parsed.data.name,
      slug: parsed.data.slug,
      kind: parsed.data.kind,
      topic: parsed.data.topic,
      description: parsed.data.description,
      createdBy: actor.user.id,
    });

    for (const memberId of parsed.data.memberUserIds) {
      const user = await repos.auth.getUserById(memberId);
      if (user) {
        await repos.chat.addChannelMember(created.id, user.id, "member");
      }
    }

    await runtime.appendAudit(repos, actor, "chat.channels.create", `channel:${created.id}`);
    return c.json({ channel: mapChannelToView({ ...created, agents: [] }) }, 201);
  });

  // PATCH /api/v1/chat/channels/:id (admin or creator; topic, description, archived, postingPolicy)
  app.patch("/api/v1/chat/channels/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);

    if (actor.kind === "agent" || actor.agentId) {
      return c.json({ error: "Agents cannot update channel settings" }, 403);
    }

    const channelId = c.req.param("id");
    const existing = await repos.chat.getChannelById(channelId);
    if (!existing) return c.json({ error: "Channel not found" }, 404);

    if (!isAdminOrOwner(actor) && existing.createdBy !== actor.user.id) {
      return c.json({ error: "Only channel creator or admin can update channel settings" }, 403);
    }

    const parsed = updateChatChannelBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid channel update", details: parsed.error.flatten() }, 400);
    }

    const updated = await repos.chat.updateChannel(channelId, parsed.data);
    if (!updated) return c.json({ error: "Channel not found" }, 404);

    const channels = await repos.chat.listChannelsForUser(actor.user.id);
    const hydrated = channels.find((ch) => ch.id === channelId);
    const view = mapChannelToView(hydrated ?? { ...updated, agents: [] });

    await runtime.appendAudit(repos, actor, "chat.channels.update", `channel:${channelId}`, "ok", {
      archived: updated.archived,
      postingPolicy: updated.postingPolicy,
    });
    broadcastToChatRoomHub(runtime.getEnv(), channelId, {
      type: "channel.updated",
      channelId,
      channel: view,
    });

    return c.json({
      channel: {
        ...view,
        description: updated.description,
        archived: updated.archived,
        postingPolicy: updated.postingPolicy,
      },
    });
  });

  // ---- Channel Human Member Management ----

  // GET /api/v1/chat/channels/:id/members
  app.get("/api/v1/chat/channels/:id/members", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:read")) return c.json({ error: "Missing chat:read scope" }, 403);

    const channelId = c.req.param("id");
    const authz = await authorizeChannelAccess(repos, actor, channelId, "read");
    if (!authz.ok) {
      if (actor.kind !== "agent" && !actor.agentId && isAdminOrOwner(actor)) {
        const ch = await repos.chat.getChannelById(channelId);
        if (!ch) return c.json({ error: "Channel not found" }, 404);
      } else {
        return c.json({ error: authz.error }, authz.status);
      }
    }

    const members = await repos.chat.listChannelMembers(channelId);
    return c.json({ channelId, members });
  });

  // POST /api/v1/chat/channels/:id/members
  app.post("/api/v1/chat/channels/:id/members", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);
    if (actor.kind === "agent" || actor.agentId) {
      return c.json({ error: "Agents cannot manage human channel members" }, 403);
    }

    const channelId = c.req.param("id");
    const channel = await repos.chat.getChannelById(channelId);
    if (!channel) return c.json({ error: "Channel not found" }, 404);

    const parsed = addChannelMemberBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid member payload", details: parsed.error.flatten() }, 400);
    }

    const actorMember = await repos.chat.getChannelMember(channelId, actor.user.id);
    const isChannelManager =
      isAdminOrOwner(actor) ||
      channel.createdBy === actor.user.id ||
      actorMember?.role === "owner" ||
      actorMember?.role === "moderator";
    const isPublicSelfJoin = channel.kind === "public" && parsed.data.userId === actor.user.id;

    if (!isChannelManager && !isPublicSelfJoin) {
      return c.json(
        { error: "Only channel owners, moderators, or admins can add members to this channel" },
        403,
      );
    }

    const effectiveRole = isChannelManager ? parsed.data.role : "member";
    const targetUser = await repos.auth.getUserById(parsed.data.userId);
    if (!targetUser) return c.json({ error: "User not found" }, 404);

    await repos.chat.addChannelMember(channelId, targetUser.id, effectiveRole);
    const member = await repos.chat.getChannelMember(channelId, targetUser.id);
    const members = await repos.chat.listChannelMembers(channelId);

    await runtime.appendAudit(
      repos,
      actor,
      "chat.channels.members.add",
      `channel:${channelId}`,
      "ok",
      { userId: targetUser.id, role: effectiveRole },
    );
    broadcastToChatRoomHub(runtime.getEnv(), channelId, {
      type: "channel.member_added",
      channelId,
      userId: targetUser.id,
      role: effectiveRole,
    });

    return c.json({ channelId, member, members }, 201);
  });

  // DELETE /api/v1/chat/channels/:id/members/:userId
  app.delete("/api/v1/chat/channels/:id/members/:userId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);
    if (actor.kind === "agent" || actor.agentId) {
      return c.json({ error: "Agents cannot manage human channel members" }, 403);
    }

    const channelId = c.req.param("id");
    const targetUserId = c.req.param("userId");
    const channel = await repos.chat.getChannelById(channelId);
    if (!channel) return c.json({ error: "Channel not found" }, 404);

    const actorMember = await repos.chat.getChannelMember(channelId, actor.user.id);
    const isChannelManager =
      isAdminOrOwner(actor) ||
      channel.createdBy === actor.user.id ||
      actorMember?.role === "owner" ||
      actorMember?.role === "moderator";
    const isSelfLeave = targetUserId === actor.user.id;

    if (!isChannelManager && !isSelfLeave) {
      return c.json(
        {
          error:
            "Only channel owners, moderators, admins, or the member themselves can remove a member",
        },
        403,
      );
    }

    const removed = await repos.chat.removeChannelMember(channelId, targetUserId);
    if (!removed) return c.json({ error: "Channel member not found" }, 404);

    await evictUserFromChatRoomHub(runtime.getEnv(), channelId, targetUserId);
    await runtime.appendAudit(
      repos,
      actor,
      "chat.channels.members.remove",
      `channel:${channelId}`,
      "ok",
      { userId: targetUserId },
    );
    broadcastToChatRoomHub(runtime.getEnv(), channelId, {
      type: "channel.member_removed",
      channelId,
      userId: targetUserId,
    });

    return c.json({ ok: true, removed: true, channelId, userId: targetUserId });
  });

  // GET /api/v1/chat/channels/:id/messages
  app.get("/api/v1/chat/channels/:id/messages", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:read")) return c.json({ error: "Missing chat:read scope" }, 403);

    const channelId = c.req.param("id");
    const authz = await authorizeChannelAccess(repos, actor, channelId, "read");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const threadRootId = c.req.query("threadRootId") || undefined;
    const limitParam = Number.parseInt(c.req.query("limit") || "50", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 200) : 50;

    const viewerId = actor.kind === "agent" && actor.agentId ? actor.agentId : actor.user.id;
    let messages = await repos.chat.listMessages(channelId, { threadRootId, limit });

    // Enforce mention-only visibility on REST reads for agent actors
    if (actor.kind === "agent" && actor.agentId) {
      const agentMembership = authz.channel.agents.find((a) => a.agentId === actor.agentId);
      if (agentMembership?.visibility === "mention-only") {
        const handle = agentMembership.handle;
        if (threadRootId) {
          const rootMsg = await repos.chat.getMessageInChannel(channelId, threadRootId);
          const rootMentions =
            rootMsg !== null &&
            (rootMsg.authorId === actor.agentId ||
              containsAgentHandleMention(rootMsg.body, handle));
          const anyReplyMentions = messages.some(
            (m) => m.authorId === actor.agentId || containsAgentHandleMention(m.body, handle),
          );
          if (!rootMentions && !anyReplyMentions) {
            messages = [];
          }
        } else {
          // Fetch full scan window (up to 200) when filtering so mention-only agents don't miss earlier mentions
          const candidateMessages =
            limit < 200 ? await repos.chat.listMessages(channelId, { limit: 200 }) : messages;

          // Determine which threads in this channel contain a mention of this agent
          const { results: threadRows } = await repos.db
            .prepare(
              `SELECT id, thread_root_id, author_id, body
               FROM chat_messages
               WHERE channel_id = ? AND deleted_at IS NULL`,
            )
            .bind(channelId)
            .all<{ id: string; thread_root_id: string | null; author_id: string; body: string }>();

          const mentionedThreadRoots = new Set<string>();
          for (const row of threadRows) {
            if (row.author_id === actor.agentId || containsAgentHandleMention(row.body, handle)) {
              mentionedThreadRoots.add(row.thread_root_id ?? row.id);
            }
          }

          messages = candidateMessages
            .filter(
              (m) =>
                m.authorId === actor.agentId ||
                containsAgentHandleMention(m.body, handle) ||
                mentionedThreadRoots.has(m.id) ||
                (m.threadRootId !== null && mentionedThreadRoots.has(m.threadRootId)),
            )
            .slice(-limit);
        }
      }
    }

    return c.json({
      channel: mapChannelToView(authz.channel),
      messages: messages.map((m) => mapChatMessageToView(m, viewerId)),
    });
  });

  // POST /api/v1/chat/channels/:id/messages
  app.post("/api/v1/chat/channels/:id/messages", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);

    const channelId = c.req.param("id");
    const authz = await authorizeChannelAccess(repos, actor, channelId, "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    // Strictly validate via schema; ignore any caller-supplied authorId, authorType, agentId, or mentionedAgentIds
    const parsed = postChatMessageSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid chat message", details: parsed.error.flatten() }, 400);
    }

    const threadRootId = parsed.data.threadRootId ?? null;
    if (threadRootId !== null) {
      // SEC-06: Reject cross-channel or non-existent threadRootId references
      const rootMessage = await repos.chat.getMessageInChannel(channelId, threadRootId);
      if (!rootMessage) {
        return c.json(
          { error: "Thread root message not found in this channel", code: "INVALID_THREAD_ROOT" },
          400,
        );
      }
    }
    const mentionedAgentIds = extractMentionedAgentIds(parsed.data.body, authz.channel.agents);
    const attachmentIds = parsed.data.attachmentIds ?? [];

    // Bind authorship strictly to the authenticated actor
    if (actor.kind === "agent") {
      if (!actor.agentId) {
        return c.json({ error: "Authenticated agent identity is missing" }, 403);
      }

      const policy = await enforceAgentPostingPolicy(
        repos,
        actor,
        authz.channel,
        parsed.data.body,
        threadRootId,
        attachmentIds.length > 0,
      );
      if (!policy.ok) {
        await runtime.appendAudit(
          repos,
          actor,
          "chat.messages.post",
          `channel:${channelId}`,
          "denied",
          {
            agentId: actor.agentId,
            reason: policy.error,
          },
        );
        return c.json({ error: policy.error }, policy.status);
      }

      const agent = await repos.chat.getAgentById(actor.agentId);
      if (!agent) return c.json({ error: "Agent identity not found" }, 404);

      if (attachmentIds.length > 0) {
        const preCheck = await validateStagedChatAttachments(repos, {
          attachmentIds,
          channelId,
          uploadedById: agent.id,
        });
        if (!preCheck.ok) {
          return c.json({ error: preCheck.error }, 400);
        }
      }

      const created = await repos.chat.postMessage({
        channelId,
        threadRootId,
        authorId: agent.id,
        authorName: agent.displayName,
        authorHandle: agent.handle,
        authorType: "agent",
        body: parsed.data.body,
        alsoSendToChannel: parsed.data.alsoSendToChannel,
      });

      let boundAttachments: ChatAttachmentView[] = [];
      if (attachmentIds.length > 0) {
        const bindRes = await repos.chat.bindChatAttachmentsToMessage({
          attachmentIds,
          channelId,
          uploadedById: agent.id,
          messageId: created.id,
        });
        if (!bindRes.ok) {
          await repos.chat.deleteMessage(channelId, created.id, agent.id, true);
          return c.json({ error: bindRes.error }, 400);
        }
        boundAttachments = bindRes.attachments;
      }

      await runtime.appendAudit(repos, actor, "chat.messages.post", `channel:${channelId}`, "ok", {
        mentionedAgentIds,
        attachmentCount: boundAttachments.length,
        alsoSendToChannel: parsed.data.alsoSendToChannel,
      });

      const createdWithAttachments = { ...created, attachments: boundAttachments };
      const agentMessageView = mapChatMessageToView(
        { ...createdWithAttachments, reactions: [], replyCount: 0 },
        agent.id,
      );
      broadcastToChatRoomHub(runtime.getEnv(), channelId, {
        type: "message.created",
        channelId,
        message: agentMessageView,
        mentionedAgentIds,
      });
      await dispatchAgentMentionWebhooks(
        repos,
        runtime,
        authz.channel,
        createdWithAttachments,
        mentionedAgentIds,
      );

      return c.json(
        {
          message: agentMessageView,
          mentionedAgentIds,
        },
        201,
      );
    }

    if (attachmentIds.length > 0) {
      const preCheck = await validateStagedChatAttachments(repos, {
        attachmentIds,
        channelId,
        uploadedById: actor.user.id,
      });
      if (!preCheck.ok) {
        return c.json({ error: preCheck.error }, 400);
      }
    }

    const handle = actor.user.email.split("@")[0] ?? actor.user.id;
    const created = await repos.chat.postMessage({
      channelId,
      threadRootId,
      authorId: actor.user.id,
      authorName: actor.user.displayName,
      authorHandle: handle,
      authorType: "human",
      body: parsed.data.body,
      alsoSendToChannel: parsed.data.alsoSendToChannel,
    });

    let boundAttachments: ChatAttachmentView[] = [];
    if (attachmentIds.length > 0) {
      const bindRes = await repos.chat.bindChatAttachmentsToMessage({
        attachmentIds,
        channelId,
        uploadedById: actor.user.id,
        messageId: created.id,
      });
      if (!bindRes.ok) {
        await repos.chat.deleteMessage(channelId, created.id, actor.user.id, true);
        return c.json({ error: bindRes.error }, 400);
      }
      boundAttachments = bindRes.attachments;
    }

    await runtime.appendAudit(repos, actor, "chat.messages.post", `channel:${channelId}`, "ok", {
      mentionedAgentIds,
      attachmentCount: boundAttachments.length,
      alsoSendToChannel: parsed.data.alsoSendToChannel,
    });
    const createdWithAttachments = { ...created, attachments: boundAttachments };
    const humanMessageView = mapChatMessageToView(
      { ...createdWithAttachments, reactions: [], replyCount: 0 },
      actor.user.id,
    );
    broadcastToChatRoomHub(runtime.getEnv(), channelId, {
      type: "message.created",
      channelId,
      message: humanMessageView,
      mentionedAgentIds,
    });
    await fanOutChatMessageToLinkedMeetings(
      runtime.getEnv(),
      repos,
      authz.channel,
      humanMessageView as unknown as Record<string, unknown>,
    );
    await dispatchAgentMentionWebhooks(
      repos,
      runtime,
      authz.channel,
      createdWithAttachments,
      mentionedAgentIds,
    );
    return c.json(
      {
        message: humanMessageView,
        mentionedAgentIds,
      },
      201,
    );
  });

  // PATCH /api/v1/chat/channels/:id/messages/:messageId (author only; edits message body)
  app.patch("/api/v1/chat/channels/:id/messages/:messageId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);

    const channelId = c.req.param("id");
    const messageId = c.req.param("messageId");
    const authz = await authorizeChannelAccess(repos, actor, channelId, "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const pauseCheck = await assertAgentNotPaused(repos, actor);
    if (!pauseCheck.ok) return c.json({ error: pauseCheck.error }, pauseCheck.status);

    const parsed = editChatMessageSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid chat message edit", details: parsed.error.flatten() }, 400);
    }

    const existing = await repos.chat.getMessageInChannel(channelId, messageId);
    if (!existing) return c.json({ error: "Chat message not found" }, 404);

    const actorId = actor.kind === "agent" && actor.agentId ? actor.agentId : actor.user.id;
    if (existing.authorId !== actorId) {
      return c.json({ error: "Only the message author can edit this message" }, 403);
    }

    const updated = await repos.chat.editMessage(channelId, messageId, actorId, parsed.data.body);
    if (!updated) return c.json({ error: "Chat message not found" }, 404);

    const messageView = {
      ...mapChatMessageToView({ ...updated, reactions: [], replyCount: 0 }, actorId),
      editedAt: updated.editedAt,
    };

    await runtime.appendAudit(repos, actor, "chat.messages.edit", `message:${messageId}`, "ok", {
      channelId,
    });
    broadcastToChatRoomHub(runtime.getEnv(), channelId, {
      type: "message.edited",
      channelId,
      message: messageView,
    });

    return c.json({ message: messageView });
  });

  // DELETE /api/v1/chat/channels/:id/messages/:messageId (author or admin; soft-deletes message)
  app.delete("/api/v1/chat/channels/:id/messages/:messageId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);

    const channelId = c.req.param("id");
    const messageId = c.req.param("messageId");
    const authz = await authorizeChannelAccess(repos, actor, channelId, "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const pauseCheck = await assertAgentNotPaused(repos, actor);
    if (!pauseCheck.ok) return c.json({ error: pauseCheck.error }, pauseCheck.status);

    const existing = await repos.chat.getMessageInChannel(channelId, messageId);
    if (!existing) return c.json({ error: "Chat message not found" }, 404);

    const actorId = actor.kind === "agent" && actor.agentId ? actor.agentId : actor.user.id;
    const isHumanAdmin = actor.kind !== "agent" && !actor.agentId && isAdminOrOwner(actor);
    if (existing.authorId !== actorId && !isHumanAdmin) {
      return c.json({ error: "Only the message author or an admin can delete this message" }, 403);
    }

    const deleted = await repos.chat.deleteMessage(channelId, messageId, actorId, isHumanAdmin);
    if (!deleted) return c.json({ error: "Chat message not found" }, 404);

    const deletedAttachments = await repos.chat.markChatAttachmentsDeletedByMessage(messageId);
    if (deletedAttachments.length > 0) {
      const bucket = getRawMediaBucket(runtime);
      for (const att of deletedAttachments) {
        try {
          await bucket.delete(att.r2Key);
        } catch {
          await repos.ops.enqueueR2CleanupOutbox([
            { bucket: "mail", r2Key: att.r2Key, reason: "chat_message_delete" },
          ]);
        }
      }
    }

    await runtime.appendAudit(repos, actor, "chat.messages.delete", `message:${messageId}`, "ok", {
      channelId,
      deletedAttachmentCount: deletedAttachments.length,
    });
    broadcastToChatRoomHub(runtime.getEnv(), channelId, {
      type: "message.deleted",
      channelId,
      messageId,
    });

    return c.json({ ok: true, deleted: true, messageId });
  });

  // POST /api/v1/chat/messages/:id/reactions (toggle reaction in D1 chat_reactions)
  app.post("/api/v1/chat/messages/:id/reactions", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);

    const parsed = toggleReactionBodySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid reaction payload", details: parsed.error.flatten() }, 400);
    }

    const messageId = c.req.param("id");
    const msgRow = await repos.db
      .prepare("SELECT id, channel_id FROM chat_messages WHERE id = ? AND deleted_at IS NULL")
      .bind(messageId)
      .first<{ id: string; channel_id: string }>();
    if (!msgRow) return c.json({ error: "Chat message not found" }, 404);

    const authz = await authorizeChannelAccess(repos, actor, msgRow.channel_id, "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const pauseCheck = await assertAgentNotPaused(repos, actor);
    if (!pauseCheck.ok) return c.json({ error: pauseCheck.error }, pauseCheck.status);

    const actorId = actor.kind === "agent" && actor.agentId ? actor.agentId : actor.user.id;
    const actorType: "human" | "agent" = actor.kind === "agent" ? "agent" : "human";
    const toggled = await repos.chat.toggleReaction(
      messageId,
      actorId,
      actorType,
      parsed.data.emoji,
    );

    const { results: reactionRows } = await repos.db
      .prepare(
        `SELECT emoji, actor_id
         FROM chat_reactions
         WHERE message_id = ?
         ORDER BY created_at ASC`,
      )
      .bind(messageId)
      .all<{ emoji: string; actor_id: string }>();

    const grouped = new Map<string, string[]>();
    for (const row of reactionRows) {
      const actors = grouped.get(row.emoji) ?? [];
      actors.push(row.actor_id);
      grouped.set(row.emoji, actors);
    }
    const reactions = Array.from(grouped.entries()).map(([emoji, actorIds]) => ({
      emoji,
      count: actorIds.length,
      reactedByMe: actorIds.includes(actorId),
    }));
    const broadcastReactions = Array.from(grouped.entries()).map(([emoji, actorIds]) => ({
      emoji,
      count: actorIds.length,
    }));
    const targetEmojiCount = grouped.get(parsed.data.emoji)?.length ?? 0;

    await runtime.appendAudit(repos, actor, "chat.messages.react", `message:${messageId}`, "ok", {
      emoji: parsed.data.emoji,
      active: toggled.added,
    });
    broadcastToChatRoomHub(runtime.getEnv(), msgRow.channel_id, {
      type: "message.reaction",
      channelId: msgRow.channel_id,
      messageId,
      emoji: parsed.data.emoji,
      count: targetEmojiCount,
      actorId,
      action: toggled.added ? "add" : "remove",
      reactions: broadcastReactions,
    });

    return c.json({
      messageId,
      emoji: parsed.data.emoji,
      active: toggled.added,
      reactions,
    });
  });

  // PATCH /api/v1/chat/messages/:id/pin (toggle or set chat_messages.pinned in D1)
  app.patch("/api/v1/chat/messages/:id/pin", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write")) return c.json({ error: "Missing chat:write scope" }, 403);

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = pinMessageBodySchema.safeParse(rawBody ?? {});
    if (!parsed.success) {
      return c.json({ error: "Invalid pin payload", details: parsed.error.flatten() }, 400);
    }

    const messageId = c.req.param("id");
    const msgRow = await repos.db
      .prepare(
        "SELECT id, channel_id, pinned FROM chat_messages WHERE id = ? AND deleted_at IS NULL",
      )
      .bind(messageId)
      .first<{ id: string; channel_id: string; pinned: number }>();
    if (!msgRow) return c.json({ error: "Chat message not found" }, 404);

    const authz = await authorizeChannelAccess(repos, actor, msgRow.channel_id, "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const pauseCheck = await assertAgentNotPaused(repos, actor);
    if (!pauseCheck.ok) return c.json({ error: pauseCheck.error }, pauseCheck.status);

    const nextPinned = parsed.data.pinned !== undefined ? parsed.data.pinned : msgRow.pinned === 0;
    await repos.db
      .prepare("UPDATE chat_messages SET pinned = ? WHERE id = ?")
      .bind(nextPinned ? 1 : 0, messageId)
      .run();

    await runtime.appendAudit(repos, actor, "chat.messages.pin", `message:${messageId}`, "ok", {
      pinned: nextPinned,
    });
    broadcastToChatRoomHub(runtime.getEnv(), msgRow.channel_id, {
      type: "message.pinned",
      channelId: msgRow.channel_id,
      messageId,
      pinned: nextPinned,
    });

    return c.json({
      messageId,
      pinned: nextPinned,
    });
  });

  // POST /api/v1/chat/channels/:id/agents
  app.post("/api/v1/chat/channels/:id/agents", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write") || !hasScope(actor, "agents:manage")) {
      return c.json({ error: "Missing chat:write or agents:manage scope" }, 403);
    }

    const channelId = c.req.param("id");
    const authz = await authorizeChannelAccess(repos, actor, channelId, "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const parsed = inviteAgentToChannelSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid invite payload", details: parsed.error.flatten() }, 400);
    }

    const agent = await repos.chat.getAgentById(parsed.data.agentId);
    if (!agent) return c.json({ error: "Agent identity not found" }, 404);

    const membership = await repos.chat.inviteAgentToChannel({
      agentId: agent.id,
      channelId,
      visibility: parsed.data.visibility,
      canPost: parsed.data.canPost,
      canUploadFiles: parsed.data.canUploadFiles,
      addedByUserId: actor.user.id,
    });

    await runtime.appendAudit(
      repos,
      { ...actor, agentId: agent.id },
      "chat.agents.invite",
      `channel:${channelId}`,
    );

    // SEC-06: Filter returned agent channels strictly by the calling actor's visible channels
    const channels = await repos.chat.listChannelsForUser(actor.user.id);
    const callerVisibleChannels =
      actor.kind === "agent" && actor.agentId
        ? channels.filter((ch) => ch.agents.some((a) => a.agentId === actor.agentId))
        : channels;
    const visibleChannelIds = new Set(callerVisibleChannels.map((ch) => ch.id));
    const updatedChannel = callerVisibleChannels.find((ch) => ch.id === channelId);
    const allAgents = await repos.chat.listAgentIdentities();
    const updatedAgent = allAgents.find((a) => a.id === agent.id);
    const sponsorUser = updatedAgent
      ? await repos.auth.getUserById(updatedAgent.sponsorUserId)
      : null;
    const redactedAgent = updatedAgent
      ? {
          ...updatedAgent,
          joinedChannels: updatedAgent.joinedChannels.filter((jc) =>
            visibleChannelIds.has(jc.channelId),
          ),
        }
      : null;

    return c.json({
      membership,
      channel: updatedChannel ? mapChannelToView(updatedChannel) : null,
      agent: redactedAgent
        ? mapAgentToView(redactedAgent, sponsorUser?.displayName ?? actor.user.displayName)
        : null,
    });
  });

  // DELETE /api/v1/chat/channels/:id/agents/:agentId
  app.delete("/api/v1/chat/channels/:id/agents/:agentId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "chat:write") || !hasScope(actor, "agents:manage")) {
      return c.json({ error: "Missing chat:write or agents:manage scope" }, 403);
    }

    const channelId = c.req.param("id");
    const agentId = c.req.param("agentId");
    const authz = await authorizeChannelAccess(repos, actor, channelId, "write");
    if (!authz.ok) return c.json({ error: authz.error }, authz.status);

    const removed = await repos.chat.removeAgentFromChannel(channelId, agentId);
    await runtime.appendAudit(
      repos,
      { ...actor, agentId },
      "chat.agents.remove",
      `channel:${channelId}`,
    );

    const channels = await repos.chat.listChannelsForUser(actor.user.id);
    const updatedChannel = channels.find((ch) => ch.id === channelId);
    return c.json({
      removed,
      channel: updatedChannel ? mapChannelToView(updatedChannel) : null,
    });
  });

  // GET /api/v1/agents
  app.get("/api/v1/agents", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ agents: [] });

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);

    const limitParam = Number.parseInt(c.req.query("limit") || "50", 10);
    const limit = Number.isFinite(limitParam) ? Math.min(Math.max(limitParam, 1), 100) : 50;

    // SEC-06: Only include channels that the requesting actor is authorized to see
    const visibleChannelIds = await getVisibleChannelIdSet(repos, actor);
    const allAgents = await repos.chat.listAgentIdentities();
    const boundedAgents = allAgents.slice(0, limit);

    const sponsorIds = Array.from(new Set(boundedAgents.map((a) => a.sponsorUserId)));
    const userNameMap = new Map<string, string>();
    if (sponsorIds.length > 0) {
      const placeholders = sponsorIds.map(() => "?").join(",");
      const { results: sponsorRows } = await repos.db
        .prepare(`SELECT id, display_name FROM users WHERE id IN (${placeholders})`)
        .bind(...sponsorIds)
        .all<{ id: string; display_name: string }>();
      for (const row of sponsorRows) {
        userNameMap.set(row.id, row.display_name);
      }
    }

    const mailboxAddressMap = await buildMailboxAddressMap(
      repos,
      boundedAgents.map((a) => a.mailboxId),
    );

    return c.json({
      agents: boundedAgents.map((a) =>
        mapAgentToView(
          {
            ...a,
            joinedChannels: a.joinedChannels.filter((jc) => visibleChannelIds.has(jc.channelId)),
          },
          userNameMap.get(a.sponsorUserId) ?? actor.user.displayName,
          a.mailboxId ? (mailboxAddressMap.get(a.mailboxId) ?? null) : null,
        ),
      ),
    });
  });

  // POST /api/v1/agents
  app.post("/api/v1/agents", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "agents:manage")) {
      return c.json({ error: "Missing agents:manage scope" }, 403);
    }

    const raw = (await c.req.json().catch(() => null)) as
      | (Record<string, unknown> & {
          issueCredential?: boolean;
          scopes?: unknown;
          credentialScopes?: unknown;
        })
      | null;
    const parsed = createAgentIdentitySchema.safeParse(raw);
    if (!parsed.success) {
      return c.json({ error: "Invalid agent identity", details: parsed.error.flatten() }, 400);
    }

    let credentialScopes: TowerScope[] | null = null;
    if (raw?.issueCredential) {
      const rawScopeList = raw.credentialScopes ?? raw.scopes;
      if (rawScopeList !== undefined) {
        if (!Array.isArray(rawScopeList) || rawScopeList.length === 0 || rawScopeList.length > 32) {
          return c.json({ error: "Agent credential scopes must be a non-empty array" }, 400);
        }
        const validated: TowerScope[] = [];
        for (const item of rawScopeList) {
          if (typeof item !== "string" || item.includes("*") || !VALID_SCOPE_SET.has(item)) {
            return c.json({ error: `Invalid or wildcard scope: ${String(item)}` }, 400);
          }
          validated.push(item as TowerScope);
        }
        credentialScopes = Array.from(new Set(validated));
      } else {
        credentialScopes = [...DEFAULT_AGENT_CREDENTIAL_SCOPES];
      }

      // SEC-03: Scope ceiling — issuer MUST hold every scope granted to the minted agent credential
      const missingScopes = credentialScopes.filter((scope) => !hasScope(actor, scope));
      if (missingScopes.length > 0) {
        await runtime.appendAudit(
          repos,
          actor,
          "agents.create",
          `agent:${parsed.data.handle}`,
          "denied",
          { reason: "scope_ceiling_exceeded", missingScopes },
        );
        return c.json(
          {
            error: `Cannot mint agent credential with scopes not held by issuer: ${missingScopes.join(", ")}`,
            code: "SCOPE_CEILING_EXCEEDED",
          },
          403,
        );
      }
    }

    const existing = await repos.chat.getAgentByHandle(parsed.data.handle);
    if (existing) {
      return c.json({ error: `Handle @${parsed.data.handle} is already taken` }, 409);
    }

    let resolvedMailboxId: string | null = null;
    let resolvedMailboxAddress: string | null = null;
    if (parsed.data.mailboxAddress) {
      const matched = await resolveMailboxByAddress(repos, parsed.data.mailboxAddress);
      if (!matched) {
        return c.json(
          {
            error: `Mailbox address "${parsed.data.mailboxAddress}" not found`,
            code: "MAILBOX_NOT_FOUND",
          },
          404,
        );
      }
      if (!isAdminOrOwner(actor) && matched.ownerUserId !== actor.user.id) {
        return c.json(
          { error: "Not authorized to bind this mailbox to an agent", code: "MAILBOX_FORBIDDEN" },
          403,
        );
      }
      resolvedMailboxId = matched.id;
      resolvedMailboxAddress = matched.address;
    }

    const created = await repos.chat.createAgentIdentity({
      displayName: parsed.data.displayName,
      handle: parsed.data.handle,
      description: parsed.data.description,
      sponsorUserId: actor.user.id,
      mailboxId: resolvedMailboxId,
      maxConsecutiveTurns: parsed.data.maxConsecutiveTurns,
      requireApprovalExternalMail: parsed.data.requireApprovalForExternalMail,
      transportMode: "mcp+stream",
    });

    let credentialSecret: string | undefined;
    if (credentialScopes) {
      const secret = generateOpaqueToken("twr_agt", 24);
      await repos.chat.createAgentCredential({
        agentId: created.id,
        name: "Default Agent Token",
        prefix: secret.slice(0, 14),
        secretHash: await sha256Hex(secret),
        scopes: credentialScopes,
      });
      credentialSecret = secret;
    }

    await runtime.appendAudit(
      repos,
      { ...actor, agentId: created.id },
      "agents.create",
      `agent:${created.handle}`,
      "ok",
      { ...(resolvedMailboxId ? { mailboxId: resolvedMailboxId } : {}) },
    );

    return c.json(
      {
        agent: mapAgentToView(
          { ...created, joinedChannels: [] },
          actor.user.displayName,
          resolvedMailboxAddress,
        ),
        ...(credentialSecret ? { credentialSecret } : {}),
      },
      201,
    );
  });

  // PATCH /api/v1/agents/:id (pause/resume kill-switch & policy updates)
  app.patch("/api/v1/agents/:id", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "agents:manage")) {
      return c.json({ error: "Missing agents:manage scope" }, 403);
    }

    const agentId = c.req.param("id");
    const existing = await repos.chat.getAgentById(agentId);
    if (!existing) return c.json({ error: "Agent identity not found" }, 404);

    const parsed = updateAgentIdentitySchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) {
      return c.json({ error: "Invalid agent update", details: parsed.error.flatten() }, 400);
    }

    // SEC-06: Only a human sponsor or admin/owner may unpause an agent (agents can never self-unpause)
    if (parsed.data.paused === false && (actor.kind === "agent" || Boolean(actor.agentId))) {
      await runtime.appendAudit(
        repos,
        actor,
        "agents.resume",
        `agent:${existing.handle}`,
        "denied",
        { reason: "agent_self_unpause_forbidden", targetAgentId: agentId },
      );
      return c.json(
        {
          error:
            "Agents cannot unpause themselves; only a human sponsor or admin may unpause an agent",
          code: "AGENT_SELF_UNPAUSE_FORBIDDEN",
        },
        403,
      );
    }

    if (parsed.data.webhookUrl && !isSafeWebhookUrl(parsed.data.webhookUrl)) {
      return c.json({ error: "Agent webhook URL must be safe HTTPS port 443" }, 400);
    }

    let nextMailboxId = existing.mailboxId;
    if (parsed.data.mailboxAddress !== undefined) {
      if (parsed.data.mailboxAddress === null) {
        nextMailboxId = null;
      } else {
        const matched = await resolveMailboxByAddress(repos, parsed.data.mailboxAddress);
        if (!matched) {
          return c.json(
            {
              error: `Mailbox address "${parsed.data.mailboxAddress}" not found`,
              code: "MAILBOX_NOT_FOUND",
            },
            404,
          );
        }
        if (!isAdminOrOwner(actor) && matched.ownerUserId !== actor.user.id) {
          return c.json(
            { error: "Not authorized to bind this mailbox to an agent", code: "MAILBOX_FORBIDDEN" },
            403,
          );
        }
        nextMailboxId = matched.id;
      }
    }

    if (typeof parsed.data.paused === "boolean") {
      await repos.chat.setAgentPaused(agentId, parsed.data.paused);
    }

    if (
      parsed.data.displayName !== undefined ||
      parsed.data.description !== undefined ||
      parsed.data.mailboxAddress !== undefined ||
      parsed.data.maxConsecutiveTurns !== undefined ||
      parsed.data.requireApprovalForExternalMail !== undefined ||
      parsed.data.transportMode !== undefined ||
      parsed.data.webhookUrl !== undefined
    ) {
      await repos.db
        .prepare(
          `UPDATE agent_identities SET
            display_name = ?,
            description = ?,
            mailbox_id = ?,
            max_consecutive_turns = ?,
            require_approval_external_mail = ?,
            transport_mode = ?,
            webhook_url = ?,
            updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          parsed.data.displayName ?? existing.displayName,
          parsed.data.description ?? existing.description,
          nextMailboxId,
          parsed.data.maxConsecutiveTurns ?? existing.maxConsecutiveTurns,
          (parsed.data.requireApprovalForExternalMail ?? existing.requireApprovalExternalMail)
            ? 1
            : 0,
          parsed.data.transportMode ?? existing.transportMode,
          parsed.data.webhookUrl !== undefined ? parsed.data.webhookUrl : existing.webhookUrl,
          nowIso(),
          agentId,
        )
        .run();
    }

    const visibleChannelIds = await getVisibleChannelIdSet(repos, actor);
    const allAgents = await repos.chat.listAgentIdentities();
    const updated = allAgents.find((a) => a.id === agentId);
    if (!updated) return c.json({ error: "Agent not found" }, 404);

    const mailboxAddressMap = await buildMailboxAddressMap(repos, [updated.mailboxId]);

    await runtime.appendAudit(
      repos,
      { ...actor, agentId: updated.id },
      updated.paused ? "agents.pause" : "agents.resume",
      `agent:${updated.handle}`,
    );

    return c.json({
      agent: mapAgentToView(
        {
          ...updated,
          joinedChannels: updated.joinedChannels.filter((jc) =>
            visibleChannelIds.has(jc.channelId),
          ),
        },
        actor.user.displayName,
        updated.mailboxId ? (mailboxAddressMap.get(updated.mailboxId) ?? null) : null,
      ),
    });
  });

  // ---- Agent Credentials CRUD ----

  // GET /api/v1/agents/:id/credentials (sponsor or admin; lists credentials without secrets)
  app.get("/api/v1/agents/:id/credentials", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "agents:manage")) {
      return c.json({ error: "Missing agents:manage scope" }, 403);
    }

    const agentId = c.req.param("id");
    const agent = await repos.chat.getAgentById(agentId);
    if (!agent) return c.json({ error: "Agent identity not found" }, 404);

    if (!canManageAgentCredentials(actor, agent.sponsorUserId)) {
      return c.json({ error: "Only the agent sponsor or an admin can view credentials" }, 403);
    }

    const credentials = await repos.chat.listAgentCredentials(agentId);
    return c.json({
      agentId,
      credentials: credentials.map(sanitizeAgentCredential),
    });
  });

  // POST /api/v1/agents/:id/credentials (sponsor or admin; enforces issuer scope ceiling, returns one-time token)
  app.post("/api/v1/agents/:id/credentials", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "agents:manage")) {
      return c.json({ error: "Missing agents:manage scope" }, 403);
    }

    const agentId = c.req.param("id");
    const agent = await repos.chat.getAgentById(agentId);
    if (!agent) return c.json({ error: "Agent identity not found" }, 404);

    if (!canManageAgentCredentials(actor, agent.sponsorUserId)) {
      return c.json({ error: "Only the agent sponsor or an admin can issue credentials" }, 403);
    }

    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") {
      return c.json({ error: "Invalid agent credential payload" }, 400);
    }

    const normalizedKind =
      raw.kind === "oauth_client" ? "oauth_client_credentials" : (raw.kind ?? "api_key");
    const candidatePayload = {
      agentId,
      name: typeof raw.name === "string" ? raw.name : "Agent Token",
      kind: normalizedKind,
      scopes: raw.scopes ?? [...DEFAULT_AGENT_CREDENTIAL_SCOPES],
      ...(raw.expiresInDays !== undefined ? { expiresInDays: raw.expiresInDays } : {}),
    };

    const parsed = createAgentIdentityCredentialSchema.safeParse(candidatePayload);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid agent credential payload", details: parsed.error.flatten() },
        400,
      );
    }

    const uniqueScopes = Array.from(new Set(parsed.data.scopes));
    for (const scope of uniqueScopes) {
      if (scope.includes("*") || !VALID_SCOPE_SET.has(scope)) {
        return c.json({ error: `Invalid or wildcard scope: ${scope}` }, 400);
      }
    }

    // SEC-03: Issuer scope ceiling — issuer MUST hold every scope granted to the minted credential
    const missingScopes = uniqueScopes.filter((scope) => !hasScope(actor, scope));
    if (missingScopes.length > 0) {
      await runtime.appendAudit(
        repos,
        actor,
        "agents.credentials.create",
        `agent:${agent.handle}`,
        "denied",
        { reason: "scope_ceiling_exceeded", missingScopes },
      );
      return c.json(
        {
          error: `Cannot mint agent credential with scopes not held by issuer: ${missingScopes.join(", ")}`,
          code: "SCOPE_CEILING_EXCEEDED",
        },
        403,
      );
    }

    const token = generateOpaqueToken("twr_agt", 24);
    const expiresAt = new Date(Date.now() + parsed.data.expiresInDays * 86_400_000).toISOString();
    const dbKind: "api_key" | "oauth_client" =
      parsed.data.kind === "oauth_client_credentials" ? "oauth_client" : "api_key";

    const created = await repos.chat.createAgentCredential({
      agentId,
      kind: dbKind,
      name: parsed.data.name,
      prefix: token.slice(0, 14),
      secretHash: await sha256Hex(token),
      scopes: uniqueScopes,
      expiresAt,
    });

    await runtime.appendAudit(
      repos,
      { ...actor, agentId: agent.id },
      "agents.credentials.create",
      `credential:${created.id}`,
      "ok",
      { scopes: uniqueScopes },
    );

    return c.json(
      {
        token,
        credentialSecret: token,
        credential: sanitizeAgentCredential(created),
      },
      201,
    );
  });

  // POST /api/v1/agents/:id/credentials/:credId/rotate (sponsor or admin; rotates secret with overlap window)
  app.post("/api/v1/agents/:id/credentials/:credId/rotate", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "agents:manage")) {
      return c.json({ error: "Missing agents:manage scope" }, 403);
    }

    const agentId = c.req.param("id");
    const credId = c.req.param("credId");
    const agent = await repos.chat.getAgentById(agentId);
    if (!agent) return c.json({ error: "Agent identity not found" }, 404);

    if (!canManageAgentCredentials(actor, agent.sponsorUserId)) {
      return c.json({ error: "Only the agent sponsor or an admin can rotate credentials" }, 403);
    }

    const rawBody = await c.req.json().catch(() => ({}));
    const parsed = rotateAgentCredentialBodySchema.safeParse(rawBody ?? {});
    if (!parsed.success) {
      return c.json(
        { error: "Invalid credential rotation payload", details: parsed.error.flatten() },
        400,
      );
    }

    const newSecret = generateOpaqueToken("twr_agt", 24);
    const newSecretHash = await sha256Hex(newSecret);
    const newPrefix = newSecret.slice(0, 14);

    const rotated = await repos.chat.rotateAgentCredential({
      agentId,
      credentialId: credId,
      newPrefix,
      newSecretHash,
      overlapHours: parsed.data.overlapHours,
    });
    if (!rotated) {
      return c.json({ error: "Agent credential not found, expired, or revoked" }, 404);
    }

    await runtime.appendAudit(
      repos,
      { ...actor, agentId: agent.id },
      "agents.credentials.rotate",
      `credential:${credId}`,
      "ok",
      {
        overlapHours: parsed.data.overlapHours,
        overlapExpiresAt: rotated.overlapExpiresAt,
      },
    );

    return c.json({
      token: newSecret,
      credentialSecret: newSecret,
      secret: newSecret,
      overlapHours: parsed.data.overlapHours,
      overlapExpiresAt: rotated.overlapExpiresAt,
      previousSecretExpiresAt: rotated.overlapExpiresAt,
      credential: sanitizeAgentCredential(rotated.credential),
    });
  });

  // DELETE /api/v1/agents/:id/credentials/:credId (sponsor or admin; revokes credential)
  app.delete("/api/v1/agents/:id/credentials/:credId", async (c) => {
    const repos = await runtime.getRepos();
    if (!repos) return c.json({ error: "D1 unavailable" }, 503);

    const actor = await runtime.resolveActor(c, repos, { allowDemoFallback: true });
    if (!actor) return unauthorizedResponse(c);
    if (!hasScope(actor, "agents:manage")) {
      return c.json({ error: "Missing agents:manage scope" }, 403);
    }

    const agentId = c.req.param("id");
    const credId = c.req.param("credId");
    const agent = await repos.chat.getAgentById(agentId);
    if (!agent) return c.json({ error: "Agent identity not found" }, 404);

    if (!canManageAgentCredentials(actor, agent.sponsorUserId)) {
      return c.json({ error: "Only the agent sponsor or an admin can revoke credentials" }, 403);
    }

    const revoked = await repos.chat.revokeAgentCredential(agentId, credId);
    if (!revoked) return c.json({ error: "Agent credential not found or already revoked" }, 404);

    await runtime.appendAudit(
      repos,
      { ...actor, agentId: agent.id },
      "agents.credentials.revoke",
      `credential:${credId}`,
    );

    return c.json({ ok: true, revoked: true, credentialId: credId });
  });
}
