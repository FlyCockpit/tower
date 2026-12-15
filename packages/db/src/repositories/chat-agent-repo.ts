import type {
  AgentVisibilityMode,
  ChatAttachmentKind,
  ChatAttachmentView,
  TowerScope,
} from "@tower/contracts";
import { createId, fromBool, nowIso, parseJson, toBool } from "../utils.ts";

export interface ChatChannelRecord {
  id: string;
  slug: string;
  name: string;
  kind: "public" | "private" | "dm";
  topic: string;
  description: string;
  postingPolicy: "all" | "moderators";
  archived: boolean;
  activeHuddleId: string | null;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface ChatChannelAgentSummary {
  agentId: string;
  handle: string;
  displayName: string;
  visibility: AgentVisibilityMode;
  canPost: boolean;
  canUploadFiles: boolean;
  paused: boolean;
}

export interface ChatChannelWithAgents extends ChatChannelRecord {
  agents: ChatChannelAgentSummary[];
}

export interface ChatAttachmentRecord {
  id: string;
  channelId: string;
  messageId: string | null;
  uploadedById: string;
  uploadedByType: "human" | "agent";
  r2Key: string;
  filename: string;
  mimeType: string;
  kind: ChatAttachmentKind;
  sizeBytes: number;
  width: number | null;
  height: number | null;
  sha256: string;
  createdAt: string;
  deletedAt: string | null;
}

export interface ChatMessageRecord {
  id: string;
  channelId: string;
  threadRootId: string | null;
  authorId: string;
  authorName: string;
  authorHandle: string;
  authorType: "human" | "agent" | "guest";
  body: string;
  attachments: ChatAttachmentView[];
  pinned: boolean;
  alsoSendToChannel: boolean;
  editedAt: string | null;
  deletedAt: string | null;
  createdAt: string;
}

export interface ChatMessageWithMeta extends ChatMessageRecord {
  reactions: Array<{ emoji: string; count: number; actorIds: string[] }>;
  replyCount: number;
}

export interface AgentIdentityRecord {
  id: string;
  handle: string;
  displayName: string;
  description: string;
  avatarUrl: string | null;
  sponsorUserId: string;
  mailboxId: string | null;
  paused: boolean;
  maxConsecutiveTurns: number;
  requireApprovalExternalMail: boolean;
  webhookUrl: string | null;
  transportMode: "mcp+stream" | "webhook";
  lastActiveAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AgentChannelMembershipRecord {
  agentId: string;
  channelId: string;
  visibility: AgentVisibilityMode;
  canPost: boolean;
  canUploadFiles: boolean;
  canReact: boolean;
  addedByUserId: string;
  addedAt: string;
}

export interface AgentIdentityWithChannels extends AgentIdentityRecord {
  joinedChannels: Array<{
    channelId: string;
    channelName: string;
    visibility: AgentVisibilityMode;
  }>;
}

export interface ChatChannelMemberRecord {
  channelId: string;
  userId: string;
  role: "owner" | "moderator" | "member";
  muted: boolean;
  joinedAt: string;
  email?: string;
  displayName?: string;
}

export interface AgentCredentialRecord {
  id: string;
  agentId: string;
  kind: "api_key" | "oauth_client";
  name: string;
  prefix: string;
  secretHash: string;
  previousSecretHash?: string | null;
  overlapExpiresAt?: string | null;
  scopes: TowerScope[];
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

interface RawChannelRow {
  id: string;
  slug: string;
  name: string;
  kind: "public" | "private" | "dm";
  topic: string;
  description: string;
  posting_policy: "all" | "moderators";
  archived: number;
  active_huddle_id: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

interface RawChatMessageRow {
  id: string;
  channel_id: string;
  thread_root_id: string | null;
  author_id: string;
  author_name: string;
  author_handle: string;
  author_type: "human" | "agent" | "guest";
  body: string;
  attachments_json?: string;
  pinned: number;
  also_send_to_channel: number;
  edited_at: string | null;
  deleted_at: string | null;
  created_at: string;
}

interface RawChatAttachmentRow {
  id: string;
  channel_id: string;
  message_id: string | null;
  uploaded_by_id: string;
  uploaded_by_type: "human" | "agent";
  r2_key: string;
  filename: string;
  mime_type: string;
  kind: ChatAttachmentKind;
  size_bytes: number;
  width: number | null;
  height: number | null;
  sha256: string;
  created_at: string;
  deleted_at: string | null;
}

interface RawAgentRow {
  id: string;
  handle: string;
  display_name: string;
  description: string;
  avatar_url: string | null;
  sponsor_user_id: string;
  mailbox_id: string | null;
  paused: number;
  max_consecutive_turns: number;
  require_approval_external_mail: number;
  webhook_url: string | null;
  transport_mode: "mcp+stream" | "webhook";
  last_active_at: string | null;
  created_at: string;
  updated_at: string;
}

interface RawAgentMembershipRow {
  agent_id: string;
  channel_id: string;
  visibility: AgentVisibilityMode;
  can_post: number;
  can_upload_files: number;
  can_react: number;
  added_by_user_id: string;
  added_at: string;
}

interface RawAgentCredentialRow {
  id: string;
  agent_id: string;
  kind: "api_key" | "oauth_client";
  name: string;
  prefix: string;
  secret_hash: string;
  previous_secret_hash?: string | null;
  overlap_expires_at?: string | null;
  scopes_json: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

function mapChannel(row: RawChannelRow): ChatChannelRecord {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    kind: row.kind,
    topic: row.topic,
    description: row.description,
    postingPolicy: row.posting_policy,
    archived: toBool(row.archived),
    activeHuddleId: row.active_huddle_id,
    createdBy: row.created_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

const VALID_ATTACHMENT_KINDS = new Set<ChatAttachmentKind>(["image", "video", "audio", "file"]);

function parseChatAttachments(raw: string | null | undefined): ChatAttachmentView[] {
  const parsed = parseJson<unknown>(raw, []);
  if (!Array.isArray(parsed)) return [];
  const out: ChatAttachmentView[] = [];
  for (const item of parsed) {
    if (!item || typeof item !== "object") continue;
    const obj = item as Record<string, unknown>;
    if (
      typeof obj.id !== "string" ||
      typeof obj.channelId !== "string" ||
      typeof obj.filename !== "string" ||
      typeof obj.mimeType !== "string" ||
      typeof obj.kind !== "string" ||
      !VALID_ATTACHMENT_KINDS.has(obj.kind as ChatAttachmentKind) ||
      typeof obj.sizeBytes !== "number" ||
      typeof obj.url !== "string"
    ) {
      continue;
    }
    out.push({
      id: obj.id,
      channelId: obj.channelId,
      filename: obj.filename,
      mimeType: obj.mimeType,
      kind: obj.kind as ChatAttachmentKind,
      sizeBytes: obj.sizeBytes,
      width: typeof obj.width === "number" ? obj.width : null,
      height: typeof obj.height === "number" ? obj.height : null,
      url: obj.url,
    });
  }
  return out;
}

function mapChatAttachment(row: RawChatAttachmentRow): ChatAttachmentRecord {
  return {
    id: row.id,
    channelId: row.channel_id,
    messageId: row.message_id,
    uploadedById: row.uploaded_by_id,
    uploadedByType: row.uploaded_by_type,
    r2Key: row.r2_key,
    filename: row.filename,
    mimeType: row.mime_type,
    kind: row.kind,
    sizeBytes: row.size_bytes,
    width: row.width,
    height: row.height,
    sha256: row.sha256,
    createdAt: row.created_at,
    deletedAt: row.deleted_at,
  };
}

export function toChatAttachmentView(record: ChatAttachmentRecord): ChatAttachmentView {
  return {
    id: record.id,
    channelId: record.channelId,
    filename: record.filename,
    mimeType: record.mimeType,
    kind: record.kind,
    sizeBytes: record.sizeBytes,
    width: record.width,
    height: record.height,
    url: `/api/v1/chat/attachments/${encodeURIComponent(record.id)}`,
  };
}

function mapChatMessage(row: RawChatMessageRow): ChatMessageRecord {
  return {
    id: row.id,
    channelId: row.channel_id,
    threadRootId: row.thread_root_id,
    authorId: row.author_id,
    authorName: row.author_name,
    authorHandle: row.author_handle,
    authorType: row.author_type,
    body: row.body,
    attachments: parseChatAttachments(row.attachments_json),
    pinned: toBool(row.pinned),
    alsoSendToChannel: toBool(row.also_send_to_channel),
    editedAt: row.edited_at,
    deletedAt: row.deleted_at,
    createdAt: row.created_at,
  };
}

function mapAgent(row: RawAgentRow): AgentIdentityRecord {
  return {
    id: row.id,
    handle: row.handle,
    displayName: row.display_name,
    description: row.description,
    avatarUrl: row.avatar_url,
    sponsorUserId: row.sponsor_user_id,
    mailboxId: row.mailbox_id,
    paused: toBool(row.paused),
    maxConsecutiveTurns: row.max_consecutive_turns,
    requireApprovalExternalMail: toBool(row.require_approval_external_mail),
    webhookUrl: row.webhook_url,
    transportMode: row.transport_mode,
    lastActiveAt: row.last_active_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapMembership(row: RawAgentMembershipRow): AgentChannelMembershipRecord {
  return {
    agentId: row.agent_id,
    channelId: row.channel_id,
    visibility: row.visibility,
    canPost: toBool(row.can_post),
    canUploadFiles: toBool(row.can_upload_files),
    canReact: toBool(row.can_react),
    addedByUserId: row.added_by_user_id,
    addedAt: row.added_at,
  };
}

function mapAgentCredential(row: RawAgentCredentialRow): AgentCredentialRecord {
  return {
    id: row.id,
    agentId: row.agent_id,
    kind: row.kind,
    name: row.name,
    prefix: row.prefix,
    secretHash: row.secret_hash,
    previousSecretHash: row.previous_secret_hash ?? null,
    overlapExpiresAt: row.overlap_expires_at ?? null,
    scopes: parseJson<TowerScope[]>(row.scopes_json, []),
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    lastUsedAt: row.last_used_at,
    createdAt: row.created_at,
  };
}

export class ChatAgentRepository {
  readonly #db: D1Database;

  constructor(db: D1Database) {
    this.#db = db;
  }

  // ---- Channels ----

  async createChannel(input: {
    id?: string;
    slug: string;
    name: string;
    kind?: "public" | "private" | "dm";
    topic?: string;
    description?: string;
    createdBy: string;
  }): Promise<ChatChannelRecord> {
    const id = input.id ?? createId("chn");
    const now = nowIso();
    const slug = input.slug.trim().toLowerCase();
    await this.#db
      .prepare(
        `INSERT INTO chat_channels (
          id, slug, name, kind, topic, description, posting_policy, archived, active_huddle_id, created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'all', 0, NULL, ?, ?, ?)`,
      )
      .bind(
        id,
        slug,
        input.name.trim(),
        input.kind ?? "public",
        input.topic ?? "",
        input.description ?? "",
        input.createdBy,
        now,
        now,
      )
      .run();

    await this.addChannelMember(id, input.createdBy, "owner");

    const ch = await this.getChannelById(id);
    if (!ch) throw new Error("Failed to load created channel.");
    return ch;
  }

  async getChannelById(id: string): Promise<ChatChannelRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM chat_channels WHERE id = ?")
      .bind(id)
      .first<RawChannelRow>();
    return row ? mapChannel(row) : null;
  }

  async getChannelBySlug(slug: string): Promise<ChatChannelRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM chat_channels WHERE slug = ?")
      .bind(slug.trim().toLowerCase())
      .first<RawChannelRow>();
    return row ? mapChannel(row) : null;
  }

  async updateChannel(
    channelId: string,
    patch: {
      name?: string;
      topic?: string;
      description?: string;
      archived?: boolean;
      postingPolicy?: "all" | "moderators";
      activeHuddleId?: string | null;
    },
  ): Promise<ChatChannelRecord | null> {
    const existing = await this.getChannelById(channelId);
    if (!existing) return null;
    const now = nowIso();
    await this.#db
      .prepare(
        `UPDATE chat_channels SET
          name = ?,
          topic = ?,
          description = ?,
          archived = ?,
          posting_policy = ?,
          active_huddle_id = ?,
          updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        patch.name !== undefined ? patch.name.trim() : existing.name,
        patch.topic !== undefined ? patch.topic : existing.topic,
        patch.description !== undefined ? patch.description : existing.description,
        fromBool(patch.archived ?? existing.archived),
        patch.postingPolicy ?? existing.postingPolicy,
        patch.activeHuddleId !== undefined ? patch.activeHuddleId : existing.activeHuddleId,
        now,
        channelId,
      )
      .run();
    return this.getChannelById(channelId);
  }

  async listChannelMemberUserIds(channelId: string): Promise<string[]> {
    const { results } = await this.#db
      .prepare("SELECT user_id FROM chat_channel_members WHERE channel_id = ?")
      .bind(channelId)
      .all<{ user_id: string }>();
    return results.map((r) => r.user_id);
  }

  /**
   * Finds an existing non-archived 1:1 direct message channel whose exact member set is `{userAId, userBId}`.
   */
  async findDirectMessageChannelBetween(
    userAId: string,
    userBId: string,
  ): Promise<ChatChannelRecord | null> {
    if (!userAId || !userBId || userAId === userBId) return null;
    const row = await this.#db
      .prepare(
        `SELECT c.*
         FROM chat_channels c
         WHERE c.kind = 'dm'
           AND c.archived = 0
           AND EXISTS (
             SELECT 1 FROM chat_channel_members m1
             WHERE m1.channel_id = c.id AND m1.user_id = ?
           )
           AND EXISTS (
             SELECT 1 FROM chat_channel_members m2
             WHERE m2.channel_id = c.id AND m2.user_id = ?
           )
           AND (
             SELECT COUNT(*) FROM chat_channel_members m3
             WHERE m3.channel_id = c.id
           ) = 2
         ORDER BY c.updated_at DESC, c.created_at DESC
         LIMIT 1`,
      )
      .bind(userAId, userBId)
      .first<RawChannelRow>();
    return row ? mapChannel(row) : null;
  }

  async addChannelMember(
    channelId: string,
    userId: string,
    role: "owner" | "moderator" | "member" = "member",
  ): Promise<void> {
    await this.#db
      .prepare(
        `INSERT INTO chat_channel_members (channel_id, user_id, role, muted, joined_at)
         VALUES (?, ?, ?, 0, ?)
         ON CONFLICT(channel_id, user_id) DO UPDATE SET role = excluded.role`,
      )
      .bind(channelId, userId, role, nowIso())
      .run();
  }

  async removeChannelMember(channelId: string, userId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM chat_channel_members WHERE channel_id = ? AND user_id = ?")
      .bind(channelId, userId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async getChannelMember(
    channelId: string,
    userId: string,
  ): Promise<ChatChannelMemberRecord | null> {
    const row = await this.#db
      .prepare(
        `SELECT m.channel_id, m.user_id, m.role, m.muted, m.joined_at, u.email, u.display_name
         FROM chat_channel_members m
         INNER JOIN users u ON u.id = m.user_id
         WHERE m.channel_id = ? AND m.user_id = ?`,
      )
      .bind(channelId, userId)
      .first<{
        channel_id: string;
        user_id: string;
        role: "owner" | "moderator" | "member";
        muted: number;
        joined_at: string;
        email: string;
        display_name: string;
      }>();
    if (!row) return null;
    return {
      channelId: row.channel_id,
      userId: row.user_id,
      role: row.role,
      muted: toBool(row.muted),
      joinedAt: row.joined_at,
      email: row.email,
      displayName: row.display_name,
    };
  }

  async listChannelMembers(channelId: string): Promise<ChatChannelMemberRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT m.channel_id, m.user_id, m.role, m.muted, m.joined_at, u.email, u.display_name
         FROM chat_channel_members m
         INNER JOIN users u ON u.id = m.user_id
         WHERE m.channel_id = ?
         ORDER BY m.joined_at ASC, u.display_name ASC`,
      )
      .bind(channelId)
      .all<{
        channel_id: string;
        user_id: string;
        role: "owner" | "moderator" | "member";
        muted: number;
        joined_at: string;
        email: string;
        display_name: string;
      }>();
    return results.map((row) => ({
      channelId: row.channel_id,
      userId: row.user_id,
      role: row.role,
      muted: toBool(row.muted),
      joinedAt: row.joined_at,
      email: row.email,
      displayName: row.display_name,
    }));
  }

  async listChannelsForUser(userId: string): Promise<ChatChannelWithAgents[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT DISTINCT c.* FROM chat_channels c
         LEFT JOIN chat_channel_members m ON m.channel_id = c.id AND m.user_id = ?
         WHERE c.archived = 0 AND (c.kind = 'public' OR m.user_id IS NOT NULL)
         ORDER BY c.name ASC`,
      )
      .bind(userId)
      .all<RawChannelRow>();

    if (results.length === 0) return [];

    const channelIds = results.map((r) => r.id);
    const placeholders = channelIds.map(() => "?").join(",");
    const { results: agentRows } = await this.#db
      .prepare(
        `SELECT am.channel_id, a.id AS agent_id, a.handle, a.display_name, a.paused,
                am.visibility, am.can_post, am.can_upload_files
         FROM agent_channel_memberships am
         INNER JOIN agent_identities a ON a.id = am.agent_id
         WHERE am.channel_id IN (${placeholders})
         ORDER BY a.handle ASC`,
      )
      .bind(...channelIds)
      .all<{
        channel_id: string;
        agent_id: string;
        handle: string;
        display_name: string;
        paused: number;
        visibility: AgentVisibilityMode;
        can_post: number;
        can_upload_files: number;
      }>();

    const agentsByChannel = new Map<string, ChatChannelAgentSummary[]>();
    for (const a of agentRows) {
      const list = agentsByChannel.get(a.channel_id) ?? [];
      list.push({
        agentId: a.agent_id,
        handle: a.handle,
        displayName: a.display_name,
        visibility: a.visibility,
        canPost: toBool(a.can_post),
        canUploadFiles: toBool(a.can_upload_files),
        paused: toBool(a.paused),
      });
      agentsByChannel.set(a.channel_id, list);
    }

    return results.map((row) => ({
      ...mapChannel(row),
      agents: agentsByChannel.get(row.id) ?? [],
    }));
  }

  // ---- Messages, Threads & Reactions ----

  async postMessage(input: {
    id?: string;
    channelId: string;
    threadRootId?: string | null;
    authorId: string;
    authorName: string;
    authorHandle: string;
    authorType: "human" | "agent" | "guest";
    body: string;
    attachments?: ChatAttachmentView[];
    alsoSendToChannel?: boolean;
    createdAt?: string;
  }): Promise<ChatMessageRecord> {
    const id = input.id ?? createId("cmsg");
    const createdAt = input.createdAt ?? nowIso();
    const attachmentsJson = JSON.stringify(input.attachments ?? []);
    await this.#db
      .prepare(
        `INSERT INTO chat_messages (
          id, channel_id, thread_root_id, author_id, author_name, author_handle,
          author_type, body, attachments_json, pinned, also_send_to_channel, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
      )
      .bind(
        id,
        input.channelId,
        input.threadRootId ?? null,
        input.authorId,
        input.authorName,
        input.authorHandle,
        input.authorType,
        input.body,
        attachmentsJson,
        fromBool(Boolean(input.alsoSendToChannel)),
        createdAt,
      )
      .run();

    if (input.authorType === "agent") {
      await this.#db
        .prepare("UPDATE agent_identities SET last_active_at = ?, updated_at = ? WHERE id = ?")
        .bind(createdAt, createdAt, input.authorId)
        .run();
    }

    const row = await this.#db
      .prepare("SELECT * FROM chat_messages WHERE id = ?")
      .bind(id)
      .first<RawChatMessageRow>();
    if (!row) throw new Error("Failed to load posted chat message.");
    return mapChatMessage(row);
  }

  /**
   * Loads a single non-deleted message scoped strictly to `channelId` (SEC-06: validates `threadRootId` belongs to same channel).
   */
  async getMessageInChannel(
    channelId: string,
    messageId: string,
  ): Promise<ChatMessageRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM chat_messages WHERE channel_id = ? AND id = ? AND deleted_at IS NULL")
      .bind(channelId, messageId)
      .first<RawChatMessageRow>();
    return row ? mapChatMessage(row) : null;
  }

  async editMessage(
    channelId: string,
    messageId: string,
    authorId: string,
    body: string,
  ): Promise<ChatMessageRecord | null> {
    const now = nowIso();
    const res = await this.#db
      .prepare(
        `UPDATE chat_messages
         SET body = ?, edited_at = ?
         WHERE channel_id = ? AND id = ? AND author_id = ? AND deleted_at IS NULL`,
      )
      .bind(body, now, channelId, messageId, authorId)
      .run();
    if ((res.meta.changes ?? 0) === 0) return null;
    return this.getMessageInChannel(channelId, messageId);
  }

  async deleteMessage(
    channelId: string,
    messageId: string,
    actorId: string,
    isAdmin = false,
  ): Promise<boolean> {
    const now = nowIso();
    const res = isAdmin
      ? await this.#db
          .prepare(
            `UPDATE chat_messages
             SET deleted_at = ?
             WHERE channel_id = ? AND id = ? AND deleted_at IS NULL`,
          )
          .bind(now, channelId, messageId)
          .run()
      : await this.#db
          .prepare(
            `UPDATE chat_messages
             SET deleted_at = ?
             WHERE channel_id = ? AND id = ? AND author_id = ? AND deleted_at IS NULL`,
          )
          .bind(now, channelId, messageId, actorId)
          .run();
    return (res.meta.changes ?? 0) > 0;
  }

  /**
   * Lists channel (or thread) messages (COST-02):
   * - When listing a channel without an ascending `afterCursor`, selects the **newest** page
   *   (`ORDER BY created_at DESC, id DESC LIMIT ?`) and reverses to chronological order for display.
   * - When an ascending `afterCursor` (`createdAt|id`) is provided, selects newer messages in ascending order.
   */
  async listChannelMessages(
    channelId: string,
    options: {
      threadRootId?: string | null;
      limit?: number;
      afterCursor?: string;
      beforeCursor?: string;
    } = {},
  ): Promise<ChatMessageWithMeta[]> {
    const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
    let rows: RawChatMessageRow[];

    if (options.threadRootId !== undefined && options.threadRootId !== null) {
      const clauses = ["channel_id = ?", "thread_root_id = ?", "deleted_at IS NULL"];
      const params: unknown[] = [channelId, options.threadRootId];
      if (options.afterCursor) {
        const [cursorTs, cursorId] = options.afterCursor.split("|");
        if (cursorTs && cursorId) {
          clauses.push("(created_at > ? OR (created_at = ? AND id > ?))");
          params.push(cursorTs, cursorTs, cursorId);
        }
      }
      params.push(limit);
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM chat_messages
           WHERE ${clauses.join(" AND ")}
           ORDER BY created_at ASC, id ASC
           LIMIT ?`,
        )
        .bind(...params)
        .all<RawChatMessageRow>();
      rows = results;
    } else if (options.afterCursor) {
      const [cursorTs, cursorId] = options.afterCursor.split("|");
      const clauses = [
        "channel_id = ?",
        "(thread_root_id IS NULL OR also_send_to_channel = 1)",
        "deleted_at IS NULL",
      ];
      const params: unknown[] = [channelId];
      if (cursorTs && cursorId) {
        clauses.push("(created_at > ? OR (created_at = ? AND id > ?))");
        params.push(cursorTs, cursorTs, cursorId);
      }
      params.push(limit);
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM chat_messages
           WHERE ${clauses.join(" AND ")}
           ORDER BY created_at ASC, id ASC
           LIMIT ?`,
        )
        .bind(...params)
        .all<RawChatMessageRow>();
      rows = results;
    } else {
      const clauses = [
        "channel_id = ?",
        "(thread_root_id IS NULL OR also_send_to_channel = 1)",
        "deleted_at IS NULL",
      ];
      const params: unknown[] = [channelId];
      if (options.beforeCursor) {
        const [cursorTs, cursorId] = options.beforeCursor.split("|");
        if (cursorTs && cursorId) {
          clauses.push("(created_at < ? OR (created_at = ? AND id < ?))");
          params.push(cursorTs, cursorTs, cursorId);
        }
      }
      params.push(limit);
      const { results } = await this.#db
        .prepare(
          `SELECT * FROM chat_messages
           WHERE ${clauses.join(" AND ")}
           ORDER BY created_at DESC, id DESC
           LIMIT ?`,
        )
        .bind(...params)
        .all<RawChatMessageRow>();
      rows = [...results].reverse();
    }

    if (rows.length === 0) return [];
    const ids = rows.map((r) => r.id);
    const placeholders = ids.map(() => "?").join(",");

    const { results: reactionRows } = await this.#db
      .prepare(
        `SELECT message_id, emoji, actor_id
         FROM chat_reactions
         WHERE message_id IN (${placeholders})
         ORDER BY created_at ASC`,
      )
      .bind(...ids)
      .all<{ message_id: string; emoji: string; actor_id: string }>();

    const { results: replyRows } = await this.#db
      .prepare(
        `SELECT thread_root_id, COUNT(*) AS cnt
         FROM chat_messages
         WHERE thread_root_id IN (${placeholders}) AND deleted_at IS NULL
         GROUP BY thread_root_id`,
      )
      .bind(...ids)
      .all<{ thread_root_id: string; cnt: number }>();

    const reactionsByMsg = new Map<string, Map<string, string[]>>();
    for (const r of reactionRows) {
      let emojiMap = reactionsByMsg.get(r.message_id);
      if (!emojiMap) {
        emojiMap = new Map();
        reactionsByMsg.set(r.message_id, emojiMap);
      }
      const actors = emojiMap.get(r.emoji) ?? [];
      actors.push(r.actor_id);
      emojiMap.set(r.emoji, actors);
    }

    const replyCountMap = new Map(replyRows.map((r) => [r.thread_root_id, r.cnt]));

    return rows.map((row) => {
      const emojiMap = reactionsByMsg.get(row.id);
      const reactions = emojiMap
        ? Array.from(emojiMap.entries()).map(([emoji, actorIds]) => ({
            emoji,
            count: actorIds.length,
            actorIds,
          }))
        : [];
      return {
        ...mapChatMessage(row),
        reactions,
        replyCount: replyCountMap.get(row.id) ?? 0,
      };
    });
  }

  /** Alias for `listChannelMessages`. */
  async listMessages(
    channelId: string,
    options: {
      threadRootId?: string | null;
      limit?: number;
      afterCursor?: string;
      beforeCursor?: string;
    } = {},
  ): Promise<ChatMessageWithMeta[]> {
    return this.listChannelMessages(channelId, options);
  }

  // ---- Chat Media / File Attachments ----

  async createChatAttachment(input: {
    id?: string;
    channelId: string;
    uploadedById: string;
    uploadedByType: "human" | "agent";
    r2Key: string;
    filename: string;
    mimeType: string;
    kind: ChatAttachmentKind;
    sizeBytes: number;
    width?: number | null;
    height?: number | null;
    sha256: string;
    createdAt?: string;
  }): Promise<ChatAttachmentRecord> {
    const id = input.id ?? createId("catt");
    const createdAt = input.createdAt ?? nowIso();
    await this.#db
      .prepare(
        `INSERT INTO chat_attachments (
          id, channel_id, message_id, uploaded_by_id, uploaded_by_type,
          r2_key, filename, mime_type, kind, size_bytes, width, height, sha256,
          created_at, deleted_at
        ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        id,
        input.channelId,
        input.uploadedById,
        input.uploadedByType,
        input.r2Key,
        input.filename,
        input.mimeType,
        input.kind,
        input.sizeBytes,
        input.width ?? null,
        input.height ?? null,
        input.sha256,
        createdAt,
      )
      .run();
    const record = await this.getChatAttachmentById(id);
    if (!record) throw new Error("Failed to load created chat attachment.");
    return record;
  }

  async getChatAttachmentById(id: string): Promise<ChatAttachmentRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM chat_attachments WHERE id = ?")
      .bind(id)
      .first<RawChatAttachmentRow>();
    return row ? mapChatAttachment(row) : null;
  }

  async bindChatAttachmentsToMessage(params: {
    attachmentIds: string[];
    channelId: string;
    uploadedById: string;
    messageId: string;
  }): Promise<{ ok: true; attachments: ChatAttachmentView[] } | { ok: false; error: string }> {
    const uniqueIds = Array.from(new Set(params.attachmentIds));
    if (uniqueIds.length === 0) {
      return { ok: true, attachments: [] };
    }

    const placeholders = uniqueIds.map(() => "?").join(",");
    const { results } = await this.#db
      .prepare(`SELECT * FROM chat_attachments WHERE id IN (${placeholders})`)
      .bind(...uniqueIds)
      .all<RawChatAttachmentRow>();

    const byId = new Map<string, ChatAttachmentRecord>();
    for (const row of results) {
      byId.set(row.id, mapChatAttachment(row));
    }

    const orderedRecords: ChatAttachmentRecord[] = [];
    for (const id of uniqueIds) {
      const rec = byId.get(id);
      if (!rec) {
        return { ok: false, error: `Attachment not found: ${id}` };
      }
      if (rec.deletedAt !== null) {
        return { ok: false, error: `Attachment has been deleted: ${id}` };
      }
      if (rec.channelId !== params.channelId) {
        return { ok: false, error: `Attachment does not belong to channel: ${id}` };
      }
      if (rec.uploadedById !== params.uploadedById) {
        return { ok: false, error: `Attachment was uploaded by another actor: ${id}` };
      }
      if (rec.messageId !== null) {
        return { ok: false, error: `Attachment is already bound to a message: ${id}` };
      }
      orderedRecords.push(rec);
    }

    const updateRes = await this.#db
      .prepare(
        `UPDATE chat_attachments
         SET message_id = ?
         WHERE id IN (${placeholders})
           AND channel_id = ?
           AND uploaded_by_id = ?
           AND message_id IS NULL
           AND deleted_at IS NULL`,
      )
      .bind(params.messageId, ...uniqueIds, params.channelId, params.uploadedById)
      .run();

    if ((updateRes.meta.changes ?? 0) !== uniqueIds.length) {
      await this.#db
        .prepare(
          `UPDATE chat_attachments
           SET message_id = NULL
           WHERE message_id = ? AND id IN (${placeholders})`,
        )
        .bind(params.messageId, ...uniqueIds)
        .run();
      return { ok: false, error: "One or more attachments could not be bound to message" };
    }

    const attachments = orderedRecords.map(toChatAttachmentView);
    await this.#db
      .prepare("UPDATE chat_messages SET attachments_json = ? WHERE id = ? AND channel_id = ?")
      .bind(JSON.stringify(attachments), params.messageId, params.channelId)
      .run();

    return { ok: true, attachments };
  }

  async listChatAttachmentsByMessage(messageId: string): Promise<ChatAttachmentRecord[]> {
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM chat_attachments
         WHERE message_id = ? AND deleted_at IS NULL
         ORDER BY created_at ASC, id ASC`,
      )
      .bind(messageId)
      .all<RawChatAttachmentRow>();
    return results.map(mapChatAttachment);
  }

  async markChatAttachmentsDeletedByMessage(messageId: string): Promise<ChatAttachmentRecord[]> {
    const rows = await this.listChatAttachmentsByMessage(messageId);
    if (rows.length === 0) return [];
    const deletedAt = nowIso();
    await this.#db
      .prepare(
        `UPDATE chat_attachments
         SET deleted_at = ?
         WHERE message_id = ? AND deleted_at IS NULL`,
      )
      .bind(deletedAt, messageId)
      .run();
    return rows.map((row) => ({ ...row, deletedAt }));
  }

  async listOrphanedStagedChatAttachments(
    olderThanIso: string,
    limit = 100,
  ): Promise<ChatAttachmentRecord[]> {
    const safeLimit = Math.min(Math.max(limit, 1), 500);
    const { results } = await this.#db
      .prepare(
        `SELECT * FROM chat_attachments
         WHERE message_id IS NULL AND deleted_at IS NULL AND created_at < ?
         ORDER BY created_at ASC, id ASC
         LIMIT ?`,
      )
      .bind(olderThanIso, safeLimit)
      .all<RawChatAttachmentRow>();
    return results.map(mapChatAttachment);
  }

  async deleteChatAttachmentRow(id: string): Promise<void> {
    await this.#db.prepare("DELETE FROM chat_attachments WHERE id = ?").bind(id).run();
  }

  async toggleReaction(
    messageId: string,
    actorId: string,
    actorType: "human" | "agent",
    emoji: string,
  ): Promise<{ added: boolean }> {
    const existing = await this.#db
      .prepare("SELECT id FROM chat_reactions WHERE message_id = ? AND actor_id = ? AND emoji = ?")
      .bind(messageId, actorId, emoji)
      .first<{ id: string }>();

    if (existing) {
      await this.#db.prepare("DELETE FROM chat_reactions WHERE id = ?").bind(existing.id).run();
      return { added: false };
    }

    await this.#db
      .prepare(
        `INSERT INTO chat_reactions (id, message_id, actor_id, actor_type, emoji, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(createId("rxn"), messageId, actorId, actorType, emoji, nowIso())
      .run();
    return { added: true };
  }

  /**
   * Anti-loop guardrail (Module O.4): counts trailing consecutive agent-authored messages
   * in a channel (or specific thread) since the last human message.
   */
  async getConsecutiveAgentTurns(
    channelId: string,
    threadRootId: string | null = null,
    scanLimit = 50,
  ): Promise<number> {
    const { results } =
      threadRootId !== null
        ? await this.#db
            .prepare(
              `SELECT author_type FROM chat_messages
               WHERE channel_id = ? AND thread_root_id = ? AND deleted_at IS NULL
               ORDER BY rowid DESC
               LIMIT ?`,
            )
            .bind(channelId, threadRootId, scanLimit)
            .all<{ author_type: "human" | "agent" }>()
        : await this.#db
            .prepare(
              `SELECT author_type FROM chat_messages
               WHERE channel_id = ? AND thread_root_id IS NULL AND deleted_at IS NULL
               ORDER BY rowid DESC
               LIMIT ?`,
            )
            .bind(channelId, scanLimit)
            .all<{ author_type: "human" | "agent" }>();

    let count = 0;
    for (const row of results) {
      if (row.author_type === "agent") {
        count += 1;
      } else {
        break;
      }
    }
    return count;
  }

  // ---- First-Class Agent Identities ----

  async createAgentIdentity(input: {
    id?: string;
    handle: string;
    displayName: string;
    description?: string;
    sponsorUserId: string;
    mailboxId?: string | null;
    maxConsecutiveTurns?: number;
    requireApprovalExternalMail?: boolean;
    webhookUrl?: string | null;
    transportMode?: "mcp+stream" | "webhook";
  }): Promise<AgentIdentityRecord> {
    const id = input.id ?? createId("agt");
    const now = nowIso();
    const handle = input.handle.trim().toLowerCase().replace(/^@/, "");
    await this.#db
      .prepare(
        `INSERT INTO agent_identities (
          id, handle, display_name, description, sponsor_user_id, mailbox_id,
          paused, max_consecutive_turns, require_approval_external_mail,
          webhook_url, transport_mode, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        handle,
        input.displayName.trim(),
        input.description ?? "",
        input.sponsorUserId,
        input.mailboxId ?? null,
        input.maxConsecutiveTurns ?? 5,
        fromBool(input.requireApprovalExternalMail ?? true),
        input.webhookUrl ?? null,
        input.transportMode ?? "mcp+stream",
        now,
        now,
      )
      .run();
    const agent = await this.getAgentById(id);
    if (!agent) throw new Error("Failed to load created agent identity.");
    return agent;
  }

  async getAgentById(id: string): Promise<AgentIdentityRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM agent_identities WHERE id = ?")
      .bind(id)
      .first<RawAgentRow>();
    return row ? mapAgent(row) : null;
  }

  async getAgentByHandle(handle: string): Promise<AgentIdentityRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM agent_identities WHERE handle = ?")
      .bind(handle.trim().toLowerCase().replace(/^@/, ""))
      .first<RawAgentRow>();
    return row ? mapAgent(row) : null;
  }

  async listAgentIdentities(): Promise<AgentIdentityWithChannels[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM agent_identities ORDER BY created_at ASC")
      .all<RawAgentRow>();

    if (results.length === 0) return [];

    const agentIds = results.map((r) => r.id);
    const placeholders = agentIds.map(() => "?").join(",");
    const { results: chRows } = await this.#db
      .prepare(
        `SELECT am.agent_id, am.channel_id, c.name AS channel_name, am.visibility
         FROM agent_channel_memberships am
         INNER JOIN chat_channels c ON c.id = am.channel_id
         WHERE am.agent_id IN (${placeholders})
         ORDER BY c.name ASC`,
      )
      .bind(...agentIds)
      .all<{
        agent_id: string;
        channel_id: string;
        channel_name: string;
        visibility: AgentVisibilityMode;
      }>();

    const channelsByAgent = new Map<
      string,
      Array<{ channelId: string; channelName: string; visibility: AgentVisibilityMode }>
    >();
    for (const c of chRows) {
      const list = channelsByAgent.get(c.agent_id) ?? [];
      list.push({
        channelId: c.channel_id,
        channelName: c.channel_name,
        visibility: c.visibility,
      });
      channelsByAgent.set(c.agent_id, list);
    }

    return results.map((row) => ({
      ...mapAgent(row),
      joinedChannels: channelsByAgent.get(row.id) ?? [],
    }));
  }

  async setAgentPaused(agentId: string, paused: boolean): Promise<AgentIdentityRecord | null> {
    await this.#db
      .prepare("UPDATE agent_identities SET paused = ?, updated_at = ? WHERE id = ?")
      .bind(fromBool(paused), nowIso(), agentId)
      .run();
    return this.getAgentById(agentId);
  }

  async inviteAgentToChannel(input: {
    agentId: string;
    channelId: string;
    visibility?: AgentVisibilityMode;
    canPost?: boolean;
    canUploadFiles?: boolean;
    canReact?: boolean;
    addedByUserId: string;
  }): Promise<AgentChannelMembershipRecord> {
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO agent_channel_memberships (
          agent_id, channel_id, visibility, can_post, can_upload_files, can_react, added_by_user_id, added_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(agent_id, channel_id) DO UPDATE SET
          visibility = excluded.visibility,
          can_post = excluded.can_post,
          can_upload_files = excluded.can_upload_files,
          can_react = excluded.can_react`,
      )
      .bind(
        input.agentId,
        input.channelId,
        input.visibility ?? "mention-only",
        fromBool(input.canPost ?? true),
        fromBool(input.canUploadFiles ?? false),
        fromBool(input.canReact ?? true),
        input.addedByUserId,
        now,
      )
      .run();
    const membership = await this.getAgentChannelMembership(input.channelId, input.agentId);
    if (!membership) throw new Error("Failed to load agent channel membership.");
    return membership;
  }

  async removeAgentFromChannel(channelId: string, agentId: string): Promise<boolean> {
    const res = await this.#db
      .prepare("DELETE FROM agent_channel_memberships WHERE channel_id = ? AND agent_id = ?")
      .bind(channelId, agentId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async getAgentChannelMembership(
    channelId: string,
    agentId: string,
  ): Promise<AgentChannelMembershipRecord | null> {
    const row = await this.#db
      .prepare("SELECT * FROM agent_channel_memberships WHERE channel_id = ? AND agent_id = ?")
      .bind(channelId, agentId)
      .first<RawAgentMembershipRow>();
    return row ? mapMembership(row) : null;
  }

  /**
   * Evaluates full Module O guardrails: kill-switch pause, explicit room membership,
   * `mention-only` vs `all-messages` visibility, `canPost`, and `maxConsecutiveTurns` anti-loop cap.
   */
  async canAgentRespondInChannel(
    channelId: string,
    agentId: string,
    options: { threadRootId?: string | null; isMentioned?: boolean } = {},
  ): Promise<{
    allowed: boolean;
    reason?:
      | "not_found"
      | "paused"
      | "not_member"
      | "no_post_permission"
      | "mention_required"
      | "max_turns_reached";
    consecutiveTurns: number;
  }> {
    const agent = await this.getAgentById(agentId);
    if (!agent) return { allowed: false, reason: "not_found", consecutiveTurns: 0 };
    if (agent.paused) return { allowed: false, reason: "paused", consecutiveTurns: 0 };

    const membership = await this.getAgentChannelMembership(channelId, agentId);
    if (!membership) return { allowed: false, reason: "not_member", consecutiveTurns: 0 };
    if (!membership.canPost) {
      return { allowed: false, reason: "no_post_permission", consecutiveTurns: 0 };
    }
    if (membership.visibility === "mention-only" && !options.isMentioned) {
      return { allowed: false, reason: "mention_required", consecutiveTurns: 0 };
    }

    const consecutiveTurns = await this.getConsecutiveAgentTurns(
      channelId,
      options.threadRootId ?? null,
    );
    if (consecutiveTurns >= agent.maxConsecutiveTurns) {
      return { allowed: false, reason: "max_turns_reached", consecutiveTurns };
    }

    return { allowed: true, consecutiveTurns };
  }

  async listAgentCredentials(agentId: string): Promise<AgentCredentialRecord[]> {
    const { results } = await this.#db
      .prepare("SELECT * FROM agent_credentials WHERE agent_id = ? ORDER BY created_at DESC")
      .bind(agentId)
      .all<RawAgentCredentialRow>();
    return results.map(mapAgentCredential);
  }

  async createAgentCredential(input: {
    id?: string;
    agentId: string;
    kind?: "api_key" | "oauth_client";
    name: string;
    prefix: string;
    secretHash: string;
    scopes: TowerScope[];
    expiresAt?: string | null;
  }): Promise<AgentCredentialRecord> {
    const id = input.id ?? createId("agk");
    const now = nowIso();
    await this.#db
      .prepare(
        `INSERT INTO agent_credentials (
          id, agent_id, kind, name, prefix, secret_hash, scopes_json, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        input.agentId,
        input.kind ?? "api_key",
        input.name,
        input.prefix,
        input.secretHash,
        JSON.stringify(input.scopes),
        input.expiresAt ?? null,
        now,
      )
      .run();
    const row = await this.#db
      .prepare("SELECT * FROM agent_credentials WHERE id = ?")
      .bind(id)
      .first<RawAgentCredentialRow>();
    if (!row) throw new Error("Failed to load created agent credential.");
    return mapAgentCredential(row);
  }

  async revokeAgentCredential(agentId: string, credentialId: string): Promise<boolean> {
    const res = await this.#db
      .prepare(
        "UPDATE agent_credentials SET revoked_at = ? WHERE agent_id = ? AND id = ? AND revoked_at IS NULL",
      )
      .bind(nowIso(), agentId, credentialId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async rotateAgentCredential(input: {
    agentId: string;
    credentialId: string;
    newPrefix: string;
    newSecretHash: string;
    overlapHours?: number;
  }): Promise<{ credential: AgentCredentialRecord; overlapExpiresAt: string | null } | null> {
    const now = nowIso();
    const existingRow = await this.#db
      .prepare(
        `SELECT * FROM agent_credentials
         WHERE agent_id = ? AND id = ? AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)`,
      )
      .bind(input.agentId, input.credentialId, now)
      .first<RawAgentCredentialRow>();
    if (!existingRow) return null;

    const overlapHours = Math.max(0, Math.min(168, Math.trunc(input.overlapHours ?? 24)));
    const overlapExpiresAt =
      overlapHours > 0 ? new Date(Date.now() + overlapHours * 3_600_000).toISOString() : null;
    const previousSecretHash = overlapHours > 0 ? existingRow.secret_hash : null;

    const res = await this.#db
      .prepare(
        `UPDATE agent_credentials
         SET previous_secret_hash = ?,
             secret_hash = ?,
             prefix = ?,
             overlap_expires_at = ?
         WHERE agent_id = ? AND id = ? AND revoked_at IS NULL`,
      )
      .bind(
        previousSecretHash,
        input.newSecretHash,
        input.newPrefix,
        overlapExpiresAt,
        input.agentId,
        input.credentialId,
      )
      .run();
    if ((res.meta.changes ?? 0) === 0) return null;

    const updatedRow = await this.#db
      .prepare("SELECT * FROM agent_credentials WHERE id = ?")
      .bind(input.credentialId)
      .first<RawAgentCredentialRow>();
    if (!updatedRow) return null;
    return {
      credential: mapAgentCredential(updatedRow),
      overlapExpiresAt,
    };
  }
}
