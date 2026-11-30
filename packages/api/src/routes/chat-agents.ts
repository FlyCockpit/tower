import {
  createAgentIdentitySchema,
  createChatChannelSchema,
  inviteAgentToChannelSchema,
  isSafeWebhookUrl,
  postChatMessageSchema,
  type TowerScope,
  updateAgentIdentitySchema,
} from "@tower/contracts";
import { sha256Hex } from "@tower/core";
import { nowIso } from "@tower/db";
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
  mapAgentToView,
  mapChannelToView,
  mapChatMessageToView,
  type TowerRepositories,
  type TowerRuntime,
  unauthorizedResponse,
  VALID_SCOPE_SET,
} from "../context.ts";

const DEFAULT_AGENT_CREDENTIAL_SCOPES: readonly TowerScope[] = [
  "chat:read",
  "chat:write",
  "mcp:access",
];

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

export function registerChatAgentRoutes(app: Hono, runtime: TowerRuntime): void {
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
    const messages = await repos.chat.listMessages(channelId, { threadRootId, limit });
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

      await runtime.appendAudit(repos, actor, "chat.messages.post", `channel:${channelId}`, "ok", {
        mentionedAgentIds,
      });

      return c.json(
        {
          message: mapChatMessageToView({ ...created, reactions: [], replyCount: 0 }, agent.id),
          mentionedAgentIds,
        },
        201,
      );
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

    await runtime.appendAudit(repos, actor, "chat.messages.post", `channel:${channelId}`, "ok", {
      mentionedAgentIds,
    });
    return c.json(
      {
        message: mapChatMessageToView({ ...created, reactions: [], replyCount: 0 }, actor.user.id),
        mentionedAgentIds,
      },
      201,
    );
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

    await runtime.appendAudit(repos, actor, "chat.messages.react", `message:${messageId}`, "ok", {
      emoji: parsed.data.emoji,
      active: toggled.added,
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

    return c.json({
      agents: boundedAgents.map((a) =>
        mapAgentToView(
          {
            ...a,
            joinedChannels: a.joinedChannels.filter((jc) => visibleChannelIds.has(jc.channelId)),
          },
          userNameMap.get(a.sponsorUserId) ?? actor.user.displayName,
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

    const created = await repos.chat.createAgentIdentity({
      displayName: parsed.data.displayName,
      handle: parsed.data.handle,
      description: parsed.data.description,
      sponsorUserId: actor.user.id,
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
    );

    return c.json(
      {
        agent: mapAgentToView(
          { ...created, joinedChannels: [] },
          actor.user.displayName,
          parsed.data.mailboxAddress ?? null,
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

    if (typeof parsed.data.paused === "boolean") {
      await repos.chat.setAgentPaused(agentId, parsed.data.paused);
    }

    if (
      parsed.data.displayName !== undefined ||
      parsed.data.description !== undefined ||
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
      ),
    });
  });
}
