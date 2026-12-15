import type { AgentVisibilityMode } from "@tower/contracts";
import type { ChatChannelAgentSummary, ChatChannelWithAgents } from "@tower/db";
import { type ActorContext, isAdminOrOwner, type TowerRepositories } from "./context.ts";

function containsHandleMention(text: string, handle: string): boolean {
  const normalizedHandle = handle.trim().toLowerCase().replace(/^@/, "");
  if (!normalizedHandle) return false;
  const escaped = normalizedHandle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`(?:^|[^a-z0-9_.-])@${escaped}(?:$|[^a-z0-9_.-])`, "i");
  return pattern.test(text);
}

async function loadChannelAgents(
  repos: TowerRepositories,
  channelId: string,
): Promise<ChatChannelAgentSummary[]> {
  const { results } = await repos.db
    .prepare(
      `SELECT a.id AS agent_id, a.handle, a.display_name, a.paused,
              am.visibility, am.can_post, am.can_upload_files
       FROM agent_channel_memberships am
       INNER JOIN agent_identities a ON a.id = am.agent_id
       WHERE am.channel_id = ?
       ORDER BY a.handle ASC`,
    )
    .bind(channelId)
    .all<{
      agent_id: string;
      handle: string;
      display_name: string;
      paused: number;
      visibility: AgentVisibilityMode;
      can_post: number;
      can_upload_files: number;
    }>();

  return results.map((row) => ({
    agentId: row.agent_id,
    handle: row.handle,
    displayName: row.display_name,
    visibility: row.visibility,
    canPost: row.can_post === 1,
    canUploadFiles: row.can_upload_files === 1,
    paused: row.paused === 1,
  }));
}

export async function assertAgentNotPaused(
  repos: TowerRepositories,
  actor: ActorContext,
): Promise<{ ok: true } | { ok: false; status: 403; error: string }> {
  if (actor.kind !== "agent" && !actor.agentId) {
    return { ok: true };
  }
  const agentId = actor.agentId;
  if (!agentId) {
    return { ok: false, status: 403, error: "Missing agent identity" };
  }
  const agent = await repos.chat.getAgentById(agentId);
  if (!agent) {
    return { ok: false, status: 403, error: "Agent identity not found" };
  }
  if (agent.paused) {
    return { ok: false, status: 403, error: "Agent is paused" };
  }
  return { ok: true };
}

export async function validateThreadRootInChannel(
  repos: TowerRepositories,
  channelId: string,
  threadRootId?: string | null,
): Promise<{ ok: true } | { ok: false; status: 400; error: string }> {
  if (!threadRootId) return { ok: true };
  const rootMessage = await repos.chat.getMessageInChannel(channelId, threadRootId);
  if (!rootMessage) {
    return {
      ok: false,
      status: 400,
      error: "Thread root message does not exist in this channel",
    };
  }
  return { ok: true };
}

export async function authorizeChannelAccess(
  repos: TowerRepositories,
  actor: ActorContext,
  channelId: string,
  mode: "read" | "write",
): Promise<
  { ok: true; channel: ChatChannelWithAgents } | { ok: false; status: 403 | 404; error: string }
> {
  const channel = await repos.chat.getChannelById(channelId);
  if (!channel) {
    return { ok: false, status: 404, error: "Channel not found" };
  }

  const agents = await loadChannelAgents(repos, channel.id);
  const channelWithAgents: ChatChannelWithAgents = { ...channel, agents };

  if (mode === "write" && channel.archived) {
    return { ok: false, status: 403, error: "Channel is archived" };
  }

  if (actor.kind === "agent" || actor.agentId) {
    const agentId = actor.agentId;
    if (!agentId) {
      return { ok: false, status: 403, error: "Missing agent identity" };
    }
    const agentEntry = agents.find((a) => a.agentId === agentId);
    if (!agentEntry) {
      return { ok: false, status: 403, error: "Agent is not a member of this channel" };
    }
    if (mode === "write" && agentEntry.paused) {
      return { ok: false, status: 403, error: "Agent is paused" };
    }
    if (mode === "write" && !agentEntry.canPost) {
      return { ok: false, status: 403, error: "Agent cannot post in this channel" };
    }
    if (mode === "write") {
      const policy = channel.postingPolicy as string;
      if (policy === "admins_only" || policy === "moderators") {
        return { ok: false, status: 403, error: "Channel posting is restricted to moderators" };
      }
    }
    return { ok: true, channel: channelWithAgents };
  }

  const membership = await repos.db
    .prepare("SELECT role FROM chat_channel_members WHERE channel_id = ? AND user_id = ?")
    .bind(channel.id, actor.user.id)
    .first<{ role: string }>();

  const isCreator = channel.createdBy === actor.user.id;
  if (channel.kind === "private" || channel.kind === "dm") {
    if (!membership && !isCreator) {
      return { ok: false, status: 403, error: "Channel membership required" };
    }
  }

  if (mode === "write") {
    const policy = channel.postingPolicy as string;
    if (policy === "admins_only") {
      if (!isAdminOrOwner(actor)) {
        return { ok: false, status: 403, error: "Channel posting is restricted to admins" };
      }
    } else if (policy === "moderators") {
      const isModOrOwner =
        isAdminOrOwner(actor) ||
        isCreator ||
        membership?.role === "owner" ||
        membership?.role === "moderator";
      if (!isModOrOwner) {
        return { ok: false, status: 403, error: "Channel posting is restricted to moderators" };
      }
    }
  }

  return { ok: true, channel: channelWithAgents };
}

export async function enforceAgentPostingPolicy(
  repos: TowerRepositories,
  actor: ActorContext,
  channel: ChatChannelWithAgents,
  body: string,
  threadRootId?: string | null,
  hasAttachments = false,
): Promise<{ ok: true } | { ok: false; status: 400 | 403 | 429; error: string }> {
  // SEC-06: Validate same-channel thread root for both human and agent replies.
  const rootMessage = threadRootId
    ? await repos.chat.getMessageInChannel(channel.id, threadRootId)
    : null;
  if (threadRootId && !rootMessage) {
    return {
      ok: false,
      status: 400,
      error: "Thread root message does not exist in this channel",
    };
  }

  if (actor.kind !== "agent" && !actor.agentId) {
    return { ok: true };
  }

  const agentId = actor.agentId;
  if (!agentId) {
    return { ok: false, status: 403, error: "Missing agent identity" };
  }

  if (body.trim().length === 0 && !hasAttachments) {
    return { ok: false, status: 403, error: "Message body cannot be empty" };
  }

  const agent = await repos.chat.getAgentById(agentId);
  if (!agent) {
    return { ok: false, status: 403, error: "Agent identity not found" };
  }

  if (agent.paused) {
    return { ok: false, status: 403, error: "Agent is paused" };
  }

  const membership = await repos.chat.getAgentChannelMembership(channel.id, agent.id);
  if (!membership) {
    return { ok: false, status: 403, error: "Agent is not a member of this channel" };
  }

  if (!membership.canPost) {
    return { ok: false, status: 403, error: "Agent does not have posting permission" };
  }

  // SEC-06: Inspect the newest page of messages for both mention-trigger and consecutive-turn checks.
  const windowLimit = Math.max(20, agent.maxConsecutiveTurns + 5);
  let newestWindow: Array<{ authorType: "human" | "agent" | "guest"; body: string }>;

  if (threadRootId) {
    const { results } = await repos.db
      .prepare(
        `SELECT author_type, body FROM chat_messages
         WHERE channel_id = ? AND thread_root_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC, rowid DESC
         LIMIT ?`,
      )
      .bind(channel.id, threadRootId, windowLimit)
      .all<{ author_type: "human" | "agent" | "guest"; body: string }>();
    newestWindow = [...results]
      .reverse()
      .map((row) => ({ authorType: row.author_type, body: row.body }));
  } else {
    const recent = await repos.chat.listChannelMessages(channel.id, {
      limit: windowLimit,
    });
    newestWindow = recent.map((m) => ({ authorType: m.authorType, body: m.body }));
  }

  if (membership.visibility === "mention-only") {
    let latestHuman = [...newestWindow].reverse().find((m) => m.authorType === "human");
    if (!latestHuman && rootMessage && rootMessage.authorType === "human") {
      latestHuman = { authorType: rootMessage.authorType, body: rootMessage.body };
    }
    const triggeredByMention =
      latestHuman !== undefined && containsHandleMention(latestHuman.body, agent.handle);
    if (!triggeredByMention) {
      return {
        ok: false,
        status: 403,
        error: `Agent requires @${agent.handle} mention from a human before posting`,
      };
    }
  }

  let consecutiveTurns = 0;
  for (let i = newestWindow.length - 1; i >= 0; i--) {
    if (newestWindow[i]?.authorType === "agent") {
      consecutiveTurns += 1;
    } else {
      break;
    }
  }
  if (consecutiveTurns >= agent.maxConsecutiveTurns) {
    return {
      ok: false,
      status: 429,
      error: `Agent reached max consecutive turns (${agent.maxConsecutiveTurns})`,
    };
  }

  return { ok: true };
}
