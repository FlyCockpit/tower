import {
  type AgentIdentityCredentialView,
  type AgentIdentityView,
  TOWER_SCOPES,
  type TowerScope,
} from "@tower/contracts";
import {
  Badge,
  Button,
  Card,
  Disclosure,
  EmptyState,
  Input,
  Modal,
  SectionHeader,
  Select,
  Switch,
  Textarea,
} from "@tower/ui";
import {
  AlertTriangle,
  Bot,
  Check,
  Copy,
  Globe,
  KeyRound,
  Mail,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Settings2,
  Shield,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import { type SyntheticEvent, useCallback, useEffect, useMemo, useState } from "react";
import { getOrpcErrorMessage, towerRpc } from "../lib/orpc-client.ts";

interface AgentsViewProps {
  agents: AgentIdentityView[];
  onTogglePause: (agentId: string, paused: boolean) => Promise<void>;
  onCreateAgent: (input: {
    displayName: string;
    handle: string;
    description: string;
    mailboxAddress?: string;
  }) => Promise<void>;
  onNotify?: (message: string, tone?: "success" | "error" | "info" | "warning") => void;
}

type AgentWithWebhook = AgentIdentityView & { webhookUrl?: string | null };
type AgentCredentialItem = AgentIdentityCredentialView & { overlapExpiresAt?: string | null };

const DEFAULT_SELECTED_SCOPES: TowerScope[] = ["chat:read", "chat:write", "mcp:access"];

const AGENT_SCOPE_OPTIONS: readonly TowerScope[] = TOWER_SCOPES.filter(
  (scope) =>
    scope !== "idp:admin" &&
    scope !== "scim:provision" &&
    scope !== "backups:manage" &&
    scope !== "domains:manage",
);

interface ScopeCategory {
  title: string;
  scopes: Array<{ scope: TowerScope; label: string }>;
}

const AGENT_SCOPE_CATEGORIES: readonly ScopeCategory[] = [
  {
    title: "Chat & MCP",
    scopes: [
      { scope: "chat:read", label: "Read channel messages" },
      { scope: "chat:write", label: "Post & reply in channels" },
      { scope: "mcp:access", label: "Connect via Remote MCP" },
    ],
  },
  {
    title: "Mail & Transactional",
    scopes: [
      { scope: "mail:read", label: "Read mailbox messages" },
      { scope: "mail:write", label: "Organize & draft mail" },
      { scope: "mail:send", label: "Send email messages" },
      { scope: "transactional:read", label: "View transactional logs" },
      { scope: "transactional:send", label: "Send transactional mail" },
    ],
  },
  {
    title: "Calendar, Contacts & Meetings",
    scopes: [
      { scope: "calendar:read", label: "View calendar events" },
      { scope: "calendar:write", label: "Create & edit events" },
      { scope: "calendar:invite", label: "Send calendar invites" },
      { scope: "contacts:read", label: "Read address books" },
      { scope: "contacts:write", label: "Edit contact cards" },
      { scope: "meetings:read", label: "View video meetings" },
      { scope: "meetings:write", label: "Create & manage meetings" },
    ],
  },
  {
    title: "Protocols, Automation & Compliance",
    scopes: [
      { scope: "jmap:access", label: "Sync mail via JMAP" },
      { scope: "dav:access", label: "Sync CalDAV & CardDAV" },
      { scope: "webhooks:manage", label: "Configure webhooks" },
      { scope: "agents:manage", label: "Manage agent identities" },
      { scope: "compliance:read", label: "Read compliance records" },
      { scope: "compliance:review", label: "Review compliance holds" },
    ],
  },
];

interface ScopePreset {
  id: string;
  label: string;
  scopes: readonly TowerScope[];
}

const SCOPE_PRESETS: readonly ScopePreset[] = [
  {
    id: "chat-mcp",
    label: "Chat & MCP",
    scopes: ["chat:read", "chat:write", "mcp:access"],
  },
  {
    id: "standard-workspace",
    label: "Standard Workspace",
    scopes: [
      "chat:read",
      "chat:write",
      "mail:read",
      "mail:write",
      "calendar:read",
      "contacts:read",
      "mcp:access",
    ],
  },
  {
    id: "read-only",
    label: "Read-Only",
    scopes: [
      "mail:read",
      "chat:read",
      "calendar:read",
      "contacts:read",
      "meetings:read",
      "mcp:access",
    ],
  },
  {
    id: "full-access",
    label: "Full Access",
    scopes: AGENT_SCOPE_OPTIONS,
  },
];

function scopesEqual(a: readonly TowerScope[], b: readonly TowerScope[]): boolean {
  if (a.length !== b.length) return false;
  const setA = new Set(a);
  return b.every((scope) => setA.has(scope));
}

function formatTransportLabel(mode: "mcp+stream" | "webhook"): string {
  return mode === "webhook" ? "HTTPS Webhook" : "Remote MCP + Stream";
}

function formatChannelVisibility(visibility: "mention-only" | "all-messages"): string {
  return visibility === "all-messages" ? "All messages" : "Mentions only";
}

export function AgentsView({ agents, onTogglePause, onCreateAgent, onNotify }: AgentsViewProps) {
  // Live agents hydrated via towerRpc.agents.list() (falls back to workspace snapshot prop until loaded)
  const [liveAgents, setLiveAgents] = useState<AgentWithWebhook[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  // Local overrides when editing policy via PATCH /api/v1/agents/:id
  const [agentOverrides, setAgentOverrides] = useState<Record<string, AgentWithWebhook>>({});
  const [banner, setBanner] = useState<{ tone: "success" | "error"; message: string } | null>(null);
  const [togglingAgentId, setTogglingAgentId] = useState<string | null>(null);

  // Create Agent Modal state (kept exact for E2E compatibility)
  const [createOpen, setCreateOpen] = useState(false);
  const [displayName, setDisplayName] = useState("");
  const [handle, setHandle] = useState("");
  const [description, setDescription] = useState("");
  const [mailboxAddress, setMailboxAddress] = useState("");
  const [createError, setCreateError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  // Credentials Modal state
  const [credAgent, setCredAgent] = useState<AgentWithWebhook | null>(null);
  const [credentials, setCredentials] = useState<AgentCredentialItem[]>([]);
  const [credsLoading, setCredsLoading] = useState(false);
  const [credError, setCredError] = useState<string | null>(null);
  const [credName, setCredName] = useState("MCP Runner Token");
  const [credExpiresDays, setCredExpiresDays] = useState("90");
  const [credScopes, setCredScopes] = useState<TowerScope[]>(DEFAULT_SELECTED_SCOPES);
  const [credMinting, setCredMinting] = useState(false);
  const [mintedToken, setMintedToken] = useState<string | null>(null);
  const [mintedTokenMeta, setMintedTokenMeta] = useState<{
    heading: string;
    detail?: string;
  } | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [confirmRevokeCredId, setConfirmRevokeCredId] = useState<string | null>(null);
  const [revokingCredId, setRevokingCredId] = useState<string | null>(null);
  const [rotatingCredId, setRotatingCredId] = useState<string | null>(null);
  const [rotateOverlapHours, setRotateOverlapHours] = useState("24");
  const [rotateSubmittingId, setRotateSubmittingId] = useState<string | null>(null);

  // Edit Policy Modal state
  const [policyAgent, setPolicyAgent] = useState<AgentWithWebhook | null>(null);
  const [policyMaxTurns, setPolicyMaxTurns] = useState("5");
  const [policyRequireApproval, setPolicyRequireApproval] = useState(true);
  const [policyTransportMode, setPolicyTransportMode] = useState<"mcp+stream" | "webhook">(
    "mcp+stream",
  );
  const [policyWebhookUrl, setPolicyWebhookUrl] = useState("");
  const [policyMailboxAddress, setPolicyMailboxAddress] = useState("");
  const [policySaving, setPolicySaving] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);

  // Live origin for Remote MCP Connection Card (hydrated client-side for SSR safety)
  const [origin, setOrigin] = useState<string>("");
  const [copiedMcpUrl, setCopiedMcpUrl] = useState(false);
  const [copiedMcpJson, setCopiedMcpJson] = useState(false);

  useEffect(() => {
    if (typeof window !== "undefined" && window.location?.origin) {
      setOrigin(window.location.origin);
    }
  }, []);

  const refreshAgents = useCallback(async () => {
    try {
      setLoadError(null);
      const data = await towerRpc.agents.list();
      if (Array.isArray(data.agents)) {
        setLiveAgents(data.agents as unknown as AgentWithWebhook[]);
      }
    } catch (err) {
      setLoadError(
        getOrpcErrorMessage(
          err,
          "Couldn't load agent identities. Check your connection and try again.",
        ),
      );
    }
  }, []);

  useEffect(() => {
    void refreshAgents();
  }, [refreshAgents]);

  const mergedAgents = useMemo<AgentWithWebhook[]>(
    () =>
      (liveAgents ?? agents).map((ag) => {
        const override = agentOverrides[ag.id];
        return override ? { ...ag, ...override, paused: ag.paused } : ag;
      }),
    [liveAgents, agents, agentOverrides],
  );

  const mcpEndpointUrl = origin ? `${origin}/mcp` : "/mcp";
  const mcpSnippetJson = useMemo(
    () =>
      JSON.stringify(
        {
          mcpServers: {
            "cockpit-tower": {
              type: "streamable-http",
              url: mcpEndpointUrl,
              headers: {
                Authorization: "Bearer <agent-access-token>",
              },
            },
          },
        },
        null,
        2,
      ),
    [mcpEndpointUrl],
  );

  async function copyText(value: string, onSuccess: () => void) {
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error("Clipboard unavailable");
      }
      await navigator.clipboard.writeText(value);
      onSuccess();
    } catch {
      const msg = "Couldn't copy to clipboard. Copy the text manually.";
      setBanner({ tone: "error", message: msg });
      onNotify?.(msg, "error");
    }
  }

  function openCreateAgentModal() {
    setCreateError(null);
    setCreateOpen(true);
  }

  async function handleTogglePause(agent: AgentWithWebhook, nextPaused: boolean) {
    if (togglingAgentId) return;
    setTogglingAgentId(agent.id);
    try {
      await onTogglePause(agent.id, nextPaused);
      await refreshAgents();
      setBanner({
        tone: "success",
        message: nextPaused ? `Paused @${agent.handle}.` : `Resumed @${agent.handle}.`,
      });
    } catch (err) {
      const msg = getOrpcErrorMessage(err, "Couldn't update agent status. Refresh and try again.");
      setBanner({ tone: "error", message: msg });
      onNotify?.(msg, "error");
    } finally {
      setTogglingAgentId(null);
    }
  }

  async function handleCreate(e: SyntheticEvent) {
    e.preventDefault();
    const trimmedName = displayName.trim();
    const normalizedHandle = handle.trim().toLowerCase();
    const trimmedDescription = description.trim();
    const trimmedMailbox = mailboxAddress.trim();
    if (!trimmedName || !normalizedHandle || saving) return;

    setSaving(true);
    setCreateError(null);
    try {
      const derivedHandle = trimmedName
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, "-")
        .replace(/^[-_]+|[-_]+$/g, "")
        .slice(0, 32);

      if (!trimmedMailbox && normalizedHandle === derivedHandle) {
        const created = await towerRpc.agents.create({
          name: trimmedName,
          ...(trimmedDescription ? { description: trimmedDescription } : {}),
        });
        const rawAgent = created.agent as { handle?: unknown } | undefined;
        const createdHandle =
          typeof rawAgent?.handle === "string" && rawAgent.handle.length > 0
            ? rawAgent.handle
            : normalizedHandle;
        await refreshAgents();
        const msg = `Created @${createdHandle}. Invite it to a channel to grant access.`;
        setBanner({ tone: "success", message: msg });
        onNotify?.(msg, "success");
      } else {
        await onCreateAgent({
          displayName: trimmedName,
          handle: normalizedHandle,
          description: trimmedDescription,
          mailboxAddress: trimmedMailbox || undefined,
        });
        await refreshAgents();
        setBanner({
          tone: "success",
          message: `Created @${normalizedHandle}. Invite it to a channel to grant access.`,
        });
      }
      setDisplayName("");
      setHandle("");
      setDescription("");
      setMailboxAddress("");
      setCreateOpen(false);
    } catch (err) {
      setCreateError(
        getOrpcErrorMessage(
          err,
          "Couldn't create agent identity. Check that the handle is unique and try again.",
        ),
      );
    } finally {
      setSaving(false);
    }
  }

  // ---- Credentials Handlers ----
  const loadCredentials = useCallback(async (agentId: string) => {
    setCredsLoading(true);
    setCredError(null);
    try {
      const data = await towerRpc.agents.keys.list({ agentId });
      setCredentials(
        Array.isArray(data.keys) ? (data.keys as unknown as AgentCredentialItem[]) : [],
      );
    } catch (err) {
      setCredError(getOrpcErrorMessage(err, "Couldn't load agent credentials."));
      setCredentials([]);
    } finally {
      setCredsLoading(false);
    }
  }, []);

  function closeCredentialsModal() {
    setCredAgent(null);
    setMintedToken(null);
    setMintedTokenMeta(null);
    setRotatingCredId(null);
    setConfirmRevokeCredId(null);
  }

  function openCredentialsModal(agent: AgentWithWebhook) {
    setCredAgent(agent);
    setCredName(`${agent.handle}-mcp-token`);
    setCredExpiresDays("90");
    setCredScopes(DEFAULT_SELECTED_SCOPES);
    setMintedToken(null);
    setMintedTokenMeta(null);
    setCopiedToken(false);
    setRotatingCredId(null);
    setConfirmRevokeCredId(null);
    setRotateOverlapHours("24");
    setCredError(null);
    void loadCredentials(agent.id);
  }

  function toggleScope(scope: TowerScope) {
    setCredScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  }

  async function handleMintCredential(e: SyntheticEvent) {
    e.preventDefault();
    if (!credAgent || credMinting) return;

    const trimmedName = credName.trim();
    const expiresInDays = Number.parseInt(credExpiresDays, 10);
    if (!trimmedName) {
      setCredError("Credential name is required.");
      return;
    }
    if (credScopes.length === 0) {
      setCredError("Select at least one permission (wildcards aren't allowed).");
      return;
    }
    if (!Number.isInteger(expiresInDays) || expiresInDays < 1 || expiresInDays > 730) {
      setCredError("Expiry must be between 1 and 730 days.");
      return;
    }

    setCredMinting(true);
    setCredError(null);
    setMintedToken(null);
    try {
      const res = await fetch(`/api/v1/agents/${encodeURIComponent(credAgent.id)}/credentials`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: trimmedName,
          kind: "api_key",
          scopes: credScopes,
          expiresInDays,
        }),
      });
      const data = (await res.json().catch(() => null)) as {
        token?: string;
        credentialSecret?: string;
        credential?: AgentIdentityCredentialView;
        error?: string;
      } | null;

      if (!res.ok) {
        setCredError(data?.error ?? "Couldn't create access token.");
        return;
      }

      const secret = data?.token ?? data?.credentialSecret ?? null;
      setMintedToken(secret);
      setMintedTokenMeta({
        heading: "Copy this access token now — it won't be shown again.",
      });
      setCopiedToken(false);
      await loadCredentials(credAgent.id);
      onNotify?.(`Created access token for @${credAgent.handle}.`, "success");
    } catch {
      setCredError("Network error while creating access token.");
    } finally {
      setCredMinting(false);
    }
  }

  async function handleRotateCredential(credId: string) {
    if (!credAgent || rotateSubmittingId) return;

    const overlapHours = Number.parseInt(rotateOverlapHours, 10);
    if (!Number.isInteger(overlapHours) || overlapHours < 0 || overlapHours > 168) {
      setCredError("Overlap hours must be an integer between 0 and 168.");
      return;
    }

    setRotateSubmittingId(credId);
    setCredError(null);
    try {
      const res = await fetch(
        `/api/v1/agents/${encodeURIComponent(credAgent.id)}/credentials/${encodeURIComponent(credId)}/rotate`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ overlapHours }),
        },
      );
      const data = (await res.json().catch(() => null)) as {
        token?: string;
        credentialSecret?: string;
        secret?: string;
        overlapHours?: number;
        overlapExpiresAt?: string | null;
        previousSecretExpiresAt?: string | null;
        error?: string;
      } | null;

      if (!res.ok) {
        setCredError(data?.error ?? "Couldn't rotate credential.");
        return;
      }

      const rotatedSecret = data?.token ?? data?.credentialSecret ?? data?.secret ?? null;
      const overlapUntil = data?.overlapExpiresAt ?? data?.previousSecretExpiresAt ?? null;
      setMintedToken(rotatedSecret);
      setMintedTokenMeta({
        heading: "Credential rotated — copy this new access token now (shown once).",
        detail:
          overlapHours > 0 && overlapUntil
            ? `Previous token remains valid until ${new Date(overlapUntil).toLocaleString()} (${overlapHours}h overlap).`
            : "Previous token was invalidated immediately (0h overlap).",
      });
      setCopiedToken(false);
      setRotatingCredId(null);
      await loadCredentials(credAgent.id);
      onNotify?.(`Rotated credential for @${credAgent.handle}.`, "success");
    } catch {
      setCredError("Network error while rotating credential.");
    } finally {
      setRotateSubmittingId(null);
    }
  }

  async function handleRevokeCredential(credId: string) {
    if (!credAgent || revokingCredId) return;
    setRevokingCredId(credId);
    setCredError(null);
    try {
      const res = await fetch(
        `/api/v1/agents/${encodeURIComponent(credAgent.id)}/credentials/${encodeURIComponent(credId)}`,
        { method: "DELETE" },
      );
      if (!res.ok) {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        setCredError(err?.error ?? "Couldn't revoke credential.");
        return;
      }
      setConfirmRevokeCredId(null);
      await loadCredentials(credAgent.id);
      onNotify?.("Agent credential revoked immediately.", "success");
    } catch {
      setCredError("Network error while revoking credential.");
    } finally {
      setRevokingCredId(null);
    }
  }

  // ---- Edit Policy Handlers ----
  function openPolicyModal(agent: AgentWithWebhook) {
    setPolicyAgent(agent);
    setPolicyMaxTurns(String(agent.maxConsecutiveTurns));
    setPolicyRequireApproval(Boolean(agent.requireApprovalForExternalMail));
    setPolicyTransportMode(agent.transportMode);
    setPolicyWebhookUrl(agent.webhookUrl ?? "");
    setPolicyMailboxAddress(agent.mailboxAddress ?? "");
    setPolicyError(null);
  }

  async function handleSavePolicy(e: SyntheticEvent) {
    e.preventDefault();
    if (!policyAgent || policySaving) return;

    const maxTurns = Number.parseInt(policyMaxTurns, 10);
    if (!Number.isInteger(maxTurns) || maxTurns < 1 || maxTurns > 20) {
      setPolicyError("Max consecutive turns must be an integer between 1 and 20.");
      return;
    }

    const trimmedWebhook = policyTransportMode === "webhook" ? policyWebhookUrl.trim() : "";
    if (policyTransportMode === "webhook" && !trimmedWebhook) {
      setPolicyError("Webhook URL is required for HTTPS webhook delivery.");
      return;
    }
    if (trimmedWebhook && !trimmedWebhook.startsWith("https://")) {
      setPolicyError("Webhook URL must be a public HTTPS URL on port 443.");
      return;
    }

    const trimmedMailbox = policyMailboxAddress.trim();
    if (trimmedMailbox && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedMailbox)) {
      setPolicyError("Mailbox address must be a valid email address or left blank.");
      return;
    }

    setPolicySaving(true);
    setPolicyError(null);
    try {
      const res = await fetch(`/api/v1/agents/${encodeURIComponent(policyAgent.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          maxConsecutiveTurns: maxTurns,
          requireApprovalForExternalMail: policyRequireApproval,
          transportMode: policyTransportMode,
          webhookUrl: trimmedWebhook ? trimmedWebhook : null,
          mailboxAddress: trimmedMailbox ? trimmedMailbox : null,
        }),
      });
      const data = (await res.json().catch(() => null)) as {
        agent?: AgentWithWebhook;
        error?: string;
      } | null;

      if (!res.ok) {
        setPolicyError(data?.error ?? "Couldn't update agent policy.");
        return;
      }

      const updated: AgentWithWebhook = {
        ...(data?.agent ?? policyAgent),
        maxConsecutiveTurns: data?.agent?.maxConsecutiveTurns ?? maxTurns,
        requireApprovalForExternalMail:
          data?.agent?.requireApprovalForExternalMail ?? policyRequireApproval,
        transportMode: data?.agent?.transportMode ?? policyTransportMode,
        webhookUrl:
          data?.agent?.webhookUrl !== undefined ? data.agent.webhookUrl : trimmedWebhook || null,
        mailboxAddress:
          data?.agent?.mailboxAddress !== undefined
            ? data.agent.mailboxAddress
            : trimmedMailbox || null,
      };
      setAgentOverrides((prev) => ({ ...prev, [updated.id]: updated }));
      setPolicyAgent(null);
      setBanner({ tone: "success", message: `Updated policy for @${updated.handle}.` });
      onNotify?.(`Updated policy for @${updated.handle}.`, "success");
    } catch {
      setPolicyError("Network error while saving agent policy.");
    } finally {
      setPolicySaving(false);
    }
  }

  const activeScopeSummary = useMemo(() => {
    const matchedPreset = SCOPE_PRESETS.find((preset) => scopesEqual(preset.scopes, credScopes));
    if (matchedPreset) {
      return `${matchedPreset.label} · ${credScopes.length} selected`;
    }
    if (credScopes.length === 0) {
      return "None selected";
    }
    const preview = credScopes.slice(0, 3).join(", ");
    return `${credScopes.length} selected (${preview}${credScopes.length > 3 ? "…" : ""})`;
  }, [credScopes]);

  return (
    <div className="min-w-0 space-y-5 pb-4">
      <SectionHeader
        icon={
          <img
            src="/logos/agents.webp"
            alt=""
            width={44}
            height={44}
            className="size-11 shrink-0 object-contain"
          />
        }
        title="Agent Identities"
        description="Create AI teammates with scoped tokens, reply limits, and human approval rules."
        actions={
          mergedAgents.length > 0 ? (
            <Button variant="primary" size="touch" onClick={openCreateAgentModal}>
              <Plus className="size-4" aria-hidden="true" />
              <span>New Agent Identity</span>
            </Button>
          ) : undefined
        }
      />

      {loadError && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3.5 py-2.5 text-xs font-medium text-destructive"
        >
          <span className="flex items-center gap-2">
            <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
            <span>{loadError}</span>
          </span>
          <Button
            variant="outline"
            size="sm"
            className="min-h-11"
            onClick={() => void refreshAgents()}
          >
            <RefreshCw className="size-3.5" aria-hidden="true" />
            <span>Retry</span>
          </Button>
        </div>
      )}

      {banner && (
        <div
          role={banner.tone === "error" ? "alert" : "status"}
          className={
            banner.tone === "error"
              ? "flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3.5 py-2.5 text-xs font-medium text-destructive"
              : "flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-success/30 bg-state-success-bg px-3.5 py-2.5 text-xs font-medium text-foreground"
          }
        >
          <span className="flex items-center gap-2">
            {banner.tone === "error" ? (
              <AlertTriangle className="size-4 shrink-0 text-destructive" aria-hidden="true" />
            ) : (
              <Check className="size-4 shrink-0 text-state-success" aria-hidden="true" />
            )}
            <span>{banner.message}</span>
          </span>
          <Button
            variant="ghost"
            size="icon-touch"
            aria-label="Dismiss message"
            title="Dismiss message"
            onClick={() => setBanner(null)}
            className="-me-1.5"
          >
            <X className="size-4" aria-hidden="true" />
          </Button>
        </div>
      )}

      {mergedAgents.length === 0 ? (
        <EmptyState
          icon={<Bot className="size-5" />}
          title="No agent identities yet"
          description="Create an agent identity to connect Claude Desktop, Cursor, Codex, or custom runners with scoped permissions."
          action={
            <Button variant="primary" size="touch" onClick={openCreateAgentModal}>
              <Plus className="size-4" aria-hidden="true" />
              <span>New Agent Identity</span>
            </Button>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          {mergedAgents.map((agent) => {
            const isToggling = togglingAgentId === agent.id;
            return (
              <Card key={agent.id} className="p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex min-w-0 flex-1 items-start gap-3">
                    <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-accent text-primary ring-1 ring-primary/25">
                      <Bot className="size-5" aria-hidden="true" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-sm font-semibold text-foreground">
                          {agent.displayName}
                        </h3>
                        <span className="font-mono text-xs text-muted-foreground">
                          @{agent.handle}
                        </span>
                        <Badge tone={agent.paused ? "warning" : "success"}>
                          {agent.paused ? "Paused" : "Active"}
                        </Badge>
                      </div>
                      {agent.description && (
                        <p className="mt-1 text-xs text-muted-foreground">{agent.description}</p>
                      )}
                    </div>
                  </div>
                  <Button
                    variant={agent.paused ? "primary" : "outline"}
                    size="sm"
                    className="min-h-11"
                    disabled={isToggling}
                    onClick={() => void handleTogglePause(agent, !agent.paused)}
                  >
                    {agent.paused ? (
                      <>
                        <Play className="size-3.5" aria-hidden="true" />
                        <span>{isToggling ? "Resuming…" : "Resume"}</span>
                      </>
                    ) : (
                      <>
                        <Pause className="size-3.5" aria-hidden="true" />
                        <span>{isToggling ? "Pausing…" : "Pause"}</span>
                      </>
                    )}
                  </Button>
                </div>

                <div className="mt-4 grid grid-cols-1 gap-2 rounded-lg border border-border bg-muted/40 p-3 text-xs sm:grid-cols-2">
                  <div className="flex items-center gap-1.5 text-muted-foreground">
                    <Shield className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
                    <span className="truncate">
                      Sponsor: <strong className="text-foreground">{agent.sponsorName}</strong>
                    </span>
                  </div>
                  <div className="flex items-center gap-1.5 text-muted-foreground">
                    <Mail className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
                    <span className="truncate">
                      Mailbox:{" "}
                      <strong className="text-foreground">{agent.mailboxAddress ?? "None"}</strong>
                    </span>
                  </div>
                  <div className="text-muted-foreground">
                    Reply limit:{" "}
                    <strong className="text-foreground">
                      {agent.maxConsecutiveTurns} consecutive turns
                    </strong>
                  </div>
                  <div className="text-muted-foreground">
                    Delivery:{" "}
                    <strong className="text-foreground">
                      {formatTransportLabel(agent.transportMode)}
                    </strong>
                  </div>
                  {agent.transportMode === "webhook" && (
                    <div className="flex items-center gap-1.5 text-muted-foreground sm:col-span-2">
                      <Globe className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
                      <span className="min-w-0 truncate">
                        Webhook URL:{" "}
                        <code className="font-mono text-foreground">
                          {agent.webhookUrl || "Not configured"}
                        </code>
                      </span>
                    </div>
                  )}
                  <div className="text-muted-foreground sm:col-span-2">
                    External mail approval:{" "}
                    <strong className="text-foreground">
                      {agent.requireApprovalForExternalMail
                        ? "Required (human sponsor sign-off)"
                        : "Direct send allowed"}
                    </strong>
                  </div>
                </div>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-xs font-medium text-muted-foreground">Channels:</span>
                    {agent.joinedChannels.length === 0 ? (
                      <>
                        <Badge tone="neutral">None yet</Badge>
                        <span className="text-xs text-muted-foreground">
                          Invite from a channel&apos;s settings in Messages.
                        </span>
                      </>
                    ) : (
                      agent.joinedChannels.map((ch) => (
                        <Badge key={ch.channelId} tone="primary">
                          {ch.channelName} · {formatChannelVisibility(ch.visibility)}
                        </Badge>
                      ))
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      variant="outline"
                      size="sm"
                      className="min-h-11"
                      onClick={() => openCredentialsModal(agent)}
                    >
                      <KeyRound className="size-3.5" aria-hidden="true" />
                      <span>Credentials</span>
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      className="min-h-11"
                      onClick={() => openPolicyModal(agent)}
                    >
                      <Settings2 className="size-3.5" aria-hidden="true" />
                      <span>Edit Policy</span>
                    </Button>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      {/* Compact Remote MCP Connection Card */}
      <Card className="space-y-3 p-4">
        <div>
          <div className="flex items-center gap-2">
            <Terminal className="size-4 text-primary" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-foreground">
              Connect External Runners (Remote MCP)
            </h3>
          </div>
          <p className="mt-1 text-xs text-muted-foreground">
            Connect Claude Desktop, Cursor, Codex, or any MCP client using this endpoint and a
            scoped token from an agent&apos;s Credentials modal.
          </p>
        </div>

        {/* Live Full MCP Endpoint URL */}
        <div className="flex flex-col gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0 flex-1">
            <p className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
              Remote MCP Endpoint
            </p>
            <p className="break-all font-mono text-xs font-medium text-foreground sm:truncate">
              {mcpEndpointUrl}
            </p>
          </div>
          <Button
            variant="outline"
            size="touch"
            className="w-full shrink-0 sm:w-auto"
            onClick={() =>
              void copyText(mcpEndpointUrl, () => {
                setCopiedMcpUrl(true);
                window.setTimeout(() => setCopiedMcpUrl(false), 2200);
              })
            }
          >
            {copiedMcpUrl ? (
              <>
                <Check className="size-4 text-state-success" aria-hidden="true" />
                <span>Copied URL</span>
              </>
            ) : (
              <>
                <Copy className="size-4" aria-hidden="true" />
                <span>Copy URL</span>
              </>
            )}
          </Button>
        </div>

        {/* Collapsible mcpServers JSON Snippet */}
        <Disclosure
          label="MCP client configuration (JSON)"
          summary="Claude Desktop, Cursor, Codex"
          contentClassName="space-y-2"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-muted-foreground">
              Paste into your MCP client config and replace the placeholder with an agent token.
            </p>
            <Button
              variant="outline"
              size="sm"
              className="min-h-11"
              onClick={() =>
                void copyText(mcpSnippetJson, () => {
                  setCopiedMcpJson(true);
                  window.setTimeout(() => setCopiedMcpJson(false), 2200);
                })
              }
            >
              {copiedMcpJson ? (
                <>
                  <Check className="size-3.5 text-state-success" aria-hidden="true" />
                  <span>Copied JSON</span>
                </>
              ) : (
                <>
                  <Copy className="size-3.5" aria-hidden="true" />
                  <span>Copy JSON</span>
                </>
              )}
            </Button>
          </div>
          <pre className="overflow-x-auto rounded-lg border border-border bg-muted p-3 font-mono text-xs text-foreground">
            {mcpSnippetJson}
          </pre>
        </Disclosure>
      </Card>

      {/* Create Agent Identity Modal (preserves exact E2E Scenario 4 selectors) */}
      <Modal
        open={createOpen}
        onClose={() => {
          if (!saving) setCreateOpen(false);
        }}
        title="Create Agent Identity"
        ariaLabel="Create new agent identity"
        description="Create an AI agent identity sponsored by your account. Agents start with no channel access until invited."
        size="sm"
        footer={
          <>
            <Button
              variant="outline"
              size="touch"
              onClick={() => setCreateOpen(false)}
              disabled={saving}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              form="create-agent-form"
              variant="primary"
              size="touch"
              disabled={saving}
            >
              <span>{saving ? "Creating…" : "Create Agent"}</span>
            </Button>
          </>
        }
      >
        <form id="create-agent-form" onSubmit={handleCreate} className="space-y-3.5">
          {createError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {createError}
            </div>
          )}
          <Input
            label="Display name"
            required
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            placeholder="Billing Assistant"
          />
          <Input
            label="Handle"
            required
            value={handle}
            onChange={(e) => setHandle(e.target.value)}
            placeholder="billing-agent"
            hint="Lowercase letters, numbers, hyphens, or underscores without @."
            className="font-mono"
          />
          <Textarea
            label="Role & instructions (optional)"
            rows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Triages billing inquiries and drafts replies for human approval."
          />
          <Disclosure
            label="Dedicated mailbox (optional)"
            summary={mailboxAddress.trim() || "None"}
          >
            <Input
              label="Mailbox address"
              type="email"
              value={mailboxAddress}
              onChange={(e) => setMailboxAddress(e.target.value)}
              placeholder="billing-agent@flycockpit.app"
              hint="Bind an existing Tower mailbox to this agent. Leave blank if it won't send or receive email."
            />
          </Disclosure>
        </form>
      </Modal>

      {/* Agent Credentials Modal */}
      <Modal
        open={credAgent !== null}
        onClose={closeCredentialsModal}
        title={credAgent ? `Credentials for @${credAgent.handle}` : "Agent Credentials"}
        description="Create, rotate, or revoke access tokens for MCP clients and API runners. Each token is shown once and stored as a hash."
        size="lg"
        footer={
          <Button variant="outline" size="touch" onClick={closeCredentialsModal}>
            Close
          </Button>
        }
      >
        {credAgent && (
          <div className="space-y-5">
            {credError && (
              <div
                role="alert"
                className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
              >
                {credError}
              </div>
            )}

            {/* One-time Copyable Bearer Token Banner */}
            {mintedToken && (
              <div className="space-y-2 rounded-xl border border-state-success/40 bg-state-success-bg p-3.5">
                <div className="flex items-start gap-2">
                  <AlertTriangle
                    className="mt-0.5 size-4 shrink-0 text-state-success"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-semibold text-foreground">
                      {mintedTokenMeta?.heading ??
                        "Copy this access token now — it won't be shown again."}
                    </p>
                    {mintedTokenMeta?.detail && (
                      <p className="mt-0.5 text-[11px] text-muted-foreground">
                        {mintedTokenMeta.detail}
                      </p>
                    )}
                    <p className="mt-1 break-all rounded-md border border-border bg-background px-2.5 py-2 font-mono text-xs text-foreground">
                      {mintedToken}
                    </p>
                  </div>
                </div>
                <div className="flex justify-end">
                  <Button
                    variant="primary"
                    size="touch"
                    onClick={() =>
                      void copyText(mintedToken, () => {
                        setCopiedToken(true);
                        window.setTimeout(() => setCopiedToken(false), 2400);
                      })
                    }
                  >
                    {copiedToken ? (
                      <>
                        <Check className="size-4" aria-hidden="true" />
                        <span>Copied Token</span>
                      </>
                    ) : (
                      <>
                        <Copy className="size-4" aria-hidden="true" />
                        <span>Copy Access Token</span>
                      </>
                    )}
                  </Button>
                </div>
              </div>
            )}

            {/* Existing Credentials List — Layer 1 Prominent */}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Issued Credentials
                </h4>
                {!credsLoading && credentials.length > 0 && (
                  <Badge tone="neutral">
                    {credentials.length} {credentials.length === 1 ? "token" : "tokens"}
                  </Badge>
                )}
              </div>
              {credsLoading ? (
                <p className="text-xs text-muted-foreground" role="status">
                  Loading credentials…
                </p>
              ) : credentials.length === 0 ? (
                <p className="rounded-lg border border-dashed border-border bg-muted/25 px-3 py-3 text-xs text-muted-foreground">
                  No credentials issued for @{credAgent.handle} yet. Create an access token below to
                  connect an MCP client or API runner.
                </p>
              ) : (
                <div className="space-y-2">
                  {credentials.map((cred) => {
                    const isRevoked = Boolean(cred.revokedAt);
                    const isRotatingOpen = rotatingCredId === cred.id;
                    const isConfirmingRevoke = confirmRevokeCredId === cred.id;
                    const hasActiveOverlap =
                      Boolean(cred.overlapExpiresAt) &&
                      Date.parse(cred.overlapExpiresAt ?? "") > Date.now();
                    return (
                      <div
                        key={cred.id}
                        className="space-y-3 rounded-lg border border-border bg-background p-3"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-sm font-semibold text-foreground">
                                {cred.name}
                              </span>
                              <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                                {cred.prefix}…
                              </code>
                              <Badge tone={isRevoked ? "destructive" : "success"}>
                                {isRevoked ? "Revoked" : "Active"}
                              </Badge>
                              {hasActiveOverlap && <Badge tone="info">Overlap active</Badge>}
                            </div>
                            <p className="mt-1 text-[11px] text-muted-foreground">
                              Expires {new Date(cred.expiresAt).toLocaleDateString()}
                              {cred.lastUsedAt
                                ? ` · Last used ${new Date(cred.lastUsedAt).toLocaleString()}`
                                : " · Never used"}
                              {hasActiveOverlap && cred.overlapExpiresAt
                                ? ` · Previous token valid until ${new Date(cred.overlapExpiresAt).toLocaleString()}`
                                : ""}
                            </p>
                            <div className="mt-1.5 flex flex-wrap gap-1">
                              {cred.scopes.map((sc) => (
                                <Badge key={sc} tone="neutral">
                                  {sc}
                                </Badge>
                              ))}
                            </div>
                          </div>

                          {!isRevoked && !isConfirmingRevoke && (
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Button
                                variant="outline"
                                size="sm"
                                className="min-h-11"
                                disabled={
                                  rotateSubmittingId === cred.id || revokingCredId === cred.id
                                }
                                onClick={() => {
                                  setConfirmRevokeCredId(null);
                                  if (isRotatingOpen) {
                                    setRotatingCredId(null);
                                  } else {
                                    setRotatingCredId(cred.id);
                                    setRotateOverlapHours("24");
                                    setCredError(null);
                                  }
                                }}
                              >
                                <RefreshCw className="size-3.5" aria-hidden="true" />
                                <span>Rotate</span>
                              </Button>
                              <Button
                                variant="ghost"
                                size="sm"
                                className="min-h-11 text-destructive"
                                disabled={
                                  revokingCredId === cred.id || rotateSubmittingId === cred.id
                                }
                                onClick={() => {
                                  setRotatingCredId(null);
                                  setConfirmRevokeCredId(cred.id);
                                  setCredError(null);
                                }}
                              >
                                <Trash2 className="size-3.5" aria-hidden="true" />
                                <span>Revoke</span>
                              </Button>
                            </div>
                          )}
                        </div>

                        {!isRevoked && isConfirmingRevoke && (
                          <div
                            aria-live="polite"
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2.5"
                          >
                            <p className="text-xs font-medium text-destructive">
                              Revoke &ldquo;{cred.name}&rdquo;? Connected runners will lose access
                              immediately.
                            </p>
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Button
                                variant="outline"
                                size="sm"
                                className="min-h-11"
                                disabled={revokingCredId === cred.id}
                                onClick={() => setConfirmRevokeCredId(null)}
                              >
                                Cancel
                              </Button>
                              <Button
                                variant="destructive"
                                size="sm"
                                className="min-h-11"
                                disabled={revokingCredId === cred.id}
                                onClick={() => void handleRevokeCredential(cred.id)}
                              >
                                <Trash2 className="size-3.5" aria-hidden="true" />
                                <span>
                                  {revokingCredId === cred.id ? "Revoking…" : "Confirm Revoke"}
                                </span>
                              </Button>
                            </div>
                          </div>
                        )}

                        {!isRevoked && isRotatingOpen && (
                          <div className="flex flex-wrap items-end gap-2.5 rounded-lg border border-border bg-muted/35 p-3">
                            <Input
                              label="Overlap window (hours, 0–168)"
                              type="number"
                              min={0}
                              max={168}
                              value={rotateOverlapHours}
                              onChange={(e) => setRotateOverlapHours(e.target.value)}
                              hint="Keep previous token valid during rollover (0 = immediate cutover)."
                              containerClassName="min-w-0 flex-1"
                            />
                            <div className="flex items-center gap-1.5 pb-0.5">
                              <Button
                                variant="outline"
                                size="sm"
                                className="min-h-11"
                                disabled={rotateSubmittingId === cred.id}
                                onClick={() => setRotatingCredId(null)}
                              >
                                Cancel
                              </Button>
                              <Button
                                variant="primary"
                                size="sm"
                                className="min-h-11"
                                disabled={rotateSubmittingId === cred.id}
                                onClick={() => void handleRotateCredential(cred.id)}
                              >
                                <RefreshCw className="size-3.5" aria-hidden="true" />
                                <span>
                                  {rotateSubmittingId === cred.id
                                    ? "Rotating…"
                                    : "Rotate Credential"}
                                </span>
                              </Button>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Mint New Credential Form */}
            <form
              onSubmit={handleMintCredential}
              className="space-y-3.5 rounded-xl border border-border bg-muted/30 p-3.5"
            >
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Create Access Token
              </h4>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Input
                  label="Credential name"
                  required
                  placeholder="e.g. Claude Desktop MCP"
                  value={credName}
                  onChange={(e) => setCredName(e.target.value)}
                />
                <Input
                  label="Expires in (days)"
                  type="number"
                  min={1}
                  max={730}
                  required
                  hint="1–730 days. Shorter lifetimes reduce risk if a token leaks."
                  value={credExpiresDays}
                  onChange={(e) => setCredExpiresDays(e.target.value)}
                />
              </div>

              <div className="space-y-2">
                <div>
                  <p className="text-xs font-medium text-foreground">Permission preset</p>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    Wildcards aren&apos;t allowed — choose a preset or customize exact permissions
                    below.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {SCOPE_PRESETS.map((preset) => {
                    const active = scopesEqual(preset.scopes, credScopes);
                    return (
                      <Button
                        key={preset.id}
                        type="button"
                        variant={active ? "primary" : "outline"}
                        size="sm"
                        className="min-h-11"
                        aria-pressed={active}
                        onClick={() => setCredScopes([...preset.scopes])}
                      >
                        <span>{preset.label}</span>
                      </Button>
                    );
                  })}
                </div>
              </div>

              <Disclosure
                label="Customize permissions"
                summary={activeScopeSummary}
                contentClassName="space-y-3"
              >
                <div className="max-h-64 space-y-3 overflow-y-auto pr-1">
                  {AGENT_SCOPE_CATEGORIES.map((category) => (
                    <div key={category.title} className="space-y-1.5">
                      <p className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                        {category.title}
                      </p>
                      <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                        {category.scopes.map(({ scope, label }) => {
                          const checked = credScopes.includes(scope);
                          return (
                            <label
                              key={scope}
                              className="flex min-h-11 cursor-pointer items-center gap-2.5 rounded-lg border border-border/70 bg-background px-2.5 py-1.5 text-xs hover:bg-muted/60"
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleScope(scope)}
                              />
                              <span className="min-w-0 flex-1">
                                <span className="block font-medium text-foreground">{label}</span>
                                <span className="block font-mono text-[11px] text-muted-foreground">
                                  {scope}
                                </span>
                              </span>
                            </label>
                          );
                        })}
                      </div>
                    </div>
                  ))}
                </div>
              </Disclosure>

              <div className="flex justify-end">
                <Button type="submit" variant="primary" size="touch" disabled={credMinting}>
                  <KeyRound className="size-4" aria-hidden="true" />
                  <span>{credMinting ? "Creating…" : "Create Access Token"}</span>
                </Button>
              </div>
            </form>
          </div>
        )}
      </Modal>

      {/* Edit Agent Policy Modal */}
      <Modal
        open={policyAgent !== null}
        onClose={() => setPolicyAgent(null)}
        title={policyAgent ? `Edit Policy · @${policyAgent.handle}` : "Edit Agent Policy"}
        description="Control reply limits, external email approval, delivery method, and mailbox binding."
        size="md"
        footer={
          <>
            <Button
              variant="outline"
              size="touch"
              onClick={() => setPolicyAgent(null)}
              disabled={policySaving}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              form="agent-policy-form"
              variant="primary"
              size="touch"
              disabled={policySaving}
            >
              <span>{policySaving ? "Saving…" : "Save Policy"}</span>
            </Button>
          </>
        }
      >
        <form id="agent-policy-form" onSubmit={handleSavePolicy} className="space-y-3.5">
          {policyError && (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {policyError}
            </div>
          )}

          <Input
            label="Max consecutive turns (1–20)"
            type="number"
            min={1}
            max={20}
            required
            hint="Pauses the agent automatically after this many back-to-back replies."
            value={policyMaxTurns}
            onChange={(e) => setPolicyMaxTurns(e.target.value)}
          />

          <div className="rounded-lg border border-border bg-muted/35 p-3">
            <Switch
              checked={policyRequireApproval}
              onCheckedChange={setPolicyRequireApproval}
              label="Require human approval for external mail"
              description="Hold outbound emails to external domains until the human sponsor approves."
            />
          </div>

          <Select
            label="Delivery method"
            value={policyTransportMode}
            onChange={(e) => setPolicyTransportMode(e.target.value as "mcp+stream" | "webhook")}
          >
            <option value="mcp+stream">Remote MCP + WebSocket stream (recommended)</option>
            <option value="webhook">HTTPS webhook push (port 443)</option>
          </Select>

          {policyTransportMode === "webhook" && (
            <Input
              label="Webhook URL"
              type="url"
              required
              placeholder="https://runner.example.com/tower-hook"
              hint="Required for webhook delivery. Must be a public HTTPS URL on port 443."
              value={policyWebhookUrl}
              onChange={(e) => setPolicyWebhookUrl(e.target.value)}
            />
          )}

          <Disclosure
            key={policyAgent?.id ?? "policy-mailbox"}
            label="Dedicated mailbox"
            summary={policyMailboxAddress.trim() || "None"}
            defaultOpen={Boolean(policyMailboxAddress.trim())}
          >
            <Input
              label="Dedicated mailbox address"
              type="email"
              placeholder="agent@flycockpit.app"
              hint="Optional existing Tower mailbox bound to this agent. Clear the field to unbind."
              value={policyMailboxAddress}
              onChange={(e) => setPolicyMailboxAddress(e.target.value)}
            />
          </Disclosure>
        </form>
      </Modal>
    </div>
  );
}
