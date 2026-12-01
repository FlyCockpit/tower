import {
  type AgentIdentityCredentialView,
  type AgentIdentityView,
  TOWER_SCOPES,
  type TowerScope,
} from "@tower/contracts";
import { Badge, Button, Card, Input, Modal, Select, Switch } from "@tower/ui";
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

export function AgentsView({ agents, onTogglePause, onCreateAgent, onNotify }: AgentsViewProps) {
  // Live agents hydrated via towerRpc.agents.list() (falls back to workspace snapshot prop until loaded)
  const [liveAgents, setLiveAgents] = useState<AgentWithWebhook[] | null>(null);
  // Local overrides when editing policy via PATCH /api/v1/agents/:id
  const [agentOverrides, setAgentOverrides] = useState<Record<string, AgentWithWebhook>>({});
  const [banner, setBanner] = useState<{ tone: "success" | "error"; message: string } | null>(null);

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
      const data = await towerRpc.agents.list();
      if (Array.isArray(data.agents)) {
        setLiveAgents(data.agents as unknown as AgentWithWebhook[]);
      }
    } catch {
      // Keep prop snapshot gracefully on transient network failure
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
                Authorization: "Bearer <scoped-agent-identity-token>",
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
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      }
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
    onSuccess();
  }

  async function handleTogglePause(agentId: string, paused: boolean) {
    await onTogglePause(agentId, paused);
    await refreshAgents();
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
        onNotify?.(`Created @${createdHandle} with default-deny room access.`, "success");
      } else {
        await onCreateAgent({
          displayName: trimmedName,
          handle: normalizedHandle,
          description: trimmedDescription,
          mailboxAddress: trimmedMailbox || undefined,
        });
        await refreshAgents();
      }
      setDisplayName("");
      setHandle("");
      setDescription("");
      setMailboxAddress("");
      setCreateOpen(false);
    } catch (err) {
      setCreateError(getOrpcErrorMessage(err, "Unable to create agent identity."));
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
      setCredError(getOrpcErrorMessage(err, "Unable to load agent credentials."));
      setCredentials([]);
    } finally {
      setCredsLoading(false);
    }
  }, []);

  function openCredentialsModal(agent: AgentWithWebhook) {
    setCredAgent(agent);
    setCredName(`${agent.handle}-mcp-token`);
    setCredExpiresDays("90");
    setCredScopes(DEFAULT_SELECTED_SCOPES);
    setMintedToken(null);
    setMintedTokenMeta(null);
    setCopiedToken(false);
    setRotatingCredId(null);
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
      setCredError("Select at least one explicit scope (wildcards are not permitted).");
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
        setCredError(data?.error ?? "Unable to mint agent credential.");
        return;
      }

      const secret = data?.token ?? data?.credentialSecret ?? null;
      setMintedToken(secret);
      setMintedTokenMeta({
        heading: "Copy this Bearer token now — it will never be shown again.",
      });
      setCopiedToken(false);
      await loadCredentials(credAgent.id);
      onNotify?.(`Minted scoped Bearer token for @${credAgent.handle}.`, "success");
    } catch {
      setCredError("Network error while minting agent credential.");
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
        setCredError(data?.error ?? "Unable to rotate credential.");
        return;
      }

      const rotatedSecret = data?.token ?? data?.credentialSecret ?? data?.secret ?? null;
      const overlapUntil = data?.overlapExpiresAt ?? data?.previousSecretExpiresAt ?? null;
      setMintedToken(rotatedSecret);
      setMintedTokenMeta({
        heading: "Credential rotated — copy this new Bearer secret now (shown once).",
        detail:
          overlapHours > 0 && overlapUntil
            ? `Previous secret remains valid until ${new Date(overlapUntil).toLocaleString()} (${overlapHours}h overlap).`
            : "Previous secret was invalidated immediately (0h overlap).",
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
        setCredError(err?.error ?? "Unable to revoke credential.");
        return;
      }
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

    const trimmedWebhook = policyWebhookUrl.trim();
    if (policyTransportMode === "webhook" && !trimmedWebhook) {
      setPolicyError("Webhook URL is required when transport mode is webhook.");
      return;
    }
    if (trimmedWebhook && !trimmedWebhook.startsWith("https://")) {
      setPolicyError("Webhook URL must be a public HTTPS port 443 endpoint.");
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
        setPolicyError(data?.error ?? "Unable to update agent policy.");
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

  return (
    <div className="min-w-0 space-y-5 pb-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-foreground">Agent Identities</h2>
          <p className="text-sm text-muted-foreground">
            First-class AI principals with human sponsors, default-deny room grants, anti-loop caps,
            scoped Bearer credentials, and Remote MCP / WebSocket stream access.
          </p>
        </div>
        <Button
          variant="primary"
          size="touch"
          onClick={() => {
            setCreateError(null);
            setCreateOpen(true);
          }}
        >
          <Plus className="size-4" aria-hidden="true" />
          <span>New Agent Identity</span>
        </Button>
      </div>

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
            <Check className="size-4 shrink-0 text-state-success" aria-hidden="true" />
            <span>{banner.message}</span>
          </span>
          <button
            type="button"
            aria-label="Dismiss message"
            onClick={() => setBanner(null)}
            className="inline-flex min-h-8 min-w-8 cursor-pointer items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {mergedAgents.map((agent) => (
          <Card key={agent.id} className="p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex min-w-0 flex-1 items-start gap-3">
                <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-accent text-primary ring-1 ring-primary/25">
                  <Bot className="size-5" aria-hidden="true" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-semibold text-foreground">{agent.displayName}</h3>
                    <span className="font-mono text-xs text-muted-foreground">@{agent.handle}</span>
                    <Badge tone={agent.paused ? "warning" : "success"}>
                      {agent.paused ? "Paused" : "Active"}
                    </Badge>
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">{agent.description}</p>
                </div>
              </div>
              <Button
                variant={agent.paused ? "primary" : "outline"}
                size="sm"
                className="min-h-11"
                onClick={() => void handleTogglePause(agent.id, !agent.paused)}
              >
                {agent.paused ? (
                  <>
                    <Play className="size-3.5" aria-hidden="true" />
                    <span>Resume</span>
                  </>
                ) : (
                  <>
                    <Pause className="size-3.5" aria-hidden="true" />
                    <span>Pause</span>
                  </>
                )}
              </Button>
            </div>

            <div className="mt-4 grid grid-cols-1 gap-2 rounded-lg border border-border bg-muted/40 p-3 text-xs sm:grid-cols-2">
              <div className="flex items-center gap-1.5 text-muted-foreground">
                <Shield className="size-3.5 text-primary" aria-hidden="true" />
                <span>
                  Sponsor: <strong className="text-foreground">{agent.sponsorName}</strong>
                </span>
              </div>
              <div className="flex items-center gap-1.5 text-muted-foreground">
                <Mail className="size-3.5 text-primary" aria-hidden="true" />
                <span className="truncate">
                  Mailbox:{" "}
                  <strong className="text-foreground">{agent.mailboxAddress ?? "None"}</strong>
                </span>
              </div>
              <div className="text-muted-foreground">
                Anti-loop cap:{" "}
                <strong className="text-foreground">{agent.maxConsecutiveTurns} turns</strong>
              </div>
              <div className="text-muted-foreground">
                Transport: <strong className="text-foreground">{agent.transportMode}</strong>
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
                <span className="text-xs font-medium text-muted-foreground">Joined rooms:</span>
                {agent.joinedChannels.length === 0 ? (
                  <Badge tone="neutral">No rooms granted</Badge>
                ) : (
                  agent.joinedChannels.map((ch) => (
                    <Badge key={ch.channelId} tone="primary">
                      {ch.channelName} · {ch.visibility}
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
        ))}
      </div>

      {/* Upgraded Remote MCP & Stream Connection Card */}
      <Card className="space-y-4 p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Terminal className="size-4 text-primary" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-foreground">
                Connect External Agents (Remote MCP + Outbound Event Stream)
              </h3>
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              Connect Claude Desktop, Cursor, Codex, <code>personal-harness</code>, or{" "}
              <code>cockpit-code</code> using stateless Streamable-HTTP MCP (with prompt-injection
              untrusted-data framing) and a scoped agent Bearer credential.
            </p>
          </div>
        </div>

        {/* Live Full MCP Endpoint URL */}
        <div className="flex flex-col gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0 flex-1">
            <p className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
              Live Streamable-HTTP MCP Endpoint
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

        {/* Copyable mcpServers JSON Snippet for Claude Desktop / Cursor / Codex */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs font-medium text-foreground">
              Claude Desktop / Cursor / Codex <code>mcpServers</code> configuration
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
        </div>
      </Card>

      {/* Create Agent Identity Modal (preserved exact selectors for E2E Scenario 4) */}
      {createOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Create new agent identity"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
        >
          <form
            onSubmit={handleCreate}
            className="w-full max-w-md rounded-xl border border-border bg-card p-5 shadow-lg"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-foreground">Create Agent Identity</h3>
              <Button
                variant="ghost"
                size="icon-touch"
                aria-label="Close modal"
                onClick={() => setCreateOpen(false)}
              >
                <X className="size-4" aria-hidden="true" />
              </Button>
            </div>

            <div className="mt-4 space-y-3">
              {createError && (
                <div
                  role="alert"
                  className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
                >
                  {createError}
                </div>
              )}
              <label className="block text-xs font-medium text-foreground">
                Display name
                <input
                  required
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Billing Assistant"
                  className="mt-1 min-h-11 w-full rounded-lg border border-input bg-background px-3 text-sm text-foreground"
                />
              </label>
              <label className="block text-xs font-medium text-foreground">
                Handle (lowercase, without @)
                <input
                  required
                  value={handle}
                  onChange={(e) => setHandle(e.target.value)}
                  placeholder="billing-agent"
                  className="mt-1 min-h-11 w-full rounded-lg border border-input bg-background px-3 font-mono text-sm text-foreground"
                />
              </label>
              <label className="block text-xs font-medium text-foreground">
                Dedicated mailbox (optional)
                <input
                  type="email"
                  value={mailboxAddress}
                  onChange={(e) => setMailboxAddress(e.target.value)}
                  placeholder="billing-agent@flycockpit.app"
                  className="mt-1 min-h-11 w-full rounded-lg border border-input bg-background px-3 text-sm text-foreground"
                />
              </label>
              <label className="block text-xs font-medium text-foreground">
                Role / bio
                <textarea
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Triages billing inquiries and drafts replies for human approval."
                  className="mt-1 w-full rounded-lg border border-input bg-background p-2.5 text-sm text-foreground"
                />
              </label>
            </div>

            <div className="mt-5 flex justify-end gap-2">
              <Button variant="outline" size="touch" onClick={() => setCreateOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="touch" disabled={saving}>
                Create Agent
              </Button>
            </div>
          </form>
        </div>
      )}

      {/* Agent Credentials Modal */}
      <Modal
        open={credAgent !== null}
        onClose={() => {
          setCredAgent(null);
          setMintedToken(null);
          setMintedTokenMeta(null);
          setRotatingCredId(null);
        }}
        title={credAgent ? `Credentials for @${credAgent.handle}` : "Agent Credentials"}
        description="Mint or rotate finite-scope Bearer tokens for MCP or API runners. Tokens are displayed once and stored as SHA-256 hashes."
        size="lg"
        footer={
          <Button
            variant="outline"
            size="touch"
            onClick={() => {
              setCredAgent(null);
              setMintedToken(null);
              setMintedTokenMeta(null);
              setRotatingCredId(null);
            }}
          >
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
                        "Copy this Bearer token now — it will never be shown again."}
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
                        <span>Copy Bearer Token</span>
                      </>
                    )}
                  </Button>
                </div>
              </div>
            )}

            {/* Mint New Credential Form */}
            <form
              onSubmit={handleMintCredential}
              className="space-y-3.5 rounded-xl border border-border bg-muted/30 p-3.5"
            >
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Mint Scoped Bearer Token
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
                  label="Expires in (days, 1–730)"
                  type="number"
                  min={1}
                  max={730}
                  required
                  value={credExpiresDays}
                  onChange={(e) => setCredExpiresDays(e.target.value)}
                />
              </div>

              <div className="space-y-1.5">
                <p className="text-xs font-medium text-foreground">
                  Finite scopes ({credScopes.length} selected · zero wildcards)
                </p>
                <div className="grid max-h-44 grid-cols-1 gap-1.5 overflow-y-auto rounded-lg border border-border bg-background p-2 sm:grid-cols-2">
                  {AGENT_SCOPE_OPTIONS.map((scope) => {
                    const checked = credScopes.includes(scope);
                    return (
                      <label
                        key={scope}
                        className="flex min-h-11 cursor-pointer items-center gap-2 rounded-md px-2 text-xs font-mono text-foreground hover:bg-muted/60"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleScope(scope)}
                        />
                        <span>{scope}</span>
                      </label>
                    );
                  })}
                </div>
              </div>

              <div className="flex justify-end">
                <Button type="submit" variant="primary" size="touch" disabled={credMinting}>
                  <KeyRound className="size-4" aria-hidden="true" />
                  <span>{credMinting ? "Minting…" : "Mint Bearer Token"}</span>
                </Button>
              </div>
            </form>

            {/* Existing Credentials List */}
            <div className="space-y-2">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Issued Credentials
              </h4>
              {credsLoading ? (
                <p className="text-xs text-muted-foreground">Loading credentials…</p>
              ) : credentials.length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  No credentials issued for @{credAgent.handle} yet.
                </p>
              ) : (
                <div className="space-y-2">
                  {credentials.map((cred) => {
                    const isRevoked = Boolean(cred.revokedAt);
                    const isRotatingOpen = rotatingCredId === cred.id;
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
                                ? ` · Previous secret valid until ${new Date(cred.overlapExpiresAt).toLocaleString()}`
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

                          {!isRevoked && (
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Button
                                variant="outline"
                                size="sm"
                                className="min-h-11"
                                disabled={
                                  rotateSubmittingId === cred.id || revokingCredId === cred.id
                                }
                                onClick={() => {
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
                                onClick={() => void handleRevokeCredential(cred.id)}
                              >
                                <Trash2 className="size-3.5" aria-hidden="true" />
                                <span>{revokingCredId === cred.id ? "Revoking…" : "Revoke"}</span>
                              </Button>
                            </div>
                          )}
                        </div>

                        {!isRevoked && isRotatingOpen && (
                          <div className="flex flex-wrap items-end gap-2.5 rounded-lg border border-border bg-muted/35 p-3">
                            <Input
                              label="Overlap window (hours, 0–168)"
                              type="number"
                              min={0}
                              max={168}
                              value={rotateOverlapHours}
                              onChange={(e) => setRotateOverlapHours(e.target.value)}
                              hint="Keep previous secret valid during rollover (0 = immediate cutover)."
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
          </div>
        )}
      </Modal>

      {/* Edit Agent Policy Modal */}
      <Modal
        open={policyAgent !== null}
        onClose={() => setPolicyAgent(null)}
        title={policyAgent ? `Edit Policy · @${policyAgent.handle}` : "Edit Agent Policy"}
        description="Configure anti-loop turn caps, external mail approval gates, transport mode, webhook destination, and dedicated mailbox."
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
            hint="Anti-loop circuit breaker pausing the agent after consecutive autonomous replies."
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
            label="Transport mode"
            value={policyTransportMode}
            onChange={(e) => setPolicyTransportMode(e.target.value as "mcp+stream" | "webhook")}
          >
            <option value="mcp+stream">
              mcp+stream (Remote MCP + behind-NAT WebSocket stream)
            </option>
            <option value="webhook">webhook (HTTPS port 443 push delivery)</option>
          </Select>

          <Input
            label="Webhook URL (HTTPS port 443)"
            type="url"
            placeholder="https://runner.example.com/tower-hook"
            hint="Required when transport mode is webhook. Leave blank to clear."
            value={policyWebhookUrl}
            onChange={(e) => setPolicyWebhookUrl(e.target.value)}
          />

          <Input
            label="Dedicated mailbox address"
            type="email"
            placeholder="agent@flycockpit.app"
            hint="Optional existing Tower mailbox bound to this agent. Leave blank to unbind."
            value={policyMailboxAddress}
            onChange={(e) => setPolicyMailboxAddress(e.target.value)}
          />
        </form>
      </Modal>
    </div>
  );
}
