import type { AgentIdentityView } from "@tower/contracts";
import { Badge, Button, Card } from "@tower/ui";
import { Bot, Mail, Pause, Play, Plus, Shield, Terminal, X } from "lucide-react";
import { useState } from "react";

interface AgentsViewProps {
  agents: AgentIdentityView[];
  onTogglePause: (agentId: string, paused: boolean) => Promise<void>;
  onCreateAgent: (input: {
    displayName: string;
    handle: string;
    description: string;
    mailboxAddress?: string;
  }) => Promise<void>;
}

export function AgentsView({ agents, onTogglePause, onCreateAgent }: AgentsViewProps) {
  const [createOpen, setCreateOpen] = useState(false);
  const [displayName, setDisplayName] = useState("");
  const [handle, setHandle] = useState("");
  const [description, setDescription] = useState("");
  const [mailboxAddress, setMailboxAddress] = useState("");
  const [saving, setSaving] = useState(false);

  async function handleCreate(e: React.SyntheticEvent) {
    e.preventDefault();
    if (!displayName.trim() || !handle.trim() || saving) return;
    setSaving(true);
    try {
      await onCreateAgent({
        displayName: displayName.trim(),
        handle: handle.trim().toLowerCase(),
        description: description.trim(),
        mailboxAddress: mailboxAddress.trim() || undefined,
      });
      setDisplayName("");
      setHandle("");
      setDescription("");
      setMailboxAddress("");
      setCreateOpen(false);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-foreground">Agent Identities</h2>
          <p className="text-sm text-muted-foreground">
            First-class AI principals with human sponsors, default-deny room grants, anti-loop caps,
            and Remote MCP / WebSocket stream access.
          </p>
        </div>
        <Button variant="primary" size="touch" onClick={() => setCreateOpen(true)}>
          <Plus className="size-4" aria-hidden="true" />
          <span>New Agent Identity</span>
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {agents.map((agent) => (
          <Card key={agent.id} className="p-4">
            <div className="flex items-start justify-between gap-3">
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
                onClick={() => onTogglePause(agent.id, !agent.paused)}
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
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-1.5">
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
          </Card>
        ))}
      </div>

      {/* Remote MCP & Stream Connection Card */}
      <Card className="p-4">
        <div className="flex items-center gap-2">
          <Terminal className="size-4 text-primary" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-foreground">
            Connect External Agents (Remote MCP + Outbound Event Stream)
          </h3>
        </div>
        <p className="mt-1 text-xs text-muted-foreground">
          Connect <code>personal-harness</code>, <code>cockpit-code</code>, or custom runners using
          stateless Streamable-HTTP MCP (with prompt-injection untrusted-data framing) or a
          behind-NAT WebSocket stream.
        </p>
        <pre className="mt-3 overflow-x-auto rounded-lg border border-border bg-muted p-3 font-mono text-xs text-foreground">
          {`POST /mcp
Authorization: Bearer <scoped-agent-identity-token>
Content-Type: application/json

{ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }`}
        </pre>
      </Card>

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
              <label className="block text-xs font-medium text-foreground">
                Display name
                <input
                  required
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Billing Assistant"
                  className="mt-1 min-h-10 w-full rounded-lg border border-input bg-background px-3 text-sm text-foreground"
                />
              </label>
              <label className="block text-xs font-medium text-foreground">
                Handle (lowercase, without @)
                <input
                  required
                  value={handle}
                  onChange={(e) => setHandle(e.target.value)}
                  placeholder="billing-agent"
                  className="mt-1 min-h-10 w-full rounded-lg border border-input bg-background px-3 font-mono text-sm text-foreground"
                />
              </label>
              <label className="block text-xs font-medium text-foreground">
                Dedicated mailbox (optional)
                <input
                  type="email"
                  value={mailboxAddress}
                  onChange={(e) => setMailboxAddress(e.target.value)}
                  placeholder="billing-agent@flycockpit.app"
                  className="mt-1 min-h-10 w-full rounded-lg border border-input bg-background px-3 text-sm text-foreground"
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
    </div>
  );
}
