import type {
  AgentIdentityView,
  AgentVisibilityMode,
  CalendarEventView,
  ChatChannelView,
  ChatMessageView,
  IdpAppView,
  MailFolderSummary,
  MailMessageView,
  MeetingRoomView,
} from "@tower/contracts";
import { Badge, Button, cn, Toaster, towerToast } from "@tower/ui";
import {
  Bell,
  BellRing,
  Bot,
  Calendar,
  Grid,
  LogIn,
  Mail,
  MessageSquare,
  Minimize2,
  Moon,
  PanelLeft,
  Radio,
  Search,
  Send,
  Settings,
  Shield,
  Sun,
  Video,
  X,
} from "lucide-react";
import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { type RealtimeEvent, useRealtimeSocket } from "./hooks/useRealtimeSocket.ts";
import { MailView } from "./views/MailView.tsx";
import type { MailboxOption } from "./views/SettingsConnectionsView.tsx";

// Secondary workspace views are code-split so initial page load only fetches MailView.
const ChatView = lazy(() => import("./views/ChatView.tsx").then((m) => ({ default: m.ChatView })));
const AgentsView = lazy(() =>
  import("./views/AgentsView.tsx").then((m) => ({ default: m.AgentsView })),
);
const CalendarMeetingsView = lazy(() =>
  import("./views/CalendarMeetingsView.tsx").then((m) => ({ default: m.CalendarMeetingsView })),
);
const AppsAdminView = lazy(() =>
  import("./views/AppsAdminView.tsx").then((m) => ({ default: m.AppsAdminView })),
);
const SettingsConnectionsView = lazy(() =>
  import("./views/SettingsConnectionsView.tsx").then((m) => ({
    default: m.SettingsConnectionsView,
  })),
);

const ADMIN_OVERVIEW_ROLES = new Set([
  "owner",
  "admin",
  "super_admin",
  "mail_admin",
  "compliance_manager",
]);

function canFetchAdminOverview(role: string | undefined): boolean {
  return typeof role === "string" && ADMIN_OVERVIEW_ROLES.has(role);
}

type RealtimeRefreshDomain = "mail" | "chat" | "agents" | "calendar" | "meetings" | "workspace";

type ToastTone = "success" | "error" | "info" | "warning";

type SectionId =
  | "mail"
  | "chat"
  | "agents"
  | "calendar"
  | "meetings"
  | "apps"
  | "settings"
  | "admin";

interface WorkspacePayload {
  appName: string;
  primaryDomain: string;
  user: {
    id: string;
    displayName: string;
    email: string;
    role: string;
    mfaMethods: string[];
  };
  mail: {
    folders: MailFolderSummary[];
    messages: MailMessageView[];
  };
  chat: {
    channels: ChatChannelView[];
    messagesByChannel: Record<string, ChatMessageView[]>;
  };
  agents: AgentIdentityView[];
  calendarEvents: CalendarEventView[];
  meetings: MeetingRoomView[];
  idpApps: IdpAppView[];
  push: {
    configured: boolean;
    vapidPublicKey: string | null;
    subscriptionCount: number;
  };
  optionalGateways?: {
    imapHost: string | null;
    smtpHost: string | null;
  };
  capabilities?: {
    realtimeWs?: boolean;
  };
  auditLog: Array<{
    seq: number;
    actor: string;
    agentId: string | null;
    action: string;
    target: string;
    outcome: string;
    chainHash: string;
    createdAt: string;
  }>;
}

function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "CK";
  if (parts.length === 1) return (parts[0] ?? "CK").slice(0, 2).toUpperCase();
  return `${parts[0]?.[0] ?? ""}${parts[parts.length - 1]?.[0] ?? ""}`.toUpperCase();
}

export default function TowerWorkspace() {
  const [section, setSection] = useState<SectionId>("mail");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [dark, setDark] = useState(false);
  const [workspace, setWorkspace] = useState<WorkspacePayload | null>(null);
  const [adminChecks, setAdminChecks] = useState<
    Array<{ id: string; label: string; status: string; detail: string }>
  >([]);
  const [auditChain, setAuditChain] = useState<{
    valid: boolean;
    count: number;
    brokenAtSeq?: number;
  } | null>(null);
  const [activeFolder, setActiveFolder] = useState("inbox");

  // Floating Dockable Composer State
  const [composeOpen, setComposeOpen] = useState(false);
  const [composeMinimized, setComposeMinimized] = useState(false);
  const [composeTo, setComposeTo] = useState("");
  const [composeSubject, setComposeSubject] = useState("");
  const [composeBody, setComposeBody] = useState("");
  const [composeSending, setComposeSending] = useState(false);

  // Active Video Call & Docked PiP State
  const [activeCallId, setActiveCallId] = useState<string | null>(null);
  const [callDocked, setCallDocked] = useState(false);

  // Command Palette State
  const [cmdOpen, setCmdOpen] = useState(false);
  const [pushSubscribed, setPushSubscribed] = useState(false);

  const realtimeRefreshTimerRef = useRef<number | null>(null);
  const pendingRealtimeDomainsRef = useRef<Set<RealtimeRefreshDomain>>(new Set());
  const pendingChatChannelIdsRef = useRef<Set<string>>(new Set());

  const notify = useCallback((message: string, tone?: ToastTone, description?: string) => {
    const resolvedTone: ToastTone =
      tone ??
      (/^(failed|error|unable|could not|invalid|self-approval blocked|cannot|missing)/i.test(
        message.trim(),
      )
        ? "error"
        : /(not supported|not granted|ready — run|paused|pending|blocked)/i.test(message)
          ? "warning"
          : /(sent|saved|created|updated|enrolled|enabled|approved|copied|added|removed|revoked|started|registered|deleted|rotated|narrowed|resumed|downloaded|pinned|unpinned|verified)/i.test(
                message,
              )
            ? "success"
            : "info");
    towerToast[resolvedTone](message, description);
  }, []);

  const refreshWorkspace = useCallback(async () => {
    const wsRes = await fetch("/api/v1/workspace");

    if (wsRes.status === 401) {
      if (typeof window !== "undefined") {
        const currentPath = `${window.location.pathname}${window.location.search}`;
        const nextParam =
          currentPath && currentPath !== "/" ? encodeURIComponent(currentPath) : "/";
        window.location.assign(`/login?next=${nextParam}`);
      }
      return;
    }

    if (wsRes.ok) {
      setWorkspace((await wsRes.json()) as WorkspacePayload);
    }
  }, []);

  const refreshAdminOverview = useCallback(async () => {
    const adminRes = await fetch("/api/v1/admin/overview");
    if (!adminRes.ok) return;
    const overview = (await adminRes.json()) as {
      checks: Array<{ id: string; label: string; status: string; detail: string }>;
      auditChain?: { valid: boolean; count: number; brokenAtSeq?: number };
      auditLog?: WorkspacePayload["auditLog"];
    };
    setAdminChecks(overview.checks);
    if (overview.auditChain) {
      setAuditChain(overview.auditChain);
    }
    if (Array.isArray(overview.auditLog)) {
      const nextAuditLog = overview.auditLog;
      setWorkspace((prev) => (prev ? { ...prev, auditLog: nextAuditLog } : prev));
    }
  }, []);

  const refreshMailSlice = useCallback(async () => {
    const res = await fetch("/api/v1/mail/messages?folder=all&includeBody=false&limit=40");
    if (!res.ok) return;
    const data = (await res.json()) as {
      folders?: MailFolderSummary[];
      messages?: MailMessageView[];
    };
    setWorkspace((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        mail: {
          folders: Array.isArray(data.folders) ? data.folders : prev.mail.folders,
          messages: Array.isArray(data.messages) ? data.messages : prev.mail.messages,
        },
      };
    });
  }, []);

  const handleChannelMessagesLoaded = useCallback(
    (channelId: string, messages: ChatMessageView[]) => {
      setWorkspace((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          chat: {
            ...prev.chat,
            messagesByChannel: {
              ...prev.chat.messagesByChannel,
              [channelId]: messages,
            },
          },
        };
      });
    },
    [],
  );

  const refreshChatSlice = useCallback(async (channelIds?: string[]) => {
    const channelsRes = await fetch("/api/v1/chat/channels");
    if (!channelsRes.ok) return;
    const channelsData = (await channelsRes.json()) as { channels?: ChatChannelView[] };
    const nextChannels = Array.isArray(channelsData.channels) ? channelsData.channels : null;

    const updatedMessages: Record<string, ChatMessageView[]> = {};
    const uniqueChannelIds = Array.from(new Set(channelIds ?? [])).filter(Boolean);
    await Promise.all(
      uniqueChannelIds.map(async (channelId) => {
        const msgRes = await fetch(
          `/api/v1/chat/channels/${encodeURIComponent(channelId)}/messages?limit=50`,
        );
        if (!msgRes.ok) return;
        const msgData = (await msgRes.json()) as { messages?: ChatMessageView[] };
        if (Array.isArray(msgData.messages)) {
          updatedMessages[channelId] = msgData.messages;
        }
      }),
    );

    setWorkspace((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        chat: {
          channels: nextChannels ?? prev.chat.channels,
          messagesByChannel:
            Object.keys(updatedMessages).length > 0
              ? { ...prev.chat.messagesByChannel, ...updatedMessages }
              : prev.chat.messagesByChannel,
        },
      };
    });
  }, []);

  const refreshAgentsSlice = useCallback(async () => {
    const res = await fetch("/api/v1/agents");
    if (!res.ok) return;
    const data = (await res.json()) as { agents?: AgentIdentityView[] };
    if (!Array.isArray(data.agents)) return;
    const nextAgents = data.agents;
    setWorkspace((prev) => (prev ? { ...prev, agents: nextAgents } : prev));
  }, []);

  const refreshCalendarSlice = useCallback(async () => {
    const res = await fetch("/api/v1/calendar/events");
    if (!res.ok) return;
    const data = (await res.json()) as { events?: CalendarEventView[] };
    if (!Array.isArray(data.events)) return;
    const nextEvents = data.events;
    setWorkspace((prev) => (prev ? { ...prev, calendarEvents: nextEvents } : prev));
  }, []);

  const refreshMeetingsSlice = useCallback(async () => {
    const res = await fetch("/api/v1/meetings");
    if (!res.ok) return;
    const data = (await res.json()) as { meetings?: MeetingRoomView[] };
    if (!Array.isArray(data.meetings)) return;
    const nextMeetings = data.meetings;
    setWorkspace((prev) => (prev ? { ...prev, meetings: nextMeetings } : prev));
  }, []);

  const flushRealtimeRefreshes = useCallback(async () => {
    const domains = Array.from(pendingRealtimeDomainsRef.current);
    const channelIds = Array.from(pendingChatChannelIdsRef.current);
    pendingRealtimeDomainsRef.current.clear();
    pendingChatChannelIdsRef.current.clear();

    if (domains.length === 0) return;
    if (domains.includes("workspace")) {
      await refreshWorkspace();
      return;
    }

    const tasks: Promise<void>[] = [];
    if (domains.includes("mail")) tasks.push(refreshMailSlice());
    if (domains.includes("chat")) tasks.push(refreshChatSlice(channelIds));
    if (domains.includes("agents")) tasks.push(refreshAgentsSlice());
    if (domains.includes("calendar")) tasks.push(refreshCalendarSlice());
    if (domains.includes("meetings")) tasks.push(refreshMeetingsSlice());
    await Promise.all(tasks);
  }, [
    refreshAgentsSlice,
    refreshCalendarSlice,
    refreshChatSlice,
    refreshMailSlice,
    refreshMeetingsSlice,
    refreshWorkspace,
  ]);

  const handleRealtimeEvent = useCallback(
    (event: RealtimeEvent) => {
      if (typeof window === "undefined") return;
      const eventType = event.type.toLowerCase();

      if (eventType.startsWith("presence.")) {
        return;
      }

      if (eventType.startsWith("mail.")) {
        pendingRealtimeDomainsRef.current.add("mail");
      } else if (eventType.startsWith("chat.")) {
        pendingRealtimeDomainsRef.current.add("chat");
        const directChannelId = typeof event.channelId === "string" ? event.channelId : null;
        const payloadChannelId =
          typeof event.payload?.channelId === "string" ? event.payload.channelId : null;
        const resolvedChannelId = directChannelId ?? payloadChannelId;
        if (resolvedChannelId) {
          pendingChatChannelIdsRef.current.add(resolvedChannelId);
        }
      } else if (eventType.startsWith("agent.")) {
        pendingRealtimeDomainsRef.current.add("agents");
      } else if (eventType.startsWith("calendar.")) {
        pendingRealtimeDomainsRef.current.add("calendar");
      } else if (eventType.startsWith("meeting.")) {
        pendingRealtimeDomainsRef.current.add("meetings");
      } else {
        pendingRealtimeDomainsRef.current.add("workspace");
      }

      if (realtimeRefreshTimerRef.current !== null) return;
      realtimeRefreshTimerRef.current = window.setTimeout(() => {
        realtimeRefreshTimerRef.current = null;
        void flushRealtimeRefreshes();
      }, 400);
    },
    [flushRealtimeRefreshes],
  );

  const { status: realtimeStatus } = useRealtimeSocket({
    enabled: Boolean(workspace),
    realtimeWsHint: workspace?.capabilities?.realtimeWs,
    onEvent: handleRealtimeEvent,
  });

  useEffect(() => {
    return () => {
      if (realtimeRefreshTimerRef.current !== null) {
        window.clearTimeout(realtimeRefreshTimerRef.current);
        realtimeRefreshTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
    void refreshWorkspace();
  }, [refreshWorkspace]);

  // Fetch /api/v1/admin/overview ONLY when viewing the Admin section as an owner/admin role.
  const currentUserRole = workspace?.user.role;
  useEffect(() => {
    if (section !== "admin" || !canFetchAdminOverview(currentUserRole)) {
      return;
    }
    void refreshAdminOverview();
  }, [section, currentUserRole, refreshAdminOverview]);

  const refreshAdminSection = useCallback(async () => {
    await refreshWorkspace();
    if (canFetchAdminOverview(currentUserRole)) {
      await refreshAdminOverview();
    }
  }, [currentUserRole, refreshAdminOverview, refreshWorkspace]);

  // Global keyboard shortcuts (Cmd/Ctrl+K, C for compose, Esc to close modals)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inInput =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
        return;
      }
      if (e.key === "Escape") {
        setCmdOpen(false);
        return;
      }
      if (!inInput && e.key.toLowerCase() === "c") {
        e.preventDefault();
        setComposeOpen(true);
        setComposeMinimized(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    localStorage.setItem("tower-theme", next ? "dark" : "light");
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", next ? "#0e131a" : "#ffffff");
  }

  async function handleEnablePush() {
    if (!("Notification" in window) || !("serviceWorker" in navigator)) {
      notify("Web Push is not supported in this browser.");
      return;
    }
    if (!workspace?.push.configured || !workspace.push.vapidPublicKey) {
      notify("PWA Push ready — run pnpm setup:client to generate VAPID keys for this deployment.");
      return;
    }
    const perm = await Notification.requestPermission();
    if (perm !== "granted") {
      notify("Notification permission was not granted.");
      return;
    }
    setPushSubscribed(true);
    notify("PWA Push notifications enabled for this device.");
  }

  async function handleUpdateMessage(id: string, patch: Record<string, unknown>) {
    const res = await fetch(`/api/v1/mail/messages/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    if (res.ok) {
      await refreshMailSlice();
    }
  }

  async function handleSendMail(e: React.SyntheticEvent) {
    e.preventDefault();
    if (!composeTo.trim() || !composeSubject.trim() || composeSending) return;
    setComposeSending(true);
    try {
      const res = await fetch("/api/v1/mail/messages/send", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": `compose-${crypto.randomUUID()}`,
        },
        body: JSON.stringify({
          mailboxId: "mb_primary",
          to: composeTo
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          subject: composeSubject.trim(),
          text: composeBody,
        }),
      });
      if (res.ok) {
        setComposeOpen(false);
        setComposeMinimized(false);
        setComposeTo("");
        setComposeSubject("");
        setComposeBody("");
        await refreshMailSlice();
        notify("Message queued & sent with idempotency protection.");
      } else {
        notify("Failed to send message — verify recipient email address.");
      }
    } finally {
      setComposeSending(false);
    }
  }

  async function handleSendChat(channelId: string, body: string) {
    const res = await fetch(`/api/v1/chat/channels/${channelId}/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ body }),
    });
    if (res.ok) {
      await refreshChatSlice([channelId]);
    }
  }

  async function handleInviteAgent(
    channelId: string,
    agentId: string,
    visibility: AgentVisibilityMode,
  ) {
    const res = await fetch(`/api/v1/chat/channels/${channelId}/agents`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ agentId, visibility }),
    });
    if (res.ok) {
      await Promise.all([refreshChatSlice([channelId]), refreshAgentsSlice()]);
      notify(`Agent added to room (${visibility}).`);
    }
  }

  async function handleRemoveAgent(channelId: string, agentId: string) {
    const res = await fetch(`/api/v1/chat/channels/${channelId}/agents/${agentId}`, {
      method: "DELETE",
    });
    if (res.ok) {
      await Promise.all([refreshChatSlice([channelId]), refreshAgentsSlice()]);
      notify("Agent removed — access revoked immediately.");
    }
  }

  async function handleToggleAgentPause(agentId: string, paused: boolean) {
    const res = await fetch(`/api/v1/agents/${agentId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paused }),
    });
    if (res.ok) {
      await refreshAgentsSlice();
      notify(paused ? "Agent kill-switch engaged (paused)." : "Agent resumed.");
    }
  }

  async function handleCreateAgent(input: {
    displayName: string;
    handle: string;
    description: string;
    mailboxAddress?: string;
  }) {
    const res = await fetch("/api/v1/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input),
    });
    if (res.ok) {
      await refreshAgentsSlice();
      notify(`Created @${input.handle} with default-deny room access.`);
    }
  }

  async function handleCreateMeeting(title: string, channelId?: string) {
    const res = await fetch("/api/v1/meetings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title, channelId }),
    });
    if (res.ok) {
      const data = (await res.json()) as { meeting: MeetingRoomView };
      await refreshMeetingsSlice();
      setActiveCallId(data.meeting.id);
      setCallDocked(false);
      setSection("meetings");
      notify(`Started Cloudflare Realtime room: ${data.meeting.title}`);
    }
  }

  const unreadMail = workspace?.mail.folders.find((f) => f.id === "inbox")?.unreadCount ?? 0;
  const unreadChat = workspace?.chat.channels.reduce((sum, ch) => sum + ch.unreadCount, 0) ?? 0;

  const navItems: Array<{
    id: SectionId;
    label: string;
    icon: typeof Mail;
    badge?: number;
    group: "main" | "footer";
  }> = [
    { id: "mail", label: "Mail", icon: Mail, badge: unreadMail, group: "main" },
    { id: "chat", label: "Messages", icon: MessageSquare, badge: unreadChat, group: "main" },
    { id: "agents", label: "Agents", icon: Bot, group: "main" },
    { id: "calendar", label: "Calendar", icon: Calendar, group: "main" },
    { id: "meetings", label: "Meetings", icon: Video, group: "main" },
    { id: "apps", label: "Apps & SSO", icon: Grid, group: "main" },
    { id: "settings", label: "Settings", icon: Settings, group: "footer" },
    { id: "admin", label: "Admin", icon: Shield, group: "footer" },
  ];

  const activeCall = workspace?.meetings.find((m) => m.id === activeCallId) ?? null;

  const userMailboxes: MailboxOption[] = workspace
    ? [
        {
          id: "mb_primary",
          address: workspace.user.email,
          displayName: `${workspace.user.displayName} (Personal)`,
          kind: "personal",
        },
        {
          id: "mb_ops",
          address: `ops@${workspace.primaryDomain}`,
          displayName: "Operations (Shared)",
          kind: "shared",
        },
      ]
    : [];

  return (
    /* FlyCockpit Single-Scroller Shell Contract: h-svh grid with rows auto 1fr auto */
    <div className="grid h-svh min-w-0 grid-rows-[auto_1fr_auto] overflow-hidden bg-background text-foreground">
      {/* Top Application Header */}
      <header
        data-app-header=""
        className="flex min-w-0 items-center justify-between gap-3 border-b border-border bg-card px-4 py-2"
      >
        <div className="flex min-w-0 items-center gap-2.5">
          <img
            src="/logos/tower.webp"
            alt="Cockpit Tower"
            width={32}
            height={32}
            className="size-8 shrink-0 object-contain"
          />
          <div className="min-w-0">
            <span className="flex items-center gap-1.5 truncate text-sm font-semibold tracking-tight text-foreground">
              <span className="truncate">{workspace?.appName ?? "Cockpit Tower"}</span>
              {realtimeStatus === "connected" ? (
                <span
                  title="Realtime stream connected"
                  className="inline-flex shrink-0 items-center"
                >
                  <span
                    aria-hidden="true"
                    className="inline-block size-2 rounded-full bg-state-success"
                  />
                  <span className="sr-only">Realtime stream connected</span>
                </span>
              ) : null}
            </span>
            <span className="hidden truncate text-[11px] text-muted-foreground sm:block">
              {workspace?.primaryDomain ?? "flycockpit.app"} · FlyCockpit Suite
            </span>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <div className="hidden sm:block">
            <Button
              variant="outline"
              size="touch"
              onClick={() => setCmdOpen(true)}
              aria-label="Open command palette"
            >
              <Search className="size-3.5 text-muted-foreground" aria-hidden="true" />
              <span className="text-muted-foreground">Jump or search…</span>
              <kbd className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                ⌘K
              </kbd>
            </Button>
          </div>
          <div className="sm:hidden">
            <Button
              variant="ghost"
              size="icon-touch"
              onClick={() => setCmdOpen(true)}
              aria-label="Open command palette"
            >
              <Search className="size-4" aria-hidden="true" />
            </Button>
          </div>
          <Button
            variant="ghost"
            size="icon-touch"
            aria-label={pushSubscribed ? "PWA Push enabled" : "Enable PWA Push notifications"}
            title="PWA Push notifications"
            onClick={handleEnablePush}
          >
            {pushSubscribed ? (
              <BellRing className="size-4 text-primary" aria-hidden="true" />
            ) : (
              <Bell className="size-4" aria-hidden="true" />
            )}
          </Button>
          <Button
            variant="ghost"
            size="icon-touch"
            aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
            onClick={toggleTheme}
          >
            {dark ? (
              <Sun className="size-4" aria-hidden="true" />
            ) : (
              <Moon className="size-4" aria-hidden="true" />
            )}
          </Button>
          <button
            type="button"
            onClick={() => setSection("settings")}
            aria-label="Open settings and account preferences"
            title="Open Settings & Connections"
            className={cn(
              "hidden min-h-11 cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-1.5 transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:flex",
              section === "settings"
                ? "border-primary/40 bg-accent text-foreground"
                : "border-border bg-muted/40 text-foreground hover:bg-accent",
            )}
          >
            <div className="flex size-6 items-center justify-center rounded-full bg-primary text-[11px] font-semibold text-primary-foreground">
              {getInitials(workspace?.user.displayName ?? "Chris Kapic")}
            </div>
            <span className="max-w-28 truncate text-xs font-medium text-foreground">
              {workspace?.user.displayName ?? "Chris Kapic"}
            </span>
          </button>
          <a
            href="/login"
            aria-label="Switch account or sign in"
            title="Switch account / Sign in"
            className="hidden min-h-11 min-w-11 items-center justify-center gap-1.5 rounded-lg border border-border bg-background px-2.5 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring lg:inline-flex"
          >
            <LogIn className="size-3.5 shrink-0" aria-hidden="true" />
            <span>Sign in</span>
          </a>
        </div>
      </header>

      {/* Main Single-Scroller Region (with Sticky Desktop Sidebar inside) */}
      <main
        id="main-content"
        tabIndex={-1}
        data-scroll-restoration-id="app-main"
        className="relative min-h-0 min-w-0 overflow-y-auto overflow-x-clip overscroll-contain [container-type:size] [scrollbar-gutter:stable]"
      >
        <div className="flex min-h-full min-w-0 flex-col md:flex-row">
          {/* Sticky Desktop Collapsible Sidebar */}
          <aside
            aria-label="Primary navigation"
            data-app-nav="sidebar"
            data-collapsed={sidebarCollapsed ? "true" : "false"}
            className={cn(
              "hidden overflow-x-hidden overflow-y-auto overscroll-contain border-e border-sidebar-border bg-sidebar md:sticky md:top-0 md:flex md:h-[100cqh] md:max-h-[100cqh] md:shrink-0 md:flex-col md:self-start",
              sidebarCollapsed ? "w-16" : "w-60",
            )}
          >
            <div className={cn("flex p-2", sidebarCollapsed ? "justify-center" : "justify-end")}>
              <Button
                variant="ghost"
                size="icon-touch"
                aria-pressed={sidebarCollapsed}
                aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
                onClick={() => setSidebarCollapsed((v) => !v)}
              >
                <PanelLeft className="size-4" aria-hidden="true" />
              </Button>
            </div>

            <nav className="flex flex-1 flex-col gap-1 px-2 pb-4" aria-label="Workspace sections">
              {(["main", "footer"] as const).map((group) => (
                <div
                  key={group}
                  className={cn(
                    "flex flex-col gap-1",
                    sidebarCollapsed && "items-center",
                    group === "footer" && "mt-auto border-t border-sidebar-border pt-2",
                  )}
                >
                  {navItems
                    .filter((item) => item.group === group)
                    .map((item) => {
                      const active = section === item.id;
                      const Icon = item.icon;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => setSection(item.id)}
                          aria-current={active ? "page" : undefined}
                          title={item.label}
                          className={cn(
                            "relative flex min-h-11 cursor-pointer items-center rounded-lg px-3 text-sm font-medium transition-colors duration-150",
                            sidebarCollapsed ? "w-11 justify-center px-0" : "justify-start gap-2.5",
                            active
                              ? "bg-sidebar-accent text-primary"
                              : "text-muted-foreground hover:bg-muted hover:text-foreground",
                          )}
                        >
                          <Icon className="size-4 shrink-0" aria-hidden="true" />
                          {!sidebarCollapsed && (
                            <>
                              <span className="min-w-0 truncate">{item.label}</span>
                              {item.badge && item.badge > 0 ? (
                                <span className="ms-auto rounded-full bg-primary px-1.5 py-0.5 text-[10px] font-semibold text-primary-foreground">
                                  {item.badge}
                                </span>
                              ) : null}
                            </>
                          )}
                        </button>
                      );
                    })}
                </div>
              ))}
            </nav>
          </aside>

          {/* Content Column sized cleanly to --app-page-height */}
          <div className="flex min-h-0 min-w-0 max-w-full flex-1 flex-col">
            <div className="mx-auto flex w-full max-w-7xl min-w-0 flex-1 flex-col px-3 py-3 sm:px-5 sm:py-4 [--app-page-height:calc(100cqh-2rem)]">
              {/* Docked Active Video Call Banner when minimized */}
              {activeCall && callDocked && (
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-primary/35 bg-accent px-4 py-2.5">
                  <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                    <Radio className="size-4 text-state-success" aria-hidden="true" />
                    <span>In call: {activeCall.title}</span>
                    <Badge tone="success">Cloudflare Realtime</Badge>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="primary"
                      size="touch"
                      onClick={() => {
                        setCallDocked(false);
                        setSection("meetings");
                      }}
                    >
                      Return to call
                    </Button>
                    <Button
                      variant="destructive"
                      size="touch"
                      onClick={() => {
                        setActiveCallId(null);
                        setCallDocked(false);
                      }}
                    >
                      Leave
                    </Button>
                  </div>
                </div>
              )}

              {!workspace ? (
                <div className="flex flex-1 items-center justify-center py-20 text-sm text-muted-foreground">
                  Loading Cockpit Tower workspace…
                </div>
              ) : section === "mail" ? (
                <div className="flex min-h-[540px] flex-1 flex-col md:h-[var(--app-page-height)]">
                  <MailView
                    folders={workspace.mail.folders}
                    messages={workspace.mail.messages}
                    activeFolder={activeFolder}
                    onSelectFolder={setActiveFolder}
                    onOpenCompose={(prefill) => {
                      if (prefill?.to) setComposeTo(prefill.to);
                      if (prefill?.subject) setComposeSubject(prefill.subject);
                      setComposeOpen(true);
                      setComposeMinimized(false);
                    }}
                    onUpdateMessage={handleUpdateMessage}
                    onNotify={notify}
                  />
                </div>
              ) : (
                <Suspense
                  fallback={
                    <div className="flex flex-1 items-center justify-center py-20 text-sm text-muted-foreground">
                      Loading view…
                    </div>
                  }
                >
                  {section === "chat" ? (
                    <div className="flex min-h-[540px] flex-1 flex-col md:h-[var(--app-page-height)]">
                      <ChatView
                        channels={workspace.chat.channels}
                        messagesByChannel={workspace.chat.messagesByChannel}
                        agents={workspace.agents}
                        onSendMessage={handleSendChat}
                        onInviteAgent={handleInviteAgent}
                        onRemoveAgent={handleRemoveAgent}
                        onStartHuddle={(ch) => handleCreateMeeting(`#${ch.name} Huddle`, ch.id)}
                        onJoinMeeting={(id) => {
                          setActiveCallId(id);
                          setCallDocked(false);
                          setSection("meetings");
                        }}
                        onChannelMessagesLoaded={handleChannelMessagesLoaded}
                        onNotify={notify}
                      />
                    </div>
                  ) : section === "agents" ? (
                    <AgentsView
                      agents={workspace.agents}
                      onTogglePause={handleToggleAgentPause}
                      onCreateAgent={handleCreateAgent}
                    />
                  ) : section === "calendar" || section === "meetings" ? (
                    <CalendarMeetingsView
                      mode={section}
                      events={workspace.calendarEvents}
                      meetings={workspace.meetings}
                      activeCallId={callDocked ? null : activeCallId}
                      onJoinCall={(id) => {
                        setActiveCallId(id);
                        setCallDocked(false);
                        setSection("meetings");
                      }}
                      onLeaveCall={() => {
                        setActiveCallId(null);
                        setCallDocked(false);
                      }}
                      onMinimizeCall={() => setCallDocked(true)}
                      onCreateInstantMeeting={(title) => handleCreateMeeting(title)}
                    />
                  ) : section === "settings" ? (
                    <SettingsConnectionsView
                      user={workspace.user}
                      primaryDomain={workspace.primaryDomain}
                      mailboxes={userMailboxes}
                      push={workspace.push}
                      imapGatewayHost={workspace.optionalGateways?.imapHost ?? null}
                      smtpGatewayHost={workspace.optionalGateways?.smtpHost ?? null}
                      onEnablePush={handleEnablePush}
                      onNotify={notify}
                    />
                  ) : (
                    <AppsAdminView
                      mode={section === "apps" ? "apps" : "admin"}
                      primaryDomain={workspace.primaryDomain}
                      currentUserId={workspace.user.id}
                      idpApps={workspace.idpApps}
                      mfaMethods={workspace.user.mfaMethods}
                      adminChecks={adminChecks}
                      auditChain={auditChain}
                      push={workspace.push}
                      optionalGateways={workspace.optionalGateways}
                      auditLog={workspace.auditLog}
                      onRefresh={section === "admin" ? refreshAdminSection : refreshWorkspace}
                      onNotify={notify}
                    />
                  )}
                </Suspense>
              )}
            </div>
          </div>
        </div>
      </main>

      {/* Mobile Bottom Navigation (< 768px, 44px touch targets) */}
      <nav
        data-bottom-nav=""
        aria-label="Mobile navigation"
        className="grid grid-cols-5 border-t border-border bg-card pb-[var(--safe-area-bottom)] md:hidden"
      >
        {(
          [
            { id: "mail", label: "Mail", icon: Mail },
            { id: "chat", label: "Chat", icon: MessageSquare },
            { id: "agents", label: "Agents", icon: Bot },
            { id: "meetings", label: "Calls", icon: Video },
            { id: "apps", label: "Apps", icon: Grid },
          ] as const
        ).map((item) => {
          const active = section === item.id;
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setSection(item.id)}
              aria-current={active ? "page" : undefined}
              className={cn(
                "flex min-h-[3.75rem] cursor-pointer flex-col items-center justify-center gap-0.5 text-[11px] font-medium transition-colors duration-150",
                active ? "text-primary" : "text-muted-foreground",
              )}
            >
              <Icon className="size-4" aria-hidden="true" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Dockable Floating Mail Composer */}
      {composeOpen && (
        <div
          role="dialog"
          aria-label="Compose email"
          className={cn(
            "fixed end-4 bottom-20 z-40 w-[min(28rem,calc(100vw-2rem))] overflow-hidden rounded-xl border border-border bg-card shadow-xl md:bottom-4",
          )}
        >
          <div className="flex items-center justify-between border-b border-border bg-muted/60 px-3.5 py-2">
            <span className="text-xs font-semibold text-foreground">New Message</span>
            <div className="flex items-center gap-1">
              <button
                type="button"
                aria-label="Minimize composer"
                onClick={() => setComposeMinimized((v) => !v)}
                className="flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
              >
                <Minimize2 className="size-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                aria-label="Close composer"
                onClick={() => setComposeOpen(false)}
                className="flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
          {!composeMinimized && (
            <form onSubmit={handleSendMail} className="space-y-2.5 p-3.5">
              <input
                type="email"
                required
                value={composeTo}
                onChange={(e) => setComposeTo(e.target.value)}
                placeholder="To (e.g. elena@northstar-ops.io)"
                aria-label="Recipients"
                className="min-h-11 w-full rounded-lg border border-input bg-background px-3 text-sm text-foreground"
              />
              <input
                type="text"
                required
                value={composeSubject}
                onChange={(e) => setComposeSubject(e.target.value)}
                placeholder="Subject"
                aria-label="Subject"
                className="min-h-11 w-full rounded-lg border border-input bg-background px-3 text-sm text-foreground"
              />
              <textarea
                rows={5}
                value={composeBody}
                onChange={(e) => setComposeBody(e.target.value)}
                placeholder="Write your message…"
                aria-label="Message body"
                className="w-full rounded-lg border border-input bg-background p-3 text-sm text-foreground"
              />
              <div className="flex items-center justify-between pt-1">
                <span className="text-[11px] text-muted-foreground">
                  RFC 5322 header-safe · Idempotent send
                </span>
                <Button type="submit" variant="primary" size="touch" disabled={composeSending}>
                  <Send className="size-3.5" aria-hidden="true" />
                  <span>{composeSending ? "Sending…" : "Send"}</span>
                </Button>
              </div>
            </form>
          )}
        </div>
      )}

      {/* Command Palette (Cmd/Ctrl+K) */}
      {cmdOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Command palette"
          className="fixed inset-0 z-50 flex items-start justify-center p-4 pt-20"
        >
          <button
            type="button"
            aria-label="Close command palette backdrop"
            onClick={() => setCmdOpen(false)}
            className="fixed inset-0 bg-black/50"
          />
          <div className="relative z-10 w-full max-w-md overflow-hidden rounded-xl border border-border bg-popover text-popover-foreground shadow-xl">
            <div className="flex items-center justify-between border-b border-border px-4 py-2">
              <span className="text-sm font-semibold">Quick Jump</span>
              <Button
                variant="ghost"
                size="icon-touch"
                aria-label="Close command palette"
                onClick={() => setCmdOpen(false)}
              >
                <X className="size-4" aria-hidden="true" />
              </Button>
            </div>
            <div className="divide-y divide-border p-2">
              {navItems.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setSection(item.id);
                      setCmdOpen(false);
                    }}
                    className="flex min-h-11 w-full cursor-pointer items-center gap-2.5 rounded-lg px-3 text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent"
                  >
                    <Icon className="size-4 text-primary" aria-hidden="true" />
                    <span>Go to {item.label}</span>
                  </button>
                );
              })}
              <a
                href="/login"
                className="flex min-h-11 w-full items-center gap-2.5 rounded-lg px-3 text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent"
              >
                <LogIn className="size-4 text-primary" aria-hidden="true" />
                <span>Switch Account / Sign In</span>
              </a>
            </div>
          </div>
        </div>
      )}

      {/* FlyCockpit Sileo Toast Container */}
      <Toaster position="bottom-center" />
    </div>
  );
}
