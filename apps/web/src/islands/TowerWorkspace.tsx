import {
  type AgentIdentityView,
  type AgentVisibilityMode,
  type CalendarEventView,
  type ChatChannelView,
  type ChatMessageView,
  type EmailTemplateView,
  FILE_SHARE_LIMITS,
  type FileShareExpiryOption,
  type FileShareView,
  type IdpAppView,
  type MailFolderSummary,
  type MailMessageView,
  type MeetingRoomView,
} from "@tower/contracts";
import { Badge, Button, cn, Input, Modal, Select, Toaster, towerToast } from "@tower/ui";
import {
  AlertTriangle,
  Bell,
  BellRing,
  Bot,
  Calendar,
  ChevronRight,
  Clock,
  Eye,
  EyeOff,
  Grid,
  HardDrive,
  Info,
  Link2,
  Loader2,
  LogOut,
  Mail,
  Maximize2,
  MessageSquare,
  Mic,
  MicOff,
  Minimize2,
  MonitorUp,
  Moon,
  MoreHorizontal,
  PanelLeft,
  Paperclip,
  Radio,
  RefreshCw,
  Search,
  Send,
  Settings,
  Shield,
  Sun,
  Users,
  Video,
  VideoOff,
  X,
} from "lucide-react";
import {
  type ChangeEvent,
  lazy,
  Suspense,
  type SyntheticEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  type MeetingRoomInfo,
  meetingConsentWording,
  meetingRoomIdFromPath,
  meetingRoomInfoFromPublic,
  meetingRoomPath,
  meetingSessionActivation,
  roomLeftNotice,
} from "../lib/meeting-session-state.ts";
import {
  type AdminTabId,
  buildWorkspacePath,
  isModifiedLinkClick,
  type ParsedWorkspaceRoute,
  parseWorkspaceRoute,
  type SettingsTabId,
  type WorkspaceSectionId,
} from "../lib/workspace-routes.ts";
import { useMeetingRoomSession } from "./hooks/useMeetingRoomSession.ts";
import { useMeetingTheaterPreview } from "./hooks/useMeetingTheaterPreview.ts";
import { type RealtimeEvent, useRealtimeSocket } from "./hooks/useRealtimeSocket.ts";
import { isOrpcUnauthorizedError, towerRpc } from "./lib/orpc-client.ts";
import { type ComposePrefill, MailView, type PendingSendJob } from "./views/MailView.tsx";
import { MeetingRoomAudioSinks } from "./views/MeetingRoomAudioSinks.tsx";
import type { MailboxOption } from "./views/SettingsConnectionsView.tsx";

// Secondary workspace views and TipTap composer are code-split so initial load stays lean.
const ChatView = lazy(() => import("./views/ChatView.tsx").then((m) => ({ default: m.ChatView })));
const ContactsView = lazy(() =>
  import("./views/ContactsView.tsx").then((m) => ({ default: m.ContactsView })),
);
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
const RichTextComposer = lazy(() =>
  import("./views/RichTextComposer.tsx").then((m) => ({
    default: m.RichTextComposer,
  })),
);
const MeetingRoomTheaterSession = lazy(() =>
  import("./views/MeetingRoomTheaterSession.tsx").then((m) => ({
    default: m.MeetingRoomTheaterSession,
  })),
);

const ADMIN_OVERVIEW_ROLES = new Set([
  "owner",
  "admin",
  "super_admin",
  "mail_admin",
  "compliance_manager",
]);

const MAIL_SETUP_BANNER_ROLES = new Set(["owner", "admin", "super_admin", "mail_admin"]);
const TRANSPORT_READ_ROLES = new Set(["owner", "admin", "super_admin"]);

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function canFetchAdminOverview(role: string | undefined): boolean {
  return typeof role === "string" && ADMIN_OVERVIEW_ROLES.has(role);
}

function canInspectMailSetup(role: string | undefined): boolean {
  return typeof role === "string" && MAIL_SETUP_BANNER_ROLES.has(role);
}

function canFetchTransports(role: string | undefined): boolean {
  return typeof role === "string" && TRANSPORT_READ_ROLES.has(role);
}

function isDnsStatePassing(state: unknown): boolean {
  return state === "verified" || state === "pass";
}

function isPrimaryDomainDnsVerified(
  domains: Array<{ hostname?: string; dnsAuditJson?: string }>,
  primaryDomain: string,
): boolean {
  if (domains.length === 0) return false;
  const target =
    domains.find((d) => d.hostname?.toLowerCase() === primaryDomain.toLowerCase()) ?? domains[0];
  const raw = target?.dnsAuditJson;
  if (!raw || raw.trim() === "" || raw.trim() === "{}") return false;
  try {
    const parsed = JSON.parse(raw) as { mx?: unknown; spf?: unknown; dmarc?: unknown };
    return (
      isDnsStatePassing(parsed?.mx) &&
      isDnsStatePassing(parsed?.spf) &&
      isDnsStatePassing(parsed?.dmarc)
    );
  } catch {
    return false;
  }
}

type RealtimeRefreshDomain = "mail" | "chat" | "agents" | "calendar" | "meetings" | "workspace";

type ToastTone = "success" | "error" | "info" | "warning";

type SectionId = WorkspaceSectionId;

export interface TowerWorkspaceProps {
  initialPathname?: string;
}

interface LiveMailbox {
  id: string;
  primaryAddress: string;
  displayName: string;
  kind: "personal" | "shared";
  usedBytes: number;
  quotaBytes: number | null;
  sendAsAddresses: string[];
}

interface BrandingPayload {
  appName: string;
  hasCustomLogo: boolean;
  logoUrl: string | null;
  primaryDomain: string;
}

interface RecipientSuggestion {
  email: string;
  displayName: string;
  source: "contact" | "directory" | "list";
}

interface StagedAttachmentChip {
  clientId: string;
  id?: string;
  filename: string;
  sizeBytes: number;
  mimeType: string;
  status: "uploading" | "ready" | "error";
  error?: string;
}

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

function formatStorageBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

const NON_TEXT_INPUT_TYPES = new Set([
  "checkbox",
  "radio",
  "range",
  "file",
  "hidden",
  "button",
  "submit",
  "reset",
  "color",
  "image",
]);

function isTextEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  if (target.tagName === "TEXTAREA") {
    const ta = target as HTMLTextAreaElement;
    return !ta.readOnly && !ta.disabled;
  }
  if (target.tagName === "INPUT") {
    const input = target as HTMLInputElement;
    if (input.readOnly || input.disabled) return false;
    const type = (input.type || "text").toLowerCase();
    return !NON_TEXT_INPUT_TYPES.has(type);
  }
  return false;
}

function parseEmailList(raw: string): string[] {
  return raw
    .split(/[;,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseValidEmailList(raw: string): string[] {
  return parseEmailList(raw).filter((addr) => EMAIL_PATTERN.test(addr));
}

function escapeHtmlText(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function urlBase64ToUint8Array(base64String: string): Uint8Array<ArrayBuffer> {
  const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replaceAll("-", "+").replaceAll("_", "/");
  const rawData = window.atob(base64);
  const buffer = new ArrayBuffer(rawData.length);
  const output = new Uint8Array(buffer);
  for (let i = 0; i < rawData.length; i += 1) {
    output[i] = rawData.charCodeAt(i);
  }
  return output;
}

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result !== "string") {
        reject(new Error("Could not read file contents"));
        return;
      }
      const commaIdx = reader.result.indexOf(",");
      resolve(commaIdx >= 0 ? reader.result.slice(commaIdx + 1) : reader.result);
    };
    reader.onerror = () => reject(reader.error ?? new Error("File read failed"));
    reader.readAsDataURL(file);
  });
}

function replaceLastRecipientToken(raw: string, selectedEmail: string): string {
  const lastComma = raw.lastIndexOf(",");
  if (lastComma < 0) {
    return `${selectedEmail}, `;
  }
  const prefix = raw.slice(0, lastComma + 1);
  return `${prefix} ${selectedEmail}, `;
}

function getActiveRecipientToken(raw: string): string {
  const lastComma = raw.lastIndexOf(",");
  return (lastComma < 0 ? raw : raw.slice(lastComma + 1)).trim().toLowerCase();
}

function toLocalDateTimeInputValue(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export default function TowerWorkspace({ initialPathname }: TowerWorkspaceProps = {}) {
  const initialRoute = useMemo(
    () =>
      parseWorkspaceRoute(
        initialPathname ?? (typeof window !== "undefined" ? window.location.pathname : "/"),
      ),
    [initialPathname],
  );
  const [section, setSection] = useState<SectionId>(initialRoute.section);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [dark, setDark] = useState(false);
  const [workspace, setWorkspace] = useState<WorkspacePayload | null>(null);
  const [workspaceLoadError, setWorkspaceLoadError] = useState<{
    message: string;
    status?: number;
  } | null>(null);
  const [workspaceRetrying, setWorkspaceRetrying] = useState(false);
  const [branding, setBranding] = useState<BrandingPayload | null>(null);
  const [logoLoadFailed, setLogoLoadFailed] = useState(false);
  const [liveMailboxes, setLiveMailboxes] = useState<LiveMailbox[]>([]);
  const [activeMailboxId, setActiveMailboxId] = useState<string>("");

  const [adminChecks, setAdminChecks] = useState<
    Array<{ id: string; label: string; status: string; detail: string }>
  >([]);
  const [auditChain, setAuditChain] = useState<{
    valid: boolean;
    count: number;
    brokenAtSeq?: number;
  } | null>(null);
  const [activeFolder, setActiveFolder] = useState(initialRoute.mailFolder ?? "inbox");
  const [activeChatChannel, setActiveChatChannel] = useState<string | undefined>(
    initialRoute.chatChannel,
  );
  const [settingsTab, setSettingsTab] = useState<SettingsTabId>(
    initialRoute.settingsTab ?? "security",
  );
  const [adminTab, setAdminTab] = useState<AdminTabId>(initialRoute.adminTab ?? "overview");
  const [mailSetupBanner, setMailSetupBanner] = useState<{
    missingTransport: boolean;
    unverifiedDns: boolean;
    primaryDomain: string;
  } | null>(null);
  const [mailSetupBannerDismissed, setMailSetupBannerDismissed] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  // Hydrated Mail Preferences (from GET /api/v1/mail/settings)
  const [mailPrefs, setMailPrefs] = useState<{
    conversationViewEnabled: boolean;
    keyboardShortcutsEnabled: boolean;
  }>({
    conversationViewEnabled: true,
    keyboardShortcutsEnabled: true,
  });

  // Mail Cursor Pagination, Pending/Scheduled Send Jobs, and DLP Hold Banner
  const [mailNextCursor, setMailNextCursor] = useState<string | null>(null);
  const [mailLoadingMore, setMailLoadingMore] = useState(false);
  const [pendingSendJobs, setPendingSendJobs] = useState<PendingSendJob[]>([]);
  const [dlpHoldBanner, setDlpHoldBanner] = useState<{
    subject: string;
    reason?: string;
    reviewId?: string;
  } | null>(null);

  // Floating Dockable Composer State
  const [composeOpen, setComposeOpen] = useState(false);
  const [composeMinimized, setComposeMinimized] = useState(false);
  const [composeFrom, setComposeFrom] = useState("");
  const [composeSendAsOptions, setComposeSendAsOptions] = useState<string[]>([]);
  const [composeTo, setComposeTo] = useState("");
  const [composeCc, setComposeCc] = useState("");
  const [composeBcc, setComposeBcc] = useState("");
  const [composeShowCcBcc, setComposeShowCcBcc] = useState(false);
  const [composeSubject, setComposeSubject] = useState("");
  const [composeBody, setComposeBody] = useState("");
  const [composeHtml, setComposeHtml] = useState("");
  const [composeInReplyTo, setComposeInReplyTo] = useState<string | undefined>(undefined);
  const [composeReferences, setComposeReferences] = useState<string[]>([]);
  const [composeDraftId, setComposeDraftId] = useState<string | undefined>(undefined);
  const [composeDraftRevision, setComposeDraftRevision] = useState<number>(0);
  const [composeDraftStatus, setComposeDraftStatus] = useState<
    "idle" | "saving" | "saved" | "conflict" | "error"
  >("idle");
  const [composeDraftConflictRev, setComposeDraftConflictRev] = useState<number | null>(null);
  const [composeDirty, setComposeDirty] = useState(false);
  const [composeAttachments, setComposeAttachments] = useState<StagedAttachmentChip[]>([]);
  const [composeScheduleOpen, setComposeScheduleOpen] = useState(false);
  const [composeScheduledAt, setComposeScheduledAt] = useState("");
  const [composeTemplates, setComposeTemplates] = useState<EmailTemplateView[]>([]);
  const [composeSelectedTemplateId, setComposeSelectedTemplateId] = useState("");
  const [recipientSuggestions, setRecipientSuggestions] = useState<RecipientSuggestion[]>([]);
  const [activeRecipientField, setActiveRecipientField] = useState<"to" | "cc" | "bcc" | null>(
    null,
  );
  const [composeSending, setComposeSending] = useState(false);

  // Mail Drop Large Attachment Expiring Link Dialog State
  const [pendingLargeMailFiles, setPendingLargeMailFiles] = useState<File[]>([]);
  const [largeMailExpiry, setLargeMailExpiry] = useState<FileShareExpiryOption>("7d");
  const [largeMailPasscode, setLargeMailPasscode] = useState("");
  const [largeMailShowPasscode, setLargeMailShowPasscode] = useState(false);
  const [largeMailUploading, setLargeMailUploading] = useState(false);
  const [largeMailError, setLargeMailError] = useState<string | null>(null);

  // Active Video Call & Docked PiP State
  const [activeCallId, setActiveCallId] = useState<string | null>(null);
  const [callDocked, setCallDocked] = useState(false);

  // Command Palette, Mobile More Sheet, Keyboard & Push State
  const [cmdOpen, setCmdOpen] = useState(false);
  const [mobileMoreOpen, setMobileMoreOpen] = useState(false);
  const [mobileKeyboardOpen, setMobileKeyboardOpen] = useState(false);
  const [pushSubscribed, setPushSubscribed] = useState(false);

  const realtimeRefreshTimerRef = useRef<number | null>(null);
  const pendingRealtimeDomainsRef = useRef<Set<RealtimeRefreshDomain>>(new Set());
  const pendingChatChannelIdsRef = useRef<Set<string>>(new Set());
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const signatureAppliedForSessionRef = useRef(false);
  const activeMailboxIdRef = useRef(activeMailboxId);
  activeMailboxIdRef.current = activeMailboxId;
  const sectionRef = useRef(section);
  sectionRef.current = section;
  const activeFolderRef = useRef(activeFolder);
  activeFolderRef.current = activeFolder;
  const activeChatChannelRef = useRef(activeChatChannel);
  activeChatChannelRef.current = activeChatChannel;
  const settingsTabRef = useRef(settingsTab);
  settingsTabRef.current = settingsTab;
  const adminTabRef = useRef(adminTab);
  adminTabRef.current = adminTab;
  // Read by the popstate handler so a popped `/meet/<id>` can tell whether the
  // room is still the live call without re-registering the listener.
  const activeCallIdRef = useRef(activeCallId);
  activeCallIdRef.current = activeCallId;

  const notify = useCallback((message: string, tone?: ToastTone, description?: string) => {
    const resolvedTone: ToastTone =
      tone ??
      (/^(failed|error|unable|could not|invalid|self-approval blocked|cannot|missing)/i.test(
        message.trim(),
      )
        ? "error"
        : /(not supported|not granted|ready — run|paused|pending|blocked|conflict|fallback)/i.test(
              message,
            )
          ? "warning"
          : /(sent|saved|created|updated|enrolled|enabled|approved|copied|added|removed|revoked|started|registered|deleted|rotated|narrowed|resumed|downloaded|pinned|unpinned|verified|scheduled)/i.test(
                message,
              )
            ? "success"
            : "info");
    towerToast[resolvedTone](message, description);
  }, []);

  const refreshBranding = useCallback(async () => {
    try {
      const res = await fetch("/api/v1/branding");
      if (!res.ok) return;
      const data = (await res.json()) as Partial<BrandingPayload>;
      if (data.appName) {
        setLogoLoadFailed(false);
        setBranding({
          appName: data.appName,
          hasCustomLogo: Boolean(data.hasCustomLogo),
          logoUrl: typeof data.logoUrl === "string" ? data.logoUrl : null,
          primaryDomain: data.primaryDomain ?? "flycockpit.app",
        });
      }
    } catch {
      // Ignore offline branding errors
    }
  }, []);

  const refreshMailboxes = useCallback(async () => {
    try {
      const res = await fetch("/api/v1/mail/mailboxes");
      if (!res.ok) return;
      const data = (await res.json()) as {
        mailboxes?: Array<{
          id: string;
          primaryAddress?: string;
          address?: string;
          displayName?: string;
          kind?: "personal" | "shared";
          usedBytes?: number;
          storageUsedBytes?: number;
          quotaBytes?: number | null;
          storageQuotaBytes?: number | null;
          sendAsAddresses?: string[];
        }>;
      };
      if (!Array.isArray(data.mailboxes)) return;
      const mapped: LiveMailbox[] = data.mailboxes.map((m) => ({
        id: m.id,
        primaryAddress: m.primaryAddress ?? m.address ?? "",
        displayName: m.displayName ?? m.primaryAddress ?? m.id,
        kind: m.kind === "shared" ? "shared" : "personal",
        usedBytes: m.usedBytes ?? m.storageUsedBytes ?? 0,
        quotaBytes: m.quotaBytes ?? m.storageQuotaBytes ?? null,
        sendAsAddresses: Array.isArray(m.sendAsAddresses)
          ? m.sendAsAddresses
          : m.primaryAddress
            ? [m.primaryAddress]
            : [],
      }));
      setLiveMailboxes(mapped);
      if (mapped.length > 0) {
        setActiveMailboxId((current) => {
          if (current && mapped.some((m) => m.id === current)) return current;
          const personal = mapped.find((m) => m.kind === "personal");
          return personal?.id ?? mapped[0]?.id ?? "";
        });
      }
    } catch {
      // Ignore offline mailbox fetch errors
    }
  }, []);

  const redirectToLogin = useCallback(() => {
    if (typeof window !== "undefined") {
      const currentPath = `${window.location.pathname}${window.location.search}`;
      window.location.assign(`/login?next=${encodeURIComponent(currentPath || "/")}`);
    }
  }, []);

  const refreshWorkspace = useCallback(async () => {
    setWorkspaceLoadError(null);
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timeoutId =
      typeof window !== "undefined" && controller
        ? window.setTimeout(() => controller.abort(), 15_000)
        : null;

    try {
      const [overviewResult, wsRes] = await Promise.all([
        towerRpc.workspace.overview().then(
          (data) => ({ ok: true as const, data }),
          (err: unknown) => ({ ok: false as const, err }),
        ),
        fetch("/api/v1/workspace", {
          ...(controller ? { signal: controller.signal } : {}),
        }).catch(() => null),
      ]);

      if (!overviewResult.ok && isOrpcUnauthorizedError(overviewResult.err)) {
        if (!wsRes || wsRes.status === 401) {
          redirectToLogin();
          return;
        }
      }

      if (wsRes?.status === 401) {
        redirectToLogin();
        return;
      }

      const overview = overviewResult.ok ? overviewResult.data : null;
      const overviewFolders: MailFolderSummary[] | null =
        overview && overview.folders.length > 0
          ? overview.folders.map((folder) => ({
              id: folder.id,
              name: folder.name,
              kind: folder.kind === "custom" ? "custom" : "system",
              ...(typeof folder.color === "string" ? { color: folder.color } : {}),
              unreadCount: typeof folder.unreadCount === "number" ? folder.unreadCount : 0,
              totalCount: typeof folder.totalCount === "number" ? folder.totalCount : 0,
            }))
          : null;

      if (wsRes?.ok) {
        const wsData = (await wsRes.json()) as WorkspacePayload;
        setWorkspaceLoadError(null);
        setWorkspace(
          overview
            ? {
                ...wsData,
                appName: overview.appName || wsData.appName,
                primaryDomain: overview.primaryDomain || wsData.primaryDomain,
                user: {
                  ...wsData.user,
                  ...overview.user,
                },
                mail: {
                  ...wsData.mail,
                  folders: overviewFolders ?? wsData.mail.folders,
                },
                capabilities: {
                  ...wsData.capabilities,
                  ...overview.capabilities,
                },
              }
            : wsData,
        );
        void refreshMailboxes();
        void refreshBranding();
        return;
      }

      if (wsRes?.status === 403) {
        const errBody = (await wsRes.json().catch(() => null)) as {
          error?: string;
          code?: string;
        } | null;
        if (
          errBody?.code === "MFA_ENROLL_REQUIRED" ||
          errBody?.code === "AUTH_REQUIRED" ||
          errBody?.code === "SESSION_EXPIRED"
        ) {
          redirectToLogin();
          return;
        }
        setWorkspaceLoadError({
          status: 403,
          message: errBody?.error || "Your session does not have access to this workspace.",
        });
        return;
      }

      if (overview) {
        setWorkspace((prev) =>
          prev
            ? {
                ...prev,
                appName: overview.appName || prev.appName,
                primaryDomain: overview.primaryDomain || prev.primaryDomain,
                user: {
                  ...prev.user,
                  ...overview.user,
                },
                mail: {
                  ...prev.mail,
                  folders: overviewFolders ?? prev.mail.folders,
                },
                capabilities: {
                  ...prev.capabilities,
                  ...overview.capabilities,
                },
              }
            : prev,
        );
      }

      const status = wsRes?.status;
      const errBody = wsRes
        ? ((await wsRes.json().catch(() => null)) as { error?: string } | null)
        : null;
      setWorkspaceLoadError({
        ...(status ? { status } : {}),
        message:
          errBody?.error ||
          (status
            ? `Workspace request failed (HTTP ${status}).`
            : "Could not reach the Tower server. Check your connection or sign in again."),
      });
    } catch {
      setWorkspaceLoadError({
        message: "Timed out or failed while loading the workspace. Please retry or sign in again.",
      });
    } finally {
      if (timeoutId !== null) {
        window.clearTimeout(timeoutId);
      }
    }
  }, [redirectToLogin, refreshBranding, refreshMailboxes]);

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

  const refreshMailSettings = useCallback(async (overrideMailboxId?: string) => {
    const targetMailboxId = overrideMailboxId ?? activeMailboxIdRef.current;
    try {
      const params = new URLSearchParams();
      if (targetMailboxId) params.set("mailboxId", targetMailboxId);
      const qs = params.toString();
      const res = await fetch(`/api/v1/mail/settings${qs ? `?${qs}` : ""}`);
      if (!res.ok) return;
      const data = (await res.json()) as {
        settings?: {
          conversationViewEnabled?: boolean;
          keyboardShortcutsEnabled?: boolean;
        };
      };
      if (data.settings) {
        setMailPrefs((prev) => ({
          conversationViewEnabled:
            typeof data.settings?.conversationViewEnabled === "boolean"
              ? data.settings.conversationViewEnabled
              : prev.conversationViewEnabled,
          keyboardShortcutsEnabled:
            typeof data.settings?.keyboardShortcutsEnabled === "boolean"
              ? data.settings.keyboardShortcutsEnabled
              : prev.keyboardShortcutsEnabled,
        }));
      }
    } catch {
      // Ignore offline settings errors
    }
  }, []);

  const refreshMailSlice = useCallback(
    async (overrideMailboxId?: string, overrideFolder?: string) => {
      const targetMailboxId = overrideMailboxId ?? activeMailboxIdRef.current;
      const targetFolder = overrideFolder ?? activeFolderRef.current;
      const params = new URLSearchParams({
        folder: targetFolder && targetFolder !== "drafts" ? targetFolder : "all",
        includeBody: "false",
        limit: "40",
      });
      if (targetMailboxId) {
        params.set("mailboxId", targetMailboxId);
      }
      const res = await fetch(`/api/v1/mail/messages?${params.toString()}`);
      if (!res.ok) return;
      const data = (await res.json()) as {
        mailboxId?: string;
        folders?: MailFolderSummary[];
        messages?: MailMessageView[];
        nextCursor?: string | null;
      };
      // Guard against overwriting preview-mode fallback when D1 is unbound (response omits mailboxId & folders)
      if (!data.mailboxId && (!Array.isArray(data.folders) || data.folders.length === 0)) {
        return;
      }
      setMailNextCursor(typeof data.nextCursor === "string" ? data.nextCursor : null);
      setWorkspace((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          mail: {
            folders:
              Array.isArray(data.folders) && data.folders.length > 0
                ? data.folders
                : prev.mail.folders,
            messages: Array.isArray(data.messages) ? data.messages : prev.mail.messages,
          },
        };
      });
    },
    [],
  );

  const handleLoadMoreMail = useCallback(async () => {
    if (!mailNextCursor || mailLoadingMore) return;
    setMailLoadingMore(true);
    try {
      const targetMailboxId = activeMailboxIdRef.current;
      const targetFolder = activeFolderRef.current;
      const params = new URLSearchParams({
        folder: targetFolder && targetFolder !== "drafts" ? targetFolder : "all",
        includeBody: "false",
        limit: "40",
        cursor: mailNextCursor,
      });
      if (targetMailboxId) {
        params.set("mailboxId", targetMailboxId);
      }
      const res = await fetch(`/api/v1/mail/messages?${params.toString()}`);
      if (!res.ok) return;
      const data = (await res.json()) as {
        folders?: MailFolderSummary[];
        messages?: MailMessageView[];
        nextCursor?: string | null;
      };
      const incoming = Array.isArray(data.messages) ? data.messages : [];
      setMailNextCursor(typeof data.nextCursor === "string" ? data.nextCursor : null);
      setWorkspace((prev) => {
        if (!prev) return prev;
        const existingIds = new Set(prev.mail.messages.map((m) => m.id));
        const appended = incoming.filter((m) => !existingIds.has(m.id));
        return {
          ...prev,
          mail: {
            folders:
              Array.isArray(data.folders) && data.folders.length > 0
                ? data.folders
                : prev.mail.folders,
            messages: [...prev.mail.messages, ...appended],
          },
        };
      });
    } finally {
      setMailLoadingMore(false);
    }
  }, [mailNextCursor, mailLoadingMore]);

  const navigateWorkspace = useCallback(
    (next: Partial<ParsedWorkspaceRoute>, options?: { replace?: boolean }) => {
      const targetSection = next.section ?? sectionRef.current;
      const nextFolder = next.mailFolder ?? activeFolderRef.current;
      const nextChatChannel =
        next.chatChannel !== undefined ? next.chatChannel : activeChatChannelRef.current;
      const nextSettingsTab = next.settingsTab ?? settingsTabRef.current;
      const nextAdminTab = next.adminTab ?? adminTabRef.current;

      setSection(targetSection);
      setMobileMoreOpen(false);

      if (next.mailFolder !== undefined) {
        const folderChanged = next.mailFolder !== activeFolderRef.current;
        setActiveFolder(next.mailFolder);
        if (folderChanged) {
          setMailNextCursor(null);
          if (next.mailFolder !== "drafts") {
            void refreshMailSlice(undefined, next.mailFolder);
          }
        }
      }
      if (next.chatChannel !== undefined) {
        setActiveChatChannel(next.chatChannel);
      }
      if (next.settingsTab !== undefined) {
        setSettingsTab(next.settingsTab);
      }
      if (next.adminTab !== undefined) {
        setAdminTab(next.adminTab);
      }

      const routeForUrl: Partial<ParsedWorkspaceRoute> =
        targetSection === "mail"
          ? { section: "mail", mailFolder: nextFolder }
          : targetSection === "chat"
            ? {
                section: "chat",
                ...(nextChatChannel ? { chatChannel: nextChatChannel } : {}),
              }
            : targetSection === "settings"
              ? { section: "settings", settingsTab: nextSettingsTab }
              : targetSection === "admin"
                ? { section: "admin", adminTab: nextAdminTab }
                : { section: targetSection };

      const targetPath = buildWorkspacePath(routeForUrl);

      if (typeof window !== "undefined") {
        const currentPath = window.location.pathname.replace(/\/+$/, "") || "/";
        if (currentPath !== targetPath || window.location.hash) {
          if (options?.replace) {
            window.history.replaceState(null, "", targetPath);
          } else {
            window.history.pushState(null, "", targetPath);
          }
        }
      }
    },
    [refreshMailSlice],
  );

  const handleSelectFolder = useCallback(
    (nextFolder: string) => {
      navigateWorkspace({ section: "mail", mailFolder: nextFolder });
    },
    [navigateWorkspace],
  );

  const handleSelectMailbox = useCallback(
    (nextMailboxId: string) => {
      setActiveMailboxId(nextMailboxId);
      setActiveFolder("inbox");
      setMailNextCursor(null);
      void refreshMailSlice(nextMailboxId, "inbox");
      void refreshMailSettings(nextMailboxId);
    },
    [refreshMailSettings, refreshMailSlice],
  );

  const handleToggleConversationView = useCallback((enabled: boolean) => {
    setMailPrefs((prev) => ({ ...prev, conversationViewEnabled: enabled }));
    const targetMailboxId = activeMailboxIdRef.current;
    void fetch("/api/v1/mail/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ...(targetMailboxId ? { mailboxId: targetMailboxId } : {}),
        conversationViewEnabled: enabled,
      }),
    }).catch(() => {});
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

  // ---- Meeting room session (always mounted) ----
  // The RealtimeKit client is created ONCE here and is never torn down by
  // docking: `enabled` stays true while a call is docked and only hides the
  // theater overlay (see `meetingSessionActivation`).
  const meetingActivation = meetingSessionActivation({ activeCallId, callDocked });
  // The workspace snapshot only carries the first page of visible rooms and
  // never contains a room created through the oRPC `rooms.create` path, so the
  // room row is resolved from `/public` as well. Without this the docked PiP and
  // the theater title would silently point at nothing for those rooms.
  const workspaceMeetingRoom = activeCallId
    ? (workspace?.meetings.find((room) => room.id === activeCallId) ?? null)
    : null;
  const [fetchedMeetingRoom, setFetchedMeetingRoom] = useState<MeetingRoomInfo | null>(null);
  // Only trust the fetched row when it belongs to the room we are in now: a
  // payload for a previous call must never label the next one.
  const activeFetchedMeetingRoom =
    activeCallId && fetchedMeetingRoom?.id === activeCallId ? fetchedMeetingRoom : null;
  const activeMeetingRoom = activeFetchedMeetingRoom ?? workspaceMeetingRoom;
  const activeMeetingTitle = activeMeetingRoom?.title ?? "Meeting Room";
  const [linkCopiedForRoom, setLinkCopiedForRoom] = useState<string | null>(null);
  // Pre-join mic/camera intent from the greenroom; read once when the room
  // session mints its token, then left alone so re-renders never re-mint.
  const [preJoinMicMuted, setPreJoinMicMuted] = useState(false);
  const [preJoinCamMuted, setPreJoinCamMuted] = useState(false);
  // Greenroom device picks, applied by `useRealtimeMeeting` at connect time.
  const [preJoinCamera, setPreJoinCamera] = useState<string | null>(null);
  const [preJoinMic, setPreJoinMic] = useState<string | null>(null);
  const [preJoinSpeaker, setPreJoinSpeaker] = useState<string | null>(null);

  /** Rewrites a `/meet/<id>` address back to the workspace — never a reload. */
  const closeTheaterUrl = useCallback(() => {
    if (typeof window === "undefined") return;
    if (meetingRoomIdFromPath(window.location.pathname) === null) return;
    window.history.replaceState(null, "", buildWorkspacePath({ section: "meetings" }));
  }, []);

  // Seeds the room title and consent flags for ANY joined room. `/public` is
  // session-less and carries title / locked / recordingEnabled /
  // transcriptionEnabled, so a joiner of an already-recording or
  // already-transcribing room gets the consent pill before any live
  // `meeting.*` event arrives.
  useEffect(() => {
    if (!activeCallId) {
      setFetchedMeetingRoom(null);
      return;
    }
    let cancelled = false;
    void fetch(`/api/v1/meetings/${encodeURIComponent(activeCallId)}/public`, {
      headers: { Accept: "application/json" },
    })
      .then(async (res) => (res.ok ? await res.json().catch(() => null) : null))
      .then((data) => {
        if (cancelled) return;
        const info = meetingRoomInfoFromPublic(data);
        // Ignore a payload for a different room (e.g. a racing earlier join).
        if (info && info.id === activeCallId) setFetchedMeetingRoom(info);
      })
      .catch(() => {
        // Advisory only: the workspace row + live events still drive the UI.
      });
    return () => {
      cancelled = true;
    };
  }, [activeCallId]);

  const meetingSession = useMeetingRoomSession({
    roomId: activeCallId,
    enabled: meetingActivation.enabled,
    isGuest: false,
    displayName: workspace?.user.displayName ?? null,
    currentUserId: workspace?.user.id ?? null,
    initialAudio: !preJoinMicMuted,
    initialVideo: !preJoinCamMuted,
    initialCameraDeviceId: preJoinCamera,
    initialMicrophoneDeviceId: preJoinMic,
    initialSpeakerDeviceId: preJoinSpeaker,
    initialRoomFlags: {
      locked: activeMeetingRoom?.locked,
      recordingEnabled: activeMeetingRoom?.recordingEnabled,
      transcriptionEnabled: activeMeetingRoom?.transcriptionEnabled,
    },
    onKickedOrLeft: (reason) => {
      // Only terminal states reach here (`ended` / `kicked` / `rejected`): the
      // session hook drops transient `disconnected` / `failed` roomLeft blips so
      // a socket hiccup can never end a healthy call.
      const notice = roomLeftNotice(reason);
      notify(notice?.message ?? "You left the meeting.", notice?.tone ?? "info");
      setActiveCallId(null);
      setCallDocked(false);
      closeTheaterUrl();
    },
  });

  // Docking hides the theater's consent pill, but a recording/transcription
  // notice is a legal disclosure: the docked banner must keep showing it.
  const dockedConsentWording = meetingConsentWording(meetingSession.consent);

  // ---- Local-media fallback for preview mode ----
  // When RealtimeKit is not configured (`/token` answers `mode: "preview"`, the
  // default for any deployment without CF_REALTIME_APP_ID) there is no SDK to
  // acquire devices, so the dock's Mute / camera / Share screen controls would
  // only flip their own label. This opens the same devices locally and hands the
  // tracks to the shared theater as its self tile + share spotlight.
  //
  // Keyed on the CALL being live (not on the theater being on screen) so Dock
  // Call is teardown-free: like a real call, the camera and a running share stay
  // alive while the room is docked to the PiP banner. It never runs once the SDK
  // owns the media (`connectionState === "connected"`), so no device is claimed
  // twice.
  const previewActive = Boolean(
    activeCallId &&
      meetingSession.tokenState.status === "preview" &&
      meetingSession.connectionState !== "connected",
  );
  const theaterPreview = useMeetingTheaterPreview({
    active: previewActive,
    cameraDeviceId: preJoinCamera,
    microphoneDeviceId: preJoinMic,
    micMuted: meetingSession.micMuted,
    camMuted: meetingSession.camMuted,
  });

  // Docking hides the theater's "You are sharing your screen" pill, but the
  // capture keeps running (and the browser's own indicator is the only other
  // sign). The docked banner therefore has to say so and offer the same stop
  // action the theater's pill does, or a share could outlive the user's memory
  // of starting it while they read mail.
  const dockedSharing =
    meetingSession.connectionState === "connected"
      ? meetingSession.self.screenShareEnabled
      : Boolean(theaterPreview.screenShareTrack);
  const stopDockedSharing = useCallback(() => {
    if (meetingSession.connectionState === "connected") {
      void meetingSession.rtk.toggleScreenShare();
      return;
    }
    theaterPreview.onStopScreenShare();
  }, [meetingSession.connectionState, meetingSession.rtk, theaterPreview.onStopScreenShare]);

  // Mic / camera state and toggles for the docked banner. Derived from the
  // persistent session so pre-connect toggles made in the theater before
  // docking (or directly on the docked bar while connecting) stay in sync.
  const dockedSdkConnected = meetingSession.connectionState === "connected";
  const dockedMicMuted = meetingSession.micMuted;
  const dockedCamMuted = meetingSession.camMuted;
  const toggleDockedMic = useCallback(() => {
    const nextEnabled = dockedMicMuted;
    void meetingSession.actions.setAudioEnabled(nextEnabled);
    if (!dockedSdkConnected) {
      setPreJoinMicMuted(!nextEnabled);
    }
  }, [dockedSdkConnected, dockedMicMuted, meetingSession.actions]);
  const toggleDockedCamera = useCallback(() => {
    const nextEnabled = dockedCamMuted;
    void meetingSession.actions.setVideoEnabled(nextEnabled);
    if (!dockedSdkConnected) {
      setPreJoinCamMuted(!nextEnabled);
    }
  }, [dockedSdkConnected, dockedCamMuted, meetingSession.actions]);

  const dockActiveCall = useCallback(() => {
    setCallDocked(true);
    closeTheaterUrl();
  }, [closeTheaterUrl]);

  /** Restores the theater overlay + the canonical `/meet/<id>` address. */
  const returnToCall = useCallback(() => {
    setCallDocked(false);
    if (typeof window === "undefined") return;
    const roomId = activeCallIdRef.current;
    if (!roomId) return;
    const target = meetingRoomPath(roomId);
    if (window.location.pathname !== target) {
      window.history.pushState(null, "", target);
    }
  }, []);

  const leaveActiveCall = useCallback(() => {
    setActiveCallId(null);
    setCallDocked(false);
    closeTheaterUrl();
  }, [closeTheaterUrl]);

  // Entering a call mirrors `/meet/<id>` with pushState only — the RealtimeKit
  // client lives in this component, so a reload would drop the connection.
  const joinCall = useCallback(
    (
      roomId: string,
      preJoin?: {
        micMuted?: boolean;
        camMuted?: boolean;
        cameraDeviceId?: string;
        microphoneDeviceId?: string;
        speakerDeviceId?: string;
      },
    ) => {
      // Re-joining the room that is ALREADY live (a docked call's card) is a
      // restore, not a fresh join: keep the pre-join mic/camera intent and the
      // device picks the user set during the call.
      const isRestore = activeCallIdRef.current === roomId;
      if (!isRestore) {
        setPreJoinMicMuted(Boolean(preJoin?.micMuted));
        setPreJoinCamMuted(Boolean(preJoin?.camMuted));
        setPreJoinCamera(preJoin?.cameraDeviceId ?? null);
        setPreJoinMic(preJoin?.microphoneDeviceId ?? null);
        setPreJoinSpeaker(preJoin?.speakerDeviceId ?? null);
      }
      setActiveCallId(roomId);
      setCallDocked(false);
      navigateWorkspace({ section: "meetings" }, { replace: true });
      // A room created from the Meetings view is not in the mount-time
      // workspace snapshot (the oRPC create path broadcasts nothing), so pull a
      // fresh page. The `/public` fetch below is the guarantee; this keeps the
      // room list itself in sync.
      void refreshMeetingsSlice();
      if (typeof window !== "undefined") {
        const target = meetingRoomPath(roomId);
        if (window.location.pathname !== target) {
          window.history.pushState(null, "", target);
        }
      }
    },
    [navigateWorkspace, refreshMeetingsSlice],
  );

  const copyActiveCallLink = useCallback(() => {
    if (!activeCallId || typeof window === "undefined") return;
    const url = `${window.location.origin}${meetingRoomPath(activeCallId)}`;
    void navigator.clipboard?.writeText(url).catch(() => {});
    setLinkCopiedForRoom(activeCallId);
    window.setTimeout(() => {
      setLinkCopiedForRoom((current) => (current === activeCallId ? null : current));
    }, 2400);
  }, [activeCallId]);

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
    void refreshWorkspace();
  }, [refreshWorkspace]);

  // Synchronize URL changes (Browser Back/Forward popstate + legacy hash URLs on mount)
  useEffect(() => {
    if (typeof window === "undefined") return;

    const applyLocationRoute = (replaceLegacyHash: boolean) => {
      // A popped `/meet/<id>` URL is not a workspace route: it means the user
      // navigated back into (or out of) the meeting room. With a live call we
      // re-show the theater overlay instead of falling through to Mail; with no
      // live call there is nothing to show, so rewrite the URL back to the
      // workspace instead of leaving a dead meeting address in the bar.
      const roomIdFromUrl = meetingRoomIdFromPath(window.location.pathname);
      if (roomIdFromUrl !== null) {
        if (activeCallIdRef.current !== null) {
          setCallDocked(false);
          return;
        }
        window.history.replaceState(null, "", buildWorkspacePath({ section: "meetings" }));
      } else if (activeCallIdRef.current !== null) {
        // Popped back out of the room URL into a workspace route: keep the call
        // connected (the session hook never stops) and collapse to the PiP so
        // the page the user navigated to stays readable.
        setCallDocked(true);
      }

      const parsed = parseWorkspaceRoute(window.location.pathname, window.location.hash);
      setSection(parsed.section);
      if (parsed.mailFolder) {
        const folderChanged = parsed.mailFolder !== activeFolderRef.current;
        setActiveFolder(parsed.mailFolder);
        if (folderChanged) {
          setMailNextCursor(null);
          if (parsed.mailFolder !== "drafts") {
            void refreshMailSlice(undefined, parsed.mailFolder);
          }
        }
      }
      setActiveChatChannel(parsed.chatChannel);
      if (parsed.settingsTab) {
        setSettingsTab(parsed.settingsTab);
      }
      if (parsed.adminTab) {
        setAdminTab(parsed.adminTab);
      }
      if (replaceLegacyHash && window.location.hash && window.location.pathname === "/") {
        const canonical = buildWorkspacePath(parsed);
        if (canonical !== "/") {
          window.history.replaceState(null, "", canonical);
        }
      }
    };

    if (window.location.hash) {
      applyLocationRoute(true);
    }

    const handlePopState = () => {
      applyLocationRoute(false);
    };
    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, [refreshMailSlice]);

  // Silently detect existing browser push subscription on mount
  useEffect(() => {
    if (
      typeof window === "undefined" ||
      !("Notification" in window) ||
      !("serviceWorker" in navigator) ||
      Notification.permission !== "granted"
    ) {
      return;
    }
    void navigator.serviceWorker
      .getRegistration()
      .then((reg) => reg?.pushManager?.getSubscription())
      .then((sub) => {
        if (sub) setPushSubscribed(true);
      })
      .catch(() => {
        // Ignore PushManager errors in local/non-secure environments
      });
  }, []);

  // Fetch /api/v1/admin/overview ONLY when viewing the Admin section as an owner/admin role.
  const currentUserRole = workspace?.user.role;
  const workspacePrimaryDomain = workspace?.primaryDomain ?? "flycockpit.app";

  const refreshMailSetupReadiness = useCallback(
    async (role: string | undefined, primaryDomain: string, signal?: AbortSignal) => {
      if (!canInspectMailSetup(role)) {
        setMailSetupBanner(null);
        return;
      }
      try {
        const [transportsRes, domainsRes] = await Promise.all([
          canFetchTransports(role)
            ? fetch("/api/v1/ops/transports", { signal }).catch(() => null)
            : Promise.resolve(null),
          fetch("/api/v1/mail/domains", { signal }).catch(() => null),
        ]);
        if (signal?.aborted) return;

        let missingTransport = false;
        if (transportsRes?.ok) {
          const data = (await transportsRes.json().catch(() => null)) as {
            transports?: Array<{ id?: string; enabled?: boolean }>;
            hasNativeSendEmailBinding?: boolean;
          } | null;
          if (Array.isArray(data?.transports)) {
            const enabledCount = data.transports.filter((t) => t.enabled !== false).length;
            missingTransport = enabledCount === 0 && !data.hasNativeSendEmailBinding;
          }
        }

        let unverifiedDns = false;
        let resolvedMailDomain = primaryDomain;
        if (domainsRes?.ok) {
          const data = (await domainsRes.json().catch(() => null)) as {
            domains?: Array<{ hostname?: string; dnsAuditJson?: string }>;
          } | null;
          if (Array.isArray(data?.domains)) {
            const primaryMailDomainEntry =
              data.domains.find((d) => d.hostname?.toLowerCase() === primaryDomain.toLowerCase()) ??
              data.domains[0];
            if (primaryMailDomainEntry?.hostname) {
              resolvedMailDomain = primaryMailDomainEntry.hostname;
            }
            unverifiedDns = !isPrimaryDomainDnsVerified(data.domains, resolvedMailDomain);
          }
        }

        if (missingTransport || unverifiedDns) {
          setMailSetupBanner({
            missingTransport,
            unverifiedDns,
            primaryDomain: resolvedMailDomain,
          });
        } else {
          setMailSetupBanner(null);
        }
      } catch {
        // Ignore transient offline errors
      }
    },
    [],
  );

  useEffect(() => {
    if (!workspace || !canInspectMailSetup(currentUserRole)) {
      setMailSetupBanner(null);
      return;
    }
    const controller = new AbortController();
    void refreshMailSetupReadiness(currentUserRole, workspacePrimaryDomain, controller.signal);
    return () => controller.abort();
  }, [workspace, section, currentUserRole, workspacePrimaryDomain, refreshMailSetupReadiness]);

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
    if (canInspectMailSetup(currentUserRole)) {
      await refreshMailSetupReadiness(currentUserRole, workspacePrimaryDomain);
    }
  }, [
    currentUserRole,
    refreshAdminOverview,
    refreshMailSetupReadiness,
    refreshWorkspace,
    workspacePrimaryDomain,
  ]);

  const resolvedMailboxId = useMemo(
    () => activeMailboxId || liveMailboxes[0]?.id || "mb_primary",
    [activeMailboxId, liveMailboxes],
  );

  // Hydrate user mail preferences (conversationViewEnabled, keyboardShortcutsEnabled) from GET /api/v1/mail/settings
  useEffect(() => {
    if (!workspace) return;
    if (section === "mail" || section === "settings") {
      void refreshMailSettings(resolvedMailboxId);
    }
  }, [workspace, resolvedMailboxId, section, refreshMailSettings]);

  // Hydrate live folder cursor pagination once live mailboxes are detected
  useEffect(() => {
    if (liveMailboxes.length === 0) return;
    void refreshMailSlice(resolvedMailboxId, activeFolderRef.current);
  }, [liveMailboxes.length, resolvedMailboxId, refreshMailSlice]);

  const resetComposeState = useCallback(() => {
    setComposeFrom("");
    setComposeTo("");
    setComposeCc("");
    setComposeBcc("");
    setComposeShowCcBcc(false);
    setComposeSubject("");
    setComposeBody("");
    setComposeHtml("");
    setComposeInReplyTo(undefined);
    setComposeReferences([]);
    setComposeDraftId(undefined);
    setComposeDraftRevision(0);
    setComposeDraftStatus("idle");
    setComposeDraftConflictRev(null);
    setComposeDirty(false);
    setComposeAttachments([]);
    setComposeScheduleOpen(false);
    setComposeScheduledAt("");
    setComposeSelectedTemplateId("");
    setPendingLargeMailFiles([]);
    setLargeMailExpiry("7d");
    setLargeMailPasscode("");
    setLargeMailUploading(false);
    setLargeMailError(null);
    signatureAppliedForSessionRef.current = false;
  }, []);

  const openCompose = useCallback(
    (prefill?: ComposePrefill) => {
      resetComposeState();
      if (prefill?.fromAddress) setComposeFrom(prefill.fromAddress);
      if (prefill?.to) setComposeTo(prefill.to);
      if (prefill?.cc) {
        setComposeCc(prefill.cc);
        setComposeShowCcBcc(true);
      }
      if (prefill?.bcc) {
        setComposeBcc(prefill.bcc);
        setComposeShowCcBcc(true);
      }
      if (prefill?.subject) setComposeSubject(prefill.subject);
      if (prefill?.text) setComposeBody(prefill.text);
      if (prefill?.html) setComposeHtml(prefill.html);
      if (prefill?.inReplyTo) setComposeInReplyTo(prefill.inReplyTo);
      if (prefill?.references) setComposeReferences(prefill.references);
      if (prefill?.draftId) {
        setComposeDraftId(prefill.draftId);
        setComposeDraftRevision(prefill.draftVersion ?? 1);
        setComposeDraftStatus("saved");
        signatureAppliedForSessionRef.current = true;
      }
      if (prefill?.attachmentIds && prefill.attachmentIds.length > 0) {
        setComposeAttachments(
          prefill.attachmentIds.map((id) => ({
            clientId: `draft-att-${id}`,
            id,
            filename: `Attachment ${id.slice(-6)}`,
            sizeBytes: 0,
            mimeType: "application/octet-stream",
            status: "ready",
          })),
        );
      }
      if (prefill?.scheduledAt) {
        const dt = new Date(prefill.scheduledAt);
        if (!Number.isNaN(dt.getTime())) {
          const localIso = new Date(dt.getTime() - dt.getTimezoneOffset() * 60_000)
            .toISOString()
            .slice(0, 16);
          setComposeScheduledAt(localIso);
          setComposeScheduleOpen(true);
        }
      }
      setComposeOpen(true);
      setComposeMinimized(false);
    },
    [resetComposeState],
  );

  // Hydrate composer metadata (Send-As, Contacts + Directory autocomplete, Templates, Signature)
  useEffect(() => {
    if (!composeOpen) return;
    const controller = new AbortController();

    // 1. Send-As addresses
    void fetch(`/api/v1/mail/mailboxes/${encodeURIComponent(resolvedMailboxId)}/send-as`, {
      signal: controller.signal,
    })
      .then(async (res) => {
        if (!res.ok || controller.signal.aborted) return;
        const data = (await res.json()) as {
          addresses?: string[];
          sendAsAddresses?: string[];
        };
        const list = data.addresses ?? data.sendAsAddresses ?? [];
        if (list.length > 0) {
          setComposeSendAsOptions(list);
          setComposeFrom((curr) => curr || list[0] || "");
        }
      })
      .catch(() => {});

    // 2. Recipient autocomplete (CardDAV books/cards + Personal contacts + Org directory + Distribution lists)
    void Promise.all([
      fetch("/api/v1/contacts/books", { signal: controller.signal })
        .then(async (r) => {
          if (!r.ok) return [];
          const data = (await r.json()) as { books?: Array<{ id: string }> };
          const books = Array.isArray(data.books) ? data.books.slice(0, 6) : [];
          const cardLists = await Promise.all(
            books.map((book) =>
              fetch(`/api/v1/contacts/books/${encodeURIComponent(book.id)}/cards`, {
                signal: controller.signal,
              })
                .then((cr) => (cr.ok ? cr.json() : { cards: [] }))
                .catch(() => ({ cards: [] })),
            ),
          );
          return cardLists.flatMap((cl) => {
            const cards = (
              cl as {
                cards?: Array<{ fullName?: string; email?: string; emails?: string[] }>;
              }
            ).cards;
            return Array.isArray(cards) ? cards : [];
          });
        })
        .catch(() => []),
      fetch("/api/v1/contacts/personal", { signal: controller.signal })
        .then((r) => (r.ok ? r.json() : { contacts: [] }))
        .catch(() => ({ contacts: [] })),
      fetch("/api/v1/directory", { signal: controller.signal })
        .then((r) => (r.ok ? r.json() : { users: [] }))
        .catch(() => ({ users: [] })),
      fetch("/api/v1/mail/distribution-lists", { signal: controller.signal })
        .then((r) => (r.ok ? r.json() : { distributionLists: [] }))
        .catch(() => ({ distributionLists: [] })),
    ]).then(([carddavCards, contactsData, dirData, distListData]) => {
      if (controller.signal.aborted) return;
      const byEmail = new Map<string, RecipientSuggestion>();

      for (const card of carddavCards) {
        const emails =
          Array.isArray(card.emails) && card.emails.length > 0
            ? card.emails
            : card.email
              ? [card.email]
              : [];
        for (const rawEmail of emails) {
          const trimmed = rawEmail.trim();
          if (trimmed && !byEmail.has(trimmed.toLowerCase())) {
            byEmail.set(trimmed.toLowerCase(), {
              email: trimmed,
              displayName: card.fullName?.trim() || trimmed,
              source: "contact",
            });
          }
        }
      }

      const contacts = (
        contactsData as { contacts?: Array<{ email: string; displayName?: string }> }
      ).contacts;
      if (Array.isArray(contacts)) {
        for (const c of contacts) {
          if (c.email && !byEmail.has(c.email.toLowerCase())) {
            byEmail.set(c.email.toLowerCase(), {
              email: c.email,
              displayName: c.displayName || c.email,
              source: "contact",
            });
          }
        }
      }

      const users = (dirData as { users?: Array<{ email: string; displayName?: string }> }).users;
      if (Array.isArray(users)) {
        for (const u of users) {
          if (u.email && !byEmail.has(u.email.toLowerCase())) {
            byEmail.set(u.email.toLowerCase(), {
              email: u.email,
              displayName: u.displayName || u.email,
              source: "directory",
            });
          }
        }
      }

      const distLists = (
        distListData as {
          distributionLists?: Array<{ address?: string; displayName?: string }>;
        }
      ).distributionLists;
      if (Array.isArray(distLists)) {
        for (const list of distLists) {
          if (list.address) {
            byEmail.set(list.address.toLowerCase(), {
              email: list.address,
              displayName: list.displayName || list.address,
              source: "list",
            });
          }
        }
      }

      setRecipientSuggestions(Array.from(byEmail.values()));
    });

    // 3. Saved Templates
    void fetch(`/api/v1/mail/templates?mailboxId=${encodeURIComponent(resolvedMailboxId)}`, {
      signal: controller.signal,
    })
      .then(async (res) => {
        if (!res.ok || controller.signal.aborted) return;
        const data = (await res.json()) as { templates?: EmailTemplateView[] };
        if (Array.isArray(data.templates)) {
          setComposeTemplates(data.templates);
        }
      })
      .catch(() => {});

    // 4. Mailbox Signature auto-append (once per fresh compose session)
    if (!signatureAppliedForSessionRef.current) {
      void fetch(`/api/v1/mail/settings?mailboxId=${encodeURIComponent(resolvedMailboxId)}`, {
        signal: controller.signal,
      })
        .then(async (res) => {
          if (!res.ok || controller.signal.aborted || signatureAppliedForSessionRef.current) return;
          const data = (await res.json()) as {
            settings?: {
              signatureEnabled?: boolean;
              signatureText?: string;
              signatureHtml?: string;
            };
          };
          const sigEnabled = data.settings?.signatureEnabled ?? false;
          const sigText = (data.settings?.signatureText ?? "").trim();
          const sigHtml = (data.settings?.signatureHtml ?? "").trim();
          if (!sigEnabled || (!sigText && !sigHtml)) return;

          signatureAppliedForSessionRef.current = true;
          setComposeBody((prev) => {
            if (prev.includes(sigText) && sigText.length > 0) return prev;
            const sep = prev.trim().length > 0 ? "\n\n--\n" : "\n\n--\n";
            return `${prev}${sep}${sigText}`;
          });
          setComposeHtml((prev) => {
            const sigBlock = sigHtml
              ? `<p><br></p><p>--</p>${sigHtml}`
              : `<p><br></p><p>--<br>${escapeHtmlText(sigText).replaceAll("\n", "<br>")}</p>`;
            if (prev.includes(sigText) && sigText.length > 0) return prev;
            return prev ? `${prev}${sigBlock}` : sigBlock;
          });
        })
        .catch(() => {});
    }

    return () => controller.abort();
  }, [composeOpen, resolvedMailboxId]);

  // Debounced 2s Draft Autosave with optimistic concurrency (HTTP 409 conflict banner)
  const saveDraftNow = useCallback(
    async (overrideExpectedRevision?: number) => {
      if (!composeOpen || composeSending) return;
      const readyAttachmentIds = composeAttachments
        .filter((a) => a.status === "ready" && a.id)
        .map((a) => a.id as string);
      const hasContent =
        composeTo.trim().length > 0 ||
        composeCc.trim().length > 0 ||
        composeBcc.trim().length > 0 ||
        composeSubject.trim().length > 0 ||
        composeBody.trim().length > 0 ||
        readyAttachmentIds.length > 0;
      if (!hasContent) return;

      setComposeDraftStatus("saving");
      try {
        const res = await fetch("/api/v1/mail/drafts", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            mailboxId: resolvedMailboxId,
            ...(composeDraftId ? { draftId: composeDraftId } : {}),
            expectedRevision: overrideExpectedRevision ?? composeDraftRevision,
            ...(composeFrom ? { fromAddress: composeFrom } : {}),
            to: parseValidEmailList(composeTo),
            cc: parseValidEmailList(composeCc),
            bcc: parseValidEmailList(composeBcc),
            subject: composeSubject,
            text: composeBody,
            ...(composeHtml ? { html: composeHtml } : {}),
            ...(composeInReplyTo ? { inReplyTo: composeInReplyTo } : {}),
            references: composeReferences,
            attachmentIds: readyAttachmentIds,
            ...(composeScheduledAt
              ? { scheduledAt: new Date(composeScheduledAt).toISOString() }
              : {}),
          }),
        });

        if (res.status === 409) {
          const conflict = (await res.json().catch(() => null)) as {
            currentRevision?: number;
          } | null;
          setComposeDraftConflictRev(conflict?.currentRevision ?? composeDraftRevision + 1);
          setComposeDraftStatus("conflict");
          setComposeDirty(false);
          return;
        }

        if (res.ok) {
          const data = (await res.json()) as {
            draft?: { id: string; version?: number; revision?: number };
          };
          if (data.draft) {
            setComposeDraftId(data.draft.id);
            setComposeDraftRevision(
              data.draft.version ?? data.draft.revision ?? composeDraftRevision + 1,
            );
          }
          setComposeDraftConflictRev(null);
          setComposeDraftStatus("saved");
          setComposeDirty(false);
        } else {
          setComposeDraftStatus("error");
        }
      } catch {
        setComposeDraftStatus("error");
      }
    },
    [
      composeOpen,
      composeSending,
      composeAttachments,
      composeTo,
      composeCc,
      composeBcc,
      composeSubject,
      composeBody,
      composeHtml,
      composeFrom,
      composeInReplyTo,
      composeReferences,
      composeDraftId,
      composeDraftRevision,
      composeScheduledAt,
      resolvedMailboxId,
    ],
  );

  useEffect(() => {
    if (!composeOpen || !composeDirty || composeSending || composeDraftStatus === "conflict") {
      return;
    }
    const timer = window.setTimeout(() => {
      void saveDraftNow();
    }, 2000);
    return () => window.clearTimeout(timer);
  }, [composeOpen, composeDirty, composeSending, composeDraftStatus, saveDraftNow]);

  async function handleReloadLatestDraft() {
    if (!composeDraftId) return;
    try {
      const res = await fetch(
        `/api/v1/mail/drafts/${encodeURIComponent(composeDraftId)}?mailboxId=${encodeURIComponent(resolvedMailboxId)}`,
      );
      if (!res.ok) {
        notify("Could not reload latest draft.", "error");
        return;
      }
      const data = (await res.json()) as {
        draft?: {
          id: string;
          version?: number;
          revision?: number;
          fromAddress?: string;
          to?: string[];
          cc?: string[];
          bcc?: string[];
          subject?: string;
          textBody?: string;
          text?: string;
          htmlBody?: string | null;
          html?: string;
        };
      };
      if (!data.draft) return;
      setComposeFrom(data.draft.fromAddress ?? composeFrom);
      setComposeTo((data.draft.to ?? []).join(", "));
      setComposeCc((data.draft.cc ?? []).join(", "));
      setComposeBcc((data.draft.bcc ?? []).join(", "));
      setComposeSubject(data.draft.subject ?? "");
      setComposeBody(data.draft.textBody ?? data.draft.text ?? "");
      setComposeHtml(data.draft.htmlBody ?? data.draft.html ?? "");
      setComposeDraftRevision(data.draft.version ?? data.draft.revision ?? composeDraftRevision);
      setComposeDraftConflictRev(null);
      setComposeDraftStatus("saved");
      setComposeDirty(false);
      notify("Reloaded latest draft revision.", "info");
    } catch {
      notify("Could not reload latest draft.", "error");
    }
  }

  async function handleAttachFiles(e: ChangeEvent<HTMLInputElement>) {
    const files = Array.from(e.target.files ?? []);
    e.target.value = "";
    if (files.length === 0) return;

    let runningAttachmentBytes = composeAttachments
      .filter((att) => att.status !== "error")
      .reduce((sum, att) => sum + (att.sizeBytes ?? 0), 0);
    const oversizedQueue: File[] = [];

    for (const file of files) {
      if (file.size > FILE_SHARE_LIMITS.maxShareBytes) {
        notify(
          `"${file.name}" (${formatStorageBytes(file.size)}) exceeds the 100 MB maximum shared link size.`,
          "error",
        );
        continue;
      }

      if (
        file.size > FILE_SHARE_LIMITS.mailDropSingleThresholdBytes ||
        runningAttachmentBytes + file.size > FILE_SHARE_LIMITS.mailDropTotalThresholdBytes
      ) {
        oversizedQueue.push(file);
        continue;
      }

      runningAttachmentBytes += file.size;
      const clientId = `att-${crypto.randomUUID()}`;

      setComposeAttachments((prev) => [
        ...prev,
        {
          clientId,
          filename: file.name,
          sizeBytes: file.size,
          mimeType: file.type || "application/octet-stream",
          status: "uploading",
        },
      ]);

      try {
        const contentBase64 = await fileToBase64(file);
        const res = await fetch("/api/v1/mail/attachments", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            mailboxId: resolvedMailboxId,
            ...(composeDraftId ? { draftId: composeDraftId } : {}),
            filename: file.name,
            mimeType: file.type || "application/octet-stream",
            contentBase64,
          }),
        });
        if (!res.ok) {
          const err = (await res.json().catch(() => null)) as { error?: string } | null;
          throw new Error(err?.error ?? "Upload failed");
        }
        const uploaded = (await res.json()) as { id: string; sizeBytes?: number };
        setComposeAttachments((prev) =>
          prev.map((item) =>
            item.clientId === clientId
              ? {
                  ...item,
                  id: uploaded.id,
                  sizeBytes: uploaded.sizeBytes ?? item.sizeBytes,
                  status: "ready",
                }
              : item,
          ),
        );
        setComposeDirty(true);
      } catch (err) {
        const message = err instanceof Error ? err.message : "Upload failed";
        setComposeAttachments((prev) =>
          prev.map((item) =>
            item.clientId === clientId ? { ...item, status: "error", error: message } : item,
          ),
        );
        notify(`Failed to attach "${file.name}": ${message}`, "error");
      }
    }

    if (oversizedQueue.length > 0) {
      setPendingLargeMailFiles((prev) => {
        if (prev.length === 0) {
          setLargeMailExpiry("7d");
          setLargeMailPasscode("");
          setLargeMailShowPasscode(false);
          setLargeMailError(null);
        }
        return [...prev, ...oversizedQueue];
      });
    }
  }

  function handleCloseCompose() {
    if (composeDirty && !composeSending && composeDraftStatus !== "conflict") {
      void saveDraftNow();
    }
    setComposeOpen(false);
    setComposeMinimized(false);
  }

  function handleSkipLargeMailFile() {
    if (largeMailUploading) return;
    setPendingLargeMailFiles((prev) => prev.slice(1));
    setLargeMailPasscode("");
    setLargeMailShowPasscode(false);
    setLargeMailExpiry("7d");
    setLargeMailError(null);
  }

  function handleCloseLargeMailModal() {
    if (largeMailUploading) return;
    setPendingLargeMailFiles([]);
    setLargeMailPasscode("");
    setLargeMailShowPasscode(false);
    setLargeMailExpiry("7d");
    setLargeMailError(null);
  }

  async function handleUploadLargeMailShare(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const currentFile = pendingLargeMailFiles[0];
    if (!currentFile || largeMailUploading) return;

    const trimmedPasscode = largeMailPasscode.trim();
    if (trimmedPasscode.length > FILE_SHARE_LIMITS.maxPasscodeLength) {
      setLargeMailError(
        `Passcode cannot exceed ${FILE_SHARE_LIMITS.maxPasscodeLength} characters.`,
      );
      return;
    }

    setLargeMailUploading(true);
    setLargeMailError(null);

    try {
      const formData = new FormData();
      formData.append("file", currentFile);
      formData.append("expiresIn", largeMailExpiry);
      if (trimmedPasscode.length > 0) {
        formData.append("passcode", trimmedPasscode);
      }
      if (resolvedMailboxId) {
        formData.append("mailboxId", resolvedMailboxId);
      }

      const res = await fetch("/api/v1/shares", {
        method: "POST",
        headers: { Accept: "application/json" },
        body: formData,
      });

      const data = (await res.json().catch(() => null)) as {
        share?: FileShareView;
        shareUrl?: string;
        token?: string;
        error?: string;
      } | null;

      if (!res.ok || !data?.share || !data.shareUrl) {
        const message = data?.error ?? "Unable to upload file and create download link.";
        setLargeMailError(message);
        notify(message, "error");
        return;
      }

      const uploadedShare = data.share;
      const filename = uploadedShare.filename || currentFile.name;
      const resolvedShareUrl = data.shareUrl.startsWith("http")
        ? data.shareUrl
        : `${window.location.origin}${data.shareUrl.startsWith("/") ? data.shareUrl : `/${data.shareUrl}`}`;
      const sizeText = formatStorageBytes(uploadedShare.sizeBytes || currentFile.size);
      const expiryLabel = uploadedShare.expiresAt
        ? ` · expires ${new Intl.DateTimeFormat(undefined, { dateStyle: "medium" }).format(
            new Date(uploadedShare.expiresAt),
          )}`
        : " · never expires";
      const passcodeNote = uploadedShare.hasPasscode ? " · passcode required" : "";

      const htmlBlock = `<p><strong>Shared file:</strong> <a href="${escapeHtmlText(resolvedShareUrl)}">${escapeHtmlText(filename)}</a> (${escapeHtmlText(sizeText)}${escapeHtmlText(expiryLabel)}${escapeHtmlText(passcodeNote)})</p>`;
      const plainBlock = `Shared file: ${filename} (${sizeText}${expiryLabel}${passcodeNote})\nDownload: ${resolvedShareUrl}`;

      const nextBody = composeBody.trimEnd()
        ? `${composeBody.trimEnd()}\n\n${plainBlock}\n`
        : `${plainBlock}\n`;
      const existingHtml = composeHtml.trim()
        ? composeHtml
        : composeBody.trim()
          ? composeBody
              .replace(/\r\n/g, "\n")
              .split("\n")
              .map((line) => (line.length > 0 ? `<p>${escapeHtmlText(line)}</p>` : "<p></p>"))
              .join("")
          : "";
      const nextHtml = existingHtml ? `${existingHtml}${htmlBlock}` : htmlBlock;

      setComposeBody(nextBody);
      setComposeHtml(nextHtml);
      setComposeDirty(true);
      notify(`Uploaded ${filename} and inserted download link.`, "success");

      setPendingLargeMailFiles((prev) => prev.slice(1));
      setLargeMailPasscode("");
      setLargeMailShowPasscode(false);
      setLargeMailExpiry("7d");
      setLargeMailError(null);
    } catch {
      const message = "Network error while uploading shared file. Please try again.";
      setLargeMailError(message);
      notify(message, "error");
    } finally {
      setLargeMailUploading(false);
    }
  }

  function handleInsertTemplate(templateId: string) {
    setComposeSelectedTemplateId(templateId);
    const tpl = composeTemplates.find((t) => t.id === templateId);
    if (!tpl) return;
    if (!composeSubject.trim() && tpl.subject) {
      setComposeSubject(tpl.subject);
    }
    const nextText = composeBody.trim() ? `${tpl.textBody}\n\n${composeBody}` : tpl.textBody;
    const tplHtml =
      tpl.htmlBody && tpl.htmlBody.trim().length > 0
        ? tpl.htmlBody
        : `<p>${escapeHtmlText(tpl.textBody).replaceAll("\n", "<br>")}</p>`;
    const nextHtml = composeHtml.trim() ? `${tplHtml}${composeHtml}` : tplHtml;
    setComposeBody(nextText);
    setComposeHtml(nextHtml);
    setComposeDirty(true);
    setComposeSelectedTemplateId("");
    notify(`Inserted template "${tpl.name}".`, "info");
  }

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
        setMobileMoreOpen(false);
        return;
      }
      if (
        mailPrefs.keyboardShortcutsEnabled &&
        !inInput &&
        !e.metaKey &&
        !e.ctrlKey &&
        !e.altKey &&
        e.key.toLowerCase() === "c"
      ) {
        e.preventDefault();
        openCompose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [openCompose, mailPrefs.keyboardShortcutsEnabled]);

  // Hide mobile bottom navigation while typing in text inputs or while an on-screen keyboard is open
  useEffect(() => {
    let blurTimer: number | null = null;

    const clearBlurTimer = () => {
      if (blurTimer !== null) {
        window.clearTimeout(blurTimer);
        blurTimer = null;
      }
    };

    const isMobileViewport = () => window.innerWidth < 768;

    const isVisualKeyboardVisible = () => {
      const vv = window.visualViewport;
      return Boolean(vv && isMobileViewport() && window.innerHeight - vv.height > 120);
    };

    const handleFocusIn = (event: FocusEvent) => {
      if (!isMobileViewport()) return;
      if (isTextEditableElement(event.target)) {
        clearBlurTimer();
        setMobileMoreOpen(false);
        setMobileKeyboardOpen(true);
      }
    };

    const handleFocusOut = () => {
      clearBlurTimer();
      // Delay restoring the bottom bar slightly so tapping Send/Submit never shifts mid-tap
      // and moving between fields with iOS keyboard arrows never flickers.
      blurTimer = window.setTimeout(() => {
        blurTimer = null;
        if (!isTextEditableElement(document.activeElement) && !isVisualKeyboardVisible()) {
          setMobileKeyboardOpen(false);
        }
      }, 180);
    };

    const handleViewportResize = () => {
      if (!isMobileViewport()) {
        clearBlurTimer();
        setMobileKeyboardOpen(false);
        return;
      }
      if (isVisualKeyboardVisible()) {
        clearBlurTimer();
        setMobileKeyboardOpen(true);
        return;
      }
      if (!isTextEditableElement(document.activeElement)) {
        clearBlurTimer();
        setMobileKeyboardOpen(false);
      }
    };

    document.addEventListener("focusin", handleFocusIn, true);
    document.addEventListener("focusout", handleFocusOut, true);
    window.visualViewport?.addEventListener("resize", handleViewportResize);
    window.addEventListener("resize", handleViewportResize);

    return () => {
      clearBlurTimer();
      document.removeEventListener("focusin", handleFocusIn, true);
      document.removeEventListener("focusout", handleFocusOut, true);
      window.visualViewport?.removeEventListener("resize", handleViewportResize);
      window.removeEventListener("resize", handleViewportResize);
    };
  }, []);

  async function handleSignOut() {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await fetch("/api/v1/auth/logout", {
        method: "POST",
        credentials: "include",
      });
    } catch {
      // Redirect to login even if logout request fails
    } finally {
      if (typeof window !== "undefined") {
        window.location.assign("/login");
      }
    }
  }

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
      notify(
        "Web Push is not supported in this browser — using in-app notifications fallback.",
        "warning",
      );
      return;
    }

    let vapidPublicKey = workspace?.push.vapidPublicKey ?? null;
    let pushConfigured = Boolean(workspace?.push.configured && vapidPublicKey);

    try {
      const keyRes = await fetch("/api/v1/push/vapid-public-key");
      if (keyRes.ok) {
        const keyData = (await keyRes.json()) as {
          configured?: boolean;
          publicKey?: string | null;
        };
        pushConfigured = Boolean(keyData.configured && keyData.publicKey);
        vapidPublicKey = keyData.publicKey ?? vapidPublicKey;
      }
    } catch {
      // Fall back to workspace payload push state
    }

    if (!pushConfigured || !vapidPublicKey) {
      notify(
        "VAPID push keys not configured in this environment — in-app notifications remain active.",
        "warning",
      );
      return;
    }

    const perm = await Notification.requestPermission();
    if (perm !== "granted") {
      notify("Notification permission was not granted.", "warning");
      return;
    }

    try {
      const reg = await navigator.serviceWorker.ready;
      if (!reg?.pushManager) {
        notify(
          "PushManager unavailable in this browser context — using in-app notifications fallback.",
          "warning",
        );
        return;
      }

      let subscription = await reg.pushManager.getSubscription();
      if (!subscription) {
        subscription = await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: urlBase64ToUint8Array(vapidPublicKey),
        });
      }

      const json = subscription.toJSON();
      const p256dh = json.keys?.p256dh;
      const auth = json.keys?.auth;
      if (!subscription.endpoint || !p256dh || !auth) {
        notify(
          "Browser returned an incomplete push subscription — using in-app notifications.",
          "warning",
        );
        return;
      }

      const subRes = await fetch("/api/v1/push/subscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          endpoint: subscription.endpoint,
          keys: { p256dh, auth },
        }),
      });
      if (!subRes.ok) {
        const err = (await subRes.json().catch(() => null)) as { error?: string } | null;
        notify(err?.error ?? "Failed to register push subscription with server.", "error");
        return;
      }
      const subData = (await subRes.json().catch(() => null)) as { count?: number } | null;
      setPushSubscribed(true);
      if (typeof subData?.count === "number") {
        const nextCount = subData.count;
        setWorkspace((prev) =>
          prev ? { ...prev, push: { ...prev.push, subscriptionCount: nextCount } } : prev,
        );
      }
      notify("Web Push notifications enabled for this device.", "success");
    } catch {
      notify(
        "Could not subscribe to browser PushManager (HTTPS required in production) — using in-app notifications fallback.",
        "warning",
      );
    }
  }

  async function handleUpdateMessage(id: string, patch: Record<string, unknown>) {
    const params = new URLSearchParams();
    if (resolvedMailboxId) params.set("mailboxId", resolvedMailboxId);
    const qs = params.toString();
    const res = await fetch(
      `/api/v1/mail/messages/${encodeURIComponent(id)}${qs ? `?${qs}` : ""}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      },
    );
    if (res.ok) {
      await refreshMailSlice();
    }
  }

  async function handleSendMail(e: React.SyntheticEvent) {
    e.preventDefault();
    const toList = parseEmailList(composeTo);
    if (toList.length === 0 || !composeSubject.trim() || composeSending) return;
    if (composeAttachments.some((a) => a.status === "uploading")) {
      notify("Wait for attachments to finish uploading before sending.", "warning");
      return;
    }
    if (composeAttachments.some((a) => a.status === "error")) {
      notify("Remove failed attachments before sending.", "error");
      return;
    }

    setComposeSending(true);
    try {
      const ccList = parseEmailList(composeCc);
      const bccList = parseEmailList(composeBcc);
      const readyAttachmentIds = composeAttachments
        .filter((a) => a.status === "ready" && a.id)
        .map((a) => a.id as string);
      const scheduledIso = composeScheduledAt
        ? new Date(composeScheduledAt).toISOString()
        : undefined;

      const res = await fetch("/api/v1/mail/messages/send", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": `compose-${crypto.randomUUID()}`,
        },
        body: JSON.stringify({
          mailboxId: resolvedMailboxId,
          ...(composeFrom ? { fromAddress: composeFrom } : {}),
          to: toList,
          cc: ccList,
          bcc: bccList,
          subject: composeSubject.trim(),
          text: composeBody,
          ...(composeHtml.trim().length > 0 ? { html: composeHtml } : {}),
          ...(composeInReplyTo ? { inReplyTo: composeInReplyTo } : {}),
          references: composeReferences,
          attachmentIds: readyAttachmentIds,
          ...(composeDraftId ? { draftId: composeDraftId } : {}),
          ...(scheduledIso ? { scheduledAt: scheduledIso } : {}),
        }),
      });
      if (res.ok) {
        const sendResult = (await res.json().catch(() => null)) as {
          status?: string;
          deliveryState?: string;
          held?: boolean;
          reviewId?: string;
          dlpReviewId?: string;
          reason?: string;
          sendJobId?: string;
          messageId?: string;
          scheduledAt?: string | null;
          queued?: boolean;
        } | null;

        const submittedSubject = composeSubject.trim();
        setComposeOpen(false);
        setComposeMinimized(false);
        resetComposeState();
        await refreshMailSlice();
        void refreshMailboxes();

        const isDlpHeld =
          res.status === 202 ||
          sendResult?.status === "awaiting_dlp" ||
          sendResult?.deliveryState === "pending_review" ||
          Boolean(sendResult?.held) ||
          Boolean(sendResult?.reviewId) ||
          Boolean(sendResult?.dlpReviewId);

        if (isDlpHeld) {
          const reviewId = sendResult?.reviewId ?? sendResult?.dlpReviewId;
          setDlpHoldBanner({
            subject: submittedSubject,
            ...(sendResult?.reason ? { reason: sendResult.reason } : {}),
            ...(reviewId ? { reviewId } : {}),
          });
          notify("Message held for DLP compliance review — not yet sent", "info");
        } else {
          setDlpHoldBanner(null);
          if (sendResult?.sendJobId) {
            const jobScheduledAt = sendResult.scheduledAt ?? scheduledIso ?? null;
            setPendingSendJobs((prev) => [
              {
                jobId: sendResult.sendJobId as string,
                ...(sendResult.messageId ? { messageId: sendResult.messageId } : {}),
                subject: submittedSubject,
                to: toList,
                scheduledAt: jobScheduledAt,
                status: jobScheduledAt ? "scheduled" : "pending",
              },
              ...prev.filter((j) => j.jobId !== sendResult.sendJobId),
            ]);
          }
          notify(scheduledIso ? "Message scheduled." : "Message sent.", "success");
        }
      } else {
        const err = (await res.json().catch(() => null)) as { error?: string } | null;
        notify(err?.error ?? "Failed to send message — verify recipient email address.", "error");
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
    if (!res.ok) {
      const errData = (await res.json().catch(() => null)) as { error?: string } | null;
      throw new Error(
        errData?.error ??
          "Couldn't add the agent to this channel. Check your connection and try again.",
      );
    }
    await Promise.all([refreshChatSlice([channelId]), refreshAgentsSlice()]);
    notify(
      visibility === "all-messages"
        ? "Added agent to channel (all messages)."
        : "Added agent to channel (mentions only).",
    );
  }

  async function handleRemoveAgent(channelId: string, agentId: string) {
    const res = await fetch(`/api/v1/chat/channels/${channelId}/agents/${agentId}`, {
      method: "DELETE",
    });
    if (!res.ok) {
      const errData = (await res.json().catch(() => null)) as { error?: string } | null;
      throw new Error(errData?.error ?? "Couldn't remove the agent from this channel. Try again.");
    }
    await Promise.all([refreshChatSlice([channelId]), refreshAgentsSlice()]);
    notify("Agent removed from channel — access revoked immediately.");
  }

  async function handleToggleAgentPause(agentId: string, paused: boolean) {
    const res = await fetch(`/api/v1/agents/${agentId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paused }),
    });
    if (!res.ok) {
      const errData = (await res.json().catch(() => null)) as { error?: string } | null;
      throw new Error(errData?.error ?? "Couldn't update agent status. Refresh and try again.");
    }
    await refreshAgentsSlice();
    notify(paused ? "Agent paused." : "Agent resumed.");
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
    if (!res.ok) {
      const errData = (await res.json().catch(() => null)) as { error?: string } | null;
      throw new Error(
        errData?.error ??
          "Couldn't create agent identity. Check that the handle is unique and try again.",
      );
    }
    await refreshAgentsSlice();
    notify(`Created @${input.handle}. Add it to a channel to grant access.`);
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
      joinCall(data.meeting.id);
      notify(`Started video huddle: ${data.meeting.title}`);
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
    { id: "contacts", label: "Contacts", icon: Users, group: "main" },
    { id: "agents", label: "Agents", icon: Bot, group: "main" },
    { id: "calendar", label: "Calendar", icon: Calendar, group: "main" },
    { id: "meetings", label: "Meetings", icon: Video, group: "main" },
    { id: "apps", label: "Apps & SSO", icon: Grid, group: "main" },
    { id: "settings", label: "Settings", icon: Settings, group: "footer" },
    { id: "admin", label: "Admin", icon: Shield, group: "footer" },
  ];

  const activeMailbox = useMemo(
    () => liveMailboxes.find((m) => m.id === resolvedMailboxId) ?? liveMailboxes[0] ?? null,
    [liveMailboxes, resolvedMailboxId],
  );

  const userMailboxes: MailboxOption[] = useMemo(() => {
    if (liveMailboxes.length > 0) {
      return liveMailboxes.map((m) => ({
        id: m.id,
        address: m.primaryAddress,
        displayName: `${m.displayName} (${m.kind === "shared" ? "Shared" : "Personal"})`,
        kind: m.kind,
      }));
    }
    if (!workspace) return [];
    return [
      {
        id: "mb_primary",
        address: workspace.user.email,
        displayName: `${workspace.user.displayName} (Personal)`,
        kind: "personal",
      },
    ];
  }, [liveMailboxes, workspace]);

  const contactsMailboxes = useMemo(
    () =>
      userMailboxes.map((m) => ({
        id: m.id,
        primaryAddress: m.address,
        displayName: m.displayName,
      })),
    [userMailboxes],
  );

  const filteredRecipientSuggestions = useMemo(() => {
    if (!activeRecipientField) return [];
    const currentVal =
      activeRecipientField === "to"
        ? composeTo
        : activeRecipientField === "cc"
          ? composeCc
          : composeBcc;
    const token = getActiveRecipientToken(currentVal);
    if (!token) return [];
    return recipientSuggestions
      .filter(
        (s) => s.email.toLowerCase().includes(token) || s.displayName.toLowerCase().includes(token),
      )
      .slice(0, 8);
  }, [activeRecipientField, composeTo, composeCc, composeBcc, recipientSuggestions]);

  const displayAppName = branding?.appName || workspace?.appName || "Cockpit Tower";
  const displayPrimaryDomain =
    branding?.primaryDomain || workspace?.primaryDomain || "flycockpit.app";
  const headerLogoSrc =
    branding?.hasCustomLogo && branding.logoUrl && !logoLoadFailed
      ? branding.logoUrl
      : "/logos/tower.webp";

  const rawQuotaPct =
    activeMailbox?.quotaBytes && activeMailbox.quotaBytes > 0
      ? (activeMailbox.usedBytes / activeMailbox.quotaBytes) * 100
      : null;
  const quotaPct = rawQuotaPct !== null ? Math.round(rawQuotaPct) : null;

  return (
    /* FlyCockpit Single-Scroller Shell Contract: h-svh grid with rows auto 1fr auto */
    <div className="grid h-svh min-w-0 grid-rows-[auto_1fr_auto] overflow-hidden bg-background text-foreground">
      {/* Top Application Header */}
      <header
        data-app-header=""
        className="flex min-w-0 items-center justify-between gap-3 border-b border-border bg-card px-3 py-1.5 sm:px-4"
      >
        <div className="flex min-w-0 items-center gap-2.5">
          <img
            src={headerLogoSrc}
            alt={displayAppName}
            width={32}
            height={32}
            onError={() => setLogoLoadFailed(true)}
            className="size-8 shrink-0 rounded-md object-contain"
          />
          <div className="min-w-0">
            <span className="flex items-center gap-1.5 truncate text-sm font-semibold tracking-tight text-foreground">
              <span className="truncate">{displayAppName}</span>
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
              {displayPrimaryDomain} · FlyCockpit Suite
            </span>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <div className="hidden sm:block">
            <Button
              variant="ghost"
              size="touch"
              onClick={() => setCmdOpen(true)}
              aria-label="Open command palette"
              className="border border-border bg-muted/45 px-3 text-muted-foreground hover:bg-muted/80 hover:text-foreground"
            >
              <Search className="size-3.5 text-muted-foreground" aria-hidden="true" />
              <span>Jump or search…</span>
              <kbd className="ms-1 rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[10px] font-medium text-muted-foreground">
                ⌘{"\u00A0"}K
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
            onClick={() => void handleEnablePush()}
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
          <a
            href={buildWorkspacePath({ section: "settings", settingsTab })}
            onClick={(e) => {
              if (isModifiedLinkClick(e)) return;
              e.preventDefault();
              navigateWorkspace({ section: "settings", settingsTab });
            }}
            aria-label="Open settings and account preferences"
            title="Open Settings & Connections"
            className={cn(
              "hidden min-h-11 cursor-pointer items-center gap-2 rounded-lg px-2.5 py-1.5 no-underline transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:flex",
              section === "settings"
                ? "bg-accent text-foreground"
                : "text-foreground hover:bg-muted/70",
            )}
          >
            <div className="flex size-6 items-center justify-center rounded-full bg-primary text-[11px] font-semibold text-primary-foreground">
              {getInitials(workspace?.user.displayName ?? "Account")}
            </div>
            <span className="max-w-28 truncate text-xs font-medium text-foreground">
              {workspace?.user.displayName ?? "Account"}
            </span>
          </a>
          <button
            type="button"
            disabled={signingOut}
            onClick={() => void handleSignOut()}
            aria-label="Sign out"
            title="Sign out"
            className="hidden min-h-11 min-w-11 cursor-pointer items-center justify-center gap-1.5 rounded-lg px-2.5 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:bg-muted/70 hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50 md:inline-flex"
          >
            <LogOut className="size-3.5 shrink-0" aria-hidden="true" />
            <span className="hidden lg:inline">{signingOut ? "Signing out…" : "Sign Out"}</span>
          </button>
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
              sidebarCollapsed ? "w-16" : "w-56",
            )}
          >
            {/* Compact Sidebar Header: Mailbox Switcher + Collapse Toggle */}
            <div
              className={cn(
                "flex items-center gap-1 px-2 pt-2 pb-1.5",
                sidebarCollapsed ? "justify-center" : "justify-between",
              )}
            >
              {!sidebarCollapsed && liveMailboxes.length > 0 ? (
                <div className="min-w-0 flex-1">
                  {liveMailboxes.length > 1 ? (
                    <select
                      aria-label="Active mailbox"
                      value={resolvedMailboxId}
                      onChange={(e) => handleSelectMailbox(e.target.value)}
                      className="min-h-9 w-full rounded-md border border-border bg-card px-2 text-xs font-medium text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                    >
                      {liveMailboxes.map((mbx) => (
                        <option key={mbx.id} value={mbx.id}>
                          {mbx.primaryAddress} ({mbx.kind})
                        </option>
                      ))}
                    </select>
                  ) : (
                    <p
                      title={activeMailbox?.primaryAddress}
                      className="truncate ps-1.5 text-xs font-medium text-foreground"
                    >
                      {activeMailbox?.primaryAddress}
                    </p>
                  )}
                </div>
              ) : null}
              <Button
                variant="ghost"
                size="icon-touch"
                aria-pressed={sidebarCollapsed}
                aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
                onClick={() => setSidebarCollapsed((v) => !v)}
                className="text-muted-foreground hover:text-foreground"
              >
                <PanelLeft className="size-4" aria-hidden="true" />
              </Button>
            </div>

            {/* Quiet Storage Meter */}
            {!sidebarCollapsed && activeMailbox && (
              <div className="mx-3 mb-2 space-y-1">
                <div className="flex items-center justify-between gap-1.5 text-[11px] tabular-nums text-muted-foreground">
                  <span className="inline-flex items-center gap-1 truncate">
                    <HardDrive className="size-3 shrink-0" aria-hidden="true" />
                    <span>
                      {formatStorageBytes(activeMailbox.usedBytes)}
                      {activeMailbox.quotaBytes
                        ? ` / ${formatStorageBytes(activeMailbox.quotaBytes)}`
                        : ""}
                    </span>
                  </span>
                  {quotaPct !== null && (
                    <span
                      className={cn(
                        "font-medium",
                        quotaPct >= 90
                          ? "text-destructive"
                          : quotaPct >= 75
                            ? "text-state-warning"
                            : "text-muted-foreground",
                      )}
                    >
                      {quotaPct}%
                    </span>
                  )}
                </div>
                {quotaPct !== null && (
                  <div className="h-1 w-full overflow-hidden rounded-full bg-border/80">
                    <div
                      className={cn(
                        "h-full rounded-full transition-[width] duration-200",
                        quotaPct >= 90
                          ? "bg-destructive"
                          : quotaPct >= 75
                            ? "bg-state-warning"
                            : "bg-primary/65",
                      )}
                      style={{ width: `${Math.min(100, Math.max(2, quotaPct))}%` }}
                    />
                  </div>
                )}
              </div>
            )}

            <nav className="flex flex-1 flex-col gap-0.5 px-2 pb-3" aria-label="Workspace sections">
              {(["main", "footer"] as const).map((group) => (
                <div
                  key={group}
                  className={cn(
                    "flex flex-col gap-0.5",
                    sidebarCollapsed && "items-center",
                    group === "footer" && "mt-auto border-t border-sidebar-border pt-2",
                  )}
                >
                  {navItems
                    .filter((item) => item.group === group)
                    .map((item) => {
                      const active = section === item.id;
                      const Icon = item.icon;
                      const targetRoute: Partial<ParsedWorkspaceRoute> =
                        item.id === "mail"
                          ? { section: "mail", mailFolder: activeFolder }
                          : item.id === "chat"
                            ? {
                                section: "chat",
                                ...(activeChatChannel ? { chatChannel: activeChatChannel } : {}),
                              }
                            : item.id === "settings"
                              ? { section: "settings", settingsTab }
                              : item.id === "admin"
                                ? { section: "admin", adminTab }
                                : { section: item.id };
                      const href = buildWorkspacePath(targetRoute);
                      return (
                        <a
                          key={item.id}
                          href={href}
                          onClick={(e) => {
                            if (isModifiedLinkClick(e)) return;
                            e.preventDefault();
                            navigateWorkspace(targetRoute);
                          }}
                          aria-current={active ? "page" : undefined}
                          title={item.label}
                          className={cn(
                            "relative flex min-h-11 cursor-pointer items-center rounded-lg px-3 text-sm font-medium no-underline transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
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
                                <span className="ms-auto rounded-full bg-primary px-1.5 py-0.5 text-[10px] font-semibold tabular-nums text-primary-foreground">
                                  {item.badge}
                                </span>
                              ) : null}
                            </>
                          )}
                        </a>
                      );
                    })}
                </div>
              ))}
            </nav>
          </aside>

          {/* Content Column sized cleanly to --app-page-height */}
          <div className="flex min-h-0 min-w-0 max-w-full flex-1 flex-col">
            <div
              className={cn(
                "mx-auto flex w-full min-w-0 flex-1 flex-col px-3 pt-3 sm:px-5 sm:pt-3.5 [--app-page-height:calc(100cqh-1.75rem)]",
                section === "mail" || section === "chat" || section === "calendar"
                  ? "max-w-[1600px]"
                  : "max-w-7xl",
                // Chat and Mail bound themselves to the page height at lg so their
                // internal panes scroll instead of stretching <main> (the only
                // page scroller). Keep the pb/mobileKeyboardOpen ternary intact.
                section === "chat" && workspace
                  ? "h-[100cqh] max-h-[100cqh] overflow-hidden pb-2.5 md:pb-3.5"
                  : section === "mail" && workspace
                    ? "lg:h-[100cqh] lg:max-h-[100cqh] lg:overflow-hidden" +
                      (mobileKeyboardOpen ? " pb-2 md:pb-3.5" : " pb-8 md:pb-3.5")
                    : mobileKeyboardOpen
                      ? "pb-2 md:pb-3.5"
                      : "pb-8 md:pb-3.5",
              )}
            >
              {/* Room audio sinks for the WHOLE call, docked or not. Docking
                  unmounts the theater overlay — and with it every <audio>
                  element the stage owned — so the room went silent while the
                  user read mail or messages. One persistent set lives here
                  instead (the theater is told `audioSinksMode="external"`, so
                  no track is ever played twice) and docking cannot detach a
                  playing element, which also avoids a fresh autoplay attempt
                  when the theater comes back. */}
              {meetingActivation.audioSinksMounted && (
                <MeetingRoomAudioSinks session={meetingSession} />
              )}

              {/* Docked call banner — the PiP while the theater is minimised.
                  Gated on `activeCallId` (never on the workspace room snapshot,
                  which misses rooms created from the Meetings view or past the
                  first page) so docking can never orphan a live call. The room
                  session stays alive, so this only restores the overlay and the
                  canonical room URL. */}
              {callDocked && activeCallId && (
                <div
                  data-docked-call-banner
                  className="mb-3 flex shrink-0 flex-wrap items-center justify-between gap-2 rounded-xl border border-primary/35 bg-accent px-4 py-2.5"
                >
                  <div className="flex min-w-0 flex-wrap items-center gap-2 text-sm font-medium text-foreground">
                    <Radio className="size-4 text-state-success" aria-hidden="true" />
                    <span>In call: {activeMeetingTitle}</span>
                    <Badge tone="success">Cloudflare Realtime</Badge>
                    {dockedConsentWording && (
                      <span
                        role="status"
                        aria-live="polite"
                        data-consent-banner="docked"
                        className="min-w-0 text-xs font-medium text-destructive"
                      >
                        {dockedConsentWording}
                      </span>
                    )}
                  </div>
                  <div
                    data-docked-call-controls
                    className="flex min-w-0 max-w-full flex-wrap items-center gap-2"
                  >
                    {/* The theater's dock held Mic / Camera while the room was
                        on screen. Docking hid them, which left a live microphone
                        with no visible state and no way to mute it from the page
                        the user is actually looking at. */}
                    <Button
                      variant={dockedMicMuted ? "destructive" : "outline"}
                      size="sm"
                      aria-pressed={dockedMicMuted}
                      data-docked-mic-toggle
                      onClick={toggleDockedMic}
                      title={dockedMicMuted ? "Unmute microphone" : "Mute microphone"}
                    >
                      {dockedMicMuted ? (
                        <MicOff className="size-4" aria-hidden="true" />
                      ) : (
                        <Mic className="size-4" aria-hidden="true" />
                      )}
                      <span>{dockedMicMuted ? "Unmute" : "Mute"}</span>
                    </Button>
                    <Button
                      variant={dockedCamMuted ? "destructive" : "outline"}
                      size="sm"
                      aria-pressed={dockedCamMuted}
                      data-docked-camera-toggle
                      onClick={toggleDockedCamera}
                      title={dockedCamMuted ? "Start camera" : "Stop camera"}
                    >
                      {dockedCamMuted ? (
                        <VideoOff className="size-4" aria-hidden="true" />
                      ) : (
                        <Video className="size-4" aria-hidden="true" />
                      )}
                      <span>{dockedCamMuted ? "Start camera" : "Stop camera"}</span>
                    </Button>
                    {dockedSharing && (
                      <span
                        role="status"
                        data-docked-sharing-indicator
                        className="flex min-w-0 flex-wrap items-center gap-1.5 text-xs font-medium text-foreground"
                      >
                        <MonitorUp className="size-4 text-primary" aria-hidden="true" />
                        <span>Sharing your screen</span>
                        <Button variant="outline" size="sm" onClick={stopDockedSharing}>
                          Stop sharing
                        </Button>
                      </span>
                    )}
                    <Button variant="primary" size="touch" onClick={returnToCall}>
                      Return to call
                    </Button>
                    <Button
                      variant="destructive"
                      size="touch"
                      onClick={() => {
                        void meetingSession.actions.leave().finally(leaveActiveCall);
                      }}
                    >
                      Leave
                    </Button>
                  </div>
                </div>
              )}

              {/* 90% Warning / 100% Error Storage Quota Banner */}
              {activeMailbox?.quotaBytes && rawQuotaPct !== null && rawQuotaPct >= 90 && (
                <div
                  role="alert"
                  className={cn(
                    "mb-3 flex shrink-0 flex-wrap items-center justify-between gap-2 rounded-xl border px-4 py-2.5 text-xs",
                    rawQuotaPct >= 100
                      ? "border-destructive/40 bg-destructive/10 text-destructive"
                      : "border-state-warning/40 bg-state-warning-bg text-foreground",
                  )}
                >
                  <span className="flex items-center gap-2 font-medium">
                    <AlertTriangle
                      className={cn(
                        "size-4 shrink-0",
                        rawQuotaPct >= 100 ? "text-destructive" : "text-state-warning",
                      )}
                      aria-hidden="true"
                    />
                    <span>
                      {rawQuotaPct >= 100
                        ? `Mailbox storage quota reached (${formatStorageBytes(activeMailbox.usedBytes)} / ${formatStorageBytes(activeMailbox.quotaBytes)} — ${Math.round(rawQuotaPct)}%). Sending and receiving new mail may be restricted until space is freed.`
                        : `Mailbox storage is almost full (${formatStorageBytes(activeMailbox.usedBytes)} / ${formatStorageBytes(activeMailbox.quotaBytes)} — ${Math.round(rawQuotaPct)}%). Archive or purge old messages to avoid mail disruption.`}
                    </span>
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      navigateWorkspace({ section: "mail", mailFolder: "trashed" });
                    }}
                  >
                    Open Trash
                  </Button>
                </div>
              )}

              {/* Admin Mail Setup Readiness Banner */}
              {workspace && mailSetupBanner && !mailSetupBannerDismissed && (
                <div
                  role="status"
                  className="mb-2.5 grid shrink-0 grid-cols-[minmax(0,1fr)_auto] items-start gap-x-2 gap-y-2 rounded-lg border border-state-info/25 bg-state-info-bg px-3 py-2 text-xs text-foreground xl:flex xl:items-center xl:justify-between xl:gap-3 xl:px-3.5"
                >
                  <div className="flex min-w-0 items-start gap-2 xl:flex-1 xl:items-center">
                    <Info
                      className="mt-0.5 size-4 shrink-0 text-state-info xl:mt-0"
                      aria-hidden="true"
                    />
                    <span className="min-w-0 break-words leading-snug">
                      <strong className="font-medium">
                        Mail setup incomplete for {mailSetupBanner.primaryDomain}:
                      </strong>{" "}
                      {mailSetupBanner.missingTransport && mailSetupBanner.unverifiedDns
                        ? "No outbound mail transport is configured and primary domain DNS (MX/SPF/DMARC) is not yet verified."
                        : mailSetupBanner.missingTransport
                          ? "No outbound mail transport is configured yet — outbound email and verification codes cannot be sent."
                          : "Primary domain DNS records (MX/SPF/DMARC) are not yet verified."}
                    </span>
                  </div>
                  <button
                    type="button"
                    aria-label="Dismiss mail setup notice"
                    title="Dismiss mail setup notice"
                    onClick={() => setMailSetupBannerDismissed(true)}
                    className="-me-1.5 -mt-1.5 inline-flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors duration-150 hover:bg-background/60 hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring xl:order-3 xl:m-0 xl:min-h-8 xl:min-w-8"
                  >
                    <X className="size-4" aria-hidden="true" />
                  </button>
                  <a
                    href="/admin/domains"
                    onClick={(e) => {
                      if (isModifiedLinkClick(e)) return;
                      e.preventDefault();
                      navigateWorkspace({ section: "admin", adminTab: "domains" });
                    }}
                    className="col-span-2 inline-flex min-h-11 items-center justify-center rounded-md border border-primary/25 bg-card/90 px-3 py-1 text-center text-xs font-medium text-primary no-underline transition-colors duration-150 hover:bg-card focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring xl:order-2 xl:min-h-8 xl:shrink-0"
                  >
                    Finish Mail Setup: Configure Inbound DNS &amp; Outbound Transport
                  </a>
                </div>
              )}

              {/* Honest 202 awaiting_dlp Compliance Review Banner */}
              {dlpHoldBanner && (
                <div
                  role="status"
                  className="mb-3 flex shrink-0 items-start justify-between gap-2 rounded-xl border border-state-info/40 bg-state-info-bg px-3.5 py-2.5 text-xs text-foreground sm:items-center sm:px-4"
                >
                  <span className="flex min-w-0 flex-1 items-start gap-2 sm:items-center">
                    <Info
                      className="mt-0.5 size-4 shrink-0 text-state-info sm:mt-0"
                      aria-hidden="true"
                    />
                    <span className="min-w-0 break-words leading-relaxed">
                      <strong>Message held for DLP compliance review — not yet sent.</strong>
                      {dlpHoldBanner.subject ? ` ("${dlpHoldBanner.subject}")` : ""}
                      {dlpHoldBanner.reason ? ` ${dlpHoldBanner.reason}` : ""}
                      {dlpHoldBanner.reviewId ? ` · Review ID: ${dlpHoldBanner.reviewId}` : ""}
                    </span>
                  </span>
                  <button
                    type="button"
                    aria-label="Dismiss DLP review notice"
                    title="Dismiss DLP review notice"
                    onClick={() => setDlpHoldBanner(null)}
                    className="-me-1.5 -mt-1.5 inline-flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring sm:m-0"
                  >
                    <X className="size-4" aria-hidden="true" />
                  </button>
                </div>
              )}

              {!workspace ? (
                workspaceLoadError ? (
                  <div
                    role="alert"
                    className="mx-auto my-12 flex max-w-md flex-col items-center gap-3 rounded-xl border border-border bg-card p-6 text-center shadow-xs"
                  >
                    <AlertTriangle className="size-7 text-state-warning" aria-hidden="true" />
                    <div className="space-y-1">
                      <h2 className="text-base font-semibold text-foreground">
                        Unable to load workspace
                      </h2>
                      <p className="text-xs text-muted-foreground">{workspaceLoadError.message}</p>
                    </div>
                    <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                      <Button
                        variant="primary"
                        size="touch"
                        disabled={workspaceRetrying}
                        onClick={() => {
                          setWorkspaceRetrying(true);
                          void refreshWorkspace().finally(() => setWorkspaceRetrying(false));
                        }}
                      >
                        <RefreshCw
                          className={cn("size-4", workspaceRetrying && "animate-spin")}
                          aria-hidden="true"
                        />
                        <span>{workspaceRetrying ? "Retrying…" : "Retry"}</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        disabled={signingOut}
                        onClick={() => void handleSignOut()}
                      >
                        <LogOut className="size-4" aria-hidden="true" />
                        <span>Sign Out &amp; Sign In</span>
                      </Button>
                    </div>
                  </div>
                ) : (
                  <div
                    role="status"
                    aria-live="polite"
                    className="flex min-h-[520px] flex-1 flex-col gap-3 md:h-[var(--app-page-height)]"
                  >
                    <span className="sr-only">Loading Cockpit Tower workspace…</span>
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex items-center gap-2">
                        <div className="h-9 w-20 animate-pulse rounded-lg bg-muted" />
                        <div className="h-9 w-20 animate-pulse rounded-lg bg-muted" />
                        <div className="hidden h-9 w-20 animate-pulse rounded-lg bg-muted sm:block" />
                      </div>
                      <div className="h-9 w-28 animate-pulse rounded-lg bg-muted" />
                    </div>
                    <div className="grid min-h-0 flex-1 grid-cols-1 overflow-hidden rounded-xl border border-border bg-card lg:grid-cols-[340px_1fr]">
                      <div className="space-y-3 border-border p-3.5 lg:border-e">
                        <div className="h-10 w-full animate-pulse rounded-lg bg-muted" />
                        {[0, 1, 2, 3, 4].map((row) => (
                          <div key={row} className="space-y-2 border-t border-border/60 pt-3">
                            <div className="flex items-center justify-between gap-2">
                              <div className="h-3.5 w-32 animate-pulse rounded bg-muted" />
                              <div className="h-3 w-12 animate-pulse rounded bg-muted/70" />
                            </div>
                            <div className="h-3.5 w-4/5 animate-pulse rounded bg-muted/80" />
                            <div className="h-3 w-3/5 animate-pulse rounded bg-muted/50" />
                          </div>
                        ))}
                      </div>
                      <div className="hidden flex-col gap-4 p-6 lg:flex">
                        <div className="h-6 w-2/5 animate-pulse rounded bg-muted" />
                        <div className="h-4 w-1/3 animate-pulse rounded bg-muted/70" />
                        <div className="mt-2 space-y-2.5 border-t border-border/60 pt-4">
                          <div className="h-3.5 w-full animate-pulse rounded bg-muted/60" />
                          <div className="h-3.5 w-11/12 animate-pulse rounded bg-muted/60" />
                          <div className="h-3.5 w-4/5 animate-pulse rounded bg-muted/50" />
                        </div>
                      </div>
                    </div>
                  </div>
                )
              ) : section === "mail" ? (
                <div className="flex min-h-[540px] flex-1 flex-col md:h-[var(--app-page-height)] lg:h-auto lg:min-h-0">
                  {liveMailboxes.length > 1 && (
                    <div className="mb-2.5 flex items-center gap-2 rounded-xl border border-border bg-card px-3 py-2 md:hidden">
                      <Mail className="size-4 shrink-0 text-primary" aria-hidden="true" />
                      <select
                        aria-label="Active mailbox (mobile)"
                        value={resolvedMailboxId}
                        onChange={(e) => handleSelectMailbox(e.target.value)}
                        className="min-h-11 min-w-0 flex-1 rounded-lg border border-input bg-background px-2.5 text-sm font-medium text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                      >
                        {liveMailboxes.map((mbx) => (
                          <option key={mbx.id} value={mbx.id}>
                            {mbx.primaryAddress} ({mbx.kind})
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                  <MailView
                    folders={workspace.mail.folders}
                    messages={workspace.mail.messages}
                    activeFolder={activeFolder}
                    activeMailboxId={resolvedMailboxId}
                    onSelectFolder={handleSelectFolder}
                    onOpenCompose={openCompose}
                    onUpdateMessage={handleUpdateMessage}
                    onRefreshMail={() => refreshMailSlice()}
                    onNotify={notify}
                    dark={dark}
                    conversationViewEnabled={mailPrefs.conversationViewEnabled}
                    keyboardShortcutsEnabled={mailPrefs.keyboardShortcutsEnabled}
                    onToggleConversationView={handleToggleConversationView}
                    hasMore={Boolean(mailNextCursor)}
                    loadingMore={mailLoadingMore}
                    onLoadMore={handleLoadMoreMail}
                    pendingSendJobs={pendingSendJobs}
                    onSendJobCancelled={(jobId) => {
                      setPendingSendJobs((prev) => prev.filter((j) => j.jobId !== jobId));
                    }}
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
                    <div className="flex min-h-0 flex-1 flex-col">
                      <ChatView
                        channels={workspace.chat.channels}
                        messagesByChannel={workspace.chat.messagesByChannel}
                        agents={workspace.agents}
                        activeChannelSlug={activeChatChannel}
                        onSelectChannelSlug={(slug) =>
                          navigateWorkspace({ section: "chat", chatChannel: slug })
                        }
                        onSendMessage={handleSendChat}
                        onInviteAgent={handleInviteAgent}
                        onRemoveAgent={handleRemoveAgent}
                        onStartHuddle={(ch) =>
                          handleCreateMeeting(
                            ch.kind === "dm" ? `${ch.name} Huddle` : `#${ch.name} Huddle`,
                            ch.id,
                          )
                        }
                        onJoinMeeting={joinCall}
                        onOpenAgents={() => navigateWorkspace({ section: "agents" })}
                        onChannelMessagesLoaded={handleChannelMessagesLoaded}
                        onNotify={notify}
                        currentUserId={workspace.user.id}
                        currentUserRole={workspace.user.role}
                      />
                    </div>
                  ) : section === "contacts" ? (
                    <ContactsView
                      mailboxes={contactsMailboxes}
                      onComposeTo={(email) => openCompose({ to: email })}
                    />
                  ) : section === "agents" ? (
                    <AgentsView
                      agents={workspace.agents}
                      onTogglePause={handleToggleAgentPause}
                      onCreateAgent={handleCreateAgent}
                      onNotify={notify}
                    />
                  ) : section === "calendar" || section === "meetings" ? (
                    <CalendarMeetingsView
                      mode={section}
                      events={workspace.calendarEvents}
                      meetings={workspace.meetings}
                      activeCallId={activeCallId}
                      onJoinCall={joinCall}
                      onCreateInstantMeeting={(title) => handleCreateMeeting(title)}
                    />
                  ) : section === "settings" ? (
                    <SettingsConnectionsView
                      user={workspace.user}
                      primaryDomain={workspace.primaryDomain}
                      mailboxes={userMailboxes}
                      activeMailboxId={resolvedMailboxId}
                      push={workspace.push}
                      imapGatewayHost={workspace.optionalGateways?.imapHost ?? null}
                      smtpGatewayHost={workspace.optionalGateways?.smtpHost ?? null}
                      activeTab={settingsTab}
                      onSelectTab={(tab) =>
                        navigateWorkspace({ section: "settings", settingsTab: tab })
                      }
                      onNavigateToAdminDomains={() =>
                        navigateWorkspace({ section: "admin", adminTab: "domains" })
                      }
                      onEnablePush={handleEnablePush}
                      onNotify={notify}
                    />
                  ) : (
                    <AppsAdminView
                      mode={section === "apps" ? "apps" : "admin"}
                      activeTab={adminTab}
                      onSelectTab={(tab) => navigateWorkspace({ section: "admin", adminTab: tab })}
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

      {/* Mobile Bottom Navigation (< 768px, 44px+ touch targets; hidden while typing) */}
      <nav
        data-bottom-nav=""
        data-keyboard-hidden={mobileKeyboardOpen ? "true" : "false"}
        aria-label="Mobile navigation"
        aria-hidden={mobileKeyboardOpen ? true : undefined}
        className={cn(
          "grid-cols-5 border-t border-border bg-card pb-[var(--safe-area-bottom)] md:hidden",
          mobileKeyboardOpen ? "hidden" : "grid",
        )}
      >
        {(
          [
            { id: "mail", label: "Mail", icon: Mail },
            { id: "chat", label: "Messages", icon: MessageSquare },
            { id: "calendar", label: "Calendar", icon: Calendar },
            { id: "meetings", label: "Calls", icon: Video },
          ] as const
        ).map((item) => {
          const active = !mobileMoreOpen && section === item.id;
          const Icon = item.icon;
          const targetRoute: Partial<ParsedWorkspaceRoute> =
            item.id === "mail"
              ? { section: "mail", mailFolder: activeFolder }
              : item.id === "chat"
                ? {
                    section: "chat",
                    ...(activeChatChannel ? { chatChannel: activeChatChannel } : {}),
                  }
                : { section: item.id };
          return (
            <a
              key={item.id}
              href={buildWorkspacePath(targetRoute)}
              onClick={(e) => {
                if (isModifiedLinkClick(e)) return;
                e.preventDefault();
                setMobileMoreOpen(false);
                navigateWorkspace(targetRoute);
              }}
              aria-current={active ? "page" : undefined}
              className={cn(
                "flex min-h-[3.75rem] cursor-pointer flex-col items-center justify-center gap-0.5 text-[11px] font-medium no-underline transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-ring",
                active ? "text-primary" : "text-muted-foreground",
              )}
            >
              <Icon className="size-4" aria-hidden="true" />
              <span>{item.label}</span>
            </a>
          );
        })}
        <button
          type="button"
          onClick={() => setMobileMoreOpen((v) => !v)}
          aria-expanded={mobileMoreOpen}
          aria-haspopup="dialog"
          aria-controls="mobile-more-sheet"
          className={cn(
            "flex min-h-[3.75rem] cursor-pointer flex-col items-center justify-center gap-0.5 text-[11px] font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-ring",
            mobileMoreOpen ||
              section === "contacts" ||
              section === "agents" ||
              section === "apps" ||
              section === "settings" ||
              section === "admin"
              ? "text-primary"
              : "text-muted-foreground",
          )}
        >
          <MoreHorizontal className="size-4" aria-hidden="true" />
          <span>More</span>
        </button>
      </nav>

      {/* Mobile "More" Workspace Navigation Sheet (< 768px) */}
      {mobileMoreOpen && (
        <div
          id="mobile-more-sheet"
          role="dialog"
          aria-modal="true"
          aria-label="More workspace sections"
          className="fixed inset-0 z-50 flex flex-col justify-end md:hidden"
        >
          <button
            type="button"
            aria-label="Close more sections menu"
            onClick={() => setMobileMoreOpen(false)}
            className="fixed inset-0 bg-black/50"
          />
          <div className="relative z-10 flex max-h-[85dvh] flex-col overflow-hidden rounded-t-2xl border-t border-border bg-card pb-[calc(var(--safe-area-bottom)+0.75rem)] shadow-2xl">
            <div className="mx-auto mt-2.5 mb-1 h-1 w-10 shrink-0 rounded-full bg-muted-foreground/30" />

            {/* User Profile Header */}
            <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
              <div className="flex min-w-0 flex-1 items-center gap-3">
                <div className="flex size-10 shrink-0 items-center justify-center rounded-full bg-primary text-sm font-semibold text-primary-foreground">
                  {getInitials(workspace?.user.displayName ?? "Account")}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="truncate text-sm font-semibold text-foreground">
                      {workspace?.user.displayName ?? "Cockpit Tower"}
                    </span>
                    {workspace?.user.role ? (
                      <Badge tone="primary">{workspace.user.role}</Badge>
                    ) : null}
                  </div>
                  {workspace?.user.email ? (
                    <p className="truncate text-xs text-muted-foreground">{workspace.user.email}</p>
                  ) : null}
                </div>
              </div>
              <button
                type="button"
                aria-label="Close more sections menu"
                onClick={() => setMobileMoreOpen(false)}
                className="inline-flex min-h-11 min-w-11 shrink-0 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
              >
                <X className="size-4" aria-hidden="true" />
              </button>
            </div>

            {/* Secondary Workspace Sections */}
            <nav
              aria-label="Additional workspace sections"
              className="min-h-0 flex-1 space-y-1 overflow-y-auto px-3 py-2.5"
            >
              {(
                [
                  {
                    id: "contacts",
                    label: "Contacts & Address Books",
                    icon: Users,
                    route: { section: "contacts" } as Partial<ParsedWorkspaceRoute>,
                  },
                  {
                    id: "agents",
                    label: "Agent Identities",
                    icon: Bot,
                    route: { section: "agents" } as Partial<ParsedWorkspaceRoute>,
                  },
                  {
                    id: "apps",
                    label: "Apps & SSO",
                    icon: Grid,
                    route: { section: "apps" } as Partial<ParsedWorkspaceRoute>,
                  },
                  {
                    id: "settings",
                    label: "Settings",
                    icon: Settings,
                    route: { section: "settings", settingsTab } as Partial<ParsedWorkspaceRoute>,
                  },
                  {
                    id: "admin",
                    label: "Admin Console",
                    icon: Shield,
                    route: { section: "admin", adminTab } as Partial<ParsedWorkspaceRoute>,
                  },
                ] as const
              ).map((item) => {
                const active = section === item.id;
                const Icon = item.icon;
                return (
                  <a
                    key={item.id}
                    href={buildWorkspacePath(item.route)}
                    onClick={(e) => {
                      if (isModifiedLinkClick(e)) {
                        setMobileMoreOpen(false);
                        return;
                      }
                      e.preventDefault();
                      setMobileMoreOpen(false);
                      navigateWorkspace(item.route);
                    }}
                    aria-current={active ? "page" : undefined}
                    className={cn(
                      "flex min-h-12 w-full cursor-pointer items-center justify-between gap-3 rounded-xl px-3.5 text-sm font-medium no-underline transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
                      active
                        ? "bg-sidebar-accent text-primary"
                        : "text-foreground hover:bg-muted/70",
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-3">
                      <Icon
                        className={cn(
                          "size-4 shrink-0",
                          active ? "text-primary" : "text-muted-foreground",
                        )}
                        aria-hidden="true"
                      />
                      <span className="truncate">{item.label}</span>
                    </span>
                    <ChevronRight
                      className="size-4 shrink-0 text-muted-foreground/70"
                      aria-hidden="true"
                    />
                  </a>
                );
              })}
            </nav>

            {/* Sign Out Footer */}
            <div className="border-t border-border px-3 pt-2.5">
              <button
                type="button"
                disabled={signingOut}
                onClick={() => {
                  setMobileMoreOpen(false);
                  void handleSignOut();
                }}
                className="flex min-h-12 w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-border bg-background px-4 text-sm font-medium text-destructive transition-colors duration-150 hover:bg-destructive/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50"
              >
                <LogOut className="size-4 shrink-0" aria-hidden="true" />
                <span>{signingOut ? "Signing out…" : "Sign out"}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Upgraded Dockable Floating TipTap Mail Composer */}
      {composeOpen && (
        <div
          role="dialog"
          aria-label="Compose email"
          className={cn(
            "fixed z-40 flex flex-col overflow-hidden rounded-xl border border-border bg-card shadow-xl",
            composeMinimized
              ? "inset-x-2 bottom-[calc(4.25rem+var(--safe-area-bottom))] w-auto md:inset-auto md:end-4 md:bottom-4 md:w-[min(24rem,calc(100vw-2rem))]"
              : "inset-x-2 top-14 bottom-2 max-h-none w-auto md:inset-auto md:end-4 md:bottom-4 md:max-h-[calc(100svh-6rem)] md:w-[min(36rem,calc(100vw-2rem))]",
          )}
        >
          <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border bg-muted/60 px-3.5 py-2">
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate text-xs font-semibold text-foreground">
                {composeMinimized
                  ? composeSubject.trim() || "New Message"
                  : composeDraftId
                    ? "Draft Message"
                    : "New Message"}
              </span>
              {composeDraftStatus === "saving" && (
                <span className="shrink-0 text-[11px] text-muted-foreground">Saving draft…</span>
              )}
              {composeDraftStatus === "saved" && (
                <span className="shrink-0 text-[11px] text-state-success">Draft saved</span>
              )}
              {composeDraftStatus === "error" && (
                <span className="inline-flex shrink-0 items-center gap-1.5 text-[11px] font-medium text-destructive">
                  <span>Save failed</span>
                  <button
                    type="button"
                    onClick={() => void saveDraftNow()}
                    className="cursor-pointer underline underline-offset-2 hover:opacity-80 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring"
                  >
                    Retry
                  </button>
                </span>
              )}
              {composeDraftStatus === "conflict" && <Badge tone="warning">Draft conflict</Badge>}
            </div>
            <div className="flex shrink-0 items-center gap-1">
              <button
                type="button"
                aria-label={composeMinimized ? "Expand composer" : "Minimize composer"}
                title={composeMinimized ? "Expand composer" : "Minimize composer"}
                onClick={() => setComposeMinimized((v) => !v)}
                className="flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground"
              >
                {composeMinimized ? (
                  <Maximize2 className="size-3.5" aria-hidden="true" />
                ) : (
                  <Minimize2 className="size-3.5" aria-hidden="true" />
                )}
              </button>
              <button
                type="button"
                aria-label="Close composer"
                title="Close composer"
                onClick={handleCloseCompose}
                className="flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground"
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>

          {!composeMinimized && (
            <form
              onSubmit={handleSendMail}
              className="flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto p-3.5 pb-[calc(1.25rem+var(--safe-area-bottom))] md:pb-3.5"
            >
              {/* Draft Revision Conflict Banner (HTTP 409) */}
              {composeDraftStatus === "conflict" && (
                <div
                  role="alert"
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-state-warning/40 bg-state-warning-bg px-3 py-2 text-xs text-foreground"
                >
                  <span className="flex items-center gap-1.5">
                    <AlertTriangle
                      className="size-4 shrink-0 text-state-warning"
                      aria-hidden="true"
                    />
                    <span>This draft was updated in another tab or device.</span>
                  </span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => void handleReloadLatestDraft()}
                    >
                      <RefreshCw className="size-3" aria-hidden="true" />
                      <span>Reload latest</span>
                    </Button>
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        const targetRev = composeDraftConflictRev ?? composeDraftRevision + 1;
                        setComposeDraftRevision(targetRev);
                        setComposeDraftConflictRev(null);
                        void saveDraftNow(targetRev);
                      }}
                    >
                      <span>Overwrite</span>
                    </Button>
                  </div>
                </div>
              )}

              {/* Send-As Selector */}
              {composeSendAsOptions.length > 0 && (
                <div className="flex items-center gap-2">
                  <label
                    htmlFor="compose-from-select"
                    className="w-14 shrink-0 text-xs font-medium text-muted-foreground"
                  >
                    From
                  </label>
                  <select
                    id="compose-from-select"
                    aria-label="Send from address"
                    value={composeFrom}
                    onChange={(e) => {
                      setComposeFrom(e.target.value);
                      setComposeDirty(true);
                    }}
                    className="min-h-11 min-w-0 flex-1 rounded-lg border border-input bg-background px-2.5 text-base text-foreground md:min-h-10 md:text-sm"
                  >
                    {composeSendAsOptions.map((addr) => (
                      <option key={addr} value={addr}>
                        {addr}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {/* Recipients (To) + Cc/Bcc Toggle */}
              {(() => {
                const ccBccCount =
                  parseEmailList(composeCc).length + parseEmailList(composeBcc).length;
                return (
                  <div className="relative space-y-2">
                    <div className="flex items-center gap-2">
                      <label
                        htmlFor="compose-to-input"
                        className="w-14 shrink-0 text-xs font-medium text-muted-foreground"
                      >
                        To
                      </label>
                      <input
                        id="compose-to-input"
                        type="text"
                        inputMode="email"
                        required
                        value={composeTo}
                        onFocus={() => setActiveRecipientField("to")}
                        onBlur={() => window.setTimeout(() => setActiveRecipientField(null), 160)}
                        onChange={(e) => {
                          setComposeTo(e.target.value);
                          setComposeDirty(true);
                        }}
                        placeholder="name@example.com"
                        aria-label="Recipients"
                        className="min-h-11 min-w-0 flex-1 rounded-lg border border-input bg-background px-3 text-base text-foreground md:text-sm"
                      />
                      <button
                        type="button"
                        onClick={() => setComposeShowCcBcc((v) => !v)}
                        aria-expanded={composeShowCcBcc}
                        className="inline-flex min-h-11 shrink-0 cursor-pointer items-center gap-1 rounded-lg border border-border bg-muted/40 px-2.5 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground"
                      >
                        <span>Cc / Bcc</span>
                        {!composeShowCcBcc && ccBccCount > 0 ? (
                          <span className="tabular-nums text-primary">({ccBccCount})</span>
                        ) : null}
                      </button>
                    </div>

                    {composeShowCcBcc && (
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <div className="flex items-center gap-2">
                          <label
                            htmlFor="compose-cc-input"
                            className="w-14 shrink-0 text-xs font-medium text-muted-foreground sm:w-8"
                          >
                            Cc
                          </label>
                          <input
                            id="compose-cc-input"
                            type="text"
                            inputMode="email"
                            value={composeCc}
                            onFocus={() => setActiveRecipientField("cc")}
                            onBlur={() =>
                              window.setTimeout(() => setActiveRecipientField(null), 160)
                            }
                            onChange={(e) => {
                              setComposeCc(e.target.value);
                              setComposeDirty(true);
                            }}
                            placeholder="Cc recipients"
                            aria-label="Cc recipients"
                            className="min-h-11 min-w-0 flex-1 rounded-lg border border-input bg-background px-3 text-base text-foreground md:min-h-10 md:text-sm"
                          />
                        </div>
                        <div className="flex items-center gap-2">
                          <label
                            htmlFor="compose-bcc-input"
                            className="w-14 shrink-0 text-xs font-medium text-muted-foreground sm:w-8"
                          >
                            Bcc
                          </label>
                          <input
                            id="compose-bcc-input"
                            type="text"
                            inputMode="email"
                            value={composeBcc}
                            onFocus={() => setActiveRecipientField("bcc")}
                            onBlur={() =>
                              window.setTimeout(() => setActiveRecipientField(null), 160)
                            }
                            onChange={(e) => {
                              setComposeBcc(e.target.value);
                              setComposeDirty(true);
                            }}
                            placeholder="Bcc recipients"
                            aria-label="Bcc recipients"
                            className="min-h-11 min-w-0 flex-1 rounded-lg border border-input bg-background px-3 text-base text-foreground md:min-h-10 md:text-sm"
                          />
                        </div>
                      </div>
                    )}

                    {/* Recipient Autocomplete Suggestions */}
                    {filteredRecipientSuggestions.length > 0 && activeRecipientField && (
                      <div
                        role="listbox"
                        aria-label="Suggested recipients"
                        className="absolute inset-x-0 top-full z-30 mt-1 overflow-hidden rounded-lg border border-border bg-popover shadow-lg"
                      >
                        {filteredRecipientSuggestions.map((item) => (
                          <button
                            key={item.email}
                            type="button"
                            role="option"
                            aria-selected={false}
                            onMouseDown={(e) => e.preventDefault()}
                            onClick={() => {
                              if (activeRecipientField === "to") {
                                setComposeTo((prev) => replaceLastRecipientToken(prev, item.email));
                              } else if (activeRecipientField === "cc") {
                                setComposeCc((prev) => replaceLastRecipientToken(prev, item.email));
                              } else {
                                setComposeBcc((prev) =>
                                  replaceLastRecipientToken(prev, item.email),
                                );
                              }
                              setComposeDirty(true);
                              setActiveRecipientField(null);
                            }}
                            className="flex min-h-10 w-full cursor-pointer items-center justify-between gap-2 px-3 py-1.5 text-start text-xs transition-colors duration-150 hover:bg-accent"
                          >
                            <span className="min-w-0 truncate">
                              <span className="font-medium text-foreground">
                                {item.displayName}
                              </span>{" "}
                              <span className="text-muted-foreground">&lt;{item.email}&gt;</span>
                            </span>
                            <Badge
                              tone={
                                item.source === "list"
                                  ? "primary"
                                  : item.source === "contact"
                                    ? "info"
                                    : "neutral"
                              }
                            >
                              {item.source === "list"
                                ? "List"
                                : item.source === "contact"
                                  ? "Contact"
                                  : "Directory"}
                            </Badge>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* Subject + Insert Template */}
              <div className="flex flex-wrap items-center gap-2">
                <label
                  htmlFor="compose-subject-input"
                  className="w-14 shrink-0 text-xs font-medium text-muted-foreground"
                >
                  Subject
                </label>
                <input
                  id="compose-subject-input"
                  type="text"
                  required
                  value={composeSubject}
                  onChange={(e) => {
                    setComposeSubject(e.target.value);
                    setComposeDirty(true);
                  }}
                  placeholder="Subject"
                  aria-label="Subject"
                  className="min-h-11 min-w-0 flex-1 rounded-lg border border-input bg-background px-3 text-base text-foreground md:text-sm"
                />
                {composeTemplates.length > 0 && (
                  <select
                    aria-label="Insert email template"
                    value={composeSelectedTemplateId}
                    onChange={(e) => handleInsertTemplate(e.target.value)}
                    className="min-h-11 max-w-44 rounded-lg border border-input bg-background px-2.5 text-base text-foreground md:text-sm"
                  >
                    <option value="">Insert template…</option>
                    {composeTemplates.map((tpl) => (
                      <option key={tpl.id} value={tpl.id}>
                        {tpl.name}
                      </option>
                    ))}
                  </select>
                )}
              </div>

              {/* TipTap Rich-Text Composer (code-split) */}
              <Suspense
                fallback={
                  <textarea
                    rows={5}
                    value={composeBody}
                    onChange={(e) => {
                      setComposeBody(e.target.value);
                      setComposeDirty(true);
                    }}
                    placeholder="Write your message…"
                    aria-label="Message body"
                    className="w-full rounded-lg border border-input bg-background p-3 text-base text-foreground md:text-sm"
                  />
                }
              >
                <RichTextComposer
                  initialHtml={composeHtml}
                  initialText={composeBody}
                  placeholder="Write your message…"
                  disabled={composeSending}
                  onChange={({ html, text }) => {
                    setComposeHtml(html);
                    setComposeBody(text);
                    setComposeDirty(true);
                  }}
                />
              </Suspense>

              {/* Staged Attachment Chips */}
              {composeAttachments.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {composeAttachments.map((att) => (
                    <div
                      key={att.clientId}
                      className={cn(
                        "inline-flex max-w-full items-center gap-1.5 rounded-lg border py-1 ps-2.5 pe-1 text-xs",
                        att.status === "error"
                          ? "border-destructive/40 bg-destructive/10 text-destructive"
                          : "border-border bg-muted/40 text-foreground",
                      )}
                    >
                      {att.status === "uploading" ? (
                        <Loader2 className="size-3.5 shrink-0 animate-spin" aria-hidden="true" />
                      ) : att.status === "error" ? (
                        <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
                      ) : (
                        <Paperclip
                          className="size-3.5 shrink-0 text-muted-foreground"
                          aria-hidden="true"
                        />
                      )}
                      <div className="min-w-0">
                        <div className="flex items-center gap-1">
                          <span className="max-w-40 truncate font-medium">{att.filename}</span>
                          {att.sizeBytes > 0 && (
                            <span className="shrink-0 tabular-nums text-muted-foreground">
                              ({formatStorageBytes(att.sizeBytes)})
                            </span>
                          )}
                        </div>
                        {att.status === "error" && (
                          <p className="truncate text-[11px] font-medium text-destructive">
                            {att.error || "Upload failed"}
                          </p>
                        )}
                      </div>
                      <button
                        type="button"
                        aria-label={`Remove ${att.filename}`}
                        title={`Remove ${att.filename}`}
                        onClick={() => {
                          setComposeAttachments((prev) =>
                            prev.filter((item) => item.clientId !== att.clientId),
                          );
                          setComposeDirty(true);
                        }}
                        className="inline-flex min-h-8 min-w-8 shrink-0 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground"
                      >
                        <X className="size-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {/* Optional Schedule Send Picker */}
              {composeScheduleOpen && (
                <div className="space-y-1.5 rounded-lg border border-border bg-muted/30 px-2.5 py-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <Clock className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
                    <label htmlFor="compose-schedule-input" className="font-medium text-foreground">
                      Schedule send:
                    </label>
                    <input
                      id="compose-schedule-input"
                      type="datetime-local"
                      min={toLocalDateTimeInputValue(new Date())}
                      aria-label="Schedule send time"
                      value={composeScheduledAt}
                      onChange={(e) => {
                        setComposeScheduledAt(e.target.value);
                        setComposeDirty(true);
                      }}
                      className="min-h-11 min-w-0 flex-1 rounded-md border border-input bg-background px-2 text-base text-foreground md:min-h-9 md:text-sm"
                    />
                    {composeScheduledAt && (
                      <button
                        type="button"
                        onClick={() => {
                          setComposeScheduledAt("");
                          setComposeScheduleOpen(false);
                        }}
                        className="inline-flex min-h-9 cursor-pointer items-center rounded-md px-2 text-xs text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground"
                      >
                        Clear
                      </button>
                    )}
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    Uses your local time zone; you can cancel before delivery.
                  </p>
                </div>
              )}

              {/* Composer Footer Controls */}
              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1">
                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    onChange={(e) => void handleAttachFiles(e)}
                    className="hidden"
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="touch"
                    disabled={composeSending}
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <Paperclip className="size-3.5" aria-hidden="true" />
                    <span>Attach</span>
                  </Button>
                  <Button
                    type="button"
                    variant={composeScheduleOpen || composeScheduledAt ? "secondary" : "ghost"}
                    size="touch"
                    disabled={composeSending}
                    onClick={() => setComposeScheduleOpen((v) => !v)}
                  >
                    <Clock className="size-3.5" aria-hidden="true" />
                    <span className="tabular-nums">
                      {composeScheduledAt
                        ? new Date(composeScheduledAt).toLocaleString([], {
                            month: "short",
                            day: "numeric",
                            hour: "numeric",
                            minute: "2-digit",
                          })
                        : "Schedule send"}
                    </span>
                  </Button>
                  <a
                    href={buildWorkspacePath({ section: "settings", settingsTab: "links" })}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex min-h-11 items-center gap-1.5 rounded-lg px-2.5 text-xs font-medium text-muted-foreground no-underline transition-colors duration-150 hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                  >
                    <Link2 className="size-3.5 shrink-0" aria-hidden="true" />
                    <span>Manage shared links</span>
                  </a>
                </div>
                <Button
                  type="submit"
                  variant="primary"
                  size="touch"
                  disabled={composeSending}
                  className="ms-auto shrink-0"
                >
                  <Send className="size-3.5" aria-hidden="true" />
                  <span>
                    {composeSending ? "Sending…" : composeScheduledAt ? "Schedule Send" : "Send"}
                  </span>
                </Button>
              </div>
            </form>
          )}
        </div>
      )}

      {/* Mail Drop Large-Attachment Expiring Download Link Modal */}
      <Modal
        open={pendingLargeMailFiles.length > 0}
        onClose={handleCloseLargeMailModal}
        title="Attachment Too Large — Send Download Link?"
        size="sm"
      >
        {pendingLargeMailFiles[0] ? (
          <form onSubmit={(e) => void handleUploadLargeMailShare(e)} className="space-y-4">
            <div className="space-y-2">
              {pendingLargeMailFiles.length > 1 ? (
                <Badge tone="primary" className="tabular-nums">
                  1 of {pendingLargeMailFiles.length} large files queued
                </Badge>
              ) : null}
              <p className="break-words text-sm text-foreground">
                <span className="font-medium">{pendingLargeMailFiles[0].name}</span>{" "}
                <span className="tabular-nums text-muted-foreground">
                  ({formatStorageBytes(pendingLargeMailFiles[0].size)})
                </span>{" "}
                {pendingLargeMailFiles[0].size > FILE_SHARE_LIMITS.mailDropSingleThresholdBytes
                  ? "exceeds the 10 MB email attachment limit."
                  : "would exceed the 18 MB total email attachment limit."}{" "}
                Upload it to Tower and insert a secure download link into your email instead?
              </p>
            </div>

            {largeMailError ? (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
              >
                <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                <span className="break-words">{largeMailError}</span>
              </div>
            ) : null}

            <Select
              label="Link expiration"
              value={largeMailExpiry}
              disabled={largeMailUploading}
              onChange={(e) => setLargeMailExpiry(e.target.value as FileShareExpiryOption)}
            >
              <option value="24h">24 hours</option>
              <option value="7d">7 days (recommended)</option>
              <option value="30d">30 days</option>
              <option value="90d">90 days</option>
              <option value="never">Never expire</option>
            </Select>

            <div className="space-y-1.5">
              <label
                htmlFor="large-mail-passcode-input"
                className="block text-xs font-medium text-foreground"
              >
                Passcode (optional)
              </label>
              <div className="relative">
                <Input
                  id="large-mail-passcode-input"
                  type={largeMailShowPasscode ? "text" : "password"}
                  value={largeMailPasscode}
                  onChange={(e) => setLargeMailPasscode(e.target.value)}
                  placeholder="Leave blank for link-only access"
                  autoComplete="new-password"
                  aria-describedby="large-mail-passcode-hint"
                  maxLength={FILE_SHARE_LIMITS.maxPasscodeLength}
                  disabled={largeMailUploading}
                  className="pe-12 text-base md:text-sm"
                />
                <button
                  type="button"
                  aria-label={largeMailShowPasscode ? "Hide passcode" : "Show passcode"}
                  title={largeMailShowPasscode ? "Hide passcode" : "Show passcode"}
                  disabled={largeMailUploading}
                  onClick={() => setLargeMailShowPasscode((v) => !v)}
                  className="absolute end-0 top-0 inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-e-lg text-muted-foreground transition-colors duration-150 hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:pointer-events-none disabled:opacity-50"
                >
                  {largeMailShowPasscode ? (
                    <EyeOff className="size-4" aria-hidden="true" />
                  ) : (
                    <Eye className="size-4" aria-hidden="true" />
                  )}
                </button>
              </div>
              <p id="large-mail-passcode-hint" className="text-xs text-muted-foreground">
                Share the passcode separately with recipients.
              </p>
            </div>

            <div className="flex flex-wrap justify-end gap-2 pt-2">
              <Button
                type="button"
                variant="outline"
                size="touch"
                disabled={largeMailUploading}
                onClick={handleSkipLargeMailFile}
              >
                {pendingLargeMailFiles.length > 1 ? "Skip file" : "Cancel"}
              </Button>
              <Button type="submit" variant="primary" size="touch" disabled={largeMailUploading}>
                {largeMailUploading ? (
                  <>
                    <Loader2 className="size-4 animate-spin" aria-hidden="true" />
                    <span>Uploading…</span>
                  </>
                ) : (
                  <span>Upload &amp; Insert Link</span>
                )}
              </Button>
            </div>
          </form>
        ) : null}
      </Modal>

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
                const targetRoute: Partial<ParsedWorkspaceRoute> =
                  item.id === "mail"
                    ? { section: "mail", mailFolder: activeFolder }
                    : item.id === "chat"
                      ? {
                          section: "chat",
                          ...(activeChatChannel ? { chatChannel: activeChatChannel } : {}),
                        }
                      : item.id === "settings"
                        ? { section: "settings", settingsTab }
                        : item.id === "admin"
                          ? { section: "admin", adminTab }
                          : { section: item.id };
                return (
                  <a
                    key={item.id}
                    href={buildWorkspacePath(targetRoute)}
                    onClick={(e) => {
                      if (isModifiedLinkClick(e)) {
                        setCmdOpen(false);
                        return;
                      }
                      e.preventDefault();
                      navigateWorkspace(targetRoute);
                      setCmdOpen(false);
                    }}
                    className="flex min-h-11 w-full cursor-pointer items-center gap-2.5 rounded-lg px-3 text-sm font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent"
                  >
                    <Icon className="size-4 text-primary" aria-hidden="true" />
                    <span>Go to {item.label}</span>
                  </a>
                );
              })}
              <a
                href={buildWorkspacePath({ section: "settings", settingsTab: "links" })}
                onClick={(e) => {
                  if (isModifiedLinkClick(e)) {
                    setCmdOpen(false);
                    return;
                  }
                  e.preventDefault();
                  navigateWorkspace({ section: "settings", settingsTab: "links" });
                  setCmdOpen(false);
                }}
                className="flex min-h-11 w-full cursor-pointer items-center gap-2.5 rounded-lg px-3 text-sm font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent"
              >
                <Link2 className="size-4 text-primary" aria-hidden="true" />
                <span>Settings: Shared Links</span>
              </a>
              <a
                href={buildWorkspacePath({ section: "admin", adminTab: "mailboxes" })}
                onClick={(e) => {
                  if (isModifiedLinkClick(e)) {
                    setCmdOpen(false);
                    return;
                  }
                  e.preventDefault();
                  navigateWorkspace({ section: "admin", adminTab: "mailboxes" });
                  setCmdOpen(false);
                }}
                className="flex min-h-11 w-full cursor-pointer items-center gap-2.5 rounded-lg px-3 text-sm font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent"
              >
                <Mail className="size-4 text-primary" aria-hidden="true" />
                <span>Admin: Mailboxes &amp; Shared Inboxes</span>
              </a>
              <button
                type="button"
                disabled={signingOut}
                onClick={() => {
                  setCmdOpen(false);
                  void handleSignOut();
                }}
                className="flex min-h-11 w-full cursor-pointer items-center gap-2.5 rounded-lg px-3 text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent disabled:opacity-50"
              >
                <LogOut className="size-4 text-primary" aria-hidden="true" />
                <span>{signingOut ? "Signing out…" : "Sign Out"}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Fullscreen theater room overlay — mounted only while a call is live and
          NOT docked. The session hook above stays mounted either way, so docking
          collapses this overlay without ever dropping the WebRTC connection. */}
      {meetingActivation.showTheater && activeCallId && (
        <Suspense fallback={null}>
          <MeetingRoomTheaterSession
            session={meetingSession}
            roomId={activeCallId}
            roomTitle={activeMeetingTitle}
            onDockCall={dockActiveCall}
            onLeft={leaveActiveCall}
            onOpenChatChannel={(slug) => {
              setCallDocked(true);
              closeTheaterUrl();
              navigateWorkspace({ section: "chat", chatChannel: slug });
            }}
            currentUserId={workspace?.user.id ?? null}
            onCopyGuestLink={copyActiveCallLink}
            linkCopied={linkCopiedForRoom === activeCallId}
            /* The workspace mounts one persistent sink set above, so docking can
               never silence the room and undocking never re-attempts autoplay. */
            audioSinksMode="external"
            preview={
              previewActive
                ? {
                    selfVideoTrack: theaterPreview.selfVideoTrack,
                    screenShareTrack: theaterPreview.screenShareTrack,
                    error: theaterPreview.error,
                    micMuted: preJoinMicMuted,
                    camMuted: preJoinCamMuted,
                    onToggleMic: () => setPreJoinMicMuted((prev) => !prev),
                    onToggleCamera: () => setPreJoinCamMuted((prev) => !prev),
                    onToggleScreenShare: theaterPreview.onToggleScreenShare,
                    onStopScreenShare: theaterPreview.onStopScreenShare,
                  }
                : null
            }
          />
        </Suspense>
      )}

      {/* FlyCockpit Sileo Toast Container */}
      <Toaster position="bottom-center" />
    </div>
  );
}
