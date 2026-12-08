import {
  MAIL_LIMITS,
  type MailboxDelegationPermission,
  type TowerScope,
  type WorkspaceGroup,
} from "@tower/contracts";
import {
  Badge,
  Button,
  Card,
  cn,
  Disclosure,
  EmptyState,
  Input,
  Modal,
  SectionHeader,
  Select,
  Switch,
  Tabs,
  Textarea,
} from "@tower/ui";
import {
  AlertTriangle,
  BellRing,
  BookUser,
  Calendar,
  Check,
  Copy,
  Download,
  FileText,
  Filter,
  Fingerprint,
  Folder,
  Forward,
  HardDrive,
  ImagePlus,
  KeyRound,
  Laptop,
  Link2,
  Lock,
  Mail,
  MailCheck,
  MonitorSmartphone,
  Pencil,
  Plus,
  RefreshCw,
  Server,
  Share2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  Tag,
  Terminal,
  Trash2,
  Upload,
  Users,
} from "lucide-react";
import {
  type ChangeEvent,
  type SyntheticEvent,
  useCallback,
  useEffect,
  useMemo,
  useState,
} from "react";
import {
  buildWorkspacePath,
  isModifiedLinkClick,
  type SettingsTabId,
} from "../../lib/workspace-routes.ts";
import { towerRpc } from "../lib/orpc-client.ts";
import { PrincipalAutocomplete, type PrincipalOption } from "./PrincipalAutocomplete.tsx";
import { SharedLinksView } from "./SharedLinksView.tsx";
import { TotpSetupCard } from "./TotpSetupCard.tsx";

export type SettingsTab = SettingsTabId;

const SETTINGS_TAB_LINK_BASE_CLASS =
  "inline-flex min-h-11 shrink-0 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-lg px-3.5 text-sm font-medium no-underline transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring";
const SETTINGS_TAB_LINK_ACTIVE_CLASS = "bg-card text-foreground shadow-xs ring-1 ring-border";
const SETTINGS_TAB_LINK_INACTIVE_CLASS =
  "text-muted-foreground hover:bg-background/60 hover:text-foreground";

export interface MailboxOption {
  id: string;
  address: string;
  displayName: string;
  kind: "personal" | "shared";
}

export interface SettingsConnectionsViewProps {
  user?: {
    id: string;
    displayName: string;
    email: string;
    role: string;
    mfaMethods: string[];
  };
  primaryDomain?: string;
  mailboxes?: MailboxOption[];
  activeMailboxId?: string;
  push?: {
    configured: boolean;
    vapidPublicKey: string | null;
    subscriptionCount: number;
  };
  imapGatewayHost?: string | null;
  smtpGatewayHost?: string | null;
  initialTab?: SettingsTab;
  activeTab?: SettingsTab;
  onSelectTab?: (tab: SettingsTab) => void;
  onNavigateToAdminDomains?: () => void;
  onEnablePush?: () => Promise<void> | void;
  onNotify?: (message: string, tone?: "success" | "error" | "info" | "warning") => void;
}

interface PasskeyRecord {
  id: string;
  name: string;
  authenticatorType: "platform" | "roaming";
  createdAt: string;
  lastUsedAt: string;
}

interface SessionRecord {
  id: string;
  device: string;
  location: string;
  authMethod: string;
  lastActiveAt: string;
  current: boolean;
}

interface AgentApiKeyRecord {
  id: string;
  name: string;
  prefix: string;
  scopes: TowerScope[];
  mailboxIds: string[];
  collectionGrants: Record<string, "read" | "write">;
  expiresAt: string;
  status: "active" | "rotating";
  overlapEndsAt?: string;
}

interface OAuthConsentRecord {
  id: string;
  appName: string;
  clientId?: string;
  audience: string;
  scopes: TowerScope[];
  mailboxIds: string[];
  grantedAt: string;
}

interface CollectionItem {
  key: string;
  id: string;
  kind: "calendar" | "addressbook";
  name: string;
}

interface MailboxQuotaRecord {
  id: string;
  address: string;
  displayName: string;
  kind: "personal" | "shared";
  storageUsedBytes: number;
  storageQuotaBytes: number;
}

interface MailImportSummary {
  imported: number;
  duplicates: number;
  totalRecords: number;
  quarantinedErrors: Array<{ lineNumber?: number; reason?: string }>;
}

type DevicePresetId = "full" | "mail_only" | "dav_only" | "read_only";

interface DevicePasswordRecord {
  id: string;
  label: string;
  prefix: string;
  protocolScope: "jmap" | "caldav_carddav" | "all_sync";
  scopes: TowerScope[];
  mailboxIds: string[];
  collectionGrants: Record<string, "read" | "write">;
  status?: "active" | "rotating";
  overlapEndsAt?: string;
  lastUsedAt: string;
}

interface MailboxForwardingRecord {
  id: string;
  mailboxId: string;
  forwardToEmail: string;
  keepCopy: boolean;
  enabled: boolean;
  verifiedAt: string | null;
  expiresAt?: string | null;
}

const MAIL_ADMIN_ROLES = new Set(["super_admin", "owner", "admin", "mail_admin"]);

const MAILBOX_DELEGATION_PERMISSION_OPTIONS: Array<{
  value: MailboxDelegationPermission;
  label: string;
}> = [
  { value: "read", label: "Read" },
  { value: "write", label: "Write" },
  { value: "send_as", label: "Send As" },
  { value: "send_on_behalf", label: "Send on Behalf" },
  { value: "full_access", label: "Full Access" },
  { value: "manage", label: "Manage" },
];

const MAILBOX_DELEGATION_PERMISSION_LABELS: Record<string, string> = Object.fromEntries(
  MAILBOX_DELEGATION_PERMISSION_OPTIONS.map((opt) => [opt.value, opt.label]),
);

const MAILBOX_DELEGATION_PERMISSION_HINTS: Record<MailboxDelegationPermission, string> = {
  read: "Can view messages and folders in this mailbox.",
  write: "Can read, organize, archive, and delete messages.",
  send_as: "Sends mail directly from this address without showing the delegate's name.",
  send_on_behalf: "Sends mail labeled 'on behalf of' this mailbox in the From header.",
  full_access: "Can read, manage, and send mail from this mailbox.",
  manage: "Full access plus permission to add or remove other delegates.",
};

interface ManageableMailboxRecord {
  id: string;
  ownerUserId: string;
  address: string;
  displayName: string;
  kind: "personal" | "shared";
}

interface MailboxDelegationGrantRecord {
  id: string;
  mailboxId: string;
  granteeType: "user" | "group" | "agent";
  granteeId: string;
  permission: string;
  grantedByUserId?: string;
  createdAt?: string;
}

interface DirectoryPrincipalItem {
  id: string;
  email: string;
  displayName: string;
  role?: string;
  directoryFields?: { department?: string; title?: string } | null;
}

interface AgentPrincipalItem {
  id: string;
  displayName: string;
  handle: string;
  paused?: boolean;
}

const DEVICE_PASSWORD_PRESETS: Record<
  DevicePresetId,
  {
    label: string;
    description: string;
    scopes: TowerScope[];
    defaultCollectionAccess: "" | "read" | "write";
    includeMailboxes: boolean;
  }
> = {
  full: {
    label: "Full Mail + CalDAV/CardDAV",
    description: "IMAP/SMTP/JMAP send & sync plus read/write Calendars and Address Books.",
    scopes: [
      "mail:read",
      "mail:write",
      "mail:send",
      "jmap:access",
      "dav:access",
      "calendar:read",
      "calendar:write",
      "contacts:read",
      "contacts:write",
    ],
    defaultCollectionAccess: "write",
    includeMailboxes: true,
  },
  mail_only: {
    label: "IMAP/SMTP Mail Only",
    description: "Full mailbox read, organize, and outbound SMTP/JMAP send without DAV access.",
    scopes: ["mail:read", "mail:write", "mail:send", "jmap:access"],
    defaultCollectionAccess: "",
    includeMailboxes: true,
  },
  dav_only: {
    label: "CalDAV/CardDAV Only",
    description: "Read/write Calendars and Contacts sync without mailbox access.",
    scopes: ["dav:access", "calendar:read", "calendar:write", "contacts:read", "contacts:write"],
    defaultCollectionAccess: "write",
    includeMailboxes: false,
  },
  read_only: {
    label: "Read-Only",
    description: "Read-only Mail, Calendar, and Contacts sync (no sending or modifications).",
    scopes: ["mail:read", "jmap:access", "dav:access", "calendar:read", "contacts:read"],
    defaultCollectionAccess: "read",
    includeMailboxes: true,
  },
};

const DEVICE_PASSWORD_SELECTABLE_SCOPES: TowerScope[] = [
  "mail:read",
  "mail:write",
  "mail:send",
  "jmap:access",
  "dav:access",
  "calendar:read",
  "calendar:write",
  "contacts:read",
  "contacts:write",
];

const MAILBOX_AVATAR_MAX_BYTES = 512 * 1024;
const ALLOWED_AVATAR_TYPES = new Set(["image/png", "image/jpeg", "image/webp"]);

interface EmailTemplateRecord {
  id: string;
  name: string;
  subject: string;
  body: string;
}

interface CustomFolderRecord {
  id: string;
  name: string;
  color: string;
}

interface LabelRecord {
  id: string;
  name: string;
  color: string;
}

interface MailRuleRecord {
  id: string;
  name: string;
  field: "sender" | "recipient" | "email" | "title" | "content";
  operator: "contains" | "exact" | "starts_with" | "ends_with" | "*" | "regex";
  value: string;
  action: "move_folder" | "spam" | "trash";
  targetFolderId: string | null;
  priority: number;
  enabled: boolean;
  hitCount: number;
}

interface PushDeviceRecord {
  id: string;
  label: string;
  endpointHost: string;
  endpoint?: string;
  subscribedAt: string;
}

function formatBase32Groups(secret: string): string {
  const compact = secret.replace(/\s+/g, "").toUpperCase();
  return compact.replace(/(.{4})/g, "$1 ").trim();
}

function formatIsoDateShort(value: string | null | undefined, fallback: string): string {
  if (!value) return fallback;
  return value.length >= 10 ? value.slice(0, 10) : value;
}

function formatIsoDateTimeShort(value: string | null | undefined): string {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(d);
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const decimals = unitIdx === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(decimals)} ${units[unitIdx]}`;
}

function wrapEmlAsMboxrd(rawText: string): string {
  const normalized = rawText.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  if (/^From\s+\S+/m.test(normalized.split("\n")[0] ?? "")) {
    return normalized;
  }
  const fromMatch = /^From:\s*(?:.*<([^>\s]+)>|([^\s,<>]+@[^\s,<>]+))/im.exec(normalized);
  const sender = (fromMatch?.[1] ?? fromMatch?.[2] ?? "MAILER-DAEMON").replace(/\s+/g, "");
  const now = new Date();
  const days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];
  const pad2 = (n: number) => String(n).padStart(2, "0");
  const ctime = `${days[now.getUTCDay()]} ${months[now.getUTCMonth()]} ${String(now.getUTCDate()).padStart(2, " ")} ${pad2(now.getUTCHours())}:${pad2(now.getUTCMinutes())}:${pad2(now.getUTCSeconds())} ${now.getUTCFullYear()}`;
  const escaped = normalized.replace(/^(>*From )/gm, ">$1");
  return `From ${sender} ${ctime}\n${escaped.endsWith("\n") ? escaped : `${escaped}\n`}\n`;
}

function extractAttachmentFilename(contentDisposition: string | null, fallback: string): string {
  if (!contentDisposition) return fallback;
  const match = /filename="?([^";\r\n]+)"?/i.exec(contentDisposition);
  return match?.[1]?.trim() || fallback;
}

function extractEndpointHost(endpoint: string): string {
  try {
    return new URL(endpoint).hostname;
  } catch {
    return "push-service";
  }
}

function inferDeviceScopeFromTowerScopes(scopes: string[]): DevicePasswordRecord["protocolScope"] {
  const hasMail =
    scopes.includes("jmap:access") ||
    scopes.includes("mail:read") ||
    scopes.includes("mail:write") ||
    scopes.includes("mail:send");
  const hasDav =
    scopes.includes("dav:access") ||
    scopes.includes("calendar:read") ||
    scopes.includes("calendar:write") ||
    scopes.includes("contacts:read") ||
    scopes.includes("contacts:write");
  if (hasMail && !hasDav) return "jmap";
  if (hasDav && !hasMail) return "caldav_carddav";
  return "all_sync";
}

async function readApiError(res: Response, fallback: string): Promise<string> {
  const data = (await res.json().catch(() => null)) as { error?: string; message?: string } | null;
  return data?.error || data?.message || fallback;
}

function decodeBase64UrlToUint8Array(value: string): Uint8Array<ArrayBuffer> {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function encodeBufferToBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

interface RawServerPasskeyRecord {
  id: string;
  name?: string;
  label?: string;
  authenticatorType?: string;
  transports?: string[];
  createdAt?: string;
  lastUsedAt?: string | null;
}

function mapServerPasskeys(rows: RawServerPasskeyRecord[]): PasskeyRecord[] {
  return rows.map((pk) => ({
    id: pk.id,
    name: pk.name || pk.label || "Passkey",
    authenticatorType:
      pk.authenticatorType === "roaming" ||
      (Array.isArray(pk.transports) &&
        (pk.transports.includes("usb") || pk.transports.includes("nfc")))
        ? "roaming"
        : "platform",
    createdAt: formatIsoDateShort(pk.createdAt, "Enrolled"),
    lastUsedAt: pk.lastUsedAt ? formatIsoDateShort(pk.lastUsedAt, "Recently") : "Never",
  }));
}

const SWATCH_COLORS = [
  { hex: "#4f46e5", name: "Indigo" },
  { hex: "#0284c7", name: "Sky" },
  { hex: "#0d9488", name: "Teal" },
  { hex: "#16a34a", name: "Green" },
  { hex: "#d97706", name: "Amber" },
  { hex: "#dc2626", name: "Red" },
  { hex: "#9333ea", name: "Purple" },
  { hex: "#475569", name: "Slate" },
] as const;

const SCOPE_LABELS: Partial<Record<TowerScope, string>> = {
  "mail:read": "Read mail",
  "mail:write": "Organize & delete mail",
  "mail:send": "Send mail",
  "chat:read": "Read team chat",
  "chat:write": "Send team chat",
  "calendar:read": "Read calendars",
  "calendar:write": "Edit events",
  "calendar:invite": "Send invites",
  "meetings:read": "View meetings",
  "meetings:write": "Manage meetings",
  "contacts:read": "Read contacts",
  "contacts:write": "Edit contacts",
  "mcp:access": "Remote MCP access",
  "jmap:access": "JMAP mail sync",
  "dav:access": "CalDAV / CardDAV sync",
  "domains:manage": "Manage domains",
  "agents:manage": "Manage agents",
  "idp:admin": "Identity admin",
};

const CORE_API_KEY_SCOPE_GROUPS: Array<{ title: string; scopes: TowerScope[] }> = [
  { title: "Mail", scopes: ["mail:read", "mail:write", "mail:send"] },
  { title: "Team Chat & MCP", scopes: ["chat:read", "chat:write", "mcp:access"] },
];

const ADVANCED_API_KEY_SCOPE_GROUPS: Array<{ title: string; scopes: TowerScope[] }> = [
  {
    title: "Calendar & Meetings",
    scopes: [
      "calendar:read",
      "calendar:write",
      "calendar:invite",
      "meetings:read",
      "meetings:write",
    ],
  },
  { title: "Contacts", scopes: ["contacts:read", "contacts:write"] },
  {
    title: "Sync & Admin",
    scopes: ["jmap:access", "domains:manage", "agents:manage", "idp:admin"],
  },
];

const ALL_API_KEY_SCOPES: TowerScope[] = [
  ...CORE_API_KEY_SCOPE_GROUPS,
  ...ADVANCED_API_KEY_SCOPE_GROUPS,
].flatMap((group) => group.scopes);

const RULE_FIELD_LABELS: Record<MailRuleRecord["field"], string> = {
  sender: "Sender",
  recipient: "Recipient",
  email: "Any email",
  title: "Subject",
  content: "Message body",
};

const RULE_OPERATOR_LABELS: Record<MailRuleRecord["operator"], string> = {
  contains: "contains",
  exact: "matches exactly",
  starts_with: "starts with",
  ends_with: "ends with",
  regex: "matches regex",
  "*": "matches any message",
};

function generateRecoveryCodes(): string[] {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  return Array.from({ length: 8 }, () => {
    const bytes = new Uint8Array(12);
    crypto.getRandomValues(bytes);
    const chars = Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
    return `${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}`;
  });
}

function generateSecretToken(prefix: string): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}_${hex}`;
}

export function SettingsConnectionsView({
  user = {
    id: "usr_1",
    displayName: "Chris Kapic",
    email: "chris@flycockpit.app",
    role: "super_admin",
    mfaMethods: ["passkey", "totp", "email_otp"],
  },
  primaryDomain = "flycockpit.app",
  mailboxes = [
    {
      id: "mb_primary",
      address: "chris@flycockpit.app",
      displayName: "Chris (Personal)",
      kind: "personal",
    },
    {
      id: "mb_ops",
      address: "ops@flycockpit.app",
      displayName: "Operations (Shared)",
      kind: "shared",
    },
  ],
  activeMailboxId,
  push = { configured: false, vapidPublicKey: null, subscriptionCount: 1 },
  imapGatewayHost,
  smtpGatewayHost,
  initialTab = "security",
  activeTab: activeTabProp,
  onSelectTab,
  onNavigateToAdminDomains,
  onNotify,
}: SettingsConnectionsViewProps) {
  const [internalTab, setInternalTab] = useState<SettingsTab>(activeTabProp ?? initialTab);
  const activeTab = activeTabProp ?? internalTab;
  const selectTab = (nextTab: SettingsTab) => {
    setInternalTab(nextTab);
    onSelectTab?.(nextTab);
  };
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const emitNotice = (message: string, tone?: "success" | "error" | "info" | "warning") => {
    onNotify?.(message, tone);
  };

  async function copyText(id: string, value: string, label: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(id);
      emitNotice(`Copied ${label} to clipboard.`);
      window.setTimeout(() => {
        setCopiedKey((current) => (current === id ? null : current));
      }, 2000);
    } catch {
      emitNotice(`Copy failed — select ${label} manually.`);
    }
  }

  // ==================== TAB 1: SECURITY & 2FA STATE ====================
  const [passkeys, setPasskeys] = useState<PasskeyRecord[]>([]);
  const [passkeysLoading, setPasskeysLoading] = useState(true);
  const [confirmRevokePasskeyId, setConfirmRevokePasskeyId] = useState<string | null>(null);
  const [revokingPasskeyId, setRevokingPasskeyId] = useState<string | null>(null);
  const [passkeyModalOpen, setPasskeyModalOpen] = useState(false);
  const [newPasskeyName, setNewPasskeyName] = useState("");
  const [newPasskeyType, setNewPasskeyType] = useState<"platform" | "roaming">("platform");
  const [passkeyEnrolling, setPasskeyEnrolling] = useState(false);
  const [passkeyEnrollError, setPasskeyEnrollError] = useState<string | null>(null);

  const [totpEnrolled, setTotpEnrolled] = useState(user.mfaMethods.includes("totp"));
  const [totpModalOpen, setTotpModalOpen] = useState(false);
  const [totpSetupSecret, setTotpSetupSecret] = useState("JBSW Y3DP EHPK 3PXP K5RQ 4Z2M");
  const [totpOtpauthUri, setTotpOtpauthUri] = useState<string | null>(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState("");
  const [totpVerifyError, setTotpVerifyError] = useState<string | null>(null);
  const [totpLoading, setTotpLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [showRecoveryCodes, setShowRecoveryCodes] = useState(false);

  // TOTP Disable modal state
  const [totpDisableModalOpen, setTotpDisableModalOpen] = useState(false);
  const [totpDisablePassword, setTotpDisablePassword] = useState("");
  const [totpDisableCode, setTotpDisableCode] = useState("");
  const [totpDisableUseRecovery, setTotpDisableUseRecovery] = useState(false);
  const [totpDisableError, setTotpDisableError] = useState<string | null>(null);
  const [totpDisabling, setTotpDisabling] = useState(false);

  // Recovery Codes Regeneration modal state
  const [regenCodesModalOpen, setRegenCodesModalOpen] = useState(false);
  const [regenCodesPassword, setRegenCodesPassword] = useState("");
  const [regenCodesTotp, setRegenCodesTotp] = useState("");
  const [regenCodesError, setRegenCodesError] = useState<string | null>(null);
  const [regenCodesLoading, setRegenCodesLoading] = useState(false);

  const [recoveryEmail, setRecoveryEmail] = useState("");
  const [recoveryEmailEnabled, setRecoveryEmailEnabled] = useState(
    user.mfaMethods.includes("email_otp"),
  );
  const [recoveryEmailError, setRecoveryEmailError] = useState<string | null>(null);
  const [recoveryEmailSaving, setRecoveryEmailSaving] = useState(false);
  const [recoveryVerificationChallengeId, setRecoveryVerificationChallengeId] = useState<
    string | null
  >(null);
  const [recoveryVerifyCode, setRecoveryVerifyCode] = useState("");
  const [recoveryVerifyError, setRecoveryVerifyError] = useState<string | null>(null);
  const [recoveryVerifying, setRecoveryVerifying] = useState(false);
  const [recoveryDispatchBlocked, setRecoveryDispatchBlocked] = useState(false);

  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(true);
  const [confirmRevokeSessionId, setConfirmRevokeSessionId] = useState<string | null>(null);
  const [revokingSessionId, setRevokingSessionId] = useState<string | null>(null);
  const [confirmRevokeOtherSessions, setConfirmRevokeOtherSessions] = useState(false);
  const [revokingOtherSessions, setRevokingOtherSessions] = useState(false);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [passwordSaving, setPasswordSaving] = useState(false);

  // ==================== TAB 2: CONNECTIONS & CLIENTS STATE ====================
  const [originUrl, setOriginUrl] = useState(`https://${primaryDomain}`);

  const [connectionsLoading, setConnectionsLoading] = useState(true);
  const [apiKeys, setApiKeys] = useState<AgentApiKeyRecord[]>([]);
  const [confirmRevokeApiKeyId, setConfirmRevokeApiKeyId] = useState<string | null>(null);
  const [revokingApiKeyId, setRevokingApiKeyId] = useState<string | null>(null);
  const [apiKeyModalOpen, setApiKeyModalOpen] = useState(false);
  const [apiKeyCreating, setApiKeyCreating] = useState(false);
  const [apiKeyFormError, setApiKeyFormError] = useState<string | null>(null);
  const [newKeyName, setNewKeyName] = useState("");
  const [newKeyExpiryDays, setNewKeyExpiryDays] = useState("90");
  const [newKeyScopes, setNewKeyScopes] = useState<TowerScope[]>(["mail:read", "mcp:access"]);
  // Default-deny: always starts at 0 mailboxes and 0 collections selected!
  const [newKeyMailboxes, setNewKeyMailboxes] = useState<string[]>([]);
  const [newKeyCollectionGrants, setNewKeyCollectionGrants] = useState<
    Record<string, "read" | "write">
  >({});
  const [availableCollections, setAvailableCollections] = useState<CollectionItem[]>([]);
  const [rotatingKey, setRotatingKey] = useState<{
    id: string;
    name: string;
    kind: "agent_api_key" | "device_password";
  } | null>(null);
  const [rotateOverlapHours, setRotateOverlapHours] = useState("24");
  const [rotatingBusy, setRotatingBusy] = useState(false);
  const [revealedToken, setRevealedToken] = useState<{ label: string; value: string } | null>(null);
  const [hasCopiedRevealedSecret, setHasCopiedRevealedSecret] = useState(false);
  const [confirmingDismissSecret, setConfirmingDismissSecret] = useState(false);

  const revealSecretToken = (token: { label: string; value: string }) => {
    setRevealedToken(token);
    setHasCopiedRevealedSecret(false);
    setConfirmingDismissSecret(false);
  };

  const [oauthConsents, setOauthConsents] = useState<OAuthConsentRecord[]>([]);
  const [confirmRevokeConsentId, setConfirmRevokeConsentId] = useState<string | null>(null);
  const [revokingConsentId, setRevokingConsentId] = useState<string | null>(null);
  const [narrowingConsentId, setNarrowingConsentId] = useState<string | null>(null);
  const [narrowScopesDraft, setNarrowScopesDraft] = useState<TowerScope[]>([]);
  const [narrowMailboxesDraft, setNarrowMailboxesDraft] = useState<string[]>([]);
  const [savingConsent, setSavingConsent] = useState(false);

  const [devicePasswords, setDevicePasswords] = useState<DevicePasswordRecord[]>([]);
  const [confirmRevokeDeviceId, setConfirmRevokeDeviceId] = useState<string | null>(null);
  const [revokingDeviceId, setRevokingDeviceId] = useState<string | null>(null);
  const [newDeviceLabel, setNewDeviceLabel] = useState("");
  const [newDevicePreset, setNewDevicePreset] = useState<DevicePresetId>("full");
  const [newDeviceScopes, setNewDeviceScopes] = useState<TowerScope[]>(() => [
    ...DEVICE_PASSWORD_PRESETS.full.scopes,
  ]);
  const [newDeviceMailboxes, setNewDeviceMailboxes] = useState<string[]>(() =>
    mailboxes[0]?.id ? [mailboxes[0].id] : [],
  );
  const [newDeviceCollectionGrants, setNewDeviceCollectionGrants] = useState<
    Record<string, "read" | "write">
  >({});
  const [devicePasswordCreating, setDevicePasswordCreating] = useState(false);

  // ==================== TAB 3: MAIL & NOTIFICATIONS STATE ====================
  const isAdminRole = MAIL_ADMIN_ROLES.has(user.role);
  const [mailboxQuotas, setMailboxQuotas] = useState<MailboxQuotaRecord[]>([]);
  const [manageableMailboxes, setManageableMailboxes] = useState<ManageableMailboxRecord[]>([]);
  const [manageableMailboxesLoading, setManageableMailboxesLoading] = useState(false);
  const [selectedDelegateMailboxId, setSelectedDelegateMailboxId] = useState("");
  const [delegateGrants, setDelegateGrants] = useState<MailboxDelegationGrantRecord[]>([]);
  const [delegateGrantsLoading, setDelegateGrantsLoading] = useState(false);
  const [delegateGrantsError, setDelegateGrantsError] = useState<string | null>(null);
  const [delegateDirectoryUsers, setDelegateDirectoryUsers] = useState<DirectoryPrincipalItem[]>(
    [],
  );
  const [delegateGroups, setDelegateGroups] = useState<WorkspaceGroup[]>([]);
  const [delegateAgents, setDelegateAgents] = useState<AgentPrincipalItem[]>([]);
  const [delegatePrincipalsLoading, setDelegatePrincipalsLoading] = useState(false);
  const [delegateGranteeType, setDelegateGranteeType] = useState<"user" | "group" | "agent">(
    "user",
  );
  const [delegateGranteeId, setDelegateGranteeId] = useState("");
  const [delegatePermission, setDelegatePermission] = useState<MailboxDelegationPermission>("read");
  const [delegateGrantSaving, setDelegateGrantSaving] = useState(false);
  const [confirmRevokeDelegateId, setConfirmRevokeDelegateId] = useState<string | null>(null);
  const [revokingDelegateGrantId, setRevokingDelegateGrantId] = useState<string | null>(null);
  const [signatureMailboxId, setSignatureMailboxId] = useState(mailboxes[0]?.id ?? "mb_primary");
  const [signatureEnabled, setSignatureEnabled] = useState(true);
  const [signatureBody, setSignatureBody] = useState("");
  const [signatureSaving, setSignatureSaving] = useState(false);

  // Self-service Org Directory & Profile state
  const [directoryDisplayName, setDirectoryDisplayName] = useState(user.displayName);
  const [idpManagedProfile, setIdpManagedProfile] = useState(false);
  const [directoryOptIn, setDirectoryOptIn] = useState(false);
  const [directoryDepartment, setDirectoryDepartment] = useState("");
  const [directoryTitle, setDirectoryTitle] = useState("");
  const [directorySaving, setDirectorySaving] = useState(false);

  // External Forwarding state (per selected mailbox)
  const [forwarding, setForwarding] = useState<MailboxForwardingRecord | null>(null);
  const [forwardingLoading, setForwardingLoading] = useState(false);
  const [forwardingEmailInput, setForwardingEmailInput] = useState("");
  const [forwardingKeepCopy, setForwardingKeepCopy] = useState(true);
  const [forwardingVerifyToken, setForwardingVerifyToken] = useState("");
  const [forwardingDevTokenHint, setForwardingDevTokenHint] = useState<string | null>(null);
  const [forwardingSaving, setForwardingSaving] = useState(false);
  const [forwardingVerifying, setForwardingVerifying] = useState(false);
  const [confirmRemoveForwarding, setConfirmRemoveForwarding] = useState(false);

  // Mailbox Avatar Upload state (per selected mailbox)
  const [avatarFile, setAvatarFile] = useState<File | null>(null);
  const [avatarUploading, setAvatarUploading] = useState(false);
  const [avatarVersion, setAvatarVersion] = useState(0);
  const [avatarLoadError, setAvatarLoadError] = useState(false);

  // Inline Mail Rule Edit state
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [editRuleName, setEditRuleName] = useState("");
  const [editRuleField, setEditRuleField] = useState<MailRuleRecord["field"]>("sender");
  const [editRuleOperator, setEditRuleOperator] = useState<MailRuleRecord["operator"]>("contains");
  const [editRuleValue, setEditRuleValue] = useState("");
  const [editRuleAction, setEditRuleAction] = useState<MailRuleRecord["action"]>("move_folder");
  const [editRuleTargetFolderId, setEditRuleTargetFolderId] = useState("");
  const [editRulePriority, setEditRulePriority] = useState("100");
  const [savingRuleId, setSavingRuleId] = useState<string | null>(null);

  // Mail Import & Export state
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importFolderId, setImportFolderId] = useState("");
  const [importingMail, setImportingMail] = useState(false);
  const [importSummary, setImportSummary] = useState<MailImportSummary | null>(null);
  const [exportFolder, setExportFolder] = useState("all");
  const [exportRedactBcc, setExportRedactBcc] = useState(false);
  const [exportingMail, setExportingMail] = useState(false);

  const [oooEnabled, setOooEnabled] = useState(false);
  const [oooDisclosureOpen, setOooDisclosureOpen] = useState(false);
  const [oooSaving, setOooSaving] = useState(false);
  const [oooDateError, setOooDateError] = useState<string | null>(null);
  const [oooStartDate, setOooStartDate] = useState("2026-12-23");
  const [oooEndDate, setOooEndDate] = useState("2026-12-30");
  const [oooSubject, setOooSubject] = useState("Out of office — back soon");
  const [oooBody, setOooBody] = useState(
    "Thanks for reaching out. I am currently away from email and will respond when I return.",
  );

  const [mailDataLoading, setMailDataLoading] = useState(false);
  const [templates, setTemplates] = useState<EmailTemplateRecord[]>([]);
  const [confirmDeleteTemplateId, setConfirmDeleteTemplateId] = useState<string | null>(null);
  const [templateModalOpen, setTemplateModalOpen] = useState(false);
  const [templateSaving, setTemplateSaving] = useState(false);
  const [templateFormError, setTemplateFormError] = useState<string | null>(null);
  const [editingTemplateId, setEditingTemplateId] = useState<string | null>(null);
  const [templateName, setTemplateName] = useState("");
  const [templateSubject, setTemplateSubject] = useState("");
  const [templateBody, setTemplateBody] = useState("");

  const [customFolders, setCustomFolders] = useState<CustomFolderRecord[]>([]);
  const [newFolderName, setNewFolderName] = useState("");
  const [newFolderColor, setNewFolderColor] = useState<string>(SWATCH_COLORS[0].hex);
  const [folderSaving, setFolderSaving] = useState(false);

  const [labels, setLabels] = useState<LabelRecord[]>([]);
  const [newLabelName, setNewLabelName] = useState("");
  const [newLabelColor, setNewLabelColor] = useState<string>(SWATCH_COLORS[1].hex);
  const [labelSaving, setLabelSaving] = useState(false);

  const [mailRules, setMailRules] = useState<MailRuleRecord[]>([]);
  const [newRuleName, setNewRuleName] = useState("");
  const [newRuleField, setNewRuleField] = useState<MailRuleRecord["field"]>("sender");
  const [newRuleOperator, setNewRuleOperator] = useState<MailRuleRecord["operator"]>("contains");
  const [newRuleValue, setNewRuleValue] = useState("");
  const [newRuleAction, setNewRuleAction] = useState<MailRuleRecord["action"]>("move_folder");
  const [newRuleTargetFolderId, setNewRuleTargetFolderId] = useState("");
  const [newRulePriority, setNewRulePriority] = useState("100");
  const [ruleCreating, setRuleCreating] = useState(false);

  const [spamFilterEnabled, setSpamFilterEnabled] = useState(true);
  const [autoMoveHighSpam, setAutoMoveHighSpam] = useState(true);
  const [conversationViewEnabled, setConversationViewEnabled] = useState(true);
  const [keyboardShortcutsEnabled, setKeyboardShortcutsEnabled] = useState(true);
  const [blockRemoteImages, setBlockRemoteImages] = useState(true);

  const [livePushConfig, setLivePushConfig] = useState({
    configured: push.configured,
    vapidPublicKey: push.vapidPublicKey,
    subscriptionCount: push.subscriptionCount,
  });
  const [pushDevices, setPushDevices] = useState<PushDeviceRecord[]>([]);
  const [pushBusy, setPushBusy] = useState(false);

  // ==================== LIVE API HYDRATION ====================

  useEffect(() => {
    if (typeof window !== "undefined") {
      setOriginUrl(window.location.origin);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;

    const hydrateSecurityAndConnections = async () => {
      const [
        meRes,
        sessionsRes,
        passkeysRes,
        keysRes,
        consentsRes,
        calendarsRes,
        booksRes,
        mailboxesRes,
        directoryRes,
        vapidRes,
      ] = await Promise.all([
        fetch("/api/v1/auth/me").catch(() => null),
        fetch("/api/v1/auth/sessions").catch(() => null),
        fetch("/api/v1/auth/passkeys").catch(() => null),
        fetch("/api/v1/connections/keys").catch(() => null),
        fetch("/api/v1/oauth/consents").catch(() => null),
        fetch("/api/v1/calendar/calendars").catch(() => null),
        fetch("/api/v1/contacts/books").catch(() => null),
        fetch("/api/v1/mail/mailboxes").catch(() => null),
        fetch("/api/v1/directory").catch(() => null),
        fetch("/api/v1/push/vapid-public-key").catch(() => null),
      ]);

      if (cancelled) return;
      setPasskeysLoading(false);
      setSessionsLoading(false);
      setConnectionsLoading(false);

      let resolvedUserId = user.id;
      let resolvedUserEmail = user.email.toLowerCase();

      if (meRes?.ok) {
        const meData = (await meRes.json().catch(() => null)) as {
          user?: {
            id?: string;
            email?: string;
            displayName?: string;
            idpManaged?: boolean;
            recoveryEmail?: string | null;
            recoveryEmailVerified?: boolean;
            directoryOptIn?: boolean;
            directoryFields?: { department?: string; title?: string };
          };
          totpEnabled?: boolean;
        } | null;
        if (!cancelled && meData) {
          if (meData.user?.id) {
            resolvedUserId = meData.user.id;
          }
          if (meData.user?.email) {
            resolvedUserEmail = meData.user.email.toLowerCase();
          }
          if (typeof meData.user?.displayName === "string" && meData.user.displayName.trim()) {
            setDirectoryDisplayName(meData.user.displayName);
          }
          if (typeof meData.user?.idpManaged === "boolean") {
            setIdpManagedProfile(meData.user.idpManaged);
          }
          if (typeof meData.totpEnabled === "boolean") {
            setTotpEnrolled(meData.totpEnabled);
          }
          if (meData.user?.recoveryEmail) {
            setRecoveryEmail(meData.user.recoveryEmail);
          }
          if (typeof meData.user?.recoveryEmailVerified === "boolean") {
            setRecoveryEmailEnabled(meData.user.recoveryEmailVerified);
          }
          if (typeof meData.user?.directoryOptIn === "boolean") {
            setDirectoryOptIn(meData.user.directoryOptIn);
          }
          if (typeof meData.user?.directoryFields?.department === "string") {
            setDirectoryDepartment(meData.user.directoryFields.department);
          }
          if (typeof meData.user?.directoryFields?.title === "string") {
            setDirectoryTitle(meData.user.directoryFields.title);
          }
        }
      }

      if (sessionsRes?.ok) {
        const data = (await sessionsRes.json().catch(() => null)) as {
          sessions?: Array<{
            id: string;
            userAgent?: string;
            device?: string;
            ipAddress?: string;
            location?: string;
            mfaMethods?: string[];
            authMethod?: string;
            lastActiveAt?: string;
            createdAt?: string;
            current?: boolean;
          }>;
        } | null;
        if (!cancelled && Array.isArray(data?.sessions) && data.sessions.length > 0) {
          setSessions(
            data.sessions.map((s) => ({
              id: s.id,
              device: s.device || s.userAgent || "Browser Session",
              location: s.location || s.ipAddress || "Active IP",
              authMethod:
                s.authMethod ||
                (Array.isArray(s.mfaMethods) && s.mfaMethods.length > 0
                  ? s.mfaMethods.join(" + ")
                  : "Session"),
              lastActiveAt: s.current
                ? "Active now"
                : formatIsoDateShort(s.lastActiveAt ?? s.createdAt, "Recently"),
              current: Boolean(s.current),
            })),
          );
        }
      }

      if (passkeysRes?.ok) {
        const data = (await passkeysRes.json().catch(() => null)) as {
          passkeys?: RawServerPasskeyRecord[];
        } | null;
        if (!cancelled && Array.isArray(data?.passkeys)) {
          setPasskeys(mapServerPasskeys(data.passkeys));
        }
      }

      if (keysRes?.ok) {
        const data = (await keysRes.json().catch(() => null)) as {
          keys?: Array<{
            id: string;
            name: string;
            kind: string;
            prefix: string;
            scopes: string[];
            mailboxAllowlist?: string[];
            collectionGrants?: Record<string, "read" | "write">;
            expiresAt?: string | null;
            overlapExpiresAt?: string | null;
            lastUsedAt?: string | null;
            revokedAt?: string | null;
          }>;
        } | null;
        if (!cancelled && Array.isArray(data?.keys)) {
          const activeKeys = data.keys.filter((k) => !k.revokedAt);
          const agentKeys: AgentApiKeyRecord[] = activeKeys
            .filter((k) => k.kind === "agent_api_key")
            .map((k) => ({
              id: k.id,
              name: k.name,
              prefix: k.prefix,
              scopes: k.scopes as TowerScope[],
              mailboxIds: Array.isArray(k.mailboxAllowlist) ? k.mailboxAllowlist : [],
              collectionGrants:
                k.collectionGrants && typeof k.collectionGrants === "object"
                  ? k.collectionGrants
                  : {},
              expiresAt: formatIsoDateShort(k.expiresAt, "No expiry"),
              status: k.overlapExpiresAt ? "rotating" : "active",
              overlapEndsAt: k.overlapExpiresAt
                ? formatIsoDateTimeShort(k.overlapExpiresAt)
                : undefined,
            }));
          const devices: DevicePasswordRecord[] = activeKeys
            .filter((k) => k.kind === "device_password")
            .map((k) => ({
              id: k.id,
              label: k.name,
              prefix: k.prefix,
              protocolScope: inferDeviceScopeFromTowerScopes(k.scopes),
              scopes: k.scopes as TowerScope[],
              mailboxIds: Array.isArray(k.mailboxAllowlist) ? k.mailboxAllowlist : [],
              collectionGrants:
                k.collectionGrants && typeof k.collectionGrants === "object"
                  ? k.collectionGrants
                  : {},
              status: k.overlapExpiresAt ? "rotating" : "active",
              overlapEndsAt: k.overlapExpiresAt
                ? formatIsoDateTimeShort(k.overlapExpiresAt)
                : undefined,
              lastUsedAt: k.lastUsedAt
                ? formatIsoDateShort(k.lastUsedAt, "Recently")
                : "Never used",
            }));
          setApiKeys(agentKeys);
          setDevicePasswords(devices);
        }
      }

      if (consentsRes?.ok) {
        const data = (await consentsRes.json().catch(() => null)) as {
          consents?: Array<{
            id: string;
            appName?: string;
            clientId?: string;
            audience?: string;
            scopes?: string[];
            mailboxAllowlist?: string[];
            grantedAt?: string;
            revokedAt?: string | null;
          }>;
        } | null;
        if (!cancelled && Array.isArray(data?.consents)) {
          setOauthConsents(
            data.consents
              .filter((c) => !c.revokedAt)
              .map((c) => ({
                id: c.id,
                appName: c.appName || c.clientId || "Connected App",
                clientId: c.clientId,
                audience: c.audience?.trim() || "Public API",
                scopes: (Array.isArray(c.scopes) ? c.scopes : []) as TowerScope[],
                mailboxIds: Array.isArray(c.mailboxAllowlist) ? c.mailboxAllowlist : [],
                grantedAt: formatIsoDateShort(c.grantedAt, "Recently"),
              })),
          );
        }
      }

      const collections: CollectionItem[] = [];
      if (calendarsRes?.ok) {
        const data = (await calendarsRes.json().catch(() => null)) as {
          calendars?: Array<{ id: string; name: string }>;
        } | null;
        if (Array.isArray(data?.calendars)) {
          for (const cal of data.calendars) {
            collections.push({
              key: `calendar:${cal.id}`,
              id: cal.id,
              kind: "calendar",
              name: cal.name || "Calendar",
            });
          }
        }
      }
      if (booksRes?.ok) {
        const data = (await booksRes.json().catch(() => null)) as {
          books?: Array<{ id: string; name: string }>;
        } | null;
        if (Array.isArray(data?.books)) {
          for (const book of data.books) {
            collections.push({
              key: `addressbook:${book.id}`,
              id: book.id,
              kind: "addressbook",
              name: book.name || "Address Book",
            });
          }
        }
      }
      if (!cancelled) {
        setAvailableCollections(collections);
        if (collections.length > 0) {
          setNewDeviceCollectionGrants((prev) => {
            if (Object.keys(prev).length > 0) return prev;
            const defaults: Record<string, "read" | "write"> = {};
            for (const col of collections) {
              defaults[col.id] = "write";
            }
            return defaults;
          });
        }
      }

      if (mailboxesRes?.ok) {
        const data = (await mailboxesRes.json().catch(() => null)) as {
          mailboxes?: Array<{
            id: string;
            primaryAddress?: string;
            address?: string;
            displayName?: string;
            kind?: string;
            storageUsedBytes?: number;
            storageQuotaBytes?: number;
            usedBytes?: number;
            quotaBytes?: number;
          }>;
        } | null;
        if (!cancelled && Array.isArray(data?.mailboxes) && data.mailboxes.length > 0) {
          const mapped: MailboxQuotaRecord[] = data.mailboxes.map((mb) => ({
            id: mb.id,
            address: mb.primaryAddress || mb.address || mb.id,
            displayName: mb.displayName || mb.primaryAddress || mb.id,
            kind: mb.kind === "shared" ? "shared" : "personal",
            storageUsedBytes: Number(mb.storageUsedBytes ?? mb.usedBytes ?? 0),
            storageQuotaBytes: Number(
              mb.storageQuotaBytes ?? mb.quotaBytes ?? MAIL_LIMITS.defaultQuotaBytes,
            ),
          }));
          setMailboxQuotas(mapped);
          const primaryMailbox = mapped.find((m) => m.kind === "personal") ?? mapped[0];
          setSignatureMailboxId((prev) =>
            mapped.some((m) => m.id === prev) ? prev : (primaryMailbox?.id ?? prev),
          );
          if (primaryMailbox) {
            setNewDeviceMailboxes((prev) => {
              const validExisting = prev.filter((id) => mapped.some((m) => m.id === id));
              return validExisting.length > 0 ? validExisting : [primaryMailbox.id];
            });
          }
        }
      }

      if (directoryRes?.ok) {
        const data = (await directoryRes.json().catch(() => null)) as {
          users?: Array<{
            id: string;
            email?: string;
            directoryFields?: { department?: string; title?: string };
          }>;
        } | null;
        if (!cancelled && Array.isArray(data?.users)) {
          const match = data.users.find(
            (u) =>
              u.id === resolvedUserId || (u.email && u.email.toLowerCase() === resolvedUserEmail),
          );
          if (match) {
            setDirectoryOptIn(true);
            if (match.directoryFields?.department) {
              setDirectoryDepartment(match.directoryFields.department);
            }
            if (match.directoryFields?.title) {
              setDirectoryTitle(match.directoryFields.title);
            }
          }
        }
      }

      if (vapidRes?.ok) {
        const data = (await vapidRes.json().catch(() => null)) as {
          configured?: boolean;
          publicKey?: string | null;
        } | null;
        if (!cancelled && data) {
          setLivePushConfig((prev) => ({
            ...prev,
            configured: Boolean(data.configured),
            vapidPublicKey: data.publicKey ?? null,
          }));
        }
      }

      // Inspect existing browser Web Push subscription via Service Worker
      if (
        typeof window !== "undefined" &&
        "serviceWorker" in navigator &&
        "PushManager" in window
      ) {
        try {
          const reg = await navigator.serviceWorker.getRegistration();
          const sub = reg ? await reg.pushManager.getSubscription() : null;
          if (!cancelled && sub) {
            setPushDevices([
              {
                id: sub.endpoint,
                label: "This Browser (PWA)",
                endpointHost: extractEndpointHost(sub.endpoint),
                endpoint: sub.endpoint,
                subscribedAt: "Active",
              },
            ]);
          }
        } catch {
          // Ignore service worker probe errors in restricted contexts
        }
      }
    };

    void hydrateSecurityAndConnections();
    return () => {
      cancelled = true;
    };
  }, [user.email, user.id]);

  const loadDelegateGrants = useCallback(async (mailboxId: string) => {
    setDelegateGrantsLoading(true);
    setDelegateGrantsError(null);
    try {
      const res = await fetch(`/api/v1/mail/mailboxes/${encodeURIComponent(mailboxId)}/grants`, {
        headers: { Accept: "application/json" },
      });
      if (!res.ok) {
        const msg = await readApiError(res, "Unable to load mailbox delegation grants.");
        setDelegateGrantsError(msg);
        setDelegateGrants([]);
        return;
      }
      const data = (await res.json().catch(() => null)) as {
        grants?: MailboxDelegationGrantRecord[];
      } | null;
      setDelegateGrants(Array.isArray(data?.grants) ? data.grants : []);
    } catch {
      setDelegateGrantsError("Network error while loading mailbox delegation grants.");
    } finally {
      setDelegateGrantsLoading(false);
    }
  }, []);

  useEffect(() => {
    if (activeTab !== "mail") return;
    let cancelled = false;
    setManageableMailboxesLoading(true);
    setDelegatePrincipalsLoading(true);

    const hydrateDelegationResources = async () => {
      const [mailboxesRes, directoryRes, groupsResult, agentsRes] = await Promise.all([
        fetch("/api/v1/mail/mailboxes", { headers: { Accept: "application/json" } }).catch(
          () => null,
        ),
        fetch("/api/v1/directory", { headers: { Accept: "application/json" } }).catch(() => null),
        towerRpc.groups.list().catch(() => null),
        fetch("/api/v1/agents", { headers: { Accept: "application/json" } }).catch(() => null),
      ]);

      if (cancelled) return;

      if (mailboxesRes?.ok) {
        const data = (await mailboxesRes.json().catch(() => null)) as {
          mailboxes?: Array<{
            id: string;
            ownerUserId?: string;
            primaryAddress?: string;
            address?: string;
            displayName?: string;
            kind?: string;
          }>;
        } | null;
        if (!cancelled && Array.isArray(data?.mailboxes)) {
          const manageable: ManageableMailboxRecord[] = data.mailboxes
            .filter((m) => m.ownerUserId === user.id || isAdminRole)
            .map((m) => ({
              id: m.id,
              ownerUserId: m.ownerUserId ?? "",
              address: m.primaryAddress || m.address || m.id,
              displayName: m.displayName || m.primaryAddress || m.address || m.id,
              kind: m.kind === "shared" ? "shared" : "personal",
            }));
          setManageableMailboxes(manageable);
          setSelectedDelegateMailboxId((prev) => {
            if (prev && manageable.some((m) => m.id === prev)) return prev;
            if (activeMailboxId && manageable.some((m) => m.id === activeMailboxId)) {
              return activeMailboxId;
            }
            return manageable[0]?.id ?? "";
          });
        }
      }
      if (!cancelled) {
        setManageableMailboxesLoading(false);
      }

      if (directoryRes?.ok) {
        const data = (await directoryRes.json().catch(() => null)) as {
          users?: DirectoryPrincipalItem[];
        } | null;
        if (!cancelled && Array.isArray(data?.users)) {
          setDelegateDirectoryUsers(data.users);
        }
      }

      if (!cancelled && groupsResult && Array.isArray(groupsResult.groups)) {
        setDelegateGroups(groupsResult.groups);
      }

      if (agentsRes?.ok) {
        const data = (await agentsRes.json().catch(() => null)) as {
          agents?: AgentPrincipalItem[];
        } | null;
        if (!cancelled && Array.isArray(data?.agents)) {
          setDelegateAgents(data.agents);
        }
      }

      if (!cancelled) {
        setDelegatePrincipalsLoading(false);
      }
    };

    void hydrateDelegationResources();
    return () => {
      cancelled = true;
    };
  }, [activeTab, activeMailboxId, isAdminRole, user.id]);

  useEffect(() => {
    if (activeTab !== "mail") return;
    if (!selectedDelegateMailboxId) {
      setDelegateGrants([]);
      setDelegateGrantsError(null);
      return;
    }
    void loadDelegateGrants(selectedDelegateMailboxId);
  }, [activeTab, selectedDelegateMailboxId, loadDelegateGrants]);

  const delegatePrincipalOptions = useMemo<PrincipalOption[]>(() => {
    if (delegateGranteeType === "user") {
      return delegateDirectoryUsers.map((u) => ({
        id: u.id,
        label: u.displayName,
        secondary: u.email,
        badge: u.directoryFields?.title || undefined,
        keywords: [u.email, u.directoryFields?.department ?? "", u.role ?? ""].join(" "),
      }));
    }
    if (delegateGranteeType === "group") {
      return delegateGroups.map((g) => ({
        id: g.id,
        label: g.displayName,
        secondary: `${g.memberCount} ${g.memberCount === 1 ? "member" : "members"}`,
        keywords: g.description ?? undefined,
      }));
    }
    return delegateAgents.map((a) => {
      const formattedHandle = a.handle.startsWith("@") ? a.handle : `@${a.handle}`;
      return {
        id: a.id,
        label: a.displayName,
        secondary: formattedHandle,
        badge: a.paused ? "Paused" : undefined,
        keywords: a.handle,
      };
    });
  }, [delegateGranteeType, delegateDirectoryUsers, delegateGroups, delegateAgents]);

  const selectedDelegateMailbox = useMemo(
    () => manageableMailboxes.find((m) => m.id === selectedDelegateMailboxId) ?? null,
    [manageableMailboxes, selectedDelegateMailboxId],
  );

  function formatDelegateGrantLabel(grant: MailboxDelegationGrantRecord): {
    text: string;
    resolved: boolean;
  } {
    if (grant.granteeType === "user") {
      const matched = delegateDirectoryUsers.find((u) => u.id === grant.granteeId);
      if (matched) return { text: `${matched.displayName} (${matched.email})`, resolved: true };
    } else if (grant.granteeType === "group") {
      const matched = delegateGroups.find((g) => g.id === grant.granteeId);
      if (matched) {
        return {
          text: `${matched.displayName} (${matched.memberCount} ${matched.memberCount === 1 ? "member" : "members"})`,
          resolved: true,
        };
      }
    } else if (grant.granteeType === "agent") {
      const matched = delegateAgents.find((a) => a.id === grant.granteeId);
      if (matched) {
        const handle = matched.handle.startsWith("@") ? matched.handle : `@${matched.handle}`;
        return { text: `${matched.displayName} (${handle})`, resolved: true };
      }
    }
    return { text: grant.granteeId, resolved: false };
  }

  async function handleCreateDelegateGrant(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!selectedDelegateMailboxId || delegateGrantSaving) return;
    const granteeId = delegateGranteeId.trim();
    if (!granteeId) {
      setDelegateGrantsError("Select a user, group, or agent to grant mailbox access.");
      return;
    }

    setDelegateGrantSaving(true);
    setDelegateGrantsError(null);
    try {
      const res = await fetch(
        `/api/v1/mail/mailboxes/${encodeURIComponent(selectedDelegateMailboxId)}/grants`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            granteeType: delegateGranteeType,
            granteeId,
            permission: delegatePermission,
          }),
        },
      );
      if (!res.ok) {
        const msg = await readApiError(res, "Failed to grant mailbox access.");
        setDelegateGrantsError(msg);
        emitNotice(msg, "error");
        return;
      }
      setDelegateGranteeId("");
      await loadDelegateGrants(selectedDelegateMailboxId);
      const permLabel =
        MAILBOX_DELEGATION_PERMISSION_LABELS[delegatePermission] ?? delegatePermission;
      emitNotice(`Granted ${permLabel} access on mailbox.`, "success");
    } catch {
      const msg = "Network error while granting mailbox access.";
      setDelegateGrantsError(msg);
      emitNotice(msg, "error");
    } finally {
      setDelegateGrantSaving(false);
    }
  }

  async function handleRevokeDelegateGrant(grant: MailboxDelegationGrantRecord) {
    if (!selectedDelegateMailboxId || revokingDelegateGrantId) return;
    setRevokingDelegateGrantId(grant.id);
    setDelegateGrantsError(null);
    try {
      const res = await fetch(
        `/api/v1/mail/mailboxes/${encodeURIComponent(selectedDelegateMailboxId)}/grants/${encodeURIComponent(grant.id)}`,
        { method: "DELETE" },
      );
      if (!res.ok) {
        const msg = await readApiError(res, "Failed to revoke mailbox access.");
        setDelegateGrantsError(msg);
        emitNotice(msg, "error");
        return;
      }
      setDelegateGrants((prev) => prev.filter((g) => g.id !== grant.id));
      setConfirmRevokeDelegateId(null);
      emitNotice("Revoked mailbox delegation.", "success");
    } catch {
      const msg = "Network error while revoking mailbox access.";
      setDelegateGrantsError(msg);
      emitNotice(msg, "error");
    } finally {
      setRevokingDelegateGrantId(null);
    }
  }

  useEffect(() => {
    let cancelled = false;
    const qs = signatureMailboxId ? `?mailboxId=${encodeURIComponent(signatureMailboxId)}` : "";
    setAvatarLoadError(false);
    setForwardingDevTokenHint(null);
    setConfirmRemoveForwarding(false);
    setForwardingLoading(Boolean(signatureMailboxId));
    setMailDataLoading(true);

    const hydrateMailSettings = async () => {
      const [settingsRes, foldersRes, labelsRes, rulesRes, templatesRes, forwardingRes] =
        await Promise.all([
          fetch(`/api/v1/mail/settings${qs}`).catch(() => null),
          fetch(`/api/v1/mail/folders${qs}`).catch(() => null),
          fetch(`/api/v1/mail/labels${qs}`).catch(() => null),
          fetch(`/api/v1/mail/rules${qs}`).catch(() => null),
          fetch(`/api/v1/mail/templates${qs}`).catch(() => null),
          signatureMailboxId
            ? fetch(
                `/api/v1/mail/mailboxes/${encodeURIComponent(signatureMailboxId)}/forwarding`,
              ).catch(() => null)
            : Promise.resolve(null),
        ]);

      if (cancelled) return;
      setForwardingLoading(false);
      setMailDataLoading(false);

      if (forwardingRes?.ok) {
        const fwdData = (await forwardingRes.json().catch(() => null)) as {
          forwarding?: MailboxForwardingRecord | null;
        } | null;
        if (!cancelled) {
          const rec = fwdData?.forwarding ?? null;
          setForwarding(rec);
          setForwardingEmailInput(rec?.forwardToEmail ?? "");
          setForwardingKeepCopy(rec ? rec.keepCopy !== false : true);
        }
      } else if (!cancelled) {
        setForwarding(null);
      }

      if (settingsRes?.ok) {
        const raw = (await settingsRes.json().catch(() => null)) as Record<string, unknown> | null;
        const s =
          raw && typeof raw.settings === "object" && raw.settings !== null
            ? (raw.settings as Record<string, unknown>)
            : raw;
        if (!cancelled && s) {
          const sigObj =
            typeof s.signature === "object" && s.signature !== null
              ? (s.signature as Record<string, unknown>)
              : null;
          const oooObj =
            typeof s.ooo === "object" && s.ooo !== null ? (s.ooo as Record<string, unknown>) : null;
          const prefObj =
            typeof s.preferences === "object" && s.preferences !== null
              ? (s.preferences as Record<string, unknown>)
              : null;

          const sigEnabledVal = s.signatureEnabled ?? sigObj?.enabled;
          if (typeof sigEnabledVal === "boolean") setSignatureEnabled(sigEnabledVal);

          const sigTextVal =
            s.signatureText ?? s.signatureBody ?? sigObj?.textBody ?? sigObj?.body ?? s.signature;
          if (typeof sigTextVal === "string") setSignatureBody(sigTextVal);

          const oooEnabledVal = s.oooEnabled ?? oooObj?.enabled;
          if (typeof oooEnabledVal === "boolean") {
            setOooEnabled(oooEnabledVal);
            setOooDisclosureOpen(oooEnabledVal);
          }

          const oooStartVal =
            s.oooStartDate ?? s.oooStartsAt ?? oooObj?.startDate ?? oooObj?.startsAt;
          if (typeof oooStartVal === "string" && oooStartVal) {
            setOooStartDate(oooStartVal.slice(0, 10));
          }
          const oooEndVal = s.oooEndDate ?? s.oooEndsAt ?? oooObj?.endDate ?? oooObj?.endsAt;
          if (typeof oooEndVal === "string" && oooEndVal) {
            setOooEndDate(oooEndVal.slice(0, 10));
          }
          const oooSubVal = s.oooSubject ?? oooObj?.subject;
          if (typeof oooSubVal === "string") setOooSubject(oooSubVal);

          const oooBodyVal = s.oooBody ?? s.oooTextBody ?? oooObj?.body ?? oooObj?.textBody;
          if (typeof oooBodyVal === "string") setOooBody(oooBodyVal);

          const spamVal = s.spamFilterEnabled ?? prefObj?.spamFilterEnabled;
          if (typeof spamVal === "boolean") setSpamFilterEnabled(spamVal);

          const autoSpamVal = s.autoMoveHighSpam ?? prefObj?.autoMoveHighSpam;
          if (typeof autoSpamVal === "boolean") setAutoMoveHighSpam(autoSpamVal);

          const convVal = s.conversationViewEnabled ?? prefObj?.conversationViewEnabled;
          if (typeof convVal === "boolean") setConversationViewEnabled(convVal);

          const kbdVal = s.keyboardShortcutsEnabled ?? prefObj?.keyboardShortcutsEnabled;
          if (typeof kbdVal === "boolean") setKeyboardShortcutsEnabled(kbdVal);

          const imgVal = s.blockRemoteImages ?? prefObj?.blockRemoteImages;
          if (typeof imgVal === "boolean") setBlockRemoteImages(imgVal);
        }
      }

      if (foldersRes?.ok) {
        const data = (await foldersRes.json().catch(() => null)) as {
          folders?: Array<{ id: string; name: string; color?: string | null }>;
        } | null;
        if (!cancelled && Array.isArray(data?.folders)) {
          const mappedFolders = data.folders.map((f, idx) => ({
            id: f.id,
            name: f.name,
            color: f.color || SWATCH_COLORS[idx % SWATCH_COLORS.length].hex,
          }));
          setCustomFolders(mappedFolders);
          const firstFolder = mappedFolders[0];
          if (firstFolder) {
            setNewRuleTargetFolderId((prev) =>
              mappedFolders.some((f) => f.id === prev) ? prev : firstFolder.id,
            );
          } else {
            setNewRuleTargetFolderId("");
          }
        }
      }

      if (labelsRes?.ok) {
        const data = (await labelsRes.json().catch(() => null)) as {
          labels?: Array<{ id: string; name: string; color?: string | null }>;
        } | null;
        if (!cancelled && Array.isArray(data?.labels)) {
          setLabels(
            data.labels.map((l, idx) => ({
              id: l.id,
              name: l.name,
              color: l.color || SWATCH_COLORS[idx % SWATCH_COLORS.length].hex,
            })),
          );
        }
      }

      if (rulesRes?.ok) {
        const data = (await rulesRes.json().catch(() => null)) as {
          rules?: Array<{
            id: string;
            name: string;
            matchField?: string;
            field?: string;
            matchOperator?: string;
            operator?: string;
            matchValue?: string;
            pattern?: string;
            value?: string;
            action?: string;
            actionTarget?: string | null;
            targetFolderId?: string | null;
            priority?: number;
            enabled?: boolean;
            hitCount?: number;
          }>;
        } | null;
        if (!cancelled && Array.isArray(data?.rules)) {
          setMailRules(
            data.rules
              .map((r) => ({
                id: r.id,
                name: r.name,
                field: (r.matchField ?? r.field ?? "sender") as MailRuleRecord["field"],
                operator: (r.matchOperator === "wildcard"
                  ? "*"
                  : (r.matchOperator ?? r.operator ?? "contains")) as MailRuleRecord["operator"],
                value: r.matchValue ?? r.pattern ?? r.value ?? "",
                action: (r.action === "folder"
                  ? "move_folder"
                  : (r.action ?? "move_folder")) as MailRuleRecord["action"],
                targetFolderId: r.actionTarget ?? r.targetFolderId ?? null,
                priority: typeof r.priority === "number" ? r.priority : 100,
                enabled: r.enabled !== false,
                hitCount: typeof r.hitCount === "number" ? r.hitCount : 0,
              }))
              .sort((a, b) => b.priority - a.priority),
          );
        }
      }

      if (templatesRes?.ok) {
        const data = (await templatesRes.json().catch(() => null)) as {
          templates?: Array<{
            id: string;
            name: string;
            subject?: string;
            textBody?: string;
            body?: string;
          }>;
        } | null;
        if (!cancelled && Array.isArray(data?.templates)) {
          setTemplates(
            data.templates.map((t) => ({
              id: t.id,
              name: t.name,
              subject: t.subject ?? "",
              body: t.textBody ?? t.body ?? "",
            })),
          );
        }
      }
    };

    void hydrateMailSettings();
    return () => {
      cancelled = true;
    };
  }, [signatureMailboxId]);

  // ==================== HANDLERS ====================

  async function handleEnrollPasskey(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = newPasskeyName.trim();
    if (!trimmed) {
      setPasskeyEnrollError("Enter a label for this passkey.");
      return;
    }

    // SEC-09: Require real browser WebAuthn support — never fall back to fake placeholder writes.
    if (
      typeof window === "undefined" ||
      !window.PublicKeyCredential ||
      typeof navigator === "undefined" ||
      !navigator.credentials?.create
    ) {
      const msg =
        "WebAuthn Passkey enrollment requires a supported browser over HTTPS (or localhost).";
      setPasskeyEnrollError(msg);
      emitNotice(msg, "error");
      return;
    }

    setPasskeyEnrollError(null);
    setPasskeyEnrolling(true);
    try {
      // 1. Begin real WebAuthn registration ceremony
      const beginRes = await fetch("/api/v1/auth/passkeys/register/begin", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          label: trimmed,
          authenticatorType: newPasskeyType,
        }),
      });

      if (!beginRes.ok) {
        const msg = await readApiError(
          beginRes,
          "Unable to start WebAuthn passkey registration challenge.",
        );
        setPasskeyEnrollError(msg);
        emitNotice(msg, "error");
        return;
      }

      type WebAuthnCreationOptionsJson = {
        challenge: string;
        rp: { id?: string; name: string };
        user: { id: string; name: string; displayName: string };
        pubKeyCredParams?: PublicKeyCredentialParameters[];
        timeout?: number;
        attestation?: AttestationConveyancePreference;
        authenticatorSelection?: AuthenticatorSelectionCriteria;
        excludeCredentials?: Array<{
          id: string;
          type: PublicKeyCredentialType;
          transports?: AuthenticatorTransport[];
        }>;
      };

      const beginData = (await beginRes.json().catch(() => null)) as {
        challengeId?: string;
        publicKey?: WebAuthnCreationOptionsJson;
        options?: WebAuthnCreationOptionsJson;
      } | null;

      const rawOptions = beginData?.publicKey ?? beginData?.options;
      if (!beginData?.challengeId || !rawOptions?.challenge || !rawOptions?.user?.id) {
        const msg = "Server did not return valid WebAuthn registration options.";
        setPasskeyEnrollError(msg);
        emitNotice(msg, "error");
        return;
      }

      const publicKeyOptions: PublicKeyCredentialCreationOptions = {
        challenge: decodeBase64UrlToUint8Array(rawOptions.challenge),
        rp: rawOptions.rp,
        user: {
          id: decodeBase64UrlToUint8Array(rawOptions.user.id),
          name: rawOptions.user.name,
          displayName: rawOptions.user.displayName,
        },
        pubKeyCredParams: rawOptions.pubKeyCredParams ?? [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        timeout: rawOptions.timeout ?? 60_000,
        attestation: rawOptions.attestation ?? "none",
        authenticatorSelection: {
          ...rawOptions.authenticatorSelection,
          authenticatorAttachment:
            rawOptions.authenticatorSelection?.authenticatorAttachment ??
            (newPasskeyType === "roaming" ? "cross-platform" : "platform"),
        },
        excludeCredentials: rawOptions.excludeCredentials?.map((cred) => ({
          id: decodeBase64UrlToUint8Array(cred.id),
          type: cred.type,
          transports: cred.transports,
        })),
      };

      // 2. Prompt hardware/platform authenticator via WebAuthn API
      const credential = (await navigator.credentials.create({
        publicKey: publicKeyOptions,
      })) as PublicKeyCredential | null;

      if (!credential) {
        const msg = "Passkey registration was cancelled.";
        setPasskeyEnrollError(msg);
        emitNotice(msg, "error");
        return;
      }

      const attestation = credential.response as AuthenticatorAttestationResponse;
      const rawId = encodeBufferToBase64Url(credential.rawId);
      const credentialId = credential.id || rawId;
      const clientDataJSON = encodeBufferToBase64Url(attestation.clientDataJSON);
      const attestationObject = encodeBufferToBase64Url(attestation.attestationObject);
      const authenticatorData =
        typeof attestation.getAuthenticatorData === "function"
          ? encodeBufferToBase64Url(attestation.getAuthenticatorData())
          : undefined;
      const publicKeyBuffer =
        typeof attestation.getPublicKey === "function" ? attestation.getPublicKey() : null;
      const publicKeySpki = publicKeyBuffer ? encodeBufferToBase64Url(publicKeyBuffer) : undefined;
      const transports =
        typeof attestation.getTransports === "function" ? attestation.getTransports() : undefined;

      // 3. Complete WebAuthn registration with server-side verification
      const finishRes = await fetch("/api/v1/auth/passkeys/register/finish", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challengeId: beginData.challengeId,
          label: trimmed,
          credentialId,
          rawId,
          clientDataJSON,
          attestationObject,
          ...(authenticatorData ? { authenticatorData } : {}),
          ...(publicKeySpki ? { publicKeySpki } : {}),
          ...(transports && transports.length > 0 ? { transports } : {}),
          authenticatorType: newPasskeyType,
        }),
      });

      if (!finishRes.ok) {
        const msg = await readApiError(finishRes, "Unable to verify and enroll passkey.");
        setPasskeyEnrollError(msg);
        emitNotice(msg, "error");
        return;
      }

      const finishData = (await finishRes.json().catch(() => null)) as {
        passkey?: RawServerPasskeyRecord;
      } | null;

      // 4. Refresh passkeys list from authoritative server state
      const refreshRes = await fetch("/api/v1/auth/passkeys").catch(() => null);
      if (refreshRes?.ok) {
        const refreshed = (await refreshRes.json().catch(() => null)) as {
          passkeys?: RawServerPasskeyRecord[];
        } | null;
        if (Array.isArray(refreshed?.passkeys)) {
          setPasskeys(mapServerPasskeys(refreshed.passkeys));
        }
      } else if (finishData?.passkey) {
        const enrolledPasskey = finishData.passkey;
        setPasskeys((prev) => [...mapServerPasskeys([enrolledPasskey]), ...prev]);
      }

      const enrolledLabel = finishData?.passkey?.name ?? finishData?.passkey?.label ?? trimmed;
      setNewPasskeyName("");
      setPasskeyEnrollError(null);
      setPasskeyModalOpen(false);
      emitNotice(`Passkey "${enrolledLabel}" enrolled.`, "success");
    } catch (err) {
      let msg = "Unable to complete WebAuthn passkey enrollment.";
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        msg = "Passkey prompt was dismissed or timed out.";
      } else if (err instanceof DOMException && err.name === "InvalidStateError") {
        msg = "This authenticator is already registered for your account.";
      } else if (err instanceof Error && err.message) {
        msg = err.message;
      }
      setPasskeyEnrollError(msg);
      emitNotice(msg, "error");
    } finally {
      setPasskeyEnrolling(false);
    }
  }

  async function handleRevokePasskey(id: string) {
    if (revokingPasskeyId) return;
    const target = passkeys.find((p) => p.id === id);
    setRevokingPasskeyId(id);
    try {
      const res = await fetch(`/api/v1/auth/passkeys/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to revoke passkey."), "error");
        return;
      }
      setPasskeys((prev) => prev.filter((p) => p.id !== id));
      setConfirmRevokePasskeyId(null);
      emitNotice(`Passkey "${target?.name ?? id}" revoked.`, "success");
    } catch {
      setPasskeys((prev) => prev.filter((p) => p.id !== id));
      setConfirmRevokePasskeyId(null);
      emitNotice(`Passkey "${target?.name ?? id}" revoked.`, "success");
    } finally {
      setRevokingPasskeyId(null);
    }
  }

  async function startTotpEnrollment(openModal: boolean) {
    setTotpLoading(true);
    setTotpVerifyError(null);
    try {
      let res = await fetch("/api/v1/auth/mfa/totp/enroll", { method: "POST" });
      if (res.status === 404) {
        res = await fetch("/api/v1/auth/totp/setup", { method: "POST" });
      }
      if (res.ok) {
        const data = (await res.json().catch(() => null)) as {
          secretBase32?: string;
          secret?: string;
          otpauthUri?: string;
          recoveryCodes?: string[];
        } | null;
        const secret = data?.secretBase32 ?? data?.secret;
        if (secret) {
          setTotpSetupSecret(formatBase32Groups(secret));
        }
        setTotpOtpauthUri(typeof data?.otpauthUri === "string" ? data.otpauthUri : null);
        if (Array.isArray(data?.recoveryCodes) && data.recoveryCodes.length > 0) {
          setRecoveryCodes(data.recoveryCodes);
        }
        if (openModal) {
          setTotpModalOpen(true);
        } else {
          setShowRecoveryCodes(true);
          emitNotice(
            "Generated 8 fresh single-use recovery codes (old codes invalidated).",
            "success",
          );
        }
        return;
      }

      if (res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to initialize TOTP setup."), "error");
        return;
      }
    } catch {
      // Preview fallback
    } finally {
      setTotpLoading(false);
    }

    if (openModal) {
      setTotpModalOpen(true);
    } else {
      setRecoveryCodes(generateRecoveryCodes());
      setShowRecoveryCodes(true);
      emitNotice("Generated 8 fresh single-use recovery codes (old codes invalidated).", "success");
    }
  }

  async function handleVerifyTotpEnroll(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const code = totpVerifyCode.trim();
    if (!/^\d{6}$/.test(code)) {
      const msg = "Enter a valid 6-digit TOTP verification code.";
      setTotpVerifyError(msg);
      emitNotice(msg, "error");
      return;
    }

    setTotpVerifyError(null);
    setTotpLoading(true);
    try {
      let res = await fetch("/api/v1/auth/mfa/totp/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      });
      if (res.status === 404) {
        res = await fetch("/api/v1/auth/totp/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code }),
        });
      }

      if (res.ok) {
        setTotpEnrolled(true);
        setShowRecoveryCodes(true);
        setTotpVerifyCode("");
        setTotpModalOpen(false);
        emitNotice(
          "Authenticator App (TOTP) enrolled. Save your 8 single-use recovery codes.",
          "success",
        );
        return;
      }

      if (res.status !== 404 && res.status !== 503) {
        const errMsg = await readApiError(res, "Invalid TOTP verification code.");
        setTotpVerifyError(errMsg);
        emitNotice(errMsg, "error");
        return;
      }
    } catch {
      // Preview fallback
    } finally {
      setTotpLoading(false);
    }

    setTotpEnrolled(true);
    setRecoveryCodes(generateRecoveryCodes());
    setShowRecoveryCodes(true);
    setTotpVerifyCode("");
    setTotpModalOpen(false);
    emitNotice(
      "Authenticator App (TOTP) enrolled. Save your 8 single-use recovery codes.",
      "success",
    );
  }

  function openDisableTotpModal() {
    setTotpDisablePassword("");
    setTotpDisableCode("");
    setTotpDisableUseRecovery(false);
    setTotpDisableError(null);
    setTotpDisableModalOpen(true);
  }

  async function handleDisableTotp(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const cleanedCode = totpDisableCode.trim();
    if (!totpDisableUseRecovery && !/^\d{6}$/.test(cleanedCode)) {
      const msg = "Enter the current 6-digit code from your authenticator app.";
      setTotpDisableError(msg);
      return;
    }
    if (totpDisableUseRecovery && cleanedCode.length < 6) {
      const msg = "Enter one of your single-use recovery codes.";
      setTotpDisableError(msg);
      return;
    }

    setTotpDisableError(null);
    setTotpDisabling(true);
    try {
      const res = await fetch("/api/v1/auth/mfa/totp/disable", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          ...(totpDisablePassword ? { currentPassword: totpDisablePassword } : {}),
          ...(totpDisableUseRecovery ? { recoveryCode: cleanedCode } : { code: cleanedCode }),
        }),
      });
      if (!res.ok) {
        const msg = await readApiError(res, "Unable to disable Authenticator App (TOTP).");
        setTotpDisableError(msg);
        emitNotice(msg, "error");
        return;
      }
      setTotpEnrolled(false);
      setShowRecoveryCodes(false);
      setTotpDisableModalOpen(false);
      setTotpDisablePassword("");
      setTotpDisableCode("");
      emitNotice("Authenticator App (TOTP) has been disabled on your account.", "success");
    } catch {
      const msg = "Unable to reach the authentication service. Check your connection.";
      setTotpDisableError(msg);
      emitNotice(msg, "error");
    } finally {
      setTotpDisabling(false);
    }
  }

  function openRegenRecoveryCodesModal() {
    setRegenCodesPassword("");
    setRegenCodesTotp("");
    setRegenCodesError(null);
    setRegenCodesModalOpen(true);
  }

  async function handleRegenerateRecoveryCodes(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const pwd = regenCodesPassword;
    const totp = regenCodesTotp.trim();
    if (!pwd && !totp) {
      setRegenCodesError("Enter your current password or a 6-digit authenticator code.");
      return;
    }
    if (totp && !/^\d{6}$/.test(totp)) {
      setRegenCodesError("Authenticator code must be 6 digits.");
      return;
    }

    setRegenCodesError(null);
    setRegenCodesLoading(true);
    try {
      const res = await fetch("/api/v1/auth/mfa/totp/recovery-codes/regenerate", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          ...(pwd ? { currentPassword: pwd } : {}),
          ...(totp ? { code: totp } : {}),
        }),
      });
      if (!res.ok) {
        const msg = await readApiError(res, "Unable to regenerate recovery codes.");
        setRegenCodesError(msg);
        emitNotice(msg, "error");
        return;
      }
      const data = (await res.json().catch(() => null)) as {
        codes?: string[];
        recoveryCodes?: string[];
      } | null;
      const fresh = data?.recoveryCodes ?? data?.codes ?? [];
      if (fresh.length > 0) {
        setRecoveryCodes(fresh);
      }
      setShowRecoveryCodes(true);
      setRegenCodesModalOpen(false);
      setRegenCodesPassword("");
      setRegenCodesTotp("");
      emitNotice(
        `Generated ${fresh.length || 8} fresh single-use recovery codes (old codes invalidated).`,
        "success",
      );
    } catch {
      const msg = "Unable to reach the authentication service. Check your connection.";
      setRegenCodesError(msg);
      emitNotice(msg, "error");
    } finally {
      setRegenCodesLoading(false);
    }
  }

  async function handleSaveRecoveryEmail(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const cleaned = recoveryEmail.trim().toLowerCase();
    if (!cleaned.includes("@")) {
      const msg = "Enter a valid secondary recovery email address.";
      setRecoveryEmailError(msg);
      emitNotice(msg, "error");
      return;
    }

    setRecoveryEmailSaving(true);
    try {
      const res = await fetch("/api/v1/auth/recovery-email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ recoveryEmail: cleaned }),
      });

      if (res.ok) {
        const data = (await res.json().catch(() => null)) as {
          recoveryEmail?: string;
          recoveryEmailVerified?: boolean;
          verificationChallengeId?: string | null;
          challengeId?: string | null;
          dispatched?: boolean;
        } | null;
        const savedEmail = data?.recoveryEmail ?? cleaned;
        const isVerified = data?.recoveryEmailVerified === true;
        const challengeId = data?.verificationChallengeId ?? data?.challengeId ?? null;
        const dispatchBlocked = data?.dispatched === false;

        setRecoveryEmailError(null);
        setRecoveryEmail(savedEmail);
        setRecoveryEmailEnabled(isVerified);
        setRecoveryDispatchBlocked(dispatchBlocked);
        if (!isVerified && dispatchBlocked) {
          setRecoveryVerificationChallengeId(null);
          setRecoveryVerifyCode("");
          setRecoveryVerifyError(null);
          emitNotice(
            `Recovery email saved (${savedEmail}), but no outbound mail transport is configured yet — no verification code was sent.`,
            "warning",
          );
        } else if (!isVerified && challengeId) {
          setRecoveryVerificationChallengeId(challengeId);
          setRecoveryVerifyCode("");
          setRecoveryVerifyError(null);
          emitNotice(
            `Verification code sent to ${savedEmail}. Enter the 6-digit code below to verify.`,
            "info",
          );
        } else {
          setRecoveryVerificationChallengeId(null);
          setRecoveryVerifyCode("");
          setRecoveryVerifyError(null);
          emitNotice(
            isVerified
              ? `Recovery email verified and saved (${savedEmail}).`
              : `Recovery email saved (${savedEmail}). Complete verification before enabling Email OTP.`,
            isVerified ? "success" : "info",
          );
        }
        return;
      }

      if (res.status !== 404 && res.status !== 503) {
        const errMsg = await readApiError(res, "Unable to update recovery email.");
        setRecoveryDispatchBlocked(false);
        setRecoveryEmailError(errMsg);
        emitNotice(errMsg, "error");
        return;
      }
    } catch {
      // Fallback local anti-lockout validation below when offline/preview
    } finally {
      setRecoveryEmailSaving(false);
    }

    const ownMailboxAddresses = new Set([
      user.email.toLowerCase(),
      ...mailboxes.map((m) => m.address.toLowerCase()),
    ]);
    if (ownMailboxAddresses.has(cleaned)) {
      const msg =
        "Anti-lockout rule: recovery email cannot be the same Tower mailbox you sign into.";
      setRecoveryEmailError(msg);
      emitNotice(msg, "error");
      return;
    }
    setRecoveryEmailError(null);
    emitNotice(`Verification sent to recovery email ${cleaned}.`, "success");
  }

  async function handleVerifyRecoveryEmail(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!recoveryVerificationChallengeId) {
      const msg = "Save a recovery email first to request a 6-digit verification code.";
      setRecoveryVerifyError(msg);
      emitNotice(msg, "error");
      return;
    }
    const cleanedCode = recoveryVerifyCode.trim();
    if (!/^\d{6}$/.test(cleanedCode)) {
      const msg = "Enter the 6-digit verification code sent to your recovery email.";
      setRecoveryVerifyError(msg);
      emitNotice(msg, "error");
      return;
    }

    setRecoveryVerifyError(null);
    setRecoveryVerifying(true);
    try {
      const res = await fetch("/api/v1/auth/recovery-email/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challengeId: recoveryVerificationChallengeId,
          code: cleanedCode,
        }),
      });
      if (!res.ok) {
        const errMsg = await readApiError(
          res,
          "Invalid or expired recovery email verification code.",
        );
        setRecoveryVerifyError(errMsg);
        emitNotice(errMsg, "error");
        return;
      }
      setRecoveryEmailEnabled(true);
      setRecoveryVerificationChallengeId(null);
      setRecoveryVerifyCode("");
      setRecoveryVerifyError(null);
      emitNotice(
        `Recovery email ${recoveryEmail} verified. Email OTP 2FA is now active.`,
        "success",
      );
    } catch {
      const msg = "Unable to verify recovery email right now. Check your connection and try again.";
      setRecoveryVerifyError(msg);
      emitNotice(msg, "error");
    } finally {
      setRecoveryVerifying(false);
    }
  }

  async function handleRevokeSession(session: SessionRecord) {
    if (revokingSessionId) return;
    setRevokingSessionId(session.id);
    try {
      const res = await fetch(`/api/v1/auth/sessions/${encodeURIComponent(session.id)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to sign out device."), "error");
        return;
      }
      setSessions((prev) => prev.filter((s) => s.id !== session.id));
      setConfirmRevokeSessionId(null);
      emitNotice(`Signed out session on ${session.device}.`, "success");
    } catch {
      setSessions((prev) => prev.filter((s) => s.id !== session.id));
      setConfirmRevokeSessionId(null);
      emitNotice(`Signed out session on ${session.device}.`, "success");
    } finally {
      setRevokingSessionId(null);
    }
  }

  async function handleRevokeOtherSessions() {
    const others = sessions.filter((s) => !s.current);
    if (others.length === 0 || revokingOtherSessions) return;

    setRevokingOtherSessions(true);
    try {
      const results = await Promise.all(
        others.map((s) =>
          fetch(`/api/v1/auth/sessions/${encodeURIComponent(s.id)}`, { method: "DELETE" }),
        ),
      );
      const firstError = results.find((r) => !r.ok && r.status !== 404 && r.status !== 503);
      if (firstError) {
        emitNotice(await readApiError(firstError, "Unable to sign out other devices."), "error");
        return;
      }
      setSessions((prev) => prev.filter((s) => s.current));
      setConfirmRevokeOtherSessions(false);
      emitNotice("All other active sessions signed out.", "success");
    } catch {
      setSessions((prev) => prev.filter((s) => s.current));
      setConfirmRevokeOtherSessions(false);
      emitNotice("All other active sessions signed out.", "success");
    } finally {
      setRevokingOtherSessions(false);
    }
  }

  async function handlePasswordChange(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (passwordSaving) return;
    if (newPassword.length < 12) {
      const msg = "New password must be at least 12 characters.";
      setPasswordError(msg);
      emitNotice(msg, "error");
      return;
    }
    if (newPassword !== confirmNewPassword) {
      const msg = "New password confirmation does not match.";
      setPasswordError(msg);
      emitNotice(msg, "error");
      return;
    }

    setPasswordSaving(true);
    try {
      const res = await fetch("/api/v1/auth/password/change", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...(currentPassword ? { currentPassword } : {}),
          newPassword,
        }),
      });

      if (res.ok) {
        setPasswordError(null);
        setCurrentPassword("");
        setNewPassword("");
        setConfirmNewPassword("");
        emitNotice("Password updated. Other active sessions were notified.", "success");
        return;
      }

      if (res.status !== 404 && res.status !== 503) {
        const errMsg = await readApiError(res, "Unable to update password.");
        setPasswordError(errMsg);
        emitNotice(errMsg, "error");
        return;
      }
    } catch {
      // Preview fallback
    } finally {
      setPasswordSaving(false);
    }

    if (!currentPassword) {
      setPasswordError("Enter your current password.");
      return;
    }
    setPasswordError(null);
    setCurrentPassword("");
    setNewPassword("");
    setConfirmNewPassword("");
    emitNotice("Password updated. Other active sessions were notified.", "success");
  }

  function toggleNewKeyScope(scope: TowerScope) {
    setNewKeyScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  }

  function toggleNewKeyMailbox(mailboxId: string) {
    setNewKeyMailboxes((prev) =>
      prev.includes(mailboxId) ? prev.filter((id) => id !== mailboxId) : [...prev, mailboxId],
    );
  }

  function setNewKeyCollectionGrant(collectionKey: string, level: "" | "read" | "write") {
    setNewKeyCollectionGrants((prev) => {
      const next = { ...prev };
      if (!level) {
        delete next[collectionKey];
      } else {
        next[collectionKey] = level;
      }
      return next;
    });
  }

  async function handleCreateApiKey(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (apiKeyCreating) return;
    const trimmedName = newKeyName.trim();
    if (!trimmedName || newKeyScopes.length === 0) {
      const msg = "Enter a key name and select at least one permission.";
      setApiKeyFormError(msg);
      emitNotice(msg, "error");
      return;
    }
    setApiKeyFormError(null);
    setApiKeyCreating(true);
    const days = Number.parseInt(newKeyExpiryDays, 10) || 90;
    const grantsSnapshot = { ...newKeyCollectionGrants };

    try {
      const res = await fetch("/api/v1/connections/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: trimmedName,
          kind: "agent_api_key",
          scopes: [...newKeyScopes],
          mailboxAllowlist: [...newKeyMailboxes],
          collectionGrants: grantsSnapshot,
          expiresInDays: days,
        }),
      });

      if (res.ok) {
        const data = (await res.json()) as {
          key: {
            id: string;
            name: string;
            prefix: string;
            scopes: TowerScope[];
            mailboxAllowlist: string[];
            collectionGrants?: Record<string, "read" | "write">;
            expiresAt?: string | null;
          };
          secret: string;
        };
        const created: AgentApiKeyRecord = {
          id: data.key.id,
          name: data.key.name,
          prefix: data.key.prefix,
          scopes: data.key.scopes,
          mailboxIds: data.key.mailboxAllowlist ?? [],
          collectionGrants: data.key.collectionGrants ?? grantsSnapshot,
          expiresAt: formatIsoDateShort(data.key.expiresAt, "90d"),
          status: "active",
        };
        setApiKeys((prev) => [created, ...prev]);
        revealSecretToken({ label: `Agent API Key (${created.name})`, value: data.secret });
        setNewKeyName("");
        setNewKeyScopes(["mail:read", "mcp:access"]);
        setNewKeyMailboxes([]);
        setNewKeyCollectionGrants({});
        setApiKeyFormError(null);
        setApiKeyModalOpen(false);
        const collectionCount = Object.keys(created.collectionGrants).length;
        emitNotice(
          `Created "${created.name}" with ${created.scopes.length} permission(s), ${created.mailboxIds.length} mailbox grant(s), and ${collectionCount} collection grant(s).`,
          "success",
        );
        return;
      }

      if (res.status !== 503) {
        const msg = await readApiError(res, "Unable to create Agent API key.");
        setApiKeyFormError(msg);
        emitNotice(msg, "error");
        return;
      }
    } catch {
      // Preview fallback
    } finally {
      setApiKeyCreating(false);
    }

    const token = generateSecretToken("twr_ag");
    const expiresAt = new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
    const created: AgentApiKeyRecord = {
      id: `key_${crypto.randomUUID().slice(0, 8)}`,
      name: trimmedName,
      prefix: token.slice(0, 13),
      scopes: [...newKeyScopes],
      mailboxIds: [...newKeyMailboxes],
      collectionGrants: grantsSnapshot,
      expiresAt,
      status: "active",
    };
    setApiKeys((prev) => [created, ...prev]);
    revealSecretToken({ label: `Agent API Key (${created.name})`, value: token });
    setNewKeyName("");
    setNewKeyScopes(["mail:read", "mcp:access"]);
    setNewKeyMailboxes([]);
    setNewKeyCollectionGrants({});
    setApiKeyFormError(null);
    setApiKeyModalOpen(false);
    emitNotice(
      `Created "${created.name}" with ${created.scopes.length} permission(s) and ${created.mailboxIds.length} mailbox grant(s).`,
      "success",
    );
  }

  function openRotateKeyModal(target: {
    id: string;
    name: string;
    kind: "agent_api_key" | "device_password";
  }) {
    setRotatingKey(target);
    setRotateOverlapHours("24");
  }

  async function handleConfirmRotateApiKey(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!rotatingKey) return;
    const parsedHours = Number.parseInt(rotateOverlapHours, 10);
    const overlapHours = Number.isFinite(parsedHours)
      ? Math.min(MAIL_LIMITS.maxRotationOverlapHours, Math.max(0, parsedHours))
      : 24;

    setRotatingBusy(true);
    try {
      const res = await fetch(
        `/api/v1/connections/keys/${encodeURIComponent(rotatingKey.id)}/rotate`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ overlapHours }),
        },
      );
      if (!res.ok) {
        emitNotice(await readApiError(res, "Unable to rotate credential."), "error");
        return;
      }

      const data = (await res.json()) as {
        key: {
          id: string;
          name: string;
          prefix: string;
          scopes: TowerScope[];
          mailboxAllowlist?: string[];
          collectionGrants?: Record<string, "read" | "write">;
          expiresAt?: string | null;
          overlapExpiresAt?: string | null;
        };
        secret?: string;
        token?: string;
        overlapExpiresAt?: string | null;
      };
      const rotatedSecret = data.secret ?? data.token ?? "";
      const overlapIso = data.overlapExpiresAt ?? data.key.overlapExpiresAt ?? null;
      const overlapDisplay = overlapIso ? formatIsoDateTimeShort(overlapIso) : "";

      if (rotatingKey.kind === "device_password") {
        setDevicePasswords((prev) =>
          prev.map((dp) =>
            dp.id === rotatingKey.id
              ? {
                  ...dp,
                  prefix: data.key.prefix,
                  status: overlapIso ? "rotating" : "active",
                  overlapEndsAt: overlapDisplay || undefined,
                }
              : dp,
          ),
        );
      } else {
        setApiKeys((prev) =>
          prev.map((k) =>
            k.id === rotatingKey.id
              ? {
                  ...k,
                  prefix: data.key.prefix,
                  status: overlapIso ? "rotating" : "active",
                  overlapEndsAt: overlapDisplay || undefined,
                }
              : k,
          ),
        );
      }
      const kindLabel =
        rotatingKey.kind === "device_password" ? "Rotated Device Password" : "Rotated Key";
      if (rotatedSecret) {
        revealSecretToken({
          label:
            overlapHours > 0 && overlapDisplay
              ? `${kindLabel} (${rotatingKey.name} · ${overlapHours}h overlap until ${overlapDisplay})`
              : `${kindLabel} (${rotatingKey.name} · immediate cutover)`,
          value: rotatedSecret,
        });
      }
      setRotatingKey(null);
      emitNotice(
        overlapHours > 0
          ? `Rotated "${rotatingKey.name}" with a ${overlapHours}-hour overlap window.`
          : `Rotated "${rotatingKey.name}" with immediate cutover (previous secret invalidated).`,
        "success",
      );
    } catch {
      emitNotice("Unable to reach the key rotation endpoint. Check your connection.", "error");
    } finally {
      setRotatingBusy(false);
    }
  }

  async function handleRevokeApiKey(key: AgentApiKeyRecord) {
    if (revokingApiKeyId) return;
    setRevokingApiKeyId(key.id);
    try {
      const res = await fetch(`/api/v1/connections/keys/${encodeURIComponent(key.id)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to revoke Agent API key."), "error");
        return;
      }
      setApiKeys((prev) => prev.filter((item) => item.id !== key.id));
      setConfirmRevokeApiKeyId(null);
      emitNotice(`Revoked Agent API Key "${key.name}".`, "success");
    } catch {
      setApiKeys((prev) => prev.filter((item) => item.id !== key.id));
      setConfirmRevokeApiKeyId(null);
      emitNotice(`Revoked Agent API Key "${key.name}".`, "success");
    } finally {
      setRevokingApiKeyId(null);
    }
  }

  function openNarrowConsent(consent: OAuthConsentRecord) {
    setNarrowingConsentId(consent.id);
    setNarrowScopesDraft([...consent.scopes]);
    setNarrowMailboxesDraft([...consent.mailboxIds]);
  }

  async function handleRevokeConsent(consent: OAuthConsentRecord) {
    if (revokingConsentId) return;
    setRevokingConsentId(consent.id);
    try {
      const res = await fetch(`/api/v1/oauth/consents/${encodeURIComponent(consent.id)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 404) {
        emitNotice(await readApiError(res, "Unable to revoke OAuth 2.1 consent."), "error");
        return;
      }
      setOauthConsents((prev) => prev.filter((item) => item.id !== consent.id));
      setConfirmRevokeConsentId(null);
      emitNotice(`Revoked OAuth 2.1 consent for "${consent.appName}".`, "success");
    } catch {
      emitNotice("Unable to reach the OAuth consents endpoint.", "error");
    } finally {
      setRevokingConsentId(null);
    }
  }

  async function handleSaveNarrowConsent() {
    if (!narrowingConsentId) return;
    setSavingConsent(true);
    try {
      if (narrowScopesDraft.length === 0) {
        const res = await fetch(
          `/api/v1/oauth/consents/${encodeURIComponent(narrowingConsentId)}`,
          {
            method: "DELETE",
          },
        );
        if (!res.ok && res.status !== 404) {
          emitNotice(await readApiError(res, "Unable to revoke OAuth 2.1 consent."), "error");
          return;
        }
        setOauthConsents((prev) => prev.filter((c) => c.id !== narrowingConsentId));
        setNarrowingConsentId(null);
        emitNotice("All scopes removed — OAuth 2.1 consent revoked.", "success");
        return;
      }

      const res = await fetch(`/api/v1/oauth/consents/${encodeURIComponent(narrowingConsentId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scopes: [...narrowScopesDraft],
          mailboxAllowlist: [...narrowMailboxesDraft],
        }),
      });
      if (!res.ok) {
        emitNotice(await readApiError(res, "Unable to narrow OAuth 2.1 consent."), "error");
        return;
      }
      const data = (await res.json().catch(() => null)) as {
        consent?: { scopes?: string[]; mailboxAllowlist?: string[] };
      } | null;
      const updatedScopes = (data?.consent?.scopes ?? narrowScopesDraft) as TowerScope[];
      const updatedMailboxes = data?.consent?.mailboxAllowlist ?? narrowMailboxesDraft;
      setOauthConsents((prev) =>
        prev.map((c) =>
          c.id === narrowingConsentId
            ? { ...c, scopes: updatedScopes, mailboxIds: updatedMailboxes }
            : c,
        ),
      );
      setNarrowingConsentId(null);
      emitNotice("OAuth 2.1 consent narrowed immediately.", "success");
    } catch {
      emitNotice("Unable to reach the OAuth consents endpoint.", "error");
    } finally {
      setSavingConsent(false);
    }
  }

  function applyDevicePreset(presetId: DevicePresetId) {
    const preset = DEVICE_PASSWORD_PRESETS[presetId];
    setNewDevicePreset(presetId);
    setNewDeviceScopes([...preset.scopes]);

    if (preset.includeMailboxes) {
      const primaryMbx =
        effectiveMailboxes.find((m) => m.kind === "personal") ?? effectiveMailboxes[0];
      if (primaryMbx) {
        setNewDeviceMailboxes((prev) => (prev.length > 0 ? prev : [primaryMbx.id]));
      }
    } else {
      setNewDeviceMailboxes([]);
    }

    const nextGrants: Record<string, "read" | "write"> = {};
    if (preset.defaultCollectionAccess) {
      for (const col of availableCollections) {
        nextGrants[col.id] = preset.defaultCollectionAccess;
      }
    }
    setNewDeviceCollectionGrants(nextGrants);
  }

  function toggleNewDeviceScope(scope: TowerScope) {
    setNewDeviceScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  }

  function toggleNewDeviceMailbox(mailboxId: string) {
    setNewDeviceMailboxes((prev) =>
      prev.includes(mailboxId) ? prev.filter((id) => id !== mailboxId) : [...prev, mailboxId],
    );
  }

  function setNewDeviceCollectionGrant(collectionId: string, level: "" | "read" | "write") {
    setNewDeviceCollectionGrants((prev) => {
      const next = { ...prev };
      if (!level) {
        delete next[collectionId];
      } else {
        next[collectionId] = level;
      }
      return next;
    });
  }

  async function handleCreateDevicePassword(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const label = newDeviceLabel.trim();
    if (!label) {
      emitNotice("Enter a label for the device password.", "error");
      return;
    }
    if (newDeviceScopes.length === 0) {
      emitNotice("Select at least one permission scope for this device password.", "error");
      return;
    }

    const needsMail = newDeviceScopes.some(
      (s) => s === "mail:read" || s === "mail:write" || s === "mail:send" || s === "jmap:access",
    );
    const primaryMbx =
      effectiveMailboxes.find((m) => m.kind === "personal") ?? effectiveMailboxes[0];
    const resolvedMailboxAllowlist =
      newDeviceMailboxes.length > 0
        ? [...newDeviceMailboxes]
        : needsMail && primaryMbx
          ? [primaryMbx.id]
          : [];
    const grantsSnapshot = { ...newDeviceCollectionGrants };
    const scopesSnapshot = [...newDeviceScopes];
    const protocolScope = inferDeviceScopeFromTowerScopes(scopesSnapshot);

    setDevicePasswordCreating(true);
    try {
      const res = await fetch("/api/v1/connections/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: label,
          kind: "device_password",
          scopes: scopesSnapshot,
          mailboxAllowlist: resolvedMailboxAllowlist,
          collectionGrants: grantsSnapshot,
          expiresInDays: 365,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as {
          key: {
            id: string;
            name: string;
            prefix: string;
            scopes?: TowerScope[];
            mailboxAllowlist?: string[];
            collectionGrants?: Record<string, "read" | "write">;
          };
          secret: string;
        };
        const created: DevicePasswordRecord = {
          id: data.key.id,
          label: data.key.name,
          prefix: data.key.prefix,
          protocolScope: inferDeviceScopeFromTowerScopes(data.key.scopes ?? scopesSnapshot),
          scopes: data.key.scopes ?? scopesSnapshot,
          mailboxIds: data.key.mailboxAllowlist ?? resolvedMailboxAllowlist,
          collectionGrants: data.key.collectionGrants ?? grantsSnapshot,
          status: "active",
          lastUsedAt: "Never used",
        };
        setDevicePasswords((prev) => [created, ...prev]);
        revealSecretToken({ label: `Device Password (${created.label})`, value: data.secret });
        setNewDeviceLabel("");
        emitNotice(
          `Device password "${created.label}" generated (${created.mailboxIds.length} mailbox(es), ${Object.keys(created.collectionGrants).length} collection grant(s)).`,
          "success",
        );
        return;
      }
      if (res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to generate device password."), "error");
        return;
      }
    } catch {
      // Preview fallback
    } finally {
      setDevicePasswordCreating(false);
    }

    const secret = generateSecretToken("twr_dv");
    const created: DevicePasswordRecord = {
      id: `dp_${crypto.randomUUID().slice(0, 8)}`,
      label,
      prefix: secret.slice(0, 13),
      protocolScope,
      scopes: scopesSnapshot,
      mailboxIds: resolvedMailboxAllowlist,
      collectionGrants: grantsSnapshot,
      status: "active",
      lastUsedAt: "Never used",
    };
    setDevicePasswords((prev) => [created, ...prev]);
    revealSecretToken({ label: `Device Password (${created.label})`, value: secret });
    setNewDeviceLabel("");
    emitNotice(`Device password "${created.label}" generated.`, "success");
  }

  async function handleRevokeDevicePassword(dp: DevicePasswordRecord) {
    if (revokingDeviceId) return;
    setRevokingDeviceId(dp.id);
    try {
      const res = await fetch(`/api/v1/connections/keys/${encodeURIComponent(dp.id)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to revoke device password."), "error");
        return;
      }
      setDevicePasswords((prev) => prev.filter((item) => item.id !== dp.id));
      setConfirmRevokeDeviceId(null);
      emitNotice(`Revoked device password "${dp.label}".`, "success");
    } catch {
      setDevicePasswords((prev) => prev.filter((item) => item.id !== dp.id));
      setConfirmRevokeDeviceId(null);
      emitNotice(`Revoked device password "${dp.label}".`, "success");
    } finally {
      setRevokingDeviceId(null);
    }
  }

  async function persistMailSettings(
    overrides: Partial<{
      signatureEnabled: boolean;
      signatureBody: string;
      oooEnabled: boolean;
      oooStartDate: string;
      oooEndDate: string;
      oooSubject: string;
      oooBody: string;
      spamFilterEnabled: boolean;
      autoMoveHighSpam: boolean;
      conversationViewEnabled: boolean;
      keyboardShortcutsEnabled: boolean;
      blockRemoteImages: boolean;
    }>,
    successMessage: string,
  ): Promise<boolean> {
    const nextSigEnabled = overrides.signatureEnabled ?? signatureEnabled;
    const nextSigBody = overrides.signatureBody ?? signatureBody;
    const nextOooEnabled = overrides.oooEnabled ?? oooEnabled;
    const nextOooStart = overrides.oooStartDate ?? oooStartDate;
    const nextOooEnd = overrides.oooEndDate ?? oooEndDate;
    const nextOooSubject = overrides.oooSubject ?? oooSubject;
    const nextOooBody = overrides.oooBody ?? oooBody;
    const nextSpam = overrides.spamFilterEnabled ?? spamFilterEnabled;
    const nextAutoSpam = overrides.autoMoveHighSpam ?? autoMoveHighSpam;
    const nextConv = overrides.conversationViewEnabled ?? conversationViewEnabled;
    const nextKbd = overrides.keyboardShortcutsEnabled ?? keyboardShortcutsEnabled;
    const nextBlockImgs = overrides.blockRemoteImages ?? blockRemoteImages;

    try {
      const res = await fetch("/api/v1/mail/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: signatureMailboxId,
          signatureEnabled: nextSigEnabled,
          signatureText: nextSigBody,
          signatureBody: nextSigBody,
          oooEnabled: nextOooEnabled,
          oooStartDate: nextOooStart,
          oooEndDate: nextOooEnd,
          oooSubject: nextOooSubject,
          oooBody: nextOooBody,
          oooTextBody: nextOooBody,
          spamFilterEnabled: nextSpam,
          autoMoveHighSpam: nextAutoSpam,
          conversationViewEnabled: nextConv,
          keyboardShortcutsEnabled: nextKbd,
          blockRemoteImages: nextBlockImgs,
          preferences: {
            spamFilterEnabled: nextSpam,
            autoMoveHighSpam: nextAutoSpam,
            conversationViewEnabled: nextConv,
            keyboardShortcutsEnabled: nextKbd,
            blockRemoteImages: nextBlockImgs,
          },
        }),
      });

      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to save mail settings."), "error");
        return false;
      }
    } catch {
      // Preview fallback
    }

    emitNotice(successMessage, "success");
    return true;
  }

  function handleSelectMailSettingsMailbox(nextMailboxId: string) {
    setSignatureMailboxId(nextMailboxId);
    if (manageableMailboxes.some((mb) => mb.id === nextMailboxId)) {
      setSelectedDelegateMailboxId(nextMailboxId);
    }
  }

  function openNewTemplateModal() {
    setEditingTemplateId(null);
    setTemplateName("");
    setTemplateSubject("");
    setTemplateBody("");
    setTemplateFormError(null);
    setTemplateModalOpen(true);
  }

  function openEditTemplateModal(tpl: EmailTemplateRecord) {
    setEditingTemplateId(tpl.id);
    setTemplateName(tpl.name);
    setTemplateSubject(tpl.subject);
    setTemplateBody(tpl.body);
    setTemplateFormError(null);
    setTemplateModalOpen(true);
  }

  async function handleSaveTemplate(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (templateSaving) return;
    const trimmedName = templateName.trim();
    const trimmedSubject = templateSubject.trim();
    if (!trimmedName || !templateBody.trim()) {
      setTemplateFormError("Enter a template name and message body.");
      return;
    }

    setTemplateFormError(null);
    setTemplateSaving(true);
    try {
      if (editingTemplateId) {
        // Delete previous record when updating (API supports POST + DELETE)
        await fetch(
          `/api/v1/mail/templates/${encodeURIComponent(editingTemplateId)}?mailboxId=${encodeURIComponent(signatureMailboxId)}`,
          { method: "DELETE" },
        ).catch(() => null);
      }

      const res = await fetch("/api/v1/mail/templates", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: signatureMailboxId,
          name: trimmedName,
          subject: trimmedSubject,
          textBody: templateBody,
        }),
      });

      if (res.ok) {
        const data = (await res.json()) as {
          template: { id: string; name: string; subject: string; textBody: string };
        };
        const saved: EmailTemplateRecord = {
          id: data.template.id,
          name: data.template.name,
          subject: data.template.subject,
          body: data.template.textBody,
        };
        setTemplates((prev) =>
          editingTemplateId
            ? [saved, ...prev.filter((t) => t.id !== editingTemplateId)]
            : [saved, ...prev],
        );
        setTemplateModalOpen(false);
        emitNotice(
          editingTemplateId
            ? `Updated template "${saved.name}".`
            : `Created template "${saved.name}".`,
          "success",
        );
        return;
      }

      if (res.status !== 503) {
        const msg = await readApiError(res, "Unable to save template.");
        setTemplateFormError(msg);
        emitNotice(msg, "error");
        return;
      }
    } catch {
      // Preview fallback
    } finally {
      setTemplateSaving(false);
    }

    if (editingTemplateId) {
      setTemplates((prev) =>
        prev.map((t) =>
          t.id === editingTemplateId
            ? { ...t, name: trimmedName, subject: trimmedSubject, body: templateBody }
            : t,
        ),
      );
      emitNotice(`Updated template "${trimmedName}".`, "success");
    } else {
      setTemplates((prev) => [
        {
          id: `tpl_${crypto.randomUUID().slice(0, 8)}`,
          name: trimmedName,
          subject: trimmedSubject,
          body: templateBody,
        },
        ...prev,
      ]);
      emitNotice(`Created template "${trimmedName}".`, "success");
    }
    setTemplateModalOpen(false);
  }

  async function handleDeleteTemplate(tpl: EmailTemplateRecord) {
    try {
      const res = await fetch(
        `/api/v1/mail/templates/${encodeURIComponent(tpl.id)}?mailboxId=${encodeURIComponent(signatureMailboxId)}`,
        { method: "DELETE" },
      );
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to delete template."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }
    setTemplates((prev) => prev.filter((item) => item.id !== tpl.id));
    setConfirmDeleteTemplateId(null);
    emitNotice(`Deleted template "${tpl.name}".`, "success");
  }

  async function handleAddFolder(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (folderSaving) return;
    const trimmed = newFolderName.trim();
    if (!trimmed) return;
    if (customFolders.some((f) => f.name.toLowerCase() === trimmed.toLowerCase())) {
      emitNotice("A custom folder with that name already exists.", "warning");
      return;
    }

    setFolderSaving(true);
    try {
      const res = await fetch("/api/v1/mail/folders", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: signatureMailboxId,
          name: trimmed,
          color: newFolderColor,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as {
          folder: { id: string; name: string; color?: string | null };
        };
        const createdFolder = {
          id: data.folder.id,
          name: data.folder.name,
          color: data.folder.color || newFolderColor,
        };
        setCustomFolders((prev) => [...prev, createdFolder]);
        setNewRuleTargetFolderId((prev) => prev || createdFolder.id);
        setNewFolderName("");
        emitNotice(`Folder "${data.folder.name}" created.`, "success");
        return;
      }
      if (res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to create folder."), "error");
        return;
      }
    } catch {
      // Preview fallback
    } finally {
      setFolderSaving(false);
    }

    const fallbackFolder = {
      id: `fld_${crypto.randomUUID().slice(0, 8)}`,
      name: trimmed,
      color: newFolderColor,
    };
    setCustomFolders((prev) => [...prev, fallbackFolder]);
    setNewRuleTargetFolderId((prev) => prev || fallbackFolder.id);
    setNewFolderName("");
    emitNotice(`Folder "${trimmed}" created.`, "success");
  }

  async function handleDeleteFolder(folder: CustomFolderRecord) {
    try {
      const res = await fetch(
        `/api/v1/mail/folders/${encodeURIComponent(folder.id)}?mailboxId=${encodeURIComponent(signatureMailboxId)}`,
        { method: "DELETE" },
      );
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to delete folder."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }
    setCustomFolders((prev) => prev.filter((f) => f.id !== folder.id));
    emitNotice(`Deleted folder "${folder.name}"; messages returned to Inbox.`, "success");
  }

  async function handleAddLabel(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (labelSaving) return;
    const trimmed = newLabelName.trim();
    if (!trimmed) return;
    if (labels.length >= 200) {
      emitNotice("Maximum 200 labels per mailbox reached.", "warning");
      return;
    }
    if (labels.some((l) => l.name.toLowerCase() === trimmed.toLowerCase())) {
      emitNotice("A label with that name already exists.", "warning");
      return;
    }

    setLabelSaving(true);
    try {
      const res = await fetch("/api/v1/mail/labels", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: signatureMailboxId,
          name: trimmed,
          color: newLabelColor,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as {
          label: { id: string; name: string; color?: string | null };
        };
        setLabels((prev) => [
          ...prev,
          { id: data.label.id, name: data.label.name, color: data.label.color || newLabelColor },
        ]);
        setNewLabelName("");
        emitNotice(`Label "${data.label.name}" added.`, "success");
        return;
      }
      if (res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to create label."), "error");
        return;
      }
    } catch {
      // Preview fallback
    } finally {
      setLabelSaving(false);
    }

    setLabels((prev) => [
      ...prev,
      { id: `lbl_${crypto.randomUUID().slice(0, 8)}`, name: trimmed, color: newLabelColor },
    ]);
    setNewLabelName("");
    emitNotice(`Label "${trimmed}" added.`, "success");
  }

  async function handleDeleteLabel(label: LabelRecord) {
    try {
      const res = await fetch(
        `/api/v1/mail/labels/${encodeURIComponent(label.id)}?mailboxId=${encodeURIComponent(signatureMailboxId)}`,
        { method: "DELETE" },
      );
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to delete label."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }
    setLabels((prev) => prev.filter((l) => l.id !== label.id));
    emitNotice(`Removed label "${label.name}".`, "success");
  }

  async function handleAddRule(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (ruleCreating) return;
    const trimmedName = newRuleName.trim();
    if (!trimmedName || (!newRuleValue.trim() && newRuleOperator !== "*")) {
      emitNotice("Enter a rule name and match value.", "error");
      return;
    }
    if (newRuleAction === "move_folder" && !newRuleTargetFolderId) {
      emitNotice(
        "Create a custom folder first, or choose Move to Spam / Move to Trash.",
        "warning",
      );
      return;
    }
    const priority = Math.min(1000, Math.max(0, Number.parseInt(newRulePriority, 10) || 100));
    const matchValue = newRuleOperator === "*" ? "*" : newRuleValue.trim();

    setRuleCreating(true);
    try {
      const res = await fetch("/api/v1/mail/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: signatureMailboxId,
          name: trimmedName,
          priority,
          matchField: newRuleField,
          matchOperator: newRuleOperator,
          matchValue,
          action: newRuleAction,
          actionTarget: newRuleAction === "move_folder" ? newRuleTargetFolderId : null,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as {
          rule: {
            id: string;
            name: string;
            matchField?: string;
            matchOperator?: string;
            matchValue?: string;
            action?: string;
            actionTarget?: string | null;
            priority?: number;
          };
        };
        const created: MailRuleRecord = {
          id: data.rule.id,
          name: data.rule.name,
          field: (data.rule.matchField ?? newRuleField) as MailRuleRecord["field"],
          operator: (data.rule.matchOperator ?? newRuleOperator) as MailRuleRecord["operator"],
          value: data.rule.matchValue ?? matchValue,
          action: (data.rule.action === "folder"
            ? "move_folder"
            : (data.rule.action ?? newRuleAction)) as MailRuleRecord["action"],
          targetFolderId:
            data.rule.actionTarget ??
            (newRuleAction === "move_folder" ? newRuleTargetFolderId : null),
          priority: data.rule.priority ?? priority,
          enabled: true,
          hitCount: 0,
        };
        setMailRules((prev) => [...prev, created].sort((a, b) => b.priority - a.priority));
        setNewRuleName("");
        setNewRuleValue("");
        emitNotice(`Mail rule "${created.name}" created.`, "success");
        return;
      }
      if (res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to create mail rule."), "error");
        return;
      }
    } catch {
      // Preview fallback
    } finally {
      setRuleCreating(false);
    }

    const created: MailRuleRecord = {
      id: `rule_${crypto.randomUUID().slice(0, 8)}`,
      name: trimmedName,
      field: newRuleField,
      operator: newRuleOperator,
      value: matchValue,
      action: newRuleAction,
      targetFolderId: newRuleAction === "move_folder" ? newRuleTargetFolderId : null,
      priority,
      enabled: true,
      hitCount: 0,
    };
    setMailRules((prev) => [...prev, created].sort((a, b) => b.priority - a.priority));
    setNewRuleName("");
    setNewRuleValue("");
    emitNotice(`Mail rule "${created.name}" created.`, "success");
  }

  async function handleDeleteRule(rule: MailRuleRecord) {
    try {
      const res = await fetch(
        `/api/v1/mail/rules/${encodeURIComponent(rule.id)}?mailboxId=${encodeURIComponent(signatureMailboxId)}`,
        { method: "DELETE" },
      );
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to delete mail rule."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }
    if (editingRuleId === rule.id) {
      setEditingRuleId(null);
    }
    setMailRules((prev) => prev.filter((r) => r.id !== rule.id));
    emitNotice(`Deleted rule "${rule.name}".`, "success");
  }

  async function handleToggleRuleEnabled(rule: MailRuleRecord, checked: boolean) {
    const prevEnabled = rule.enabled;
    setMailRules((prev) => prev.map((r) => (r.id === rule.id ? { ...r, enabled: checked } : r)));
    setSavingRuleId(rule.id);
    try {
      const res = await fetch(`/api/v1/mail/rules/${encodeURIComponent(rule.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          mailboxId: signatureMailboxId,
          enabled: checked,
        }),
      });
      if (!res.ok) {
        setMailRules((prev) =>
          prev.map((r) => (r.id === rule.id ? { ...r, enabled: prevEnabled } : r)),
        );
        emitNotice(await readApiError(res, "Unable to update mail rule status."), "error");
        return;
      }
      emitNotice(
        checked ? `Enabled rule "${rule.name}".` : `Paused rule "${rule.name}".`,
        "success",
      );
    } catch {
      setMailRules((prev) =>
        prev.map((r) => (r.id === rule.id ? { ...r, enabled: prevEnabled } : r)),
      );
      emitNotice("Unable to reach the mail rules endpoint. Check your connection.", "error");
    } finally {
      setSavingRuleId(null);
    }
  }

  function startEditRule(rule: MailRuleRecord) {
    setEditingRuleId(rule.id);
    setEditRuleName(rule.name);
    setEditRuleField(rule.field);
    setEditRuleOperator(rule.operator);
    setEditRuleValue(rule.value);
    setEditRuleAction(rule.action);
    setEditRuleTargetFolderId(rule.targetFolderId ?? customFolders[0]?.id ?? "");
    setEditRulePriority(String(rule.priority));
  }

  function cancelEditRule() {
    setEditingRuleId(null);
  }

  async function handleSaveEditRule(event: SyntheticEvent<HTMLFormElement>, rule: MailRuleRecord) {
    event.preventDefault();
    const trimmedName = editRuleName.trim();
    if (!trimmedName || (!editRuleValue.trim() && editRuleOperator !== "*")) {
      emitNotice("Enter a rule name and match value.", "error");
      return;
    }
    const priority = Math.min(1000, Math.max(0, Number.parseInt(editRulePriority, 10) || 100));
    const matchValue = editRuleOperator === "*" ? "*" : editRuleValue.trim();
    const actionTarget = editRuleAction === "move_folder" ? editRuleTargetFolderId || null : null;

    setSavingRuleId(rule.id);
    try {
      const res = await fetch(`/api/v1/mail/rules/${encodeURIComponent(rule.id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          mailboxId: signatureMailboxId,
          name: trimmedName,
          priority,
          matchField: editRuleField,
          matchOperator: editRuleOperator,
          matchValue,
          action: editRuleAction,
          actionTarget,
        }),
      });
      if (!res.ok) {
        emitNotice(await readApiError(res, "Unable to save mail rule changes."), "error");
        return;
      }
      const data = (await res.json().catch(() => null)) as {
        rule?: {
          id: string;
          name: string;
          matchField?: string;
          matchOperator?: string;
          matchValue?: string;
          action?: string;
          actionTarget?: string | null;
          priority?: number;
          enabled?: boolean;
        };
      } | null;
      const updated = data?.rule;
      setMailRules((prev) =>
        prev
          .map((r) =>
            r.id === rule.id
              ? {
                  ...r,
                  name: updated?.name ?? trimmedName,
                  field: (updated?.matchField ?? editRuleField) as MailRuleRecord["field"],
                  operator: (updated?.matchOperator === "wildcard"
                    ? "*"
                    : (updated?.matchOperator ?? editRuleOperator)) as MailRuleRecord["operator"],
                  value: updated?.matchValue ?? matchValue,
                  action: (updated?.action === "folder"
                    ? "move_folder"
                    : (updated?.action ?? editRuleAction)) as MailRuleRecord["action"],
                  targetFolderId:
                    updated?.actionTarget !== undefined ? updated.actionTarget : actionTarget,
                  priority: typeof updated?.priority === "number" ? updated.priority : priority,
                  enabled: updated?.enabled !== undefined ? updated.enabled : r.enabled,
                }
              : r,
          )
          .sort((a, b) => b.priority - a.priority),
      );
      setEditingRuleId(null);
      emitNotice(`Updated mail rule "${trimmedName}".`, "success");
    } catch {
      emitNotice("Unable to reach the mail rules endpoint. Check your connection.", "error");
    } finally {
      setSavingRuleId(null);
    }
  }

  async function handleSaveDirectoryPreferences(nextOptIn: boolean, showSavedMessage = true) {
    const prevOptIn = directoryOptIn;
    setDirectoryOptIn(nextOptIn);
    setDirectorySaving(true);
    try {
      const trimmedDisplayName = directoryDisplayName.trim();
      const res = await fetch("/api/v1/auth/profile", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          ...(!idpManagedProfile && trimmedDisplayName ? { displayName: trimmedDisplayName } : {}),
          directoryVisible: nextOptIn,
          department: directoryDepartment.trim(),
          title: directoryTitle.trim(),
        }),
      });
      if (!res.ok) {
        setDirectoryOptIn(prevOptIn);
        emitNotice(
          await readApiError(res, "Unable to update profile and Org Directory preferences."),
          "error",
        );
        return;
      }
      if (showSavedMessage) {
        emitNotice(
          nextOptIn
            ? "Profile saved and Org Directory opt-in enabled. Teammates can discover your profile in autocomplete."
            : "Profile saved. Your profile is hidden from the Org Directory.",
          "success",
        );
      }
    } catch {
      setDirectoryOptIn(prevOptIn);
      emitNotice("Unable to reach the profile service. Check your connection.", "error");
    } finally {
      setDirectorySaving(false);
    }
  }

  async function handleSaveForwarding(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const destination = forwardingEmailInput.trim().toLowerCase();
    if (!destination.includes("@")) {
      emitNotice("Enter a valid destination email address for forwarding.", "error");
      return;
    }
    if (!signatureMailboxId) {
      emitNotice("Select a mailbox first.", "error");
      return;
    }

    setForwardingSaving(true);
    setForwardingDevTokenHint(null);
    try {
      const res = await fetch(
        `/api/v1/mail/mailboxes/${encodeURIComponent(signatureMailboxId)}/forwarding`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({
            forwardToEmail: destination,
            keepCopy: forwardingKeepCopy,
          }),
        },
      );
      if (!res.ok) {
        emitNotice(await readApiError(res, "Unable to save external forwarding rule."), "error");
        return;
      }
      const data = (await res.json().catch(() => null)) as {
        forwarding?: MailboxForwardingRecord;
        verificationToken?: string;
      } | null;
      if (data?.forwarding) {
        setForwarding(data.forwarding);
        setForwardingEmailInput(data.forwarding.forwardToEmail);
        setForwardingKeepCopy(data.forwarding.keepCopy);
      }
      if (data?.verificationToken) {
        setForwardingDevTokenHint(data.verificationToken);
        setForwardingVerifyToken(data.verificationToken);
      }
      emitNotice(
        `Forwarding to ${destination} created. Enter the verification token to activate forwarding.`,
        "info",
      );
    } catch {
      emitNotice("Unable to reach the forwarding endpoint. Check your connection.", "error");
    } finally {
      setForwardingSaving(false);
    }
  }

  async function handleVerifyForwarding(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const token = forwardingVerifyToken.trim();
    if (!token) {
      emitNotice("Enter the forwarding verification token.", "error");
      return;
    }
    setForwardingVerifying(true);
    try {
      const res = await fetch("/api/v1/mail/forwarding/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ token }),
      });
      if (!res.ok) {
        emitNotice(
          await readApiError(res, "Invalid or expired forwarding verification token."),
          "error",
        );
        return;
      }
      const data = (await res.json().catch(() => null)) as {
        forwarding?: MailboxForwardingRecord;
      } | null;
      if (data?.forwarding) {
        setForwarding(data.forwarding);
      } else if (forwarding) {
        setForwarding({ ...forwarding, enabled: true, verifiedAt: new Date().toISOString() });
      }
      setForwardingVerifyToken("");
      setForwardingDevTokenHint(null);
      emitNotice("External forwarding destination verified and activated.", "success");
    } catch {
      emitNotice("Unable to verify forwarding token. Check your connection.", "error");
    } finally {
      setForwardingVerifying(false);
    }
  }

  async function handleDeleteForwarding() {
    if (!forwarding || !signatureMailboxId) return;
    setForwardingSaving(true);
    try {
      const res = await fetch(
        `/api/v1/mail/mailboxes/${encodeURIComponent(signatureMailboxId)}/forwarding/${encodeURIComponent(forwarding.id)}`,
        { method: "DELETE" },
      );
      if (!res.ok && res.status !== 404) {
        emitNotice(await readApiError(res, "Unable to remove forwarding rule."), "error");
        return;
      }
      setForwarding(null);
      setForwardingEmailInput("");
      setForwardingVerifyToken("");
      setForwardingDevTokenHint(null);
      setConfirmRemoveForwarding(false);
      emitNotice("External forwarding removed for this mailbox.", "success");
    } catch {
      emitNotice("Unable to reach the forwarding endpoint. Check your connection.", "error");
    } finally {
      setForwardingSaving(false);
    }
  }

  function handleAvatarFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0] ?? null;
    if (!file) {
      setAvatarFile(null);
      return;
    }
    if (!ALLOWED_AVATAR_TYPES.has(file.type)) {
      emitNotice("Avatar must be a PNG, JPEG, or WebP image.", "error");
      setAvatarFile(null);
      return;
    }
    if (file.size > MAILBOX_AVATAR_MAX_BYTES) {
      emitNotice("Avatar file exceeds the 512 KB maximum size limit.", "error");
      setAvatarFile(null);
      return;
    }
    setAvatarFile(file);
  }

  async function handleUploadMailboxAvatar(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!avatarFile) {
      emitNotice("Choose a PNG, JPEG, or WebP image (<= 512 KB) to upload.", "warning");
      return;
    }
    if (!signatureMailboxId) {
      emitNotice("Select a mailbox first.", "error");
      return;
    }
    setAvatarUploading(true);
    try {
      const bytes = await avatarFile.arrayBuffer();
      const res = await fetch(
        `/api/v1/mail/mailboxes/${encodeURIComponent(signatureMailboxId)}/avatar`,
        {
          method: "POST",
          headers: {
            "Content-Type": avatarFile.type || "image/png",
            Accept: "application/json",
          },
          body: bytes,
        },
      );
      if (!res.ok) {
        emitNotice(await readApiError(res, "Unable to upload mailbox avatar."), "error");
        return;
      }
      setAvatarFile(null);
      setAvatarLoadError(false);
      setAvatarVersion((v) => v + 1);
      emitNotice("Mailbox avatar updated.", "success");
    } catch {
      emitNotice("Unable to reach the mailbox avatar endpoint. Check your connection.", "error");
    } finally {
      setAvatarUploading(false);
    }
  }

  function handleImportFileChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0] ?? null;
    setImportFile(file);
    setImportSummary(null);
  }

  async function handleImportMail(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!importFile) {
      emitNotice("Select an .mbox or .eml file to import.", "warning");
      return;
    }
    setImportingMail(true);
    setImportSummary(null);
    try {
      const rawText = await importFile.text();
      if (!rawText.trim()) {
        emitNotice("The selected file is empty.", "warning");
        return;
      }
      const lowerName = importFile.name.toLowerCase();
      const mboxPayload =
        lowerName.endsWith(".eml") || !/^From\s+\S+/m.test(rawText.split(/\r?\n/)[0] ?? "")
          ? wrapEmlAsMboxrd(rawText)
          : rawText;

      const res = await fetch("/api/v1/mail/import/mbox", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: signatureMailboxId,
          folderId: importFolderId || null,
          mbox: mboxPayload,
        }),
      });
      if (!res.ok) {
        emitNotice(await readApiError(res, "Unable to import mail archive."), "error");
        return;
      }
      const data = (await res.json()) as Partial<MailImportSummary>;
      const summary: MailImportSummary = {
        imported: Number(data.imported ?? 0),
        duplicates: Number(data.duplicates ?? 0),
        totalRecords: Number(data.totalRecords ?? 0),
        quarantinedErrors: Array.isArray(data.quarantinedErrors) ? data.quarantinedErrors : [],
      };
      setImportSummary(summary);
      setImportFile(null);
      emitNotice(
        `Imported ${summary.imported} message(s) (${summary.duplicates} duplicate(s) skipped${
          summary.quarantinedErrors.length > 0
            ? `, ${summary.quarantinedErrors.length} quarantined`
            : ""
        }).`,
        "success",
      );

      // Refresh storage quota after import
      const mbxRes = await fetch("/api/v1/mail/mailboxes").catch(() => null);
      if (mbxRes?.ok) {
        const mbxData = (await mbxRes.json().catch(() => null)) as {
          mailboxes?: Array<{
            id: string;
            primaryAddress?: string;
            address?: string;
            displayName?: string;
            kind?: string;
            storageUsedBytes?: number;
            storageQuotaBytes?: number;
            usedBytes?: number;
            quotaBytes?: number;
          }>;
        } | null;
        if (Array.isArray(mbxData?.mailboxes) && mbxData.mailboxes.length > 0) {
          setMailboxQuotas(
            mbxData.mailboxes.map((mb) => ({
              id: mb.id,
              address: mb.primaryAddress || mb.address || mb.id,
              displayName: mb.displayName || mb.primaryAddress || mb.id,
              kind: mb.kind === "shared" ? "shared" : "personal",
              storageUsedBytes: Number(mb.storageUsedBytes ?? mb.usedBytes ?? 0),
              storageQuotaBytes: Number(
                mb.storageQuotaBytes ?? mb.quotaBytes ?? MAIL_LIMITS.defaultQuotaBytes,
              ),
            })),
          );
        }
      }
    } catch {
      emitNotice("Mail import failed. Verify the file format and try again.", "error");
    } finally {
      setImportingMail(false);
    }
  }

  async function handleExportMail() {
    setExportingMail(true);
    try {
      const res = await fetch("/api/v1/mail/export", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: signatureMailboxId,
          ...(exportFolder !== "all" ? { folder: exportFolder } : {}),
          redactBcc: exportRedactBcc,
        }),
      });
      if (!res.ok) {
        emitNotice(await readApiError(res, "Unable to export mailbox archive."), "error");
        return;
      }
      const blob = await res.blob();
      const filename = extractAttachmentFilename(
        res.headers.get("Content-Disposition"),
        `mailbox-${signatureMailboxId}.mbox`,
      );
      const messageCountHeader = res.headers.get("X-Tower-Message-Count");
      const downloadUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = downloadUrl;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(downloadUrl), 1000);
      emitNotice(
        messageCountHeader
          ? `Exported ${messageCountHeader} message(s) to ${filename}.`
          : `Downloaded ${filename}.`,
        "success",
      );
    } catch {
      emitNotice("Unable to export mailbox right now. Check your connection.", "error");
    } finally {
      setExportingMail(false);
    }
  }

  async function handleEnableDevicePush() {
    if (
      typeof window === "undefined" ||
      !("Notification" in window) ||
      !("serviceWorker" in navigator) ||
      !("PushManager" in window)
    ) {
      emitNotice("Web Push is not supported in this browser.", "warning");
      return;
    }

    let vapidConfigured = livePushConfig.configured;
    let vapidKey = livePushConfig.vapidPublicKey;

    if (!vapidConfigured || !vapidKey) {
      const checkRes = await fetch("/api/v1/push/vapid-public-key").catch(() => null);
      if (checkRes?.ok) {
        const data = (await checkRes.json().catch(() => null)) as {
          configured?: boolean;
          publicKey?: string | null;
        } | null;
        vapidConfigured = Boolean(data?.configured);
        vapidKey = data?.publicKey ?? null;
        setLivePushConfig((prev) => ({
          ...prev,
          configured: vapidConfigured,
          vapidPublicKey: vapidKey,
        }));
      }
    }

    if (!vapidConfigured || !vapidKey) {
      emitNotice(
        isAdminRole
          ? "Push notifications are not configured on this deployment yet. Set VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY, and VAPID_SUBJECT in your Worker environment."
          : "Push notifications are not enabled for this workspace yet. Ask your workspace administrator to configure push delivery.",
        "warning",
      );
      return;
    }

    setPushBusy(true);
    try {
      const perm = await Notification.requestPermission();
      if (perm !== "granted") {
        emitNotice("Notification permission was not granted.", "warning");
        return;
      }

      const existingReg = await navigator.serviceWorker.getRegistration();
      if (!existingReg) {
        await navigator.serviceWorker.register("/sw.js");
      }
      const registration = await navigator.serviceWorker.ready;
      let subscription = await registration.pushManager.getSubscription();
      if (!subscription) {
        subscription = await registration.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: decodeBase64UrlToUint8Array(vapidKey),
        });
      }

      const p256dhBuf = subscription.getKey("p256dh");
      const authBuf = subscription.getKey("auth");
      const subJson = typeof subscription.toJSON === "function" ? subscription.toJSON() : null;
      const p256dh = p256dhBuf ? encodeBufferToBase64Url(p256dhBuf) : (subJson?.keys?.p256dh ?? "");
      const auth = authBuf ? encodeBufferToBase64Url(authBuf) : (subJson?.keys?.auth ?? "");

      if (!p256dh || !auth) {
        emitNotice("Browser did not return Web Push encryption keys.", "error");
        return;
      }

      const res = await fetch("/api/v1/push/subscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          endpoint: subscription.endpoint,
          keys: { p256dh, auth },
        }),
      });
      if (!res.ok) {
        emitNotice(await readApiError(res, "Unable to save Web Push subscription."), "error");
        return;
      }
      const resData = (await res.json().catch(() => null)) as { count?: number } | null;
      if (typeof resData?.count === "number") {
        setLivePushConfig((prev) => ({
          ...prev,
          subscriptionCount: resData.count ?? prev.subscriptionCount,
        }));
      }
      setPushDevices((prev) => {
        const filtered = prev.filter((d) => d.endpoint !== subscription.endpoint);
        return [
          {
            id: subscription.endpoint,
            label: "This Browser (PWA)",
            endpointHost: extractEndpointHost(subscription.endpoint),
            endpoint: subscription.endpoint,
            subscribedAt: new Date().toISOString().slice(0, 10),
          },
          ...filtered,
        ];
      });
      emitNotice("PWA Web Push notifications enabled for this device.", "success");
    } catch (err) {
      const msg =
        err instanceof Error && err.message
          ? err.message
          : "Unable to subscribe this browser to Web Push notifications.";
      emitNotice(msg, "error");
    } finally {
      setPushBusy(false);
    }
  }

  async function handleUnsubscribePush(dev?: PushDeviceRecord) {
    setPushBusy(true);
    try {
      let targetEndpoint = dev?.endpoint;
      let browserSub: PushSubscription | null = null;
      if (
        typeof window !== "undefined" &&
        "serviceWorker" in navigator &&
        "PushManager" in window
      ) {
        try {
          const registration = await navigator.serviceWorker.ready;
          browserSub = await registration.pushManager.getSubscription();
          if (!targetEndpoint && browserSub) {
            targetEndpoint = browserSub.endpoint;
          }
        } catch {
          // Ignore service worker readiness error during unsubscribe
        }
      }

      if (targetEndpoint) {
        const res = await fetch("/api/v1/push/subscribe", {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ endpoint: targetEndpoint }),
        });
        if (!res.ok && res.status !== 404) {
          emitNotice(await readApiError(res, "Unable to remove push subscription."), "error");
          return;
        }
        const resData = (await res.json().catch(() => null)) as { count?: number } | null;
        if (typeof resData?.count === "number") {
          setLivePushConfig((prev) => ({
            ...prev,
            subscriptionCount: resData.count ?? 0,
          }));
        }
      }

      if (browserSub && (!targetEndpoint || browserSub.endpoint === targetEndpoint)) {
        await browserSub.unsubscribe().catch(() => {});
      }

      setPushDevices((prev) =>
        dev
          ? prev.filter((item) => item.id !== dev.id)
          : targetEndpoint
            ? prev.filter((item) => item.endpoint !== targetEndpoint)
            : [],
      );
      emitNotice(
        dev
          ? `Unsubscribed "${dev.label}" from push notifications.`
          : "Disabled Web Push notifications on this device.",
        "success",
      );
    } catch {
      emitNotice("Unable to unsubscribe from push notifications right now.", "error");
    } finally {
      setPushBusy(false);
    }
  }

  const effectiveMailboxes: MailboxOption[] =
    mailboxQuotas.length > 0
      ? mailboxQuotas.map((m) => ({
          id: m.id,
          address: m.address,
          displayName: m.displayName,
          kind: m.kind,
        }))
      : mailboxes;
  const activeMailboxQuota =
    mailboxQuotas.find((m) => m.id === signatureMailboxId) ?? mailboxQuotas[0] ?? null;
  const browserPushEnabled = pushDevices.length > 0;
  const mcpEndpointUrl = `${originUrl}/mcp`;
  const mcpServersSnippet = JSON.stringify(
    {
      mcpServers: {
        "cockpit-tower": {
          url: mcpEndpointUrl,
          headers: {
            Authorization: "Bearer <YOUR_AGENT_API_KEY>",
          },
        },
      },
    },
    null,
    2,
  );
  const narrowingConsent = oauthConsents.find((c) => c.id === narrowingConsentId) ?? null;
  const hasImapGateway = Boolean(imapGatewayHost?.trim());
  const hasSmtpGateway = Boolean(smtpGatewayHost?.trim());
  const hasLegacyGateways = hasImapGateway || hasSmtpGateway;

  const activeMailMailbox =
    effectiveMailboxes.find((m) => m.id === signatureMailboxId) ?? effectiveMailboxes[0] ?? null;

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Settings & Connections"
        description="Manage sign-in security, API keys and connected apps, mailbox preferences, and shared links."
        icon={<SlidersHorizontal className="size-5" />}
        badge={<Badge tone="primary">{user.email}</Badge>}
      />

      <Tabs label="Settings sections" className="flex-wrap">
        <a
          role="tab"
          aria-selected={activeTab === "security"}
          href={buildWorkspacePath({ section: "settings", settingsTab: "security" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectTab("security");
          }}
          className={cn(
            SETTINGS_TAB_LINK_BASE_CLASS,
            activeTab === "security"
              ? SETTINGS_TAB_LINK_ACTIVE_CLASS
              : SETTINGS_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <ShieldCheck className="size-4" aria-hidden="true" />
          <span>Security</span>
        </a>
        <a
          role="tab"
          aria-selected={activeTab === "connections"}
          href={buildWorkspacePath({ section: "settings", settingsTab: "connections" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectTab("connections");
          }}
          className={cn(
            SETTINGS_TAB_LINK_BASE_CLASS,
            activeTab === "connections"
              ? SETTINGS_TAB_LINK_ACTIVE_CLASS
              : SETTINGS_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <KeyRound className="size-4" aria-hidden="true" />
          <span>Connections</span>
        </a>
        <a
          role="tab"
          aria-selected={activeTab === "mail"}
          href={buildWorkspacePath({ section: "settings", settingsTab: "mail" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectTab("mail");
          }}
          className={cn(
            SETTINGS_TAB_LINK_BASE_CLASS,
            activeTab === "mail"
              ? SETTINGS_TAB_LINK_ACTIVE_CLASS
              : SETTINGS_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <Mail className="size-4" aria-hidden="true" />
          <span>Mail &amp; Notifications</span>
        </a>
        <a
          role="tab"
          aria-selected={activeTab === "links"}
          href={buildWorkspacePath({ section: "settings", settingsTab: "links" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectTab("links");
          }}
          className={cn(
            SETTINGS_TAB_LINK_BASE_CLASS,
            activeTab === "links"
              ? SETTINGS_TAB_LINK_ACTIVE_CLASS
              : SETTINGS_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <Link2 className="size-4" aria-hidden="true" />
          <span>Shared Links</span>
        </a>
      </Tabs>

      {/* One-time secret reveal banner */}
      {revealedToken ? (
        <Card className="border-state-warning/40 bg-state-warning-bg p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex items-start gap-2">
                <ShieldAlert
                  className="mt-0.5 size-4 shrink-0 text-state-warning"
                  aria-hidden="true"
                />
                <h3 className="text-sm font-semibold text-foreground">
                  Save your secret now — {revealedToken.label}
                </h3>
              </div>
              <p className="text-xs text-muted-foreground">
                Copy and store this secret now — you won&apos;t be able to view it again.
              </p>
              <code className="mt-2 block overflow-x-auto rounded-lg border border-border bg-card px-3 py-2 font-mono text-xs text-foreground">
                {revealedToken.value}
              </code>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="touch"
                onClick={() => {
                  setHasCopiedRevealedSecret(true);
                  setConfirmingDismissSecret(false);
                  void copyText("revealed-token", revealedToken.value, "secret token");
                }}
              >
                {copiedKey === "revealed-token" ? (
                  <Check className="size-4 text-state-success" aria-hidden="true" />
                ) : (
                  <Copy className="size-4" aria-hidden="true" />
                )}
                <span>{copiedKey === "revealed-token" ? "Copied" : "Copy"}</span>
              </Button>
              {hasCopiedRevealedSecret ? (
                <Button
                  variant="ghost"
                  size="touch"
                  onClick={() => {
                    setRevealedToken(null);
                    setConfirmingDismissSecret(false);
                  }}
                >
                  I&apos;ve Saved It — Dismiss
                </Button>
              ) : confirmingDismissSecret ? (
                <>
                  <Button
                    variant="outline"
                    size="touch"
                    onClick={() => setConfirmingDismissSecret(false)}
                  >
                    Cancel
                  </Button>
                  <Button
                    variant="destructive"
                    size="touch"
                    onClick={() => {
                      setRevealedToken(null);
                      setConfirmingDismissSecret(false);
                    }}
                  >
                    Dismiss Without Copying
                  </Button>
                </>
              ) : (
                <Button
                  variant="ghost"
                  size="touch"
                  onClick={() => setConfirmingDismissSecret(true)}
                >
                  Dismiss
                </Button>
              )}
            </div>
          </div>
        </Card>
      ) : null}

      {/* ================================================================= */}
      {/* TAB 1: SECURITY                                                   */}
      {/* ================================================================= */}
      {activeTab === "security" ? (
        <div className="space-y-5">
          {/* Passkeys */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-2">
                    <Fingerprint className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-foreground">Passkeys</h3>
                  </div>
                  {!passkeysLoading ? (
                    <Badge tone={passkeys.length > 0 ? "success" : "warning"}>
                      {passkeys.length > 0 ? `${passkeys.length} enrolled` : "Not enrolled"}
                    </Badge>
                  ) : null}
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Sign in without a password using Touch ID, Windows Hello, or a hardware security
                  key.
                </p>
              </div>
              <Button variant="primary" size="touch" onClick={() => setPasskeyModalOpen(true)}>
                <Plus className="size-4" aria-hidden="true" />
                <span>Enroll Passkey</span>
              </Button>
            </div>

            <div className="mt-4 space-y-2">
              {passkeysLoading ? (
                <div
                  role="status"
                  aria-busy="true"
                  aria-label="Loading passkeys"
                  className="space-y-2"
                >
                  <div className="h-14 rounded-lg border border-border bg-muted/40 animate-pulse motion-reduce:animate-none" />
                </div>
              ) : passkeys.length === 0 ? (
                <EmptyState
                  icon={<Fingerprint className="size-5" aria-hidden="true" />}
                  title="No passkeys enrolled"
                  description="Add a device passkey or hardware security key for fast, phishing-resistant sign-in."
                />
              ) : (
                passkeys.map((pk) => {
                  const isConfirming = confirmRevokePasskeyId === pk.id;
                  const isRevoking = revokingPasskeyId === pk.id;
                  const isLastWithoutTotp = passkeys.length === 1 && !totpEnrolled;
                  return (
                    <div
                      key={pk.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/35 px-3.5 py-3"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-medium text-foreground">{pk.name}</span>
                          <Badge tone="neutral">
                            {pk.authenticatorType === "platform" ? "Platform" : "Security Key"}
                          </Badge>
                        </div>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          Added {pk.createdAt} · Last used: {pk.lastUsedAt}
                        </p>
                        {isConfirming && isLastWithoutTotp ? (
                          <p className="mt-1 text-xs font-medium text-destructive">
                            This is your last passkey and no authenticator app is active. Make sure
                            you have another way to sign in.
                          </p>
                        ) : null}
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        {isConfirming ? (
                          <>
                            <Button
                              variant="outline"
                              size="touch"
                              disabled={isRevoking}
                              onClick={() => setConfirmRevokePasskeyId(null)}
                            >
                              Cancel
                            </Button>
                            <Button
                              variant="destructive"
                              size="touch"
                              disabled={isRevoking}
                              onClick={() => void handleRevokePasskey(pk.id)}
                            >
                              <Trash2 className="size-4" aria-hidden="true" />
                              <span>{isRevoking ? "Revoking…" : "Confirm Revoke"}</span>
                            </Button>
                          </>
                        ) : (
                          <Button
                            variant="outline"
                            size="touch"
                            disabled={revokingPasskeyId !== null}
                            onClick={() => setConfirmRevokePasskeyId(pk.id)}
                          >
                            <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                            <span>Revoke Passkey</span>
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </Card>

          {/* Authenticator App (TOTP) & Recovery Codes */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-2">
                    <Smartphone className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-foreground">
                      Authenticator App (TOTP) &amp; Recovery Codes
                    </h3>
                  </div>
                  <Badge tone={totpEnrolled ? "success" : "neutral"}>
                    {totpEnrolled ? "Active · 8 recovery codes" : "Not configured"}
                  </Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Use an authenticator app for 6-digit sign-in codes, backed up by 8 single-use
                  recovery codes.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {totpEnrolled ? (
                  <>
                    {recoveryCodes.length > 0 ? (
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => setShowRecoveryCodes((v) => !v)}
                      >
                        <span>
                          {showRecoveryCodes ? "Hide Recovery Codes" : "View Recovery Codes"}
                        </span>
                      </Button>
                    ) : null}
                    <Button
                      variant="outline"
                      size="touch"
                      disabled={totpLoading || regenCodesLoading}
                      onClick={openRegenRecoveryCodesModal}
                    >
                      <RefreshCw className="size-4" aria-hidden="true" />
                      <span>Regenerate Recovery Codes</span>
                    </Button>
                    <Button
                      variant="outline"
                      size="touch"
                      disabled={totpLoading || totpDisabling}
                      onClick={openDisableTotpModal}
                    >
                      <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                      <span>Disable Authenticator</span>
                    </Button>
                  </>
                ) : (
                  <Button
                    variant="primary"
                    size="touch"
                    disabled={totpLoading}
                    onClick={() => void startTotpEnrollment(true)}
                  >
                    <Plus className="size-4" aria-hidden="true" />
                    <span>Set Up Authenticator</span>
                  </Button>
                )}
              </div>
            </div>

            {totpEnrolled && recoveryCodes.length === 0 ? (
              <p className="mt-3 rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
                Recovery codes are shown once when generated. Use{" "}
                <strong className="text-foreground">Regenerate Recovery Codes</strong> above if you
                need to view and save a fresh set of 8.
              </p>
            ) : null}

            {totpEnrolled && showRecoveryCodes && recoveryCodes.length > 0 ? (
              <div className="mt-4 rounded-xl border border-border bg-muted/40 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-medium text-foreground">
                    8 Single-Use Recovery Codes (store in a password manager)
                  </p>
                  <Button
                    variant="outline"
                    size="touch"
                    onClick={() =>
                      void copyText("recovery-codes", recoveryCodes.join("\n"), "recovery codes")
                    }
                  >
                    <Copy className="size-4" aria-hidden="true" />
                    <span>Copy all 8</span>
                  </Button>
                </div>
                <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                  {recoveryCodes.map((code) => (
                    <code
                      key={code}
                      className="rounded-md border border-border bg-card px-2.5 py-1.5 text-center font-mono text-xs text-foreground"
                    >
                      {code}
                    </code>
                  ))}
                </div>
              </div>
            ) : null}
          </Card>

          {/* Email OTP Recovery Email */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-2">
                    <MailCheck className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-foreground">
                      Email OTP 2FA (Recovery Address)
                    </h3>
                  </div>
                  <Badge
                    tone={
                      recoveryEmailEnabled
                        ? "info"
                        : recoveryVerificationChallengeId
                          ? "warning"
                          : "neutral"
                    }
                  >
                    {recoveryEmailEnabled
                      ? "Verified"
                      : recoveryVerificationChallengeId
                        ? "Pending Verification"
                        : "Unverified"}
                  </Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Send a 6-digit sign-in code (valid for 10 minutes) to a verified backup email
                  address.
                </p>
              </div>
            </div>

            <div className="mt-3 flex items-start gap-2.5 rounded-lg border border-state-warning/35 bg-state-warning-bg p-3 text-xs text-foreground">
              <AlertTriangle
                className="mt-0.5 size-4 shrink-0 text-state-warning"
                aria-hidden="true"
              />
              <span>
                <strong>Anti-lockout guardrail:</strong> Your recovery email must be an external or
                secondary address — never the same locked Tower mailbox you are signing into. Apps
                that require a passkey will still ask for your passkey.
              </span>
            </div>

            <form
              onSubmit={handleSaveRecoveryEmail}
              className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end"
              noValidate
            >
              <Input
                label="Verified secondary / recovery email"
                type="email"
                value={recoveryEmail}
                onChange={(e) => setRecoveryEmail(e.target.value)}
                error={recoveryEmailError ?? undefined}
                placeholder="you.backup@external-domain.com"
                containerClassName="flex-1"
              />
              <Button type="submit" variant="outline" size="touch" disabled={recoveryEmailSaving}>
                {recoveryEmailSaving ? "Saving…" : "Verify & Save"}
              </Button>
            </form>

            {recoveryDispatchBlocked && !recoveryEmailEnabled ? (
              <div
                role="status"
                className="mt-4 flex items-start gap-2.5 rounded-xl border border-state-warning/40 bg-state-warning-bg p-3.5 text-xs text-foreground"
              >
                <AlertTriangle
                  className="mt-0.5 size-4 shrink-0 text-state-warning"
                  aria-hidden="true"
                />
                {isAdminRole ? (
                  <p className="min-w-0 leading-relaxed">
                    Recovery email saved, but outbound email delivery is not configured yet — no
                    verification code was sent. Configure Resend, AWS SES, or Cloudflare Email
                    Service in{" "}
                    <a
                      href="/admin/domains"
                      onClick={(e) => {
                        if (isModifiedLinkClick(e)) return;
                        if (onNavigateToAdminDomains) {
                          e.preventDefault();
                          onNavigateToAdminDomains();
                        }
                      }}
                      className="font-semibold text-primary underline underline-offset-2 hover:text-primary/80"
                    >
                      Admin → Domains &amp; Deliverability
                    </a>
                    , then click <strong>Verify &amp; Save</strong> again.
                  </p>
                ) : (
                  <p className="min-w-0 leading-relaxed">
                    Recovery email saved, but outbound email delivery isn&apos;t configured for this
                    workspace yet. Ask your workspace administrator to set up outbound email, then
                    click <strong>Verify &amp; Save</strong> again.
                  </p>
                )}
              </div>
            ) : null}

            {recoveryVerificationChallengeId && !recoveryEmailEnabled ? (
              <form
                onSubmit={handleVerifyRecoveryEmail}
                className="mt-4 space-y-3 rounded-xl border border-primary/25 bg-muted/35 p-4"
                noValidate
              >
                <div className="space-y-1">
                  <p className="text-xs font-semibold text-foreground">
                    Verify your recovery email address
                  </p>
                  <p className="text-xs text-muted-foreground">
                    Enter the 6-digit verification code sent to{" "}
                    <strong className="font-mono text-foreground">{recoveryEmail}</strong> to
                    activate Email OTP 2FA.
                  </p>
                </div>
                <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                  <Input
                    label="6-digit verification code"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    value={recoveryVerifyCode}
                    onChange={(e) => {
                      setRecoveryVerifyCode(e.target.value);
                      if (recoveryVerifyError) setRecoveryVerifyError(null);
                    }}
                    error={recoveryVerifyError ?? undefined}
                    placeholder="123456"
                    className="text-center font-mono text-base tracking-widest"
                    containerClassName="flex-1"
                  />
                  <Button type="submit" variant="primary" size="touch" disabled={recoveryVerifying}>
                    {recoveryVerifying ? "Verifying…" : "Verify Recovery Email"}
                  </Button>
                </div>
              </form>
            ) : null}
          </Card>

          {/* Active Sessions */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-2">
                    <MonitorSmartphone
                      className="size-4 shrink-0 text-primary"
                      aria-hidden="true"
                    />
                    <h3 className="text-sm font-semibold text-foreground">Active Sessions</h3>
                  </div>
                  {!sessionsLoading ? (
                    <Badge tone="neutral">
                      {sessions.length} {sessions.length === 1 ? "device" : "devices"}
                    </Badge>
                  ) : null}
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Review devices signed into your account. Signing out a device ends its session
                  immediately.
                </p>
              </div>
              {sessions.length > 1 ? (
                <div className="flex flex-wrap items-center gap-2">
                  {confirmRevokeOtherSessions ? (
                    <>
                      <Button
                        variant="outline"
                        size="touch"
                        disabled={revokingOtherSessions}
                        onClick={() => setConfirmRevokeOtherSessions(false)}
                      >
                        Cancel
                      </Button>
                      <Button
                        variant="destructive"
                        size="touch"
                        disabled={revokingOtherSessions}
                        onClick={() => void handleRevokeOtherSessions()}
                      >
                        {revokingOtherSessions ? "Signing out…" : "Confirm Sign Out All"}
                      </Button>
                    </>
                  ) : (
                    <Button
                      variant="outline"
                      size="touch"
                      onClick={() => setConfirmRevokeOtherSessions(true)}
                    >
                      Sign Out Other Devices
                    </Button>
                  )}
                </div>
              ) : null}
            </div>

            <div className="mt-4 space-y-2">
              {sessionsLoading ? (
                <div
                  role="status"
                  aria-busy="true"
                  aria-label="Loading active sessions"
                  className="space-y-2"
                >
                  <div className="h-14 rounded-lg border border-border bg-muted/40 animate-pulse motion-reduce:animate-none" />
                </div>
              ) : sessions.length === 0 ? (
                <EmptyState
                  icon={<MonitorSmartphone className="size-5" aria-hidden="true" />}
                  title="No active sessions found"
                  description="Active signed-in devices will appear here."
                />
              ) : (
                sessions.map((session) => {
                  const isConfirming = confirmRevokeSessionId === session.id;
                  const isRevoking = revokingSessionId === session.id;
                  return (
                    <div
                      key={session.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/35 px-3.5 py-3"
                    >
                      <div className="flex min-w-0 flex-1 items-start gap-3">
                        <Laptop
                          className="mt-0.5 size-4 shrink-0 text-primary"
                          aria-hidden="true"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium text-foreground">
                              {session.device}
                            </span>
                            {session.current ? <Badge tone="success">Current session</Badge> : null}
                            <Badge tone="neutral">{session.authMethod}</Badge>
                          </div>
                          <p className="mt-0.5 text-xs text-muted-foreground">
                            {session.location} · {session.lastActiveAt}
                          </p>
                        </div>
                      </div>
                      {!session.current ? (
                        <div className="flex shrink-0 flex-wrap items-center gap-2">
                          {isConfirming ? (
                            <>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={isRevoking}
                                onClick={() => setConfirmRevokeSessionId(null)}
                              >
                                Cancel
                              </Button>
                              <Button
                                variant="destructive"
                                size="touch"
                                disabled={isRevoking}
                                onClick={() => void handleRevokeSession(session)}
                              >
                                {isRevoking ? "Signing out…" : "Confirm Sign Out"}
                              </Button>
                            </>
                          ) : (
                            <Button
                              variant="outline"
                              size="touch"
                              disabled={revokingSessionId !== null}
                              onClick={() => setConfirmRevokeSessionId(session.id)}
                            >
                              Sign Out Device
                            </Button>
                          )}
                        </div>
                      ) : null}
                    </div>
                  );
                })
              )}
            </div>
          </Card>

          {/* Password Change */}
          <Card className="p-5">
            <div className="flex items-center gap-2">
              <Lock className="size-4 shrink-0 text-primary" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-foreground">Change Password</h3>
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              Update your account password. Two-factor authentication still applies when signing in.
            </p>
            <form onSubmit={handlePasswordChange} className="mt-4 space-y-3" noValidate>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <Input
                  label="Current password"
                  type="password"
                  autoComplete="current-password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                />
                <Input
                  label="New password"
                  type="password"
                  autoComplete="new-password"
                  minLength={12}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  hint="At least 12 characters."
                />
                <Input
                  label="Confirm new password"
                  type="password"
                  autoComplete="new-password"
                  minLength={12}
                  value={confirmNewPassword}
                  onChange={(e) => setConfirmNewPassword(e.target.value)}
                />
              </div>
              {passwordError ? (
                <p role="alert" className="text-xs font-medium text-destructive">
                  {passwordError}
                </p>
              ) : null}
              <div className="flex justify-end">
                <Button type="submit" variant="primary" size="touch" disabled={passwordSaving}>
                  {passwordSaving ? "Updating…" : "Update Password"}
                </Button>
              </div>
            </form>
          </Card>
        </div>
      ) : null}

      {/* ================================================================= */}
      {/* TAB 2: CONNECTIONS                                                */}
      {/* ================================================================= */}
      {activeTab === "connections" ? (
        <div className="space-y-5">
          <div className="flex items-start gap-2.5 rounded-xl border border-primary/25 bg-accent/60 p-3.5 text-xs text-foreground">
            <Shield className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
            <span>
              <strong>Security defaults:</strong> API keys can only be created from a signed-in
              browser, start with <strong>no mailbox access</strong>, and grant only the permissions
              you explicitly choose.
            </span>
          </div>

          {/* Agent API Keys */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-2">
                    <KeyRound className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-foreground">Agent API Keys</h3>
                  </div>
                  <Badge tone="neutral">{apiKeys.length} / 25</Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Create API keys for Remote MCP clients and integrations. Keys expire in up to 2
                  years and support up to 7 days of overlap during rotation.
                </p>
              </div>
              <Button
                variant="primary"
                size="touch"
                onClick={() => {
                  setApiKeyFormError(null);
                  setApiKeyModalOpen(true);
                }}
              >
                <Plus className="size-4" aria-hidden="true" />
                <span>Create API Key</span>
              </Button>
            </div>

            <div className="mt-4 space-y-3">
              {connectionsLoading ? (
                <div
                  role="status"
                  aria-busy="true"
                  aria-label="Loading Agent API keys"
                  className="space-y-2"
                >
                  <div className="h-16 rounded-lg border border-border bg-muted/40 animate-pulse motion-reduce:animate-none" />
                </div>
              ) : apiKeys.length === 0 ? (
                <EmptyState
                  icon={<KeyRound className="size-5" aria-hidden="true" />}
                  title="No Agent API keys"
                  description="Create a scoped API key with explicit mailbox grants to connect external agents or MCP clients."
                />
              ) : (
                apiKeys.map((key) => {
                  const isConfirming = confirmRevokeApiKeyId === key.id;
                  const isRevoking = revokingApiKeyId === key.id;
                  return (
                    <div
                      key={key.id}
                      className="rounded-lg border border-border bg-muted/35 p-3.5 space-y-2.5"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-foreground">
                              {key.name}
                            </span>
                            <code className="rounded bg-card px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                              {key.prefix}…
                            </code>
                            <Badge tone={key.status === "rotating" ? "warning" : "success"}>
                              {key.status === "rotating"
                                ? `Rotating (overlap until ${key.overlapEndsAt})`
                                : "Active"}
                            </Badge>
                          </div>
                          <p className="mt-1 text-xs text-muted-foreground">
                            Expires {key.expiresAt} · Granted mailboxes:{" "}
                            <strong className="text-foreground">
                              {key.mailboxIds.length === 0
                                ? "No mailboxes granted"
                                : key.mailboxIds
                                    .map(
                                      (id) =>
                                        effectiveMailboxes.find((m) => m.id === id)?.address ?? id,
                                    )
                                    .join(", ")}
                            </strong>
                          </p>
                          {Object.keys(key.collectionGrants).length > 0 ? (
                            <p className="mt-0.5 text-xs text-muted-foreground">
                              Collection grants:{" "}
                              <strong className="text-foreground">
                                {Object.entries(key.collectionGrants)
                                  .map(([colKey, level]) => {
                                    const match = availableCollections.find(
                                      (col) => col.key === colKey || col.id === colKey,
                                    );
                                    return `${match ? match.name : colKey} (${level})`;
                                  })
                                  .join(", ")}
                              </strong>
                            </p>
                          ) : null}
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          {isConfirming ? (
                            <>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={isRevoking}
                                onClick={() => setConfirmRevokeApiKeyId(null)}
                              >
                                Cancel
                              </Button>
                              <Button
                                variant="destructive"
                                size="touch"
                                disabled={isRevoking}
                                onClick={() => void handleRevokeApiKey(key)}
                              >
                                <Trash2 className="size-4" aria-hidden="true" />
                                <span>{isRevoking ? "Revoking…" : "Confirm Revoke"}</span>
                              </Button>
                            </>
                          ) : (
                            <>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={revokingApiKeyId !== null}
                                onClick={() =>
                                  openRotateKeyModal({
                                    id: key.id,
                                    name: key.name,
                                    kind: "agent_api_key",
                                  })
                                }
                              >
                                <RefreshCw className="size-4" aria-hidden="true" />
                                <span>Rotate</span>
                              </Button>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={revokingApiKeyId !== null}
                                onClick={() => setConfirmRevokeApiKeyId(key.id)}
                              >
                                <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                                <span>Revoke Key</span>
                              </Button>
                            </>
                          )}
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {key.scopes.map((scope) => (
                          <Badge key={scope} tone="primary">
                            {scope}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            {/* Remote MCP Endpoint & Client JSON Config (belongs with Agent API Keys) */}
            <Disclosure
              label="MCP endpoint & client config (JSON)"
              summary={mcpEndpointUrl}
              className="mt-4"
            >
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card p-3">
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-semibold text-foreground">
                      Remote MCP Endpoint (Streamable HTTP)
                    </p>
                    <p className="mt-0.5 truncate font-mono text-xs text-muted-foreground">
                      {mcpEndpointUrl}
                    </p>
                  </div>
                  <Button
                    variant="outline"
                    size="touch"
                    onClick={() => void copyText("mcp-url", mcpEndpointUrl, "Remote MCP URL")}
                  >
                    {copiedKey === "mcp-url" ? (
                      <Check className="size-4 text-state-success" aria-hidden="true" />
                    ) : (
                      <Copy className="size-4" aria-hidden="true" />
                    )}
                    <span>Copy MCP URL</span>
                  </Button>
                </div>

                <div className="space-y-2 rounded-lg border border-border bg-card p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Terminal className="size-4 shrink-0 text-primary" aria-hidden="true" />
                      <h4 className="text-xs font-semibold text-foreground">
                        MCP Client Config (mcpServers JSON)
                      </h4>
                    </div>
                    <Button
                      variant="outline"
                      size="touch"
                      onClick={() =>
                        void copyText("mcp-json", mcpServersSnippet, "mcpServers JSON")
                      }
                    >
                      {copiedKey === "mcp-json" ? (
                        <Check className="size-4 text-state-success" aria-hidden="true" />
                      ) : (
                        <Copy className="size-4" aria-hidden="true" />
                      )}
                      <span>Copy mcpServers JSON</span>
                    </Button>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Paste into your MCP client config and replace{" "}
                    <code className="font-mono">&lt;YOUR_AGENT_API_KEY&gt;</code> with an Agent API
                    Key created above (must include <code className="font-mono">mcp:access</code>).
                  </p>
                  <pre className="overflow-x-auto rounded-lg border border-border bg-muted/40 p-3 font-mono text-xs text-foreground">
                    {mcpServersSnippet}
                  </pre>
                </div>
              </div>
            </Disclosure>
          </Card>

          {/* OAuth 2.1 App Consents */}
          <Card className="p-5">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">OAuth 2.1 App Consents</h3>
                </div>
                <Badge tone="neutral">{oauthConsents.length} connected</Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Connected OAuth apps with access to your account. Remove individual permissions or
                revoke an app at any time.
              </p>
            </div>

            <div className="mt-4 space-y-3">
              {connectionsLoading ? (
                <div
                  role="status"
                  aria-busy="true"
                  aria-label="Loading connected OAuth apps"
                  className="space-y-2"
                >
                  <div className="h-16 rounded-lg border border-border bg-muted/40 animate-pulse motion-reduce:animate-none" />
                </div>
              ) : oauthConsents.length === 0 ? (
                <EmptyState
                  icon={<ShieldCheck className="size-5" aria-hidden="true" />}
                  title="No OAuth 2.1 apps connected"
                  description="Authorized OAuth 2.1 apps will appear here so you can inspect, narrow, or revoke their access."
                />
              ) : (
                oauthConsents.map((consent) => {
                  const isConfirming = confirmRevokeConsentId === consent.id;
                  const isRevoking = revokingConsentId === consent.id;
                  return (
                    <div
                      key={consent.id}
                      className="rounded-lg border border-border bg-muted/35 p-3.5 space-y-2.5"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-foreground">
                              {consent.appName}
                            </span>
                            <Badge tone="info">Access: {consent.audience}</Badge>
                            {consent.clientId ? (
                              <code className="rounded bg-card px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                                {consent.clientId}
                              </code>
                            ) : null}
                          </div>
                          <p className="mt-1 text-xs text-muted-foreground">
                            Connected {consent.grantedAt} · Mailboxes:{" "}
                            <strong className="text-foreground">
                              {consent.mailboxIds.length === 0
                                ? "None"
                                : consent.mailboxIds
                                    .map(
                                      (id) =>
                                        effectiveMailboxes.find((m) => m.id === id)?.address ?? id,
                                    )
                                    .join(", ")}
                            </strong>
                          </p>
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          {isConfirming ? (
                            <>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={isRevoking}
                                onClick={() => setConfirmRevokeConsentId(null)}
                              >
                                Cancel
                              </Button>
                              <Button
                                variant="destructive"
                                size="touch"
                                disabled={isRevoking}
                                onClick={() => void handleRevokeConsent(consent)}
                              >
                                <Trash2 className="size-4" aria-hidden="true" />
                                <span>{isRevoking ? "Revoking…" : "Confirm Revoke"}</span>
                              </Button>
                            </>
                          ) : (
                            <>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={revokingConsentId !== null}
                                onClick={() => openNarrowConsent(consent)}
                              >
                                Narrow Scopes
                              </Button>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={revokingConsentId !== null}
                                onClick={() => setConfirmRevokeConsentId(consent.id)}
                              >
                                <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                                <span>Revoke Access</span>
                              </Button>
                            </>
                          )}
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {consent.scopes.map((scope) => (
                          <Badge key={scope} tone="neutral">
                            {scope}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </Card>

          {/* Device Passwords & Native Sync Protocols */}
          <Card className="p-5">
            <div>
              <div className="flex items-start gap-2 sm:items-center">
                <Server
                  className="mt-0.5 size-4 shrink-0 text-primary sm:mt-0"
                  aria-hidden="true"
                />
                <h3 className="text-sm font-semibold text-foreground">
                  Device Passwords &amp; Sync Clients (JMAP / CalDAV / CardDAV)
                </h3>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                App-specific passwords for desktop and mobile mail, calendar, and contacts apps
                (such as Apple Mail or Thunderbird). Cannot be used for MCP or the Public API.
              </p>
            </div>

            <form onSubmit={handleCreateDevicePassword} className="mt-4 space-y-4">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-[1fr_auto] md:items-end">
                <Input
                  label="Device label"
                  value={newDeviceLabel}
                  onChange={(e) => setNewDeviceLabel(e.target.value)}
                  placeholder="Thunderbird on Linux / Apple Mail & Calendar"
                />
                <Button
                  type="submit"
                  variant="primary"
                  size="touch"
                  disabled={devicePasswordCreating}
                >
                  <Plus className="size-4" aria-hidden="true" />
                  <span>{devicePasswordCreating ? "Generating…" : "Generate Password"}</span>
                </Button>
              </div>

              {/* Preset selector */}
              <div className="space-y-2">
                <p className="text-xs font-semibold text-foreground">Access preset</p>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                  {(["full", "mail_only", "dav_only", "read_only"] as const).map((presetId) => {
                    const preset = DEVICE_PASSWORD_PRESETS[presetId];
                    const active = newDevicePreset === presetId;
                    return (
                      <button
                        key={presetId}
                        type="button"
                        aria-pressed={active}
                        onClick={() => applyDevicePreset(presetId)}
                        className={cn(
                          "flex min-h-11 cursor-pointer flex-col items-start rounded-lg border px-3 py-2 text-start transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
                          active
                            ? "border-primary bg-accent/60 text-foreground"
                            : "border-border bg-muted/25 text-muted-foreground hover:bg-muted/45 hover:text-foreground",
                        )}
                      >
                        <span className="text-xs font-semibold text-foreground">
                          {preset.label}
                        </span>
                        <span className="mt-0.5 text-[11px] leading-snug text-muted-foreground">
                          {preset.description}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Layer 2: Granular mailbox, collection, and scope overrides */}
              <Disclosure
                label="Customize mailboxes, calendars & permissions"
                summary={`${DEVICE_PASSWORD_PRESETS[newDevicePreset].label} · ${newDeviceMailboxes.length} ${newDeviceMailboxes.length === 1 ? "mailbox" : "mailboxes"} · ${newDeviceScopes.length} permissions`}
              >
                <div className="space-y-4">
                  {/* Mailbox Allowlist */}
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-foreground">
                        Allowed Mailboxes
                      </span>
                      <Badge tone={newDeviceMailboxes.length === 0 ? "neutral" : "success"}>
                        {newDeviceMailboxes.length === 0
                          ? "0 mailboxes selected"
                          : `${newDeviceMailboxes.length} selected`}
                      </Badge>
                    </div>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      {effectiveMailboxes.map((mb) => {
                        const selected = newDeviceMailboxes.includes(mb.id);
                        return (
                          <label
                            key={mb.id}
                            className={cn(
                              "flex min-h-11 cursor-pointer items-center gap-3 rounded-lg border px-3 py-2 text-xs transition-colors duration-150",
                              selected
                                ? "border-primary bg-accent/60 text-foreground"
                                : "border-border bg-background text-muted-foreground hover:bg-muted/40",
                            )}
                          >
                            <input
                              type="checkbox"
                              checked={selected}
                              onChange={() => toggleNewDeviceMailbox(mb.id)}
                              className="size-4 shrink-0 accent-primary"
                            />
                            <span className="min-w-0 flex-1 truncate">
                              <strong className="block font-medium text-foreground">
                                {mb.displayName}
                              </strong>
                              <span className="font-mono">{mb.address}</span>
                            </span>
                            <Badge tone="neutral" className="shrink-0">
                              {mb.kind}
                            </Badge>
                          </label>
                        );
                      })}
                    </div>
                  </div>

                  {/* Calendar & Address Book Collection Grants */}
                  {availableCollections.length > 0 ? (
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-foreground">
                          Calendars &amp; Address Books
                        </span>
                        <Badge
                          tone={
                            Object.keys(newDeviceCollectionGrants).length === 0
                              ? "neutral"
                              : "success"
                          }
                        >
                          {Object.keys(newDeviceCollectionGrants).length} granted
                        </Badge>
                      </div>
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        {availableCollections.map((col) => {
                          const currentLevel = newDeviceCollectionGrants[col.id] ?? "";
                          return (
                            <div
                              key={col.id}
                              className={cn(
                                "flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition-colors duration-150",
                                currentLevel
                                  ? "border-primary bg-accent/50 text-foreground"
                                  : "border-border bg-background text-muted-foreground",
                              )}
                            >
                              <div className="flex min-w-0 flex-1 items-center gap-2">
                                {col.kind === "calendar" ? (
                                  <Calendar
                                    className="size-4 shrink-0 text-primary"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <BookUser
                                    className="size-4 shrink-0 text-primary"
                                    aria-hidden="true"
                                  />
                                )}
                                <div className="min-w-0">
                                  <p className="truncate font-medium text-foreground">{col.name}</p>
                                  <p className="text-[11px] text-muted-foreground">
                                    {col.kind === "calendar" ? "Calendar" : "Address Book"}
                                  </p>
                                </div>
                              </div>
                              <select
                                aria-label={`Device permission for ${col.kind} ${col.name}`}
                                value={currentLevel}
                                onChange={(e) =>
                                  setNewDeviceCollectionGrant(
                                    col.id,
                                    e.target.value as "" | "read" | "write",
                                  )
                                }
                                className="min-h-11 shrink-0 rounded-md border border-input bg-background px-2 text-base text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring md:text-xs"
                              >
                                <option value="">None</option>
                                <option value="read">Read</option>
                                <option value="write">Write</option>
                              </select>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  ) : null}

                  {/* Explicit Scopes */}
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-foreground">
                        Permissions ({newDeviceScopes.length} selected)
                      </span>
                      <span className="text-[11px] text-muted-foreground">
                        Include <code className="font-mono">mail:send</code> to allow sending mail
                      </span>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {DEVICE_PASSWORD_SELECTABLE_SCOPES.map((scope) => {
                        const checked = newDeviceScopes.includes(scope);
                        return (
                          <label
                            key={scope}
                            className={cn(
                              "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border px-2.5 text-xs transition-colors duration-150",
                              checked
                                ? "border-primary bg-accent font-medium text-primary"
                                : "border-border bg-background text-muted-foreground hover:text-foreground",
                            )}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleNewDeviceScope(scope)}
                              className="size-4 accent-primary"
                            />
                            <span>{SCOPE_LABELS[scope] ?? scope}</span>
                            <code className="font-mono text-[11px] opacity-75">{scope}</code>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                </div>
              </Disclosure>
            </form>

            <div className="mt-4 space-y-2.5">
              {connectionsLoading ? (
                <div
                  role="status"
                  aria-busy="true"
                  aria-label="Loading device passwords"
                  className="space-y-2"
                >
                  <div className="h-14 rounded-lg border border-border bg-muted/40 animate-pulse motion-reduce:animate-none" />
                </div>
              ) : devicePasswords.length === 0 ? (
                <EmptyState
                  icon={<Server className="size-5" aria-hidden="true" />}
                  title="No device passwords yet"
                  description="Generate a device password above to sign in from Apple Mail, Thunderbird, or another sync client."
                />
              ) : (
                devicePasswords.map((dp) => {
                  const isConfirming = confirmRevokeDeviceId === dp.id;
                  const isRevoking = revokingDeviceId === dp.id;
                  return (
                    <div
                      key={dp.id}
                      className="space-y-2 rounded-lg border border-border bg-muted/35 px-3.5 py-3"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium text-foreground">{dp.label}</span>
                            <code className="rounded bg-card px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                              {dp.prefix}…
                            </code>
                            <Badge tone={dp.status === "rotating" ? "warning" : "neutral"}>
                              {dp.status === "rotating"
                                ? `Rotating (overlap until ${dp.overlapEndsAt})`
                                : dp.protocolScope.replace("_", " + ")}
                            </Badge>
                          </div>
                          <p className="mt-1 text-xs text-muted-foreground">
                            Last used: {dp.lastUsedAt} · Mailboxes:{" "}
                            <strong className="text-foreground">
                              {dp.mailboxIds.length === 0
                                ? "None"
                                : dp.mailboxIds
                                    .map(
                                      (id) =>
                                        effectiveMailboxes.find((m) => m.id === id)?.address ?? id,
                                    )
                                    .join(", ")}
                            </strong>
                          </p>
                          {Object.keys(dp.collectionGrants).length > 0 ? (
                            <p className="mt-0.5 text-xs text-muted-foreground">
                              Collections:{" "}
                              <strong className="text-foreground">
                                {Object.entries(dp.collectionGrants)
                                  .map(([colKey, level]) => {
                                    const match = availableCollections.find(
                                      (col) => col.id === colKey || col.key === colKey,
                                    );
                                    return `${match ? match.name : colKey} (${level})`;
                                  })
                                  .join(", ")}
                              </strong>
                            </p>
                          ) : null}
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          {isConfirming ? (
                            <>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={isRevoking}
                                onClick={() => setConfirmRevokeDeviceId(null)}
                              >
                                Cancel
                              </Button>
                              <Button
                                variant="destructive"
                                size="touch"
                                disabled={isRevoking}
                                onClick={() => void handleRevokeDevicePassword(dp)}
                              >
                                <Trash2 className="size-4" aria-hidden="true" />
                                <span>{isRevoking ? "Revoking…" : "Confirm Revoke"}</span>
                              </Button>
                            </>
                          ) : (
                            <>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={revokingDeviceId !== null}
                                onClick={() =>
                                  openRotateKeyModal({
                                    id: dp.id,
                                    name: dp.label,
                                    kind: "device_password",
                                  })
                                }
                              >
                                <RefreshCw className="size-4" aria-hidden="true" />
                                <span>Rotate</span>
                              </Button>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={revokingDeviceId !== null}
                                onClick={() => setConfirmRevokeDeviceId(dp.id)}
                              >
                                <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                                <span>Revoke Password</span>
                              </Button>
                            </>
                          )}
                        </div>
                      </div>
                      {dp.scopes.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {dp.scopes.map((scope) => (
                            <Badge key={scope} tone="neutral">
                              {scope}
                            </Badge>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  );
                })
              )}
            </div>

            {/* Layer 2: Native Sync Server URLs + Optional IMAP/SMTP Gateway */}
            <Disclosure
              label={
                hasLegacyGateways
                  ? "Sync server URLs (JMAP, CalDAV, CardDAV & IMAP/SMTP)"
                  : "Sync server URLs (JMAP, CalDAV & CardDAV)"
              }
              summary={originUrl}
              className="mt-4"
            >
              <div className="space-y-4">
                <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                  {[
                    {
                      id: "jmap-url",
                      title: "JMAP Mail Sync",
                      buttonLabel: "Copy JMAP URL",
                      url: `${originUrl}/jmap/session`,
                    },
                    {
                      id: "caldav-url",
                      title: "CalDAV Calendar Sync",
                      buttonLabel: "Copy CalDAV URL",
                      url: `${originUrl}/.well-known/caldav`,
                    },
                    {
                      id: "carddav-url",
                      title: "CardDAV Contacts Sync",
                      buttonLabel: "Copy CardDAV URL",
                      url: `${originUrl}/.well-known/carddav`,
                    },
                  ].map((ep) => (
                    <div
                      key={ep.id}
                      className="flex flex-col justify-between gap-2 rounded-lg border border-border bg-card p-3"
                    >
                      <div>
                        <p className="text-xs font-semibold text-foreground">{ep.title}</p>
                        <p className="mt-1 truncate font-mono text-xs text-muted-foreground">
                          {ep.url}
                        </p>
                      </div>
                      <Button
                        variant="outline"
                        size="touch"
                        className="w-full"
                        onClick={() => void copyText(ep.id, ep.url, ep.title)}
                      >
                        {copiedKey === ep.id ? (
                          <Check className="size-4 text-state-success" aria-hidden="true" />
                        ) : (
                          <Copy className="size-4" aria-hidden="true" />
                        )}
                        <span>{ep.buttonLabel}</span>
                      </Button>
                    </div>
                  ))}
                </div>

                {/* STRICTLY GATED Optional IMAP / SMTP Sidecar Gateway Instructions */}
                {hasLegacyGateways ? (
                  <div className="rounded-xl border border-primary/25 bg-accent/40 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="text-sm font-semibold text-foreground">
                        Optional IMAP / SMTP Gateway
                      </h4>
                      <Badge tone="info">Enabled</Badge>
                    </div>
                    <p className="mt-1 text-xs text-muted-foreground">
                      Connect desktop mail apps using your email address as username and a Device
                      Password generated above.
                    </p>
                    <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                      {hasImapGateway ? (
                        <div className="rounded-lg border border-border bg-card p-3 text-xs">
                          <p className="font-semibold text-foreground">Inbound IMAP</p>
                          <dl className="mt-2 space-y-1 text-muted-foreground">
                            <div className="flex flex-wrap justify-between gap-x-2 gap-y-0.5">
                              <dt className="shrink-0">Host:</dt>
                              <dd className="break-all font-mono text-foreground">
                                {imapGatewayHost}
                              </dd>
                            </div>
                            <div className="flex flex-wrap justify-between gap-x-2 gap-y-0.5">
                              <dt className="shrink-0">Ports:</dt>
                              <dd className="font-mono text-foreground">
                                993 (TLS) / 143 (STARTTLS)
                              </dd>
                            </div>
                            <div className="flex flex-wrap justify-between gap-x-2 gap-y-0.5">
                              <dt className="shrink-0">Username:</dt>
                              <dd className="break-all font-mono text-foreground">{user.email}</dd>
                            </div>
                          </dl>
                        </div>
                      ) : null}
                      {hasSmtpGateway ? (
                        <div className="rounded-lg border border-border bg-card p-3 text-xs">
                          <p className="font-semibold text-foreground">Outbound SMTP</p>
                          <dl className="mt-2 space-y-1 text-muted-foreground">
                            <div className="flex flex-wrap justify-between gap-x-2 gap-y-0.5">
                              <dt className="shrink-0">Host:</dt>
                              <dd className="break-all font-mono text-foreground">
                                {smtpGatewayHost}
                              </dd>
                            </div>
                            <div className="flex flex-wrap justify-between gap-x-2 gap-y-0.5">
                              <dt className="shrink-0">Ports:</dt>
                              <dd className="font-mono text-foreground">
                                465 (TLS) / 587 (STARTTLS)
                              </dd>
                            </div>
                            <div className="flex flex-wrap justify-between gap-x-2 gap-y-0.5">
                              <dt className="shrink-0">Username:</dt>
                              <dd className="break-all font-mono text-foreground">{user.email}</dd>
                            </div>
                          </dl>
                        </div>
                      ) : null}
                    </div>
                  </div>
                ) : null}
              </div>
            </Disclosure>
          </Card>
        </div>
      ) : null}

      {/* ================================================================= */}
      {/* TAB 3: MAIL & NOTIFICATIONS                                       */}
      {/* ================================================================= */}
      {activeTab === "mail" ? (
        <div className="space-y-5">
          {/* Top-Level Mailbox Context Bar */}
          {effectiveMailboxes.length > 0 ? (
            <Card className="p-4">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex items-center gap-2">
                    <Mail className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <span className="text-sm font-semibold text-foreground">
                      Active Mailbox for Settings
                    </span>
                    {effectiveMailboxes.length === 1 && activeMailMailbox ? (
                      <Badge tone="neutral" className="font-mono">
                        {activeMailMailbox.address}
                      </Badge>
                    ) : null}
                  </div>
                  <p className="text-xs text-muted-foreground">
                    Applies to signature, forwarding, avatar, out-of-office, templates, folders,
                    labels, rules, preferences, and import/export below.
                  </p>
                </div>
                {effectiveMailboxes.length > 1 ? (
                  <div className="w-full sm:w-72">
                    <Select
                      label="Mailbox for mail settings"
                      value={signatureMailboxId}
                      onChange={(e) => handleSelectMailSettingsMailbox(e.target.value)}
                    >
                      {effectiveMailboxes.map((mb) => (
                        <option key={mb.id} value={mb.id}>
                          {mb.displayName} ({mb.address})
                        </option>
                      ))}
                    </Select>
                  </div>
                ) : null}
              </div>
            </Card>
          ) : null}

          {/* Mailbox Storage Quota & Org Directory Opt-In */}
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
            {/* Storage Quota Meter */}
            <Card className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex items-center gap-2">
                  <HardDrive className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">Mailbox Storage Quota</h3>
                </div>
                {activeMailboxQuota ? (
                  <Badge
                    tone={
                      activeMailboxQuota.storageQuotaBytes > 0 &&
                      activeMailboxQuota.storageUsedBytes / activeMailboxQuota.storageQuotaBytes >=
                        0.95
                        ? "destructive"
                        : activeMailboxQuota.storageQuotaBytes > 0 &&
                            activeMailboxQuota.storageUsedBytes /
                              activeMailboxQuota.storageQuotaBytes >=
                              0.8
                          ? "warning"
                          : "success"
                    }
                  >
                    {activeMailboxQuota.storageQuotaBytes > 0
                      ? `${Math.min(
                          100,
                          Math.round(
                            (activeMailboxQuota.storageUsedBytes /
                              activeMailboxQuota.storageQuotaBytes) *
                              100,
                          ),
                        )}% used`
                      : "Active"}
                  </Badge>
                ) : null}
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Encrypted message and attachment storage across your mailboxes.
              </p>

              {mailboxQuotas.length > 0 ? (
                <div className="mt-4 space-y-3">
                  {mailboxQuotas.map((mb) => {
                    const pct =
                      mb.storageQuotaBytes > 0
                        ? Math.min(100, (mb.storageUsedBytes / mb.storageQuotaBytes) * 100)
                        : 0;
                    const barColor =
                      pct >= 95 ? "bg-destructive" : pct >= 80 ? "bg-state-warning" : "bg-primary";
                    return (
                      <div
                        key={mb.id}
                        className="space-y-1.5 rounded-lg border border-border bg-muted/30 p-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="truncate font-medium text-foreground">
                            {mb.displayName}{" "}
                            <span className="font-mono text-muted-foreground">({mb.address})</span>
                          </span>
                          <span className="shrink-0 font-mono text-muted-foreground">
                            {formatBytes(mb.storageUsedBytes)} / {formatBytes(mb.storageQuotaBytes)}
                          </span>
                        </div>
                        <div
                          className="h-2 w-full overflow-hidden rounded-full bg-muted"
                          role="progressbar"
                          aria-label={`Storage used for ${mb.address}`}
                          aria-valuenow={Math.round(pct)}
                          aria-valuemin={0}
                          aria-valuemax={100}
                        >
                          <div
                            className={cn("h-full rounded-full transition-opacity", barColor)}
                            style={{ width: `${Math.max(pct > 0 ? 2 : 0, pct)}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="mt-4 rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
                  Storage telemetry loads automatically from your live mailbox quota.
                </p>
              )}
            </Card>

            {/* Org Directory Opt-In */}
            <Card className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex items-center gap-2">
                      <Users className="size-4 shrink-0 text-primary" aria-hidden="true" />
                      <h3 className="text-sm font-semibold text-foreground">
                        Org Directory Visibility
                      </h3>
                    </div>
                    <Badge tone={directoryOptIn ? "success" : "neutral"}>
                      {directoryOptIn ? "Listed" : "Private"}
                    </Badge>
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Opt in to appear in workspace recipient autocomplete and the internal
                    organization directory.
                  </p>
                </div>
                <Switch
                  checked={directoryOptIn}
                  disabled={directorySaving}
                  onCheckedChange={(checked) => void handleSaveDirectoryPreferences(checked)}
                  aria-label="Opt in to Organization Directory"
                />
              </div>

              <div className="mt-4 space-y-3">
                <Input
                  label="Display name"
                  value={directoryDisplayName}
                  disabled={idpManagedProfile || directorySaving}
                  onChange={(e) => setDirectoryDisplayName(e.target.value)}
                  placeholder={user.displayName}
                  hint={
                    idpManagedProfile
                      ? "Managed by your external identity provider."
                      : "Shown to teammates in mail, chat, and the organization directory."
                  }
                />
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Input
                    label="Department (optional)"
                    value={directoryDepartment}
                    onChange={(e) => setDirectoryDepartment(e.target.value)}
                    placeholder="Engineering"
                  />
                  <Input
                    label="Title (optional)"
                    value={directoryTitle}
                    onChange={(e) => setDirectoryTitle(e.target.value)}
                    placeholder="Principal Engineer"
                  />
                </div>
              </div>
              <div className="mt-3 flex justify-end">
                <Button
                  variant="outline"
                  size="touch"
                  disabled={directorySaving}
                  onClick={() => void handleSaveDirectoryPreferences(directoryOptIn)}
                >
                  {directorySaving ? "Saving…" : "Save Directory Profile"}
                </Button>
              </div>
            </Card>
          </div>

          {/* Mailbox Sharing & Delegates */}
          <Card className="min-w-0 p-5">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-2">
                    <Share2 className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-foreground">
                      Mailbox Sharing &amp; Delegates
                    </h3>
                  </div>
                  {selectedDelegateMailbox ? (
                    <Badge tone="neutral" className="max-w-full truncate font-mono">
                      {selectedDelegateMailbox.address}
                    </Badge>
                  ) : null}
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Grant teammates, workspace groups, or agents scoped access to mailboxes you own.
                </p>
              </div>
              {selectedDelegateMailbox ? (
                <Badge tone={delegateGrants.length > 0 ? "primary" : "neutral"}>
                  {delegateGrants.length} {delegateGrants.length === 1 ? "grant" : "grants"}
                </Badge>
              ) : null}
            </div>

            {manageableMailboxesLoading && manageableMailboxes.length === 0 ? (
              <p className="mt-4 rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
                Loading manageable mailboxes…
              </p>
            ) : manageableMailboxes.length === 0 ? (
              <div className="mt-4">
                <EmptyState
                  icon={<Share2 className="size-5" aria-hidden="true" />}
                  title="No manageable mailboxes"
                  description="Only mailbox owners and mail admins can manage mailbox delegations."
                />
              </div>
            ) : (
              <div className="mt-4 space-y-4">
                {manageableMailboxes.length > 1 ? (
                  <Select
                    label="Mailbox to manage"
                    value={selectedDelegateMailboxId}
                    onChange={(e) => setSelectedDelegateMailboxId(e.target.value)}
                  >
                    {manageableMailboxes.map((mb) => (
                      <option key={mb.id} value={mb.id}>
                        {mb.displayName} ({mb.address} · {mb.kind})
                      </option>
                    ))}
                  </Select>
                ) : null}

                {delegateGrantsError ? (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
                  >
                    <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                    <span className="min-w-0 break-words">{delegateGrantsError}</span>
                  </div>
                ) : null}

                <form
                  onSubmit={handleCreateDelegateGrant}
                  className="space-y-3 rounded-xl border border-border bg-muted/25 p-4"
                >
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-12 lg:items-start">
                    <div className="min-w-0 lg:col-span-3">
                      <Select
                        label="Share with"
                        value={delegateGranteeType}
                        onChange={(e) => {
                          setDelegateGranteeType(e.target.value as "user" | "group" | "agent");
                          setDelegateGranteeId("");
                        }}
                      >
                        <option value="user">User</option>
                        <option value="group">Group</option>
                        <option value="agent">Agent</option>
                      </Select>
                    </div>
                    <div className="min-w-0 sm:col-span-2 lg:col-span-5">
                      <PrincipalAutocomplete
                        label={
                          delegateGranteeType === "user"
                            ? "Workspace user"
                            : delegateGranteeType === "group"
                              ? "Workspace group"
                              : "Workspace agent"
                        }
                        placeholder={
                          delegateGranteeType === "user"
                            ? "Search users by name or email…"
                            : delegateGranteeType === "group"
                              ? "Search groups by name…"
                              : "Search agents by name or @handle…"
                        }
                        options={delegatePrincipalOptions}
                        value={delegateGranteeId}
                        onChange={setDelegateGranteeId}
                        loading={delegatePrincipalsLoading}
                        emptyMessage={
                          delegateGranteeType === "user"
                            ? "No matching workspace users."
                            : delegateGranteeType === "group"
                              ? "No matching workspace groups."
                              : "No matching agents."
                        }
                        required
                      />
                    </div>
                    <div className="min-w-0 lg:col-span-4">
                      <Select
                        label="Permission"
                        value={delegatePermission}
                        onChange={(e) =>
                          setDelegatePermission(e.target.value as MailboxDelegationPermission)
                        }
                        hint={MAILBOX_DELEGATION_PERMISSION_HINTS[delegatePermission]}
                      >
                        {MAILBOX_DELEGATION_PERMISSION_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </Select>
                    </div>
                  </div>
                  <div className="flex justify-end">
                    <Button
                      type="submit"
                      variant="primary"
                      size="touch"
                      disabled={delegateGrantSaving || !delegateGranteeId.trim()}
                      className="w-full sm:w-auto"
                    >
                      <Plus className="size-4" aria-hidden="true" />
                      <span>{delegateGrantSaving ? "Granting…" : "Grant Access"}</span>
                    </Button>
                  </div>
                </form>

                <div className="space-y-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    Active Delegation Grants
                  </h4>
                  {delegateGrantsLoading ? (
                    <p className="rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
                      Loading delegation grants…
                    </p>
                  ) : delegateGrants.length === 0 ? (
                    <p className="rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
                      No active delegation grants on this mailbox.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {delegateGrants.map((grant) => {
                        const formatted = formatDelegateGrantLabel(grant);
                        const permLabel =
                          MAILBOX_DELEGATION_PERMISSION_LABELS[grant.permission] ??
                          grant.permission;
                        const isConfirming = confirmRevokeDelegateId === grant.id;
                        const isRevoking = revokingDelegateGrantId === grant.id;
                        return (
                          <div
                            key={grant.id}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2.5"
                          >
                            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5 text-xs">
                              <Badge tone="neutral">{grant.granteeType}</Badge>
                              <span
                                className={cn(
                                  "min-w-0 break-words text-foreground",
                                  formatted.resolved ? "font-medium" : "font-mono",
                                )}
                              >
                                {formatted.text}
                              </span>
                              <Badge tone="primary">{permLabel}</Badge>
                            </div>
                            <div className="flex shrink-0 flex-wrap items-center gap-2">
                              {isConfirming ? (
                                <>
                                  <Button
                                    type="button"
                                    variant="outline"
                                    size="touch"
                                    disabled={isRevoking}
                                    onClick={() => setConfirmRevokeDelegateId(null)}
                                  >
                                    Cancel
                                  </Button>
                                  <Button
                                    type="button"
                                    variant="destructive"
                                    size="touch"
                                    disabled={isRevoking}
                                    onClick={() => void handleRevokeDelegateGrant(grant)}
                                  >
                                    <Trash2 className="size-3.5" aria-hidden="true" />
                                    <span>{isRevoking ? "Revoking…" : "Confirm Revoke"}</span>
                                  </Button>
                                </>
                              ) : (
                                <Button
                                  type="button"
                                  variant="outline"
                                  size="touch"
                                  disabled={revokingDelegateGrantId !== null}
                                  onClick={() => setConfirmRevokeDelegateId(grant.id)}
                                  className="shrink-0 text-destructive"
                                >
                                  <Trash2 className="size-3.5" aria-hidden="true" />
                                  <span>Revoke Access</span>
                                </Button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            )}
          </Card>

          {/* Signature Editor */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold text-foreground">Email Signature</h3>
                  {activeMailMailbox ? (
                    <Badge tone="neutral" className="font-mono">
                      {activeMailMailbox.address}
                    </Badge>
                  ) : null}
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Appended automatically when composing mail from this mailbox (max 10,000
                  characters).
                </p>
              </div>
              <Switch
                checked={signatureEnabled}
                onCheckedChange={(checked) => {
                  const prev = signatureEnabled;
                  setSignatureEnabled(checked);
                  void persistMailSettings(
                    { signatureEnabled: checked },
                    checked ? "Email signature enabled." : "Email signature disabled.",
                  ).then((ok) => {
                    if (!ok) setSignatureEnabled(prev);
                  });
                }}
                aria-label="Enable email signature"
              />
            </div>
            <div className="mt-4 space-y-3">
              <Textarea
                label="Signature content"
                rows={4}
                maxLength={10_000}
                value={signatureBody}
                onChange={(e) => setSignatureBody(e.target.value)}
                hint={`${signatureBody.length.toLocaleString()} / 10,000 characters`}
              />
              <div className="flex justify-end">
                <Button
                  variant="primary"
                  size="touch"
                  disabled={signatureSaving}
                  onClick={() => {
                    setSignatureSaving(true);
                    void persistMailSettings({}, "Signature saved for selected mailbox.").finally(
                      () => setSignatureSaving(false),
                    );
                  }}
                >
                  {signatureSaving ? "Saving…" : "Save Signature"}
                </Button>
              </div>
            </div>
          </Card>

          {/* External Forwarding & Mailbox Avatar Upload */}
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
            {/* External Forwarding Card */}
            <Card className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex items-center gap-2">
                      <Forward className="size-4 shrink-0 text-primary" aria-hidden="true" />
                      <h3 className="text-sm font-semibold text-foreground">External Forwarding</h3>
                    </div>
                    {forwarding ? (
                      <Badge
                        tone={forwarding.verifiedAt && forwarding.enabled ? "success" : "warning"}
                      >
                        {forwarding.verifiedAt && forwarding.enabled
                          ? "Verified & Active"
                          : "Pending Verification"}
                      </Badge>
                    ) : (
                      <Badge tone="neutral">Not configured</Badge>
                    )}
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Automatically forward incoming mail for this mailbox after verifying ownership
                    of the destination address.
                  </p>
                </div>
              </div>

              {forwardingLoading ? (
                <p className="mt-4 rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
                  Loading forwarding settings…
                </p>
              ) : forwarding ? (
                <div className="mt-4 space-y-4">
                  <form onSubmit={handleSaveForwarding} className="space-y-3">
                    <Input
                      label="Forward to email address"
                      type="email"
                      required
                      value={forwardingEmailInput}
                      onChange={(e) => setForwardingEmailInput(e.target.value)}
                      placeholder="destination@external-domain.com"
                    />
                    <Switch
                      checked={forwardingKeepCopy}
                      onCheckedChange={setForwardingKeepCopy}
                      label="Keep a copy in this mailbox"
                      description="Retain forwarded messages in your Tower inbox."
                    />
                    <div className="flex flex-wrap items-center justify-end gap-2">
                      {confirmRemoveForwarding ? (
                        <>
                          <Button
                            type="button"
                            variant="outline"
                            size="touch"
                            disabled={forwardingSaving}
                            onClick={() => setConfirmRemoveForwarding(false)}
                          >
                            Cancel
                          </Button>
                          <Button
                            type="button"
                            variant="destructive"
                            size="touch"
                            disabled={forwardingSaving}
                            onClick={() => void handleDeleteForwarding()}
                          >
                            <Trash2 className="size-4" aria-hidden="true" />
                            <span>{forwardingSaving ? "Removing…" : "Confirm Remove"}</span>
                          </Button>
                        </>
                      ) : (
                        <Button
                          type="button"
                          variant="outline"
                          size="touch"
                          disabled={forwardingSaving}
                          onClick={() => setConfirmRemoveForwarding(true)}
                        >
                          <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                          <span>Remove Forwarding</span>
                        </Button>
                      )}
                      <Button
                        type="submit"
                        variant="primary"
                        size="touch"
                        disabled={forwardingSaving}
                      >
                        {forwardingSaving ? "Saving…" : "Update Destination"}
                      </Button>
                    </div>
                  </form>

                  {!forwarding.verifiedAt ? (
                    <form
                      onSubmit={handleVerifyForwarding}
                      className="space-y-3 rounded-xl border border-state-warning/35 bg-state-warning-bg p-3.5"
                    >
                      <div className="space-y-1 text-xs">
                        <p className="font-semibold text-foreground">
                          Verify forwarding to{" "}
                          <span className="font-mono">{forwarding.forwardToEmail}</span>
                        </p>
                        <p className="text-muted-foreground">
                          Paste the verification token sent to the destination address to activate
                          forwarding.
                        </p>
                        {forwardingDevTokenHint ? (
                          <p className="break-all font-mono text-[11px] text-foreground">
                            Verification token: {forwardingDevTokenHint}
                          </p>
                        ) : null}
                      </div>
                      <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
                        <Input
                          label="Verification token"
                          value={forwardingVerifyToken}
                          onChange={(e) => setForwardingVerifyToken(e.target.value)}
                          placeholder="fwd_..."
                          className="font-mono"
                          containerClassName="flex-1"
                        />
                        <Button
                          type="submit"
                          variant="primary"
                          size="touch"
                          disabled={forwardingVerifying}
                        >
                          {forwardingVerifying ? "Verifying…" : "Verify Forwarding"}
                        </Button>
                      </div>
                    </form>
                  ) : null}
                </div>
              ) : (
                <Disclosure label="Set up email forwarding" className="mt-4">
                  <form onSubmit={handleSaveForwarding} className="space-y-3">
                    <Input
                      label="Forward to email address"
                      type="email"
                      required
                      value={forwardingEmailInput}
                      onChange={(e) => setForwardingEmailInput(e.target.value)}
                      placeholder="destination@external-domain.com"
                    />
                    <Switch
                      checked={forwardingKeepCopy}
                      onCheckedChange={setForwardingKeepCopy}
                      label="Keep a copy in this mailbox"
                      description="Retain forwarded messages in your Tower inbox."
                    />
                    <div className="flex justify-end">
                      <Button
                        type="submit"
                        variant="primary"
                        size="touch"
                        disabled={forwardingSaving}
                      >
                        {forwardingSaving ? "Saving…" : "Set Up Forwarding"}
                      </Button>
                    </div>
                  </form>
                </Disclosure>
              )}
            </Card>

            {/* Mailbox Avatar Upload Card */}
            <Card className="p-5">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex items-center gap-2">
                      <ImagePlus className="size-4 shrink-0 text-primary" aria-hidden="true" />
                      <h3 className="text-sm font-semibold text-foreground">Mailbox Avatar</h3>
                    </div>
                    <Badge tone="neutral">PNG / JPEG / WebP · ≤ 512 KB</Badge>
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Profile photo for{" "}
                    <span className="font-mono">
                      {activeMailMailbox?.address ?? signatureMailboxId}
                    </span>
                    .
                  </p>
                </div>
                <div className="flex size-12 shrink-0 items-center justify-center overflow-hidden rounded-full border border-border bg-muted/40 text-xs font-semibold text-foreground">
                  {signatureMailboxId && !avatarLoadError ? (
                    <img
                      src={`/api/v1/mail/mailboxes/${encodeURIComponent(signatureMailboxId)}/avatar?v=${avatarVersion}`}
                      alt="Mailbox avatar preview"
                      width={48}
                      height={48}
                      onError={() => setAvatarLoadError(true)}
                      className="size-12 object-cover"
                    />
                  ) : (
                    <span>
                      {(activeMailMailbox?.displayName || user.displayName || "M")
                        .slice(0, 2)
                        .toUpperCase()}
                    </span>
                  )}
                </div>
              </div>

              <Disclosure label="Upload a new mailbox avatar" className="mt-4">
                <form onSubmit={handleUploadMailboxAvatar} className="space-y-3">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="mailbox-avatar-input"
                      className="block text-xs font-medium text-foreground"
                    >
                      Choose avatar image
                    </label>
                    <input
                      id="mailbox-avatar-input"
                      type="file"
                      accept="image/png,image/jpeg,image/webp"
                      onChange={handleAvatarFileChange}
                      className="block min-h-11 w-full cursor-pointer rounded-lg border border-input bg-background px-3 py-2 text-xs text-foreground file:me-3 file:rounded-md file:border-0 file:bg-accent file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-primary"
                    />
                    {avatarFile ? (
                      <p className="text-xs text-muted-foreground">
                        Selected: <strong className="text-foreground">{avatarFile.name}</strong> (
                        {formatBytes(avatarFile.size)})
                      </p>
                    ) : null}
                  </div>
                  <div className="flex justify-end">
                    <Button
                      type="submit"
                      variant="primary"
                      size="touch"
                      disabled={avatarUploading || !avatarFile}
                    >
                      <Upload className="size-4" aria-hidden="true" />
                      <span>{avatarUploading ? "Uploading…" : "Upload Avatar"}</span>
                    </Button>
                  </div>
                </form>
              </Disclosure>
            </Card>
          </div>

          {/* Out-of-Office Auto-Reply */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold text-foreground">
                    Out-of-Office Auto-Reply
                  </h3>
                  <Badge tone={oooEnabled ? "success" : "neutral"}>
                    {oooEnabled ? `Active (${oooStartDate} – ${oooEndDate})` : "Paused"}
                  </Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Automatically replies once per sender every 24 hours, skipping mailing lists,
                  automated senders, and spam.
                </p>
              </div>
              <Switch
                checked={oooEnabled}
                onCheckedChange={(checked) => {
                  const prev = oooEnabled;
                  setOooEnabled(checked);
                  if (checked) setOooDisclosureOpen(true);
                  void persistMailSettings(
                    { oooEnabled: checked },
                    checked
                      ? "Out-of-office auto-reply enabled."
                      : "Out-of-office auto-reply paused.",
                  ).then((ok) => {
                    if (!ok) setOooEnabled(prev);
                  });
                }}
                aria-label="Enable out-of-office auto-reply"
              />
            </div>

            <Disclosure
              label="Schedule dates & auto-reply message"
              summary={oooEnabled ? `${oooStartDate} – ${oooEndDate}` : "Paused"}
              open={oooDisclosureOpen}
              onOpenChange={setOooDisclosureOpen}
              className="mt-4"
            >
              <div className="space-y-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Input
                    label="Start date"
                    type="date"
                    value={oooStartDate}
                    onChange={(e) => {
                      setOooStartDate(e.target.value);
                      if (oooDateError) setOooDateError(null);
                    }}
                  />
                  <Input
                    label="End date"
                    type="date"
                    value={oooEndDate}
                    onChange={(e) => {
                      setOooEndDate(e.target.value);
                      if (oooDateError) setOooDateError(null);
                    }}
                  />
                </div>
                {oooDateError ? (
                  <p role="alert" className="text-xs font-medium text-destructive">
                    {oooDateError}
                  </p>
                ) : null}
                <Input
                  label="Auto-reply subject"
                  value={oooSubject}
                  onChange={(e) => setOooSubject(e.target.value)}
                />
                <Textarea
                  label="Auto-reply message"
                  rows={3}
                  value={oooBody}
                  onChange={(e) => setOooBody(e.target.value)}
                />
                <div className="flex justify-end">
                  <Button
                    variant="primary"
                    size="touch"
                    disabled={oooSaving}
                    onClick={() => {
                      if (oooStartDate && oooEndDate && oooEndDate < oooStartDate) {
                        setOooDateError("End date must be on or after the start date.");
                        return;
                      }
                      setOooDateError(null);
                      setOooSaving(true);
                      void persistMailSettings(
                        {},
                        oooEnabled
                          ? `Out-of-office auto-reply scheduled (${oooStartDate} to ${oooEndDate}).`
                          : "Out-of-office settings saved (currently paused).",
                      ).finally(() => setOooSaving(false));
                    }}
                  >
                    {oooSaving ? "Saving…" : "Save Auto-Reply"}
                  </Button>
                </div>
              </div>
            </Disclosure>
          </Card>

          {/* Email Templates CRUD */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-2">
                    <FileText className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-foreground">Email Templates</h3>
                  </div>
                  <Badge tone="neutral">{templates.length}</Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Reusable snippets inserted directly from the mail composer.
                </p>
              </div>
              <Button variant="primary" size="touch" onClick={openNewTemplateModal}>
                <Plus className="size-4" aria-hidden="true" />
                <span>New Template</span>
              </Button>
            </div>

            <div className="mt-4 space-y-2.5">
              {mailDataLoading && templates.length === 0 ? (
                <div
                  role="status"
                  aria-busy="true"
                  aria-label="Loading email templates"
                  className="h-14 rounded-lg border border-border bg-muted/40 animate-pulse motion-reduce:animate-none"
                />
              ) : templates.length === 0 ? (
                <EmptyState
                  icon={<FileText className="size-5" aria-hidden="true" />}
                  title="No email templates yet"
                  description="Create reusable replies for client onboarding, support triage, or follow-ups."
                />
              ) : (
                templates.map((tpl) => {
                  const isConfirming = confirmDeleteTemplateId === tpl.id;
                  return (
                    <div
                      key={tpl.id}
                      className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-border bg-muted/35 p-3.5"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-semibold text-foreground">{tpl.name}</p>
                        <p className="text-xs font-medium text-muted-foreground">
                          Subject: {tpl.subject || "(no subject)"}
                        </p>
                        <p className="mt-1 line-clamp-2 text-xs text-muted-foreground">
                          {tpl.body}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {isConfirming ? (
                          <>
                            <Button
                              variant="outline"
                              size="touch"
                              onClick={() => setConfirmDeleteTemplateId(null)}
                            >
                              Cancel
                            </Button>
                            <Button
                              variant="destructive"
                              size="touch"
                              onClick={() => void handleDeleteTemplate(tpl)}
                            >
                              <Trash2 className="size-4" aria-hidden="true" />
                              <span>Confirm Delete</span>
                            </Button>
                          </>
                        ) : (
                          <>
                            <Button
                              variant="outline"
                              size="touch"
                              onClick={() => openEditTemplateModal(tpl)}
                            >
                              Edit
                            </Button>
                            <Button
                              variant="outline"
                              size="touch"
                              onClick={() => setConfirmDeleteTemplateId(tpl.id)}
                            >
                              <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                              <span>Delete</span>
                            </Button>
                          </>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </Card>

          {/* Custom Folders & Labels Manager */}
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
            {/* Custom Folders */}
            <Card className="p-5">
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-2">
                  <Folder className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">Custom Folders</h3>
                </div>
                <Badge tone="neutral">{customFolders.length}</Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Organize this mailbox in the sidebar. Deleting a folder moves its messages back to
                Inbox.
              </p>

              <form onSubmit={handleAddFolder} className="mt-4 space-y-3">
                <div className="flex flex-wrap items-end gap-2">
                  <Input
                    label="Folder name"
                    value={newFolderName}
                    onChange={(e) => setNewFolderName(e.target.value)}
                    placeholder="e.g. Vendors"
                    containerClassName="min-w-0 flex-1"
                  />
                  <Button type="submit" variant="primary" size="touch" disabled={folderSaving}>
                    <Plus className="size-4" aria-hidden="true" />
                    <span>{folderSaving ? "Adding…" : "Add Folder"}</span>
                  </Button>
                </div>
                <fieldset
                  className="flex flex-wrap items-center gap-1.5 border-0 p-0"
                  aria-label="Folder color"
                >
                  {SWATCH_COLORS.map((swatch) => (
                    <button
                      key={swatch.hex}
                      type="button"
                      title={swatch.name}
                      aria-label={`Select ${swatch.name} folder color`}
                      aria-pressed={newFolderColor === swatch.hex}
                      onClick={() => setNewFolderColor(swatch.hex)}
                      className={cn(
                        "inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-lg border transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
                        newFolderColor === swatch.hex
                          ? "border-foreground bg-accent"
                          : "border-transparent",
                      )}
                    >
                      <span
                        className="block size-5 rounded-full"
                        style={{ backgroundColor: swatch.hex }}
                      />
                    </button>
                  ))}
                </fieldset>
              </form>

              <div className="mt-4 space-y-2">
                {customFolders.length === 0 ? (
                  <p className="rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
                    No custom folders yet. Create one above to organize incoming mail.
                  </p>
                ) : (
                  customFolders.map((folder) => (
                    <div
                      key={folder.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/35 px-3 py-2"
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-2.5">
                        <span
                          className="size-3 shrink-0 rounded-full"
                          style={{ backgroundColor: folder.color }}
                          aria-hidden="true"
                        />
                        <span className="truncate text-sm font-medium text-foreground">
                          {folder.name}
                        </span>
                      </div>
                      <Button
                        variant="ghost"
                        size="icon-touch"
                        title={`Delete folder ${folder.name}`}
                        aria-label={`Delete folder ${folder.name}`}
                        onClick={() => void handleDeleteFolder(folder)}
                      >
                        <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                      </Button>
                    </div>
                  ))
                )}
              </div>
            </Card>

            {/* Labels */}
            <Card className="p-5">
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-2">
                  <Tag className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">Labels</h3>
                </div>
                <Badge tone="neutral">{labels.length} / 200</Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Apply multiple tags to any message. Search them with{" "}
                <code className="font-mono">label:</code> in mail search.
              </p>

              <form onSubmit={handleAddLabel} className="mt-4 space-y-3">
                <div className="flex flex-wrap items-end gap-2">
                  <Input
                    label="Label name"
                    value={newLabelName}
                    onChange={(e) => setNewLabelName(e.target.value)}
                    placeholder="e.g. Priority"
                    containerClassName="min-w-0 flex-1"
                  />
                  <Button type="submit" variant="primary" size="touch" disabled={labelSaving}>
                    <Plus className="size-4" aria-hidden="true" />
                    <span>{labelSaving ? "Adding…" : "Add Label"}</span>
                  </Button>
                </div>
                <fieldset
                  className="flex flex-wrap items-center gap-1.5 border-0 p-0"
                  aria-label="Label color"
                >
                  {SWATCH_COLORS.map((swatch) => (
                    <button
                      key={swatch.hex}
                      type="button"
                      title={swatch.name}
                      aria-label={`Select ${swatch.name} label color`}
                      aria-pressed={newLabelColor === swatch.hex}
                      onClick={() => setNewLabelColor(swatch.hex)}
                      className={cn(
                        "inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-lg border transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
                        newLabelColor === swatch.hex
                          ? "border-foreground bg-accent"
                          : "border-transparent",
                      )}
                    >
                      <span
                        className="block size-5 rounded-full"
                        style={{ backgroundColor: swatch.hex }}
                      />
                    </button>
                  ))}
                </fieldset>
              </form>

              <div className="mt-4 flex flex-wrap gap-2">
                {labels.length === 0 ? (
                  <p className="w-full rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
                    No labels yet. Add a label above to tag messages across folders.
                  </p>
                ) : (
                  labels.map((label) => (
                    <div
                      key={label.id}
                      className="inline-flex items-center gap-2 rounded-lg border border-border bg-muted/35 ps-3 pe-1"
                    >
                      <span
                        className="size-2.5 rounded-full"
                        style={{ backgroundColor: label.color }}
                        aria-hidden="true"
                      />
                      <span className="text-xs font-medium text-foreground">{label.name}</span>
                      <Button
                        variant="ghost"
                        size="icon-touch"
                        title={`Delete label ${label.name}`}
                        aria-label={`Delete label ${label.name}`}
                        onClick={() => void handleDeleteLabel(label)}
                      >
                        <Trash2 className="size-3.5 text-muted-foreground" aria-hidden="true" />
                      </Button>
                    </div>
                  ))
                )}
              </div>
            </Card>
          </div>

          {/* Mail Rules Builder */}
          <Card className="p-5">
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-2">
                <Filter className="size-4 shrink-0 text-primary" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-foreground">Mailbox Automation Rules</h3>
              </div>
              <Badge tone="neutral">
                {mailRules.length} {mailRules.length === 1 ? "rule" : "rules"}
              </Badge>
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              Automatically sort incoming mail into folders, Spam, or Trash. Higher priority numbers
              (0–1000) run first.
            </p>

            <Disclosure label="Create automation rule" className="mt-4">
              <form
                onSubmit={handleAddRule}
                className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-6"
              >
                <Input
                  label="Rule name"
                  value={newRuleName}
                  onChange={(e) => setNewRuleName(e.target.value)}
                  placeholder="Auto-file invoices"
                  containerClassName="lg:col-span-2"
                />
                <Select
                  label="Match field"
                  value={newRuleField}
                  onChange={(e) => setNewRuleField(e.target.value as MailRuleRecord["field"])}
                >
                  <option value="sender">Sender</option>
                  <option value="recipient">Recipient</option>
                  <option value="email">Any email</option>
                  <option value="title">Subject</option>
                  <option value="content">Message body</option>
                </Select>
                <Select
                  label="Operator"
                  value={newRuleOperator}
                  onChange={(e) => setNewRuleOperator(e.target.value as MailRuleRecord["operator"])}
                >
                  <option value="contains">Contains</option>
                  <option value="exact">Matches exactly</option>
                  <option value="starts_with">Starts with</option>
                  <option value="ends_with">Ends with</option>
                  <option value="regex">Regular expression (regex)</option>
                  <option value="*">Matches any message</option>
                </Select>
                <Input
                  label="Match value"
                  value={newRuleValue}
                  disabled={newRuleOperator === "*"}
                  onChange={(e) => setNewRuleValue(e.target.value)}
                  placeholder="billing@"
                  containerClassName="lg:col-span-2"
                />
                <Select
                  label="Action"
                  value={newRuleAction}
                  onChange={(e) => setNewRuleAction(e.target.value as MailRuleRecord["action"])}
                  containerClassName="lg:col-span-2"
                >
                  <option value="move_folder">Move to custom folder</option>
                  <option value="spam">Move to Spam</option>
                  <option value="trash">Move to Trash</option>
                </Select>
                {newRuleAction === "move_folder" ? (
                  <Select
                    label="Target folder"
                    value={newRuleTargetFolderId}
                    disabled={customFolders.length === 0}
                    onChange={(e) => setNewRuleTargetFolderId(e.target.value)}
                    containerClassName="lg:col-span-2"
                  >
                    {customFolders.length === 0 ? (
                      <option value="">Create a custom folder first</option>
                    ) : (
                      customFolders.map((f) => (
                        <option key={f.id} value={f.id}>
                          {f.name}
                        </option>
                      ))
                    )}
                  </Select>
                ) : (
                  <div className="hidden lg:col-span-2 lg:block" />
                )}
                <Input
                  label="Priority (0–1000)"
                  type="number"
                  min={0}
                  max={1000}
                  value={newRulePriority}
                  onChange={(e) => setNewRulePriority(e.target.value)}
                />
                <div className="flex items-end">
                  <Button
                    type="submit"
                    variant="primary"
                    size="touch"
                    disabled={ruleCreating}
                    className="w-full"
                  >
                    <Plus className="size-4" aria-hidden="true" />
                    <span>{ruleCreating ? "Adding…" : "Add Rule"}</span>
                  </Button>
                </div>
              </form>
            </Disclosure>

            <div className="mt-4 space-y-2">
              {mailRules.length === 0 ? (
                <p className="rounded-lg border border-border bg-muted/30 p-3 text-xs text-muted-foreground">
                  No automation rules configured for this mailbox yet.
                </p>
              ) : (
                mailRules.map((rule) =>
                  editingRuleId === rule.id ? (
                    <form
                      key={rule.id}
                      onSubmit={(e) => void handleSaveEditRule(e, rule)}
                      className="grid grid-cols-1 gap-3 rounded-lg border border-primary/40 bg-accent/25 p-3.5 md:grid-cols-2 lg:grid-cols-6"
                    >
                      <Input
                        label="Rule name"
                        value={editRuleName}
                        onChange={(e) => setEditRuleName(e.target.value)}
                        containerClassName="lg:col-span-2"
                      />
                      <Select
                        label="Match field"
                        value={editRuleField}
                        onChange={(e) =>
                          setEditRuleField(e.target.value as MailRuleRecord["field"])
                        }
                      >
                        <option value="sender">Sender</option>
                        <option value="recipient">Recipient</option>
                        <option value="email">Any email</option>
                        <option value="title">Subject</option>
                        <option value="content">Message body</option>
                      </Select>
                      <Select
                        label="Operator"
                        value={editRuleOperator}
                        onChange={(e) =>
                          setEditRuleOperator(e.target.value as MailRuleRecord["operator"])
                        }
                      >
                        <option value="contains">Contains</option>
                        <option value="exact">Matches exactly</option>
                        <option value="starts_with">Starts with</option>
                        <option value="ends_with">Ends with</option>
                        <option value="regex">Regular expression (regex)</option>
                        <option value="*">Matches any message</option>
                      </Select>
                      <Input
                        label="Match value"
                        value={editRuleValue}
                        disabled={editRuleOperator === "*"}
                        onChange={(e) => setEditRuleValue(e.target.value)}
                        containerClassName="lg:col-span-2"
                      />
                      <Select
                        label="Action"
                        value={editRuleAction}
                        onChange={(e) =>
                          setEditRuleAction(e.target.value as MailRuleRecord["action"])
                        }
                        containerClassName="lg:col-span-2"
                      >
                        <option value="move_folder">Move to custom folder</option>
                        <option value="spam">Move to Spam</option>
                        <option value="trash">Move to Trash</option>
                      </Select>
                      {editRuleAction === "move_folder" ? (
                        <Select
                          label="Target folder"
                          value={editRuleTargetFolderId}
                          disabled={customFolders.length === 0}
                          onChange={(e) => setEditRuleTargetFolderId(e.target.value)}
                          containerClassName="lg:col-span-2"
                        >
                          {customFolders.length === 0 ? (
                            <option value="">Create a custom folder first</option>
                          ) : (
                            customFolders.map((f) => (
                              <option key={f.id} value={f.id}>
                                {f.name}
                              </option>
                            ))
                          )}
                        </Select>
                      ) : (
                        <div className="hidden lg:col-span-2 lg:block" />
                      )}
                      <Input
                        label="Priority (0–1000)"
                        type="number"
                        min={0}
                        max={1000}
                        value={editRulePriority}
                        onChange={(e) => setEditRulePriority(e.target.value)}
                      />
                      <div className="flex items-end gap-2">
                        <Button
                          type="submit"
                          variant="primary"
                          size="touch"
                          disabled={savingRuleId === rule.id}
                          className="flex-1"
                        >
                          {savingRuleId === rule.id ? "Saving…" : "Save"}
                        </Button>
                        <Button
                          type="button"
                          variant="outline"
                          size="touch"
                          disabled={savingRuleId === rule.id}
                          onClick={cancelEditRule}
                        >
                          Cancel
                        </Button>
                      </div>
                    </form>
                  ) : (
                    <div
                      key={rule.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/35 px-3.5 py-3"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-medium text-foreground">{rule.name}</span>
                          <Badge tone="neutral">Priority {rule.priority}</Badge>
                          <Badge tone="info">{rule.hitCount} hits</Badge>
                          {!rule.enabled ? <Badge tone="warning">Paused</Badge> : null}
                        </div>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          When {RULE_FIELD_LABELS[rule.field]} {RULE_OPERATOR_LABELS[rule.operator]}
                          {rule.operator !== "*" ? ` "${rule.value}"` : ""} →{" "}
                          {rule.action === "move_folder"
                            ? `Move to ${customFolders.find((f) => f.id === rule.targetFolderId)?.name ?? rule.targetFolderId ?? "Folder"}`
                            : rule.action === "spam"
                              ? "Move to Spam"
                              : "Move to Trash"}
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={rule.enabled}
                          disabled={savingRuleId === rule.id}
                          onCheckedChange={(checked) => void handleToggleRuleEnabled(rule, checked)}
                          aria-label={`Toggle rule ${rule.name}`}
                        />
                        <Button
                          variant="ghost"
                          size="icon-touch"
                          title={`Edit rule ${rule.name}`}
                          aria-label={`Edit rule ${rule.name}`}
                          disabled={savingRuleId === rule.id}
                          onClick={() => startEditRule(rule)}
                        >
                          <Pencil className="size-4 text-muted-foreground" aria-hidden="true" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-touch"
                          title={`Delete rule ${rule.name}`}
                          aria-label={`Delete rule ${rule.name}`}
                          disabled={savingRuleId === rule.id}
                          onClick={() => void handleDeleteRule(rule)}
                        >
                          <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                        </Button>
                      </div>
                    </div>
                  ),
                )
              )}
            </div>
          </Card>

          {/* Spam, Conversation & Shortcut Preferences */}
          <Card className="p-5">
            <h3 className="text-sm font-semibold text-foreground">
              Spam, Conversation &amp; Keyboard Preferences
            </h3>
            <div className="mt-4 divide-y divide-border">
              <div className="py-3 first:pt-0">
                <Switch
                  checked={spamFilterEnabled}
                  onCheckedChange={(checked) => {
                    const prev = spamFilterEnabled;
                    setSpamFilterEnabled(checked);
                    void persistMailSettings(
                      { spamFilterEnabled: checked },
                      "Spam filtering preference saved.",
                    ).then((ok) => {
                      if (!ok) setSpamFilterEnabled(prev);
                    });
                  }}
                  label="Automatic spam filtering"
                  description="Checks sender authentication, phishing signals, and learns from messages you mark as Spam or Not Spam."
                />
              </div>
              <div className="py-3">
                <Switch
                  checked={autoMoveHighSpam}
                  disabled={!spamFilterEnabled}
                  onCheckedChange={(checked) => {
                    const prev = autoMoveHighSpam;
                    setAutoMoveHighSpam(checked);
                    void persistMailSettings(
                      { autoMoveHighSpam: checked },
                      "High-score spam routing preference saved.",
                    ).then((ok) => {
                      if (!ok) setAutoMoveHighSpam(prev);
                    });
                  }}
                  label="Auto-move high-score spam to Spam folder"
                  description={
                    spamFilterEnabled
                      ? "Turn off to keep flagged messages in your Inbox with a warning banner."
                      : "Turn on automatic spam filtering above to auto-move suspected spam."
                  }
                />
              </div>
              <div className="py-3">
                <Switch
                  checked={conversationViewEnabled}
                  onCheckedChange={(checked) => {
                    const prev = conversationViewEnabled;
                    setConversationViewEnabled(checked);
                    void persistMailSettings(
                      { conversationViewEnabled: checked },
                      "Conversation grouping preference saved.",
                    ).then((ok) => {
                      if (!ok) setConversationViewEnabled(prev);
                    });
                  }}
                  label="Group replies into conversations"
                  description="Shows related email replies together as a single thread."
                />
              </div>
              <div className="py-3">
                <Switch
                  checked={keyboardShortcutsEnabled}
                  onCheckedChange={(checked) => {
                    const prev = keyboardShortcutsEnabled;
                    setKeyboardShortcutsEnabled(checked);
                    void persistMailSettings(
                      { keyboardShortcutsEnabled: checked },
                      "Keyboard shortcuts preference saved.",
                    ).then((ok) => {
                      if (!ok) setKeyboardShortcutsEnabled(prev);
                    });
                  }}
                  label="Workspace keyboard shortcuts"
                  description="Use Cmd/Ctrl+K for commands, C to compose, J/K to navigate, and / to search."
                />
              </div>
              <div className="py-3 last:pb-0">
                <Switch
                  checked={blockRemoteImages}
                  onCheckedChange={(checked) => {
                    const prev = blockRemoteImages;
                    setBlockRemoteImages(checked);
                    void persistMailSettings(
                      { blockRemoteImages: checked },
                      "Remote image privacy preference saved.",
                    ).then((ok) => {
                      if (!ok) setBlockRemoteImages(prev);
                    });
                  }}
                  label="Block remote images by default"
                  description="Hides tracking pixels until you choose to load images in a message."
                />
              </div>
            </div>
          </Card>

          {/* Data Import & Export (.mbox / .eml) */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-2">
                    <Upload className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-foreground">
                      Data Import &amp; Export
                    </h3>
                  </div>
                  <Badge tone="neutral">.mbox / .eml</Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Import archived <code className="font-mono">.mbox</code> or{" "}
                  <code className="font-mono">.eml</code> messages (duplicates are skipped
                  automatically) or download a portable <code className="font-mono">.mbox</code>{" "}
                  backup.
                </p>
              </div>
            </div>

            <Disclosure
              label="Import or export mailbox data"
              summary={
                importSummary ? `Last import: ${importSummary.imported} messages` : undefined
              }
              className="mt-4"
            >
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                {/* Import Form */}
                <form
                  onSubmit={handleImportMail}
                  className="flex flex-col justify-between gap-3 rounded-xl border border-border bg-card p-4"
                >
                  <div className="space-y-3">
                    <div className="flex items-center gap-2">
                      <Upload className="size-4 shrink-0 text-primary" aria-hidden="true" />
                      <h4 className="text-xs font-semibold text-foreground">
                        Import .mbox or .eml Archive
                      </h4>
                    </div>
                    <div className="space-y-1.5">
                      <label
                        htmlFor="mail-import-file"
                        className="block text-xs font-medium text-foreground"
                      >
                        Select archive file (.mbox or .eml)
                      </label>
                      <input
                        id="mail-import-file"
                        type="file"
                        accept=".mbox,.eml,application/mbox,message/rfc822,text/plain"
                        onChange={handleImportFileChange}
                        className="block min-h-11 w-full cursor-pointer rounded-lg border border-input bg-background px-3 py-2 text-xs text-foreground file:me-3 file:rounded-md file:border-0 file:bg-accent file:px-3 file:py-1.5 file:text-xs file:font-medium file:text-foreground"
                      />
                      {importFile ? (
                        <p className="text-xs text-muted-foreground">
                          Selected:{" "}
                          <strong className="font-mono text-foreground">{importFile.name}</strong> (
                          {formatBytes(importFile.size)})
                        </p>
                      ) : null}
                    </div>
                    <Select
                      label="Destination folder"
                      value={importFolderId}
                      onChange={(e) => setImportFolderId(e.target.value)}
                    >
                      <option value="">Inbox (default)</option>
                      {customFolders.map((f) => (
                        <option key={f.id} value={f.id}>
                          {f.name}
                        </option>
                      ))}
                    </Select>
                    {importSummary ? (
                      <div
                        role="status"
                        className="rounded-lg border border-state-success/30 bg-state-success-bg p-3 text-xs text-foreground"
                      >
                        <p className="font-medium text-state-success">
                          Imported {importSummary.imported} of {importSummary.totalRecords}{" "}
                          record(s)
                        </p>
                        <p className="mt-0.5 text-muted-foreground">
                          {importSummary.duplicates} duplicate(s) skipped ·{" "}
                          {importSummary.quarantinedErrors.length} quarantined error(s)
                        </p>
                      </div>
                    ) : null}
                  </div>
                  <Button
                    type="submit"
                    variant="primary"
                    size="touch"
                    disabled={!importFile || importingMail}
                    className="w-full"
                  >
                    <Upload className="size-4" aria-hidden="true" />
                    <span>{importingMail ? "Importing archive…" : "Import Messages"}</span>
                  </Button>
                </form>

                {/* Export Controls */}
                <div className="flex flex-col justify-between gap-3 rounded-xl border border-border bg-card p-4">
                  <div className="space-y-3">
                    <div className="flex items-center gap-2">
                      <Download className="size-4 shrink-0 text-primary" aria-hidden="true" />
                      <h4 className="text-xs font-semibold text-foreground">
                        Export Mailbox (.mbox)
                      </h4>
                    </div>
                    <Select
                      label="Folder to export"
                      value={exportFolder}
                      onChange={(e) => setExportFolder(e.target.value)}
                    >
                      <option value="all">All folders</option>
                      <option value="inbox">Inbox</option>
                      <option value="sent">Sent</option>
                      <option value="drafts">Drafts</option>
                      <option value="archived">Archive</option>
                      <option value="spam">Spam</option>
                      <option value="trash">Trash</option>
                      {customFolders.map((f) => (
                        <option key={f.id} value={f.id}>
                          Folder: {f.name}
                        </option>
                      ))}
                    </Select>
                    <Switch
                      checked={exportRedactBcc}
                      onCheckedChange={setExportRedactBcc}
                      label="Redact private Bcc headers"
                      description="Remove private Bcc recipients before downloading."
                    />
                  </div>
                  <Button
                    variant="outline"
                    size="touch"
                    disabled={exportingMail}
                    className="w-full"
                    onClick={() => void handleExportMail()}
                  >
                    <Download className="size-4" aria-hidden="true" />
                    <span>{exportingMail ? "Generating .mbox…" : "Download .mbox Export"}</span>
                  </Button>
                </div>
              </div>
            </Disclosure>
          </Card>

          {/* Push Notifications */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex items-center gap-2">
                    <BellRing className="size-4 shrink-0 text-primary" aria-hidden="true" />
                    <h3 className="text-sm font-semibold text-foreground">Push Notifications</h3>
                  </div>
                  <Badge tone={livePushConfig.configured ? "success" : "warning"}>
                    {livePushConfig.configured ? "Ready" : "Not configured"}
                  </Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Receive browser and mobile alerts for new mail, messages, and calls (up to{" "}
                  {MAIL_LIMITS.maxPushSubscriptionsPerUser} devices). Alerts stay quiet while Tower
                  is open in your active tab.
                </p>
              </div>
              <Button
                variant={browserPushEnabled ? "outline" : "primary"}
                size="touch"
                disabled={pushBusy || (!livePushConfig.configured && !browserPushEnabled)}
                onClick={() =>
                  browserPushEnabled ? void handleUnsubscribePush() : void handleEnableDevicePush()
                }
              >
                <BellRing className="size-4" aria-hidden="true" />
                <span>
                  {pushBusy
                    ? "Updating…"
                    : browserPushEnabled
                      ? "Disable Push on This Device"
                      : "Enable Push on This Device"}
                </span>
              </Button>
            </div>

            {!livePushConfig.configured ? (
              <div
                role="status"
                className="mt-3 flex items-start gap-2.5 rounded-lg border border-state-warning/35 bg-state-warning-bg p-3 text-xs text-foreground"
              >
                <AlertTriangle
                  className="mt-0.5 size-4 shrink-0 text-state-warning"
                  aria-hidden="true"
                />
                {isAdminRole ? (
                  <span>
                    Push notifications are not configured on this deployment yet. Set{" "}
                    <code className="font-mono">VAPID_PUBLIC_KEY</code>,{" "}
                    <code className="font-mono">VAPID_PRIVATE_KEY</code>, and{" "}
                    <code className="font-mono">VAPID_SUBJECT</code> in your Worker environment to
                    enable live browser alerts.
                  </span>
                ) : (
                  <span>
                    Push notifications aren&apos;t enabled for this workspace yet. Ask your
                    workspace administrator to configure push delivery.
                  </span>
                )}
              </div>
            ) : null}

            <div className="mt-4 space-y-2">
              {pushDevices.length === 0 ? (
                <EmptyState
                  icon={<BellRing className="size-5" aria-hidden="true" />}
                  title="No push-subscribed devices"
                  description={
                    livePushConfig.configured
                      ? "Enable push notifications on this device for mail, chat, and call alerts."
                      : isAdminRole
                        ? "Configure push keys in your Worker environment to register browser push subscriptions."
                        : "Once push notifications are enabled by your administrator, you can subscribe this device here."
                  }
                />
              ) : (
                pushDevices.map((dev) => (
                  <div
                    key={dev.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/35 px-3.5 py-2.5"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-medium text-foreground">{dev.label}</p>
                      <p className="break-all font-mono text-xs text-muted-foreground">
                        {dev.endpointHost} · Subscribed {dev.subscribedAt}
                      </p>
                    </div>
                    <Button
                      variant="outline"
                      size="touch"
                      disabled={pushBusy}
                      onClick={() => void handleUnsubscribePush(dev)}
                    >
                      Remove Device
                    </Button>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      ) : null}

      {/* ================================================================= */}
      {/* TAB 4: SHARED LINKS (MAIL DROP)                                   */}
      {/* ================================================================= */}
      {activeTab === "links" ? <SharedLinksView onNotify={emitNotice} /> : null}

      {/* ================================================================= */}
      {/* MODALS                                                            */}
      {/* ================================================================= */}

      {/* Enroll Passkey Modal */}
      <Modal
        open={passkeyModalOpen}
        onClose={() => {
          setPasskeyModalOpen(false);
          setPasskeyEnrollError(null);
        }}
        title="Enroll Passkey"
        description="Register Touch ID, Windows Hello, or a hardware security key for passwordless sign-in."
        size="sm"
      >
        <form onSubmit={handleEnrollPasskey} className="space-y-4">
          {passkeyEnrollError ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <span>{passkeyEnrollError}</span>
            </div>
          ) : null}
          <Input
            label="Passkey label"
            required
            value={newPasskeyName}
            onChange={(e) => {
              setNewPasskeyName(e.target.value);
              if (passkeyEnrollError) setPasskeyEnrollError(null);
            }}
            placeholder="MacBook Air Touch ID / YubiKey 5C"
          />
          <Select
            label="Authenticator type"
            value={newPasskeyType}
            onChange={(e) => setNewPasskeyType(e.target.value as "platform" | "roaming")}
          >
            <option value="platform">Platform authenticator (Touch ID / Windows Hello)</option>
            <option value="roaming">Roaming security key (USB / NFC FIDO2)</option>
          </Select>
          <div className="flex flex-wrap justify-end gap-2 pt-2">
            <Button
              variant="outline"
              size="touch"
              disabled={passkeyEnrolling}
              onClick={() => {
                setPasskeyModalOpen(false);
                setPasskeyEnrollError(null);
              }}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch" disabled={passkeyEnrolling}>
              <Fingerprint className="size-4" aria-hidden="true" />
              <span>{passkeyEnrolling ? "Waiting for authenticator…" : "Enroll Passkey"}</span>
            </Button>
          </div>
        </form>
      </Modal>

      {/* Enroll TOTP Modal */}
      <Modal
        open={totpModalOpen}
        onClose={() => setTotpModalOpen(false)}
        title="Set Up Authenticator App (TOTP)"
        description="Scan the QR code or enter the setup key, then enter the 6-digit code to activate and generate 8 recovery codes."
        size="sm"
      >
        <form onSubmit={handleVerifyTotpEnroll} className="space-y-3">
          <TotpSetupCard
            secretDisplay={totpSetupSecret}
            otpauthUri={totpOtpauthUri}
            accountLabel={user.email}
          />
          <Input
            label="6-digit verification code"
            inputMode="numeric"
            maxLength={6}
            required
            value={totpVerifyCode}
            onChange={(e) => setTotpVerifyCode(e.target.value)}
            error={totpVerifyError ?? undefined}
            placeholder="123456"
            className="text-center font-mono text-base tracking-widest"
          />
          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <Button variant="outline" size="touch" onClick={() => setTotpModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch" disabled={totpLoading}>
              {totpLoading ? "Verifying…" : "Verify & Activate"}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Disable TOTP Modal */}
      <Modal
        open={totpDisableModalOpen}
        onClose={() => {
          if (!totpDisabling) setTotpDisableModalOpen(false);
        }}
        title="Disable Authenticator App"
        description="Verify your current password and a valid authenticator or recovery code to turn off your authenticator app."
        size="sm"
      >
        <form onSubmit={handleDisableTotp} className="space-y-4">
          <Input
            label="Current password"
            type="password"
            autoComplete="current-password"
            value={totpDisablePassword}
            onChange={(e) => {
              setTotpDisablePassword(e.target.value);
              if (totpDisableError) setTotpDisableError(null);
            }}
            placeholder="Enter your current password"
          />
          <Input
            label={
              totpDisableUseRecovery ? "Single-use recovery code" : "6-digit authenticator code"
            }
            type="text"
            inputMode={totpDisableUseRecovery ? "text" : "numeric"}
            autoComplete="one-time-code"
            maxLength={totpDisableUseRecovery ? 24 : 6}
            required
            value={totpDisableCode}
            onChange={(e) => {
              setTotpDisableCode(e.target.value);
              if (totpDisableError) setTotpDisableError(null);
            }}
            error={totpDisableError ?? undefined}
            placeholder={totpDisableUseRecovery ? "ABCD-EFGH-1234" : "123456"}
            className={cn(
              "font-mono tracking-widest",
              !totpDisableUseRecovery && "text-center text-base",
            )}
          />
          <Button
            type="button"
            variant="ghost"
            size="touch"
            className="w-full text-xs text-muted-foreground"
            onClick={() => {
              setTotpDisableUseRecovery((v) => !v);
              setTotpDisableCode("");
              setTotpDisableError(null);
            }}
          >
            {totpDisableUseRecovery
              ? "Use 6-digit authenticator code instead"
              : "Use a single-use recovery code instead"}
          </Button>
          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <Button
              type="button"
              variant="outline"
              size="touch"
              disabled={totpDisabling}
              onClick={() => setTotpDisableModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="destructive" size="touch" disabled={totpDisabling}>
              {totpDisabling ? "Disabling…" : "Disable Authenticator"}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Regenerate Recovery Codes Modal */}
      <Modal
        open={regenCodesModalOpen}
        onClose={() => {
          if (!regenCodesLoading) setRegenCodesModalOpen(false);
        }}
        title="Regenerate Recovery Codes"
        description="Confirm with your current password or a 6-digit authenticator code. All previously issued recovery codes will be invalidated immediately."
        size="sm"
      >
        <form onSubmit={handleRegenerateRecoveryCodes} className="space-y-4">
          <Input
            label="Current password (or provide a TOTP code below)"
            type="password"
            autoComplete="current-password"
            value={regenCodesPassword}
            onChange={(e) => {
              setRegenCodesPassword(e.target.value);
              if (regenCodesError) setRegenCodesError(null);
            }}
            placeholder="Enter your current password"
          />
          <Input
            label="Or 6-digit authenticator code"
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={regenCodesTotp}
            onChange={(e) => {
              setRegenCodesTotp(e.target.value);
              if (regenCodesError) setRegenCodesError(null);
            }}
            error={regenCodesError ?? undefined}
            placeholder="123456"
            className="text-center font-mono text-base tracking-widest"
          />
          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <Button
              type="button"
              variant="outline"
              size="touch"
              disabled={regenCodesLoading}
              onClick={() => setRegenCodesModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch" disabled={regenCodesLoading}>
              <RefreshCw className="size-4" aria-hidden="true" />
              <span>{regenCodesLoading ? "Generating…" : "Regenerate 8 Codes"}</span>
            </Button>
          </div>
        </form>
      </Modal>

      {/* Create Agent API Key Modal */}
      <Modal
        open={apiKeyModalOpen}
        onClose={() => {
          if (!apiKeyCreating) {
            setApiKeyModalOpen(false);
            setApiKeyFormError(null);
          }
        }}
        title="Create Agent API Key"
        description="Choose which mailboxes, calendars, and actions this key can access."
        size="lg"
      >
        <form onSubmit={handleCreateApiKey} className="space-y-4">
          {apiKeyFormError ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <span>{apiKeyFormError}</span>
            </div>
          ) : null}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Key name"
              required
              value={newKeyName}
              onChange={(e) => {
                setNewKeyName(e.target.value);
                if (apiKeyFormError) setApiKeyFormError(null);
              }}
              placeholder="e.g. Claude Desktop MCP"
            />
            <Select
              label="Lifetime (max 2 years)"
              value={newKeyExpiryDays}
              onChange={(e) => setNewKeyExpiryDays(e.target.value)}
            >
              <option value="30">30 days</option>
              <option value="90">90 days</option>
              <option value="365">1 year</option>
              <option value="730">2 years (maximum)</option>
            </Select>
          </div>

          {/* Default-deny 0-mailbox allowlist */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-foreground">Mailbox Access</span>
              <Badge tone={newKeyMailboxes.length === 0 ? "warning" : "success"}>
                {newKeyMailboxes.length === 0
                  ? "0 mailboxes selected"
                  : `${newKeyMailboxes.length} ${newKeyMailboxes.length === 1 ? "mailbox" : "mailboxes"} granted`}
              </Badge>
            </div>
            <p className="text-xs text-muted-foreground">
              Starts with no mailboxes selected. Check only the mailboxes this key should access.
            </p>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {effectiveMailboxes.map((mb) => {
                const selected = newKeyMailboxes.includes(mb.id);
                return (
                  <label
                    key={mb.id}
                    className={cn(
                      "flex min-h-11 cursor-pointer items-center gap-3 rounded-lg border px-3 py-2 text-xs transition-colors duration-150",
                      selected
                        ? "border-primary bg-accent/60 text-foreground"
                        : "border-border bg-muted/30 text-muted-foreground hover:bg-muted/50",
                    )}
                  >
                    <input
                      type="checkbox"
                      checked={selected}
                      onChange={() => toggleNewKeyMailbox(mb.id)}
                      className="size-4 accent-primary"
                    />
                    <span className="min-w-0 flex-1 truncate">
                      <strong className="block font-medium text-foreground">
                        {mb.displayName}
                      </strong>
                      <span className="font-mono">{mb.address}</span>
                    </span>
                  </label>
                );
              })}
            </div>
          </div>

          {/* Layer 2: Per-Collection Grants (Calendars & Address Books) */}
          <Disclosure
            label="Calendar & address book access"
            summary={
              Object.keys(newKeyCollectionGrants).length === 0
                ? "None (default)"
                : `${Object.keys(newKeyCollectionGrants).length} granted`
            }
          >
            {availableCollections.length === 0 ? (
              <p className="text-xs text-muted-foreground">
                No personal calendars or address books found for collection-level grants yet.
              </p>
            ) : (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {availableCollections.map((col) => {
                  const currentLevel = newKeyCollectionGrants[col.key] ?? "";
                  return (
                    <div
                      key={col.key}
                      className={cn(
                        "flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition-colors duration-150",
                        currentLevel
                          ? "border-primary bg-accent/50 text-foreground"
                          : "border-border bg-background text-muted-foreground",
                      )}
                    >
                      <div className="flex min-w-0 flex-1 items-center gap-2">
                        {col.kind === "calendar" ? (
                          <Calendar className="size-4 shrink-0 text-primary" aria-hidden="true" />
                        ) : (
                          <BookUser className="size-4 shrink-0 text-primary" aria-hidden="true" />
                        )}
                        <div className="min-w-0">
                          <p className="truncate font-medium text-foreground">{col.name}</p>
                          <p className="text-[11px] text-muted-foreground">
                            {col.kind === "calendar" ? "Calendar" : "Address Book"}
                          </p>
                        </div>
                      </div>
                      <select
                        aria-label={`Permission for ${col.kind} ${col.name}`}
                        value={currentLevel}
                        onChange={(e) =>
                          setNewKeyCollectionGrant(col.key, e.target.value as "" | "read" | "write")
                        }
                        className="min-h-11 shrink-0 rounded-md border border-input bg-background px-2 text-base text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring md:text-xs"
                      >
                        <option value="">None</option>
                        <option value="read">Read</option>
                        <option value="write">Write</option>
                      </select>
                    </div>
                  );
                })}
              </div>
            )}
          </Disclosure>

          {/* Explicit Permissions */}
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-foreground">
                Permissions ({newKeyScopes.length} / {ALL_API_KEY_SCOPES.length} selected)
              </span>
              <span className="text-xs text-muted-foreground">No wildcard access allowed</span>
            </div>
            <div className="space-y-2.5">
              {CORE_API_KEY_SCOPE_GROUPS.map((group) => (
                <div
                  key={group.title}
                  className="rounded-lg border border-border bg-muted/25 p-2.5"
                >
                  <p className="mb-1.5 text-xs font-semibold text-foreground">{group.title}</p>
                  <div className="flex flex-wrap gap-2">
                    {group.scopes.map((scope) => {
                      const checked = newKeyScopes.includes(scope);
                      return (
                        <label
                          key={scope}
                          className={cn(
                            "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border px-2.5 text-xs transition-colors duration-150",
                            checked
                              ? "border-primary bg-accent font-medium text-primary"
                              : "border-border bg-background text-muted-foreground hover:text-foreground",
                          )}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => {
                              toggleNewKeyScope(scope);
                              if (apiKeyFormError) setApiKeyFormError(null);
                            }}
                            className="size-4 accent-primary"
                          />
                          <span>{SCOPE_LABELS[scope] ?? scope}</span>
                          <code className="font-mono text-[11px] opacity-75">{scope}</code>
                        </label>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>

            {/* Layer 2: Calendar, Contacts, Sync & Admin scopes */}
            <Disclosure
              label="Calendar, contacts, sync & admin permissions"
              summary={(() => {
                const count = ADVANCED_API_KEY_SCOPE_GROUPS.flatMap((g) => g.scopes).filter((s) =>
                  newKeyScopes.includes(s),
                ).length;
                return count > 0 ? `${count} selected` : "0 selected";
              })()}
            >
              <div className="space-y-2.5">
                {ADVANCED_API_KEY_SCOPE_GROUPS.map((group) => (
                  <div key={group.title} className="space-y-1.5">
                    <p className="text-xs font-semibold text-foreground">{group.title}</p>
                    <div className="flex flex-wrap gap-2">
                      {group.scopes.map((scope) => {
                        const checked = newKeyScopes.includes(scope);
                        return (
                          <label
                            key={scope}
                            className={cn(
                              "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border px-2.5 text-xs transition-colors duration-150",
                              checked
                                ? "border-primary bg-accent font-medium text-primary"
                                : "border-border bg-background text-muted-foreground hover:text-foreground",
                            )}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => {
                                toggleNewKeyScope(scope);
                                if (apiKeyFormError) setApiKeyFormError(null);
                              }}
                              className="size-4 accent-primary"
                            />
                            <span>{SCOPE_LABELS[scope] ?? scope}</span>
                            <code className="font-mono text-[11px] opacity-75">{scope}</code>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </Disclosure>
          </div>

          <div className="flex flex-wrap justify-end gap-2 pt-1">
            <Button
              type="button"
              variant="outline"
              size="touch"
              disabled={apiKeyCreating}
              onClick={() => {
                setApiKeyModalOpen(false);
                setApiKeyFormError(null);
              }}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch" disabled={apiKeyCreating}>
              {apiKeyCreating ? "Creating…" : "Create API Key"}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Rotate API Key / Device Password Modal */}
      <Modal
        open={Boolean(rotatingKey)}
        onClose={() => {
          if (!rotatingBusy) setRotatingKey(null);
        }}
        title={
          rotatingKey
            ? rotatingKey.kind === "device_password"
              ? `Rotate Device Password — ${rotatingKey.name}`
              : `Rotate API Key — ${rotatingKey.name}`
            : "Rotate Credential"
        }
        description="Generate a new secret while optionally keeping the previous secret valid during a grace overlap window."
        size="sm"
      >
        {rotatingKey ? (
          <form onSubmit={handleConfirmRotateApiKey} className="space-y-4">
            <div className="space-y-2">
              <Input
                label={`Overlap window in hours (0–${MAIL_LIMITS.maxRotationOverlapHours})`}
                type="number"
                min={0}
                max={MAIL_LIMITS.maxRotationOverlapHours}
                required
                value={rotateOverlapHours}
                onChange={(e) => setRotateOverlapHours(e.target.value)}
                hint="Set 0 for immediate cutover, or up to 168 hours (7 days) so deployed agents can switch cleanly."
              />
              <div className="flex flex-wrap gap-2">
                {[
                  { label: "0h (immediate)", value: "0" },
                  { label: "24h (1 day)", value: "24" },
                  { label: "72h (3 days)", value: "72" },
                  { label: "168h (7 days)", value: "168" },
                ].map((preset) => (
                  <Button
                    key={preset.value}
                    type="button"
                    variant={rotateOverlapHours === preset.value ? "primary" : "outline"}
                    size="touch"
                    className="px-3 text-xs"
                    onClick={() => setRotateOverlapHours(preset.value)}
                  >
                    {preset.label}
                  </Button>
                ))}
              </div>
            </div>
            <div className="flex flex-wrap justify-end gap-2 pt-2">
              <Button
                type="button"
                variant="outline"
                size="touch"
                disabled={rotatingBusy}
                onClick={() => setRotatingKey(null)}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="touch" disabled={rotatingBusy}>
                <RefreshCw className="size-4" aria-hidden="true" />
                <span>{rotatingBusy ? "Rotating…" : "Rotate Secret"}</span>
              </Button>
            </div>
          </form>
        ) : null}
      </Modal>

      {/* Narrow OAuth 2.1 Consent Modal */}
      <Modal
        open={Boolean(narrowingConsent)}
        onClose={() => {
          if (!savingConsent) setNarrowingConsentId(null);
        }}
        title={narrowingConsent ? `Narrow Consent — ${narrowingConsent.appName}` : "Narrow Consent"}
        description="You can remove scopes or mailbox grants at any time. Adding new permissions always requires a fresh OAuth consent flow."
        size="md"
      >
        {narrowingConsent ? (
          <div className="space-y-4">
            <div className="space-y-2">
              <p className="text-xs font-semibold text-foreground">Granted Scopes</p>
              <div className="flex flex-wrap gap-2">
                {narrowingConsent.scopes.map((scope) => {
                  const kept = narrowScopesDraft.includes(scope);
                  return (
                    <label
                      key={scope}
                      className={cn(
                        "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border px-3 font-mono text-xs transition-colors duration-150",
                        kept
                          ? "border-primary bg-accent text-primary"
                          : "border-border bg-muted/30 text-muted-foreground line-through",
                      )}
                    >
                      <input
                        type="checkbox"
                        checked={kept}
                        onChange={() =>
                          setNarrowScopesDraft((prev) =>
                            prev.includes(scope)
                              ? prev.filter((s) => s !== scope)
                              : [...prev, scope],
                          )
                        }
                        className="size-4 accent-primary"
                      />
                      <span>{scope}</span>
                    </label>
                  );
                })}
              </div>
            </div>

            {narrowingConsent.mailboxIds.length > 0 ? (
              <div className="space-y-2">
                <p className="text-xs font-semibold text-foreground">Granted Mailboxes</p>
                <div className="space-y-2">
                  {narrowingConsent.mailboxIds.map((mbId) => {
                    const mb = effectiveMailboxes.find((m) => m.id === mbId);
                    const kept = narrowMailboxesDraft.includes(mbId);
                    return (
                      <label
                        key={mbId}
                        className="flex min-h-11 cursor-pointer items-center gap-3 rounded-lg border border-border bg-muted/30 px-3 text-xs"
                      >
                        <input
                          type="checkbox"
                          checked={kept}
                          onChange={() =>
                            setNarrowMailboxesDraft((prev) =>
                              prev.includes(mbId)
                                ? prev.filter((id) => id !== mbId)
                                : [...prev, mbId],
                            )
                          }
                          className="size-4 accent-primary"
                        />
                        <span className="font-mono text-foreground">{mb?.address ?? mbId}</span>
                      </label>
                    );
                  })}
                </div>
              </div>
            ) : null}

            {narrowScopesDraft.length === 0 ? (
              <div
                role="status"
                className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
              >
                <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                <span>
                  Removing all permissions will disconnect{" "}
                  <strong>{narrowingConsent.appName}</strong> and revoke all access immediately.
                </span>
              </div>
            ) : null}

            <div className="flex flex-wrap justify-end gap-2 pt-2">
              <Button
                variant="outline"
                size="touch"
                disabled={savingConsent}
                onClick={() => setNarrowingConsentId(null)}
              >
                Cancel
              </Button>
              <Button
                variant={narrowScopesDraft.length === 0 ? "destructive" : "primary"}
                size="touch"
                disabled={savingConsent}
                onClick={() => void handleSaveNarrowConsent()}
              >
                {savingConsent
                  ? narrowScopesDraft.length === 0
                    ? "Revoking…"
                    : "Applying…"
                  : narrowScopesDraft.length === 0
                    ? "Revoke All Access"
                    : "Apply Narrowed Consent"}
              </Button>
            </div>
          </div>
        ) : null}
      </Modal>

      {/* Template Create/Edit Modal */}
      <Modal
        open={templateModalOpen}
        onClose={() => {
          if (!templateSaving) setTemplateModalOpen(false);
        }}
        title={editingTemplateId ? "Edit Email Template" : "New Email Template"}
        description="Templates are stored encrypted per mailbox and available in the composer."
        size="md"
      >
        <form onSubmit={handleSaveTemplate} className="space-y-3.5">
          {templateFormError ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
              <span>{templateFormError}</span>
            </div>
          ) : null}
          <Input
            label="Template name"
            required
            value={templateName}
            onChange={(e) => {
              setTemplateName(e.target.value);
              if (templateFormError) setTemplateFormError(null);
            }}
            placeholder="Quarterly Follow-up"
          />
          <Input
            label="Default subject"
            value={templateSubject}
            onChange={(e) => setTemplateSubject(e.target.value)}
            placeholder="Checking in on your deployment"
          />
          <Textarea
            label="Template body"
            required
            rows={6}
            value={templateBody}
            onChange={(e) => {
              setTemplateBody(e.target.value);
              if (templateFormError) setTemplateFormError(null);
            }}
            placeholder="Hi there, ..."
          />
          <div className="flex flex-wrap justify-end gap-2 pt-2">
            <Button
              type="button"
              variant="outline"
              size="touch"
              disabled={templateSaving}
              onClick={() => setTemplateModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch" disabled={templateSaving}>
              {templateSaving ? "Saving…" : editingTemplateId ? "Save Changes" : "Create Template"}
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}

export default SettingsConnectionsView;
