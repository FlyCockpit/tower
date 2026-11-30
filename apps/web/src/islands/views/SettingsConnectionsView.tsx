import { MAIL_LIMITS, TOWER_SCOPES, type TowerScope } from "@tower/contracts";
import {
  Badge,
  Button,
  Card,
  cn,
  EmptyState,
  Input,
  Modal,
  SectionHeader,
  Select,
  Switch,
  TabButton,
  Tabs,
  Textarea,
} from "@tower/ui";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  BellRing,
  Check,
  Copy,
  FileText,
  Filter,
  Fingerprint,
  Folder,
  KeyRound,
  Laptop,
  Lock,
  Mail,
  MailCheck,
  MonitorSmartphone,
  Plus,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  Tag,
  Trash2,
} from "lucide-react";
import { type SyntheticEvent, useEffect, useState } from "react";

export type SettingsTab = "security" | "connections" | "mail";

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
  push?: {
    configured: boolean;
    vapidPublicKey: string | null;
    subscriptionCount: number;
  };
  imapGatewayHost?: string | null;
  smtpGatewayHost?: string | null;
  initialTab?: SettingsTab;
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
  expiresAt: string;
  status: "active" | "rotating";
  overlapEndsAt?: string;
}

interface OAuthConsentRecord {
  id: string;
  appName: string;
  clientType: "public" | "confidential";
  audience: "MCP" | "Public API" | "DAV";
  scopes: TowerScope[];
  mailboxIds: string[];
  grantedAt: string;
}

interface DevicePasswordRecord {
  id: string;
  label: string;
  prefix: string;
  protocolScope: "jmap" | "caldav_carddav" | "all_sync";
  lastUsedAt: string;
}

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

function mapDeviceScopeToTowerScopes(scope: DevicePasswordRecord["protocolScope"]): TowerScope[] {
  if (scope === "jmap") return ["jmap:access"];
  if (scope === "caldav_carddav") return ["dav:access"];
  return ["jmap:access", "dav:access"];
}

function inferDeviceScopeFromTowerScopes(scopes: string[]): DevicePasswordRecord["protocolScope"] {
  const hasJmap = scopes.includes("jmap:access");
  const hasDav = scopes.includes("dav:access");
  if (hasJmap && !hasDav) return "jmap";
  if (hasDav && !hasJmap) return "caldav_carddav";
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
  "#4f46e5",
  "#0284c7",
  "#0d9488",
  "#16a34a",
  "#d97706",
  "#dc2626",
  "#9333ea",
  "#475569",
] as const;

const SCOPE_GROUPS: Array<{ title: string; scopes: TowerScope[] }> = [
  { title: "Mail", scopes: ["mail:read", "mail:write", "mail:send"] },
  { title: "Team Chat", scopes: ["chat:read", "chat:write"] },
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
    title: "Protocols & Admin",
    scopes: ["mcp:access", "jmap:access", "domains:manage", "agents:manage", "idp:admin"],
  },
];

const INITIAL_RECOVERY_CODES = [
  "TWR4-8K2M-9P1Q",
  "V7N3-L5X8-2C6R",
  "H9D4-W1F7-6B3Z",
  "M2Q8-J6T9-4S5N",
  "K5P1-Y8R3-7G2V",
  "C3X6-N9H2-1L8W",
  "F8B5-Q4M7-3D9K",
  "R6Z2-T7V4-8P5J",
];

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
  push = { configured: false, vapidPublicKey: null, subscriptionCount: 1 },
  imapGatewayHost,
  smtpGatewayHost,
  initialTab = "security",
  onEnablePush,
  onNotify,
}: SettingsConnectionsViewProps) {
  const [activeTab, setActiveTab] = useState<SettingsTab>(initialTab);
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
  const [passkeys, setPasskeys] = useState<PasskeyRecord[]>([
    {
      id: "pk_1",
      name: "MacBook Pro Touch ID",
      authenticatorType: "platform",
      createdAt: "2026-10-12",
      lastUsedAt: "Today, 09:14",
    },
    {
      id: "pk_2",
      name: "YubiKey 5C NFC (Backup)",
      authenticatorType: "roaming",
      createdAt: "2026-10-15",
      lastUsedAt: "2026-11-19",
    },
  ]);
  const [passkeyModalOpen, setPasskeyModalOpen] = useState(false);
  const [newPasskeyName, setNewPasskeyName] = useState("");
  const [newPasskeyType, setNewPasskeyType] = useState<"platform" | "roaming">("platform");
  const [passkeyEnrolling, setPasskeyEnrolling] = useState(false);
  const [passkeyEnrollError, setPasskeyEnrollError] = useState<string | null>(null);

  const [totpEnrolled, setTotpEnrolled] = useState(user.mfaMethods.includes("totp"));
  const [totpModalOpen, setTotpModalOpen] = useState(false);
  const [totpSetupSecret, setTotpSetupSecret] = useState("JBSW Y3DP EHPK 3PXP K5RQ 4Z2M");
  const [totpVerifyCode, setTotpVerifyCode] = useState("");
  const [totpVerifyError, setTotpVerifyError] = useState<string | null>(null);
  const [totpLoading, setTotpLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>(INITIAL_RECOVERY_CODES);
  const [showRecoveryCodes, setShowRecoveryCodes] = useState(false);

  const [recoveryEmail, setRecoveryEmail] = useState("chris.recovery@external-mail.example");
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

  const [sessions, setSessions] = useState<SessionRecord[]>([
    {
      id: "sess_current",
      device: "Chrome 134 · Linux Desktop",
      location: "Austin, US · 198.51.100.14",
      authMethod: "Passkey (WebAuthn)",
      lastActiveAt: "Active now",
      current: true,
    },
    {
      id: "sess_mobile",
      device: "Safari PWA · iOS 20",
      location: "Austin, US · 198.51.100.22",
      authMethod: "Passkey (WebAuthn)",
      lastActiveAt: "42 minutes ago",
      current: false,
    },
    {
      id: "sess_mac",
      device: "Safari · macOS 16",
      location: "Dallas, US · 203.0.113.48",
      authMethod: "Password + TOTP",
      lastActiveAt: "2 days ago",
      current: false,
    },
  ]);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [passwordError, setPasswordError] = useState<string | null>(null);

  // ==================== TAB 2: CONNECTIONS & CLIENTS STATE ====================
  const [apiKeys, setApiKeys] = useState<AgentApiKeyRecord[]>([
    {
      id: "key_1",
      name: "Triage Agent (MCP)",
      prefix: "twr_ag_9f41a2",
      scopes: ["mail:read", "chat:read", "chat:write", "mcp:access"],
      mailboxIds: ["mb_ops"],
      expiresAt: "2027-05-01",
      status: "active",
    },
  ]);
  const [apiKeyModalOpen, setApiKeyModalOpen] = useState(false);
  const [newKeyName, setNewKeyName] = useState("");
  const [newKeyExpiryDays, setNewKeyExpiryDays] = useState("90");
  const [newKeyScopes, setNewKeyScopes] = useState<TowerScope[]>(["mail:read", "mcp:access"]);
  // Default-deny: always starts at 0 mailboxes selected!
  const [newKeyMailboxes, setNewKeyMailboxes] = useState<string[]>([]);
  const [revealedToken, setRevealedToken] = useState<{ label: string; value: string } | null>(null);

  const [oauthConsents, setOauthConsents] = useState<OAuthConsentRecord[]>([
    {
      id: "oauth_1",
      appName: "Cockpit Code Desktop",
      clientType: "public",
      audience: "MCP",
      scopes: ["mail:read", "chat:read", "chat:write", "mcp:access"],
      mailboxIds: ["mb_primary"],
      grantedAt: "2026-11-10",
    },
    {
      id: "oauth_2",
      appName: "Calendar Sync Companion",
      clientType: "confidential",
      audience: "DAV",
      scopes: ["calendar:read", "calendar:write", "contacts:read"],
      mailboxIds: ["mb_primary"],
      grantedAt: "2026-11-18",
    },
  ]);
  const [narrowingConsentId, setNarrowingConsentId] = useState<string | null>(null);
  const [narrowScopesDraft, setNarrowScopesDraft] = useState<TowerScope[]>([]);
  const [narrowMailboxesDraft, setNarrowMailboxesDraft] = useState<string[]>([]);

  const [devicePasswords, setDevicePasswords] = useState<DevicePasswordRecord[]>([
    {
      id: "dp_1",
      label: "Apple Mail & Calendar (macOS)",
      prefix: "twr_dv_4c88e1",
      protocolScope: "all_sync",
      lastUsedAt: "15 minutes ago",
    },
  ]);
  const [newDeviceLabel, setNewDeviceLabel] = useState("");
  const [newDeviceScope, setNewDeviceScope] =
    useState<DevicePasswordRecord["protocolScope"]>("all_sync");

  // ==================== TAB 3: MAIL & NOTIFICATIONS STATE ====================
  const [signatureMailboxId, setSignatureMailboxId] = useState(mailboxes[0]?.id ?? "mb_primary");
  const [signatureEnabled, setSignatureEnabled] = useState(true);
  const [signatureBody, setSignatureBody] = useState(
    `${user.displayName}\nFlyCockpit · ${primaryDomain}`,
  );

  const [oooEnabled, setOooEnabled] = useState(false);
  const [oooStartDate, setOooStartDate] = useState("2026-12-23");
  const [oooEndDate, setOooEndDate] = useState("2026-12-30");
  const [oooSubject, setOooSubject] = useState("Out of office — back soon");
  const [oooBody, setOooBody] = useState(
    "Thanks for reaching out. I am currently away from email and will respond when I return.",
  );

  const [templates, setTemplates] = useState<EmailTemplateRecord[]>([
    {
      id: "tpl_1",
      name: "Client Onboarding Kickoff",
      subject: "Welcome to Cockpit Tower — next steps",
      body: "Hi there,\n\nYour dedicated Cloudflare workspace deployment is ready. Let's schedule a quick kickoff call to review DNS, SSO, and agent guardrails.\n\nBest,",
    },
    {
      id: "tpl_2",
      name: "Security Disclosure Ack",
      subject: "Re: Security report received",
      body: "Thank you for reporting this responsibly. Our security team has logged your report and will follow up within 24 hours.",
    },
  ]);
  const [templateModalOpen, setTemplateModalOpen] = useState(false);
  const [editingTemplateId, setEditingTemplateId] = useState<string | null>(null);
  const [templateName, setTemplateName] = useState("");
  const [templateSubject, setTemplateSubject] = useState("");
  const [templateBody, setTemplateBody] = useState("");

  const [customFolders, setCustomFolders] = useState<CustomFolderRecord[]>([
    { id: "fld_clients", name: "Clients", color: "#4f46e5" },
    { id: "fld_receipts", name: "Receipts & Billing", color: "#0d9488" },
    { id: "fld_ops", name: "Ops Alerts", color: "#d97706" },
  ]);
  const [newFolderName, setNewFolderName] = useState("");
  const [newFolderColor, setNewFolderColor] = useState<string>(SWATCH_COLORS[0]);

  const [labels, setLabels] = useState<LabelRecord[]>([
    { id: "lbl_1", name: "Clients", color: "#4f46e5" },
    { id: "lbl_2", name: "Agents", color: "#0284c7" },
    { id: "lbl_3", name: "Deliverability", color: "#16a34a" },
  ]);
  const [newLabelName, setNewLabelName] = useState("");
  const [newLabelColor, setNewLabelColor] = useState<string>(SWATCH_COLORS[1]);

  const [mailRules, setMailRules] = useState<MailRuleRecord[]>([
    {
      id: "rule_1",
      name: "Route DMARC & Ops alerts",
      field: "title",
      operator: "contains",
      value: "[Digest]",
      action: "move_folder",
      targetFolderId: "fld_ops",
      priority: 100,
      enabled: true,
      hitCount: 18,
    },
  ]);
  const [newRuleName, setNewRuleName] = useState("");
  const [newRuleField, setNewRuleField] = useState<MailRuleRecord["field"]>("sender");
  const [newRuleOperator, setNewRuleOperator] = useState<MailRuleRecord["operator"]>("contains");
  const [newRuleValue, setNewRuleValue] = useState("");
  const [newRuleAction, setNewRuleAction] = useState<MailRuleRecord["action"]>("move_folder");
  const [newRuleTargetFolderId, setNewRuleTargetFolderId] = useState("fld_clients");
  const [newRulePriority, setNewRulePriority] = useState("100");

  const [spamFilterEnabled, setSpamFilterEnabled] = useState(true);
  const [autoMoveHighSpam, setAutoMoveHighSpam] = useState(true);
  const [conversationViewEnabled, setConversationViewEnabled] = useState(true);
  const [keyboardShortcutsEnabled, setKeyboardShortcutsEnabled] = useState(true);
  const [blockRemoteImages, setBlockRemoteImages] = useState(true);

  const [pushDevices, setPushDevices] = useState<PushDeviceRecord[]>([
    {
      id: "push_1",
      label: "This Browser (PWA)",
      endpointHost: "fcm.googleapis.com",
      subscribedAt: "2026-11-26",
    },
  ]);

  // ==================== LIVE API HYDRATION ====================

  useEffect(() => {
    let cancelled = false;

    const hydrateSecurityAndConnections = async () => {
      const [meRes, sessionsRes, passkeysRes, keysRes] = await Promise.all([
        fetch("/api/v1/auth/me").catch(() => null),
        fetch("/api/v1/auth/sessions").catch(() => null),
        fetch("/api/v1/auth/passkeys").catch(() => null),
        fetch("/api/v1/connections/keys").catch(() => null),
      ]);

      if (cancelled) return;

      if (meRes?.ok) {
        const meData = (await meRes.json().catch(() => null)) as {
          user?: { recoveryEmail?: string | null; recoveryEmailVerified?: boolean };
          totpEnabled?: boolean;
        } | null;
        if (!cancelled && meData) {
          if (typeof meData.totpEnabled === "boolean") {
            setTotpEnrolled(meData.totpEnabled);
          }
          if (meData.user?.recoveryEmail) {
            setRecoveryEmail(meData.user.recoveryEmail);
          }
          if (typeof meData.user?.recoveryEmailVerified === "boolean") {
            setRecoveryEmailEnabled(meData.user.recoveryEmailVerified);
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
            expiresAt?: string | null;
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
              expiresAt: formatIsoDateShort(k.expiresAt, "No expiry"),
              status: "active",
            }));
          const devices: DevicePasswordRecord[] = activeKeys
            .filter((k) => k.kind === "device_password")
            .map((k) => ({
              id: k.id,
              label: k.name,
              prefix: k.prefix,
              protocolScope: inferDeviceScopeFromTowerScopes(k.scopes),
              lastUsedAt: k.lastUsedAt
                ? formatIsoDateShort(k.lastUsedAt, "Recently")
                : "Never used",
            }));
          setApiKeys(agentKeys);
          setDevicePasswords(devices);
        }
      }
    };

    void hydrateSecurityAndConnections();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    const qs = signatureMailboxId ? `?mailboxId=${encodeURIComponent(signatureMailboxId)}` : "";

    const hydrateMailSettings = async () => {
      const [settingsRes, foldersRes, labelsRes, rulesRes, templatesRes] = await Promise.all([
        fetch(`/api/v1/mail/settings${qs}`).catch(() => null),
        fetch(`/api/v1/mail/folders${qs}`).catch(() => null),
        fetch(`/api/v1/mail/labels${qs}`).catch(() => null),
        fetch(`/api/v1/mail/rules${qs}`).catch(() => null),
        fetch(`/api/v1/mail/templates${qs}`).catch(() => null),
      ]);

      if (cancelled) return;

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
          if (typeof oooEnabledVal === "boolean") setOooEnabled(oooEnabledVal);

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
            color: f.color || SWATCH_COLORS[idx % SWATCH_COLORS.length],
          }));
          setCustomFolders(mappedFolders);
          const firstFolder = mappedFolders[0];
          if (firstFolder) {
            setNewRuleTargetFolderId((prev) =>
              mappedFolders.some((f) => f.id === prev) ? prev : firstFolder.id,
            );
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
              color: l.color || SWATCH_COLORS[idx % SWATCH_COLORS.length],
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
    const target = passkeys.find((p) => p.id === id);
    try {
      const res = await fetch(`/api/v1/auth/passkeys/${encodeURIComponent(id)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to revoke passkey."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }
    setPasskeys((prev) => prev.filter((p) => p.id !== id));
    emitNotice(`Passkey "${target?.name ?? id}" revoked.`, "success");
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
          recoveryCodes?: string[];
        } | null;
        const secret = data?.secretBase32 ?? data?.secret;
        if (secret) {
          setTotpSetupSecret(formatBase32Groups(secret));
        }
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
        } | null;
        const savedEmail = data?.recoveryEmail ?? cleaned;
        const isVerified = data?.recoveryEmailVerified === true;
        const challengeId = data?.verificationChallengeId ?? data?.challengeId ?? null;

        setRecoveryEmailError(null);
        setRecoveryEmail(savedEmail);
        setRecoveryEmailEnabled(isVerified);
        if (!isVerified && challengeId) {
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
    try {
      const res = await fetch(`/api/v1/auth/sessions/${encodeURIComponent(session.id)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to revoke session."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }
    setSessions((prev) => prev.filter((s) => s.id !== session.id));
    emitNotice(`Revoked session on ${session.device}.`, "success");
  }

  async function handleRevokeOtherSessions() {
    const others = sessions.filter((s) => !s.current);
    if (others.length === 0) return;

    try {
      const results = await Promise.all(
        others.map((s) =>
          fetch(`/api/v1/auth/sessions/${encodeURIComponent(s.id)}`, { method: "DELETE" }),
        ),
      );
      const firstError = results.find((r) => !r.ok && r.status !== 404 && r.status !== 503);
      if (firstError) {
        emitNotice(await readApiError(firstError, "Unable to revoke other sessions."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }
    setSessions((prev) => prev.filter((s) => s.current));
    emitNotice("All other active sessions revoked.", "success");
  }

  async function handlePasswordChange(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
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

  async function handleCreateApiKey(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedName = newKeyName.trim();
    if (!trimmedName || newKeyScopes.length === 0) {
      emitNotice("Provide a key name and at least one explicit finite scope.", "error");
      return;
    }
    const days = Number.parseInt(newKeyExpiryDays, 10) || 90;

    try {
      const res = await fetch("/api/v1/connections/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: trimmedName,
          kind: "agent_api_key",
          scopes: [...newKeyScopes],
          mailboxAllowlist: [...newKeyMailboxes],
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
          expiresAt: formatIsoDateShort(data.key.expiresAt, "90d"),
          status: "active",
        };
        setApiKeys((prev) => [created, ...prev]);
        setRevealedToken({ label: `Agent API Key (${created.name})`, value: data.secret });
        setNewKeyName("");
        setNewKeyScopes(["mail:read", "mcp:access"]);
        setNewKeyMailboxes([]);
        setApiKeyModalOpen(false);
        emitNotice(
          `Minted "${created.name}" with ${created.scopes.length} scope(s) and ${created.mailboxIds.length} mailbox grant(s).`,
          "success",
        );
        return;
      }

      if (res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to mint Agent API key."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }

    const token = generateSecretToken("twr_ag");
    const expiresAt = new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
    const created: AgentApiKeyRecord = {
      id: `key_${crypto.randomUUID().slice(0, 8)}`,
      name: trimmedName,
      prefix: token.slice(0, 13),
      scopes: [...newKeyScopes],
      mailboxIds: [...newKeyMailboxes],
      expiresAt,
      status: "active",
    };
    setApiKeys((prev) => [created, ...prev]);
    setRevealedToken({ label: `Agent API Key (${created.name})`, value: token });
    setNewKeyName("");
    setNewKeyScopes(["mail:read", "mcp:access"]);
    setNewKeyMailboxes([]);
    setApiKeyModalOpen(false);
    emitNotice(
      `Minted "${created.name}" with ${created.scopes.length} scope(s) and ${created.mailboxIds.length} mailbox grant(s).`,
      "success",
    );
  }

  async function handleRotateApiKey(id: string) {
    const target = apiKeys.find((k) => k.id === id);
    if (!target) return;
    const overlapEnds = new Date(Date.now() + 7 * 86_400_000).toISOString().slice(0, 10);

    try {
      const res = await fetch("/api/v1/connections/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: `${target.name} (rotated)`,
          kind: "agent_api_key",
          scopes: [...target.scopes],
          mailboxAllowlist: [...target.mailboxIds],
          expiresInDays: 90,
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
            expiresAt?: string | null;
          };
          secret: string;
        };
        setApiKeys((prev) => [
          {
            id: data.key.id,
            name: data.key.name,
            prefix: data.key.prefix,
            scopes: data.key.scopes,
            mailboxIds: data.key.mailboxAllowlist ?? [],
            expiresAt: formatIsoDateShort(data.key.expiresAt, "90d"),
            status: "active",
          },
          ...prev.map((k) =>
            k.id === id ? { ...k, status: "rotating" as const, overlapEndsAt: overlapEnds } : k,
          ),
        ]);
        setRevealedToken({
          label: `Rotated Key (${target.name} · 7-day overlap until ${overlapEnds})`,
          value: data.secret,
        });
        emitNotice(`Rotated "${target.name}" with a 7-day overlap window.`, "success");
        return;
      }
      if (res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to rotate API key."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }

    const token = generateSecretToken("twr_ag");
    setApiKeys((prev) =>
      prev.map((k) =>
        k.id === id
          ? { ...k, status: "rotating", overlapEndsAt: overlapEnds, prefix: token.slice(0, 13) }
          : k,
      ),
    );
    setRevealedToken({
      label: `Rotated Key (${target.name} · 7-day overlap until ${overlapEnds})`,
      value: token,
    });
    emitNotice(`Rotated "${target.name}" with a 7-day overlap window.`, "success");
  }

  async function handleRevokeApiKey(key: AgentApiKeyRecord) {
    try {
      const res = await fetch(`/api/v1/connections/keys/${encodeURIComponent(key.id)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to revoke Agent API key."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }
    setApiKeys((prev) => prev.filter((item) => item.id !== key.id));
    emitNotice(`Revoked Agent API Key "${key.name}".`, "success");
  }

  function openNarrowConsent(consent: OAuthConsentRecord) {
    setNarrowingConsentId(consent.id);
    setNarrowScopesDraft([...consent.scopes]);
    setNarrowMailboxesDraft([...consent.mailboxIds]);
  }

  function handleSaveNarrowConsent() {
    if (!narrowingConsentId) return;
    if (narrowScopesDraft.length === 0) {
      setOauthConsents((prev) => prev.filter((c) => c.id !== narrowingConsentId));
      setNarrowingConsentId(null);
      emitNotice("All scopes removed — OAuth 2.1 consent revoked.", "success");
      return;
    }
    setOauthConsents((prev) =>
      prev.map((c) =>
        c.id === narrowingConsentId
          ? { ...c, scopes: [...narrowScopesDraft], mailboxIds: [...narrowMailboxesDraft] }
          : c,
      ),
    );
    setNarrowingConsentId(null);
    emitNotice("OAuth 2.1 consent narrowed immediately.", "success");
  }

  async function handleCreateDevicePassword(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const label = newDeviceLabel.trim();
    if (!label) return;
    const scopes = mapDeviceScopeToTowerScopes(newDeviceScope);

    try {
      const res = await fetch("/api/v1/connections/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: label,
          kind: "device_password",
          scopes,
          mailboxAllowlist: [],
          expiresInDays: 365,
        }),
      });
      if (res.ok) {
        const data = (await res.json()) as {
          key: { id: string; name: string; prefix: string };
          secret: string;
        };
        const created: DevicePasswordRecord = {
          id: data.key.id,
          label: data.key.name,
          prefix: data.key.prefix,
          protocolScope: newDeviceScope,
          lastUsedAt: "Never used",
        };
        setDevicePasswords((prev) => [created, ...prev]);
        setRevealedToken({ label: `Device Password (${created.label})`, value: data.secret });
        setNewDeviceLabel("");
        emitNotice(`Device password "${created.label}" generated.`, "success");
        return;
      }
      if (res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to generate device password."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }

    const secret = generateSecretToken("twr_dv");
    const created: DevicePasswordRecord = {
      id: `dp_${crypto.randomUUID().slice(0, 8)}`,
      label,
      prefix: secret.slice(0, 13),
      protocolScope: newDeviceScope,
      lastUsedAt: "Never used",
    };
    setDevicePasswords((prev) => [created, ...prev]);
    setRevealedToken({ label: `Device Password (${created.label})`, value: secret });
    setNewDeviceLabel("");
    emitNotice(`Device password "${created.label}" generated.`, "success");
  }

  async function handleRevokeDevicePassword(dp: DevicePasswordRecord) {
    try {
      const res = await fetch(`/api/v1/connections/keys/${encodeURIComponent(dp.id)}`, {
        method: "DELETE",
      });
      if (!res.ok && res.status !== 404 && res.status !== 503) {
        emitNotice(await readApiError(res, "Unable to revoke device password."), "error");
        return;
      }
    } catch {
      // Preview fallback
    }
    setDevicePasswords((prev) => prev.filter((item) => item.id !== dp.id));
    emitNotice(`Revoked device password "${dp.label}".`, "success");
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
  ) {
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
        return;
      }
    } catch {
      // Preview fallback
    }

    emitNotice(successMessage, "success");
  }

  function openNewTemplateModal() {
    setEditingTemplateId(null);
    setTemplateName("");
    setTemplateSubject("");
    setTemplateBody("");
    setTemplateModalOpen(true);
  }

  function openEditTemplateModal(tpl: EmailTemplateRecord) {
    setEditingTemplateId(tpl.id);
    setTemplateName(tpl.name);
    setTemplateSubject(tpl.subject);
    setTemplateBody(tpl.body);
    setTemplateModalOpen(true);
  }

  async function handleSaveTemplate(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedName = templateName.trim();
    const trimmedSubject = templateSubject.trim();
    if (!trimmedName || !templateBody.trim()) return;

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
        emitNotice(await readApiError(res, "Unable to save template."), "error");
        return;
      }
    } catch {
      // Preview fallback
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
    emitNotice(`Deleted template "${tpl.name}".`, "success");
  }

  async function handleAddFolder(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = newFolderName.trim();
    if (!trimmed) return;
    if (customFolders.some((f) => f.name.toLowerCase() === trimmed.toLowerCase())) {
      emitNotice("A custom folder with that name already exists.", "warning");
      return;
    }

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
        setCustomFolders((prev) => [
          ...prev,
          {
            id: data.folder.id,
            name: data.folder.name,
            color: data.folder.color || newFolderColor,
          },
        ]);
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
    }

    setCustomFolders((prev) => [
      ...prev,
      { id: `fld_${crypto.randomUUID().slice(0, 8)}`, name: trimmed, color: newFolderColor },
    ]);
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

  function moveFolder(index: number, delta: -1 | 1) {
    const nextIndex = index + delta;
    if (nextIndex < 0 || nextIndex >= customFolders.length) return;
    setCustomFolders((prev) => {
      const copy = [...prev];
      const item = copy[index];
      const swap = copy[nextIndex];
      if (!item || !swap) return prev;
      copy[index] = swap;
      copy[nextIndex] = item;
      return copy;
    });
  }

  async function handleAddLabel(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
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
    const trimmedName = newRuleName.trim();
    if (!trimmedName || (!newRuleValue.trim() && newRuleOperator !== "*")) return;
    const priority = Math.min(1000, Math.max(0, Number.parseInt(newRulePriority, 10) || 100));
    const matchValue = newRuleOperator === "*" ? "*" : newRuleValue.trim();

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
    setMailRules((prev) => prev.filter((r) => r.id !== rule.id));
    emitNotice(`Deleted rule "${rule.name}".`, "success");
  }

  async function handleEnableDevicePush() {
    if (onEnablePush) {
      await onEnablePush();
    } else if (!("Notification" in window) || !("serviceWorker" in navigator)) {
      emitNotice("Web Push is not supported in this browser.", "warning");
      return;
    } else if (!push.configured || !push.vapidPublicKey) {
      emitNotice("VAPID push keys are not configured on this deployment yet.", "warning");
      return;
    } else {
      const perm = await Notification.requestPermission();
      if (perm !== "granted") {
        emitNotice("Notification permission was not granted.", "warning");
        return;
      }
      emitNotice("PWA Push notifications enabled for this device.", "success");
    }
    setPushDevices((prev) => {
      if (prev.length >= MAIL_LIMITS.maxPushSubscriptionsPerUser) return prev;
      return [
        {
          id: `push_${crypto.randomUUID().slice(0, 6)}`,
          label: `Browser Device #${prev.length + 1}`,
          endpointHost: "fcm.googleapis.com",
          subscribedAt: new Date().toISOString().slice(0, 10),
        },
        ...prev,
      ];
    });
  }

  async function handleUnsubscribePush(dev: PushDeviceRecord) {
    if (dev.endpoint) {
      try {
        await fetch("/api/v1/push/subscribe", {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ endpoint: dev.endpoint }),
        });
      } catch {
        // Ignore network failure during local unsubscribe
      }
    }
    setPushDevices((prev) => prev.filter((item) => item.id !== dev.id));
    emitNotice(`Unsubscribed "${dev.label}" from push notifications.`, "success");
  }

  const narrowingConsent = oauthConsents.find((c) => c.id === narrowingConsentId) ?? null;
  const hasImapGateway = Boolean(imapGatewayHost?.trim());
  const hasSmtpGateway = Boolean(smtpGatewayHost?.trim());
  const hasLegacyGateways = hasImapGateway || hasSmtpGateway;

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Settings & Connections"
        description="Self-service account security, least-privilege agent & client credentials, mail automation, and PWA push notifications."
        icon={<SlidersHorizontal className="size-5" />}
        badge={<Badge tone="primary">{user.email}</Badge>}
      />

      <Tabs label="Settings sections">
        <TabButton active={activeTab === "security"} onClick={() => setActiveTab("security")}>
          <ShieldCheck className="size-4" aria-hidden="true" />
          <span>Security &amp; 2FA</span>
        </TabButton>
        <TabButton active={activeTab === "connections"} onClick={() => setActiveTab("connections")}>
          <KeyRound className="size-4" aria-hidden="true" />
          <span>Connections &amp; Clients</span>
        </TabButton>
        <TabButton active={activeTab === "mail"} onClick={() => setActiveTab("mail")}>
          <Mail className="size-4" aria-hidden="true" />
          <span>Mail &amp; Notifications</span>
        </TabButton>
      </Tabs>

      {/* One-time secret reveal banner */}
      {revealedToken ? (
        <Card className="border-state-warning/40 bg-state-warning-bg p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex items-center gap-2">
                <ShieldAlert className="size-4 text-state-warning" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-foreground">
                  Save your secret now — {revealedToken.label}
                </h3>
              </div>
              <p className="text-xs text-muted-foreground">
                This credential is hashed on the server and will never be shown again.
              </p>
              <code className="mt-2 block overflow-x-auto rounded-lg border border-border bg-card px-3 py-2 font-mono text-xs text-foreground">
                {revealedToken.value}
              </code>
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="outline"
                size="touch"
                onClick={() => void copyText("revealed-token", revealedToken.value, "secret token")}
              >
                {copiedKey === "revealed-token" ? (
                  <Check className="size-4 text-state-success" aria-hidden="true" />
                ) : (
                  <Copy className="size-4" aria-hidden="true" />
                )}
                <span>Copy</span>
              </Button>
              <Button variant="ghost" size="touch" onClick={() => setRevealedToken(null)}>
                Dismiss
              </Button>
            </div>
          </div>
        </Card>
      ) : null}

      {/* ================================================================= */}
      {/* TAB 1: SECURITY & 2FA                                             */}
      {/* ================================================================= */}
      {activeTab === "security" ? (
        <div className="space-y-5">
          {/* Passkeys */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <Fingerprint className="size-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">
                    Passkeys (WebAuthn / FIDO2)
                  </h3>
                  <Badge tone={passkeys.length > 0 ? "success" : "warning"}>
                    {passkeys.length > 0 ? `${passkeys.length} enrolled` : "Not enrolled"}
                  </Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Phishing-resistant passwordless sign-in and 2FA step-up via Touch ID, Windows
                  Hello, or hardware security keys.
                </p>
              </div>
              <Button variant="primary" size="touch" onClick={() => setPasskeyModalOpen(true)}>
                <Plus className="size-4" aria-hidden="true" />
                <span>Enroll Passkey</span>
              </Button>
            </div>

            <div className="mt-4 space-y-2">
              {passkeys.length === 0 ? (
                <EmptyState
                  icon={<Fingerprint className="size-5" aria-hidden="true" />}
                  title="No passkeys enrolled"
                  description="Enroll a platform authenticator or hardware key for passwordless and phishing-resistant sign-in."
                />
              ) : (
                passkeys.map((pk) => (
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
                    </div>
                    <Button
                      variant="outline"
                      size="touch"
                      onClick={() => void handleRevokePasskey(pk.id)}
                    >
                      <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                      <span>Revoke</span>
                    </Button>
                  </div>
                ))
              )}
            </div>
          </Card>

          {/* Authenticator App (TOTP) & Recovery Codes */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <Smartphone className="size-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">
                    Authenticator App (TOTP) &amp; Recovery Codes
                  </h3>
                  <Badge tone={totpEnrolled ? "success" : "neutral"}>
                    {totpEnrolled ? "Active · 8 recovery codes" : "Not configured"}
                  </Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  RFC 6238 6-digit rotating codes with single-use step replay protection and 8
                  encrypted single-use recovery codes.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {totpEnrolled ? (
                  <>
                    <Button
                      variant="outline"
                      size="touch"
                      onClick={() => setShowRecoveryCodes((v) => !v)}
                    >
                      <span>
                        {showRecoveryCodes ? "Hide Recovery Codes" : "View Recovery Codes"}
                      </span>
                    </Button>
                    <Button
                      variant="outline"
                      size="touch"
                      disabled={totpLoading}
                      onClick={() => void startTotpEnrollment(false)}
                    >
                      <RefreshCw className="size-4" aria-hidden="true" />
                      <span>Regenerate 8 Codes</span>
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

            {totpEnrolled && showRecoveryCodes ? (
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
              <div>
                <div className="flex items-center gap-2">
                  <MailCheck className="size-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">
                    Email OTP 2FA (Recovery Address)
                  </h3>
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
                  Time-limited (10 min), rate-limited 6-digit codes sent to a verified external
                  recovery email address.
                </p>
              </div>
              <Switch
                checked={recoveryEmailEnabled}
                onCheckedChange={(checked) => {
                  setRecoveryEmailEnabled(checked);
                  emitNotice(checked ? "Email OTP 2FA enabled." : "Email OTP 2FA disabled.");
                }}
                aria-label="Enable Email OTP 2FA"
              />
            </div>

            <div className="mt-3 flex items-start gap-2.5 rounded-lg border border-state-warning/35 bg-state-warning-bg p-3 text-xs text-foreground">
              <AlertTriangle
                className="mt-0.5 size-4 shrink-0 text-state-warning"
                aria-hidden="true"
              />
              <span>
                <strong>Anti-lockout guardrail:</strong> Your recovery email must be an external or
                secondary address — never the same locked Tower mailbox you are signing into. Apps
                with a <code className="font-mono">passkey-required</code> policy will still require
                a Passkey.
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
              <div>
                <div className="flex items-center gap-2">
                  <MonitorSmartphone className="size-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">Active Sessions</h3>
                  <Badge tone="neutral">{sessions.length} devices</Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Revoking a session immediately invalidates its HttpOnly cookie, WebSocket stream,
                  and session-bound OAuth refresh tokens.
                </p>
              </div>
              {sessions.length > 1 ? (
                <Button
                  variant="outline"
                  size="touch"
                  onClick={() => void handleRevokeOtherSessions()}
                >
                  Revoke other sessions
                </Button>
              ) : null}
            </div>

            <div className="mt-4 space-y-2">
              {sessions.map((session) => (
                <div
                  key={session.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/35 px-3.5 py-3"
                >
                  <div className="flex min-w-0 flex-1 items-start gap-3">
                    <Laptop className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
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
                    <Button
                      variant="outline"
                      size="touch"
                      onClick={() => void handleRevokeSession(session)}
                    >
                      Revoke
                    </Button>
                  ) : null}
                </div>
              ))}
            </div>
          </Card>

          {/* Password Change */}
          <Card className="p-5">
            <div className="flex items-center gap-2">
              <Lock className="size-4 text-primary" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-foreground">Change Password</h3>
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              Update your local sign-in passphrase (minimum 12 characters). Never bypasses MFA.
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
                <Button type="submit" variant="primary" size="touch">
                  Update Password
                </Button>
              </div>
            </form>
          </Card>
        </div>
      ) : null}

      {/* ================================================================= */}
      {/* TAB 2: CONNECTIONS & CLIENTS                                      */}
      {/* ================================================================= */}
      {activeTab === "connections" ? (
        <div className="space-y-5">
          <div className="flex items-start gap-2.5 rounded-xl border border-primary/25 bg-accent/60 p-3.5 text-xs text-foreground">
            <Shield className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
            <span>
              <strong>Browser-only minting &amp; default-deny guardrails:</strong> Programmatic
              credentials can never create or widen another credential. New Agent API Keys default
              to <strong>0 mailboxes</strong> and explicit finite scopes (zero{" "}
              <code className="font-mono">*</code> wildcards).
            </span>
          </div>

          {/* Agent API Keys */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <KeyRound className="size-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">Agent API Keys</h3>
                  <Badge tone="neutral">{apiKeys.length} / 25</Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Scoped Bearer keys for Remote MCP and the versioned Public API (max 2-year
                  lifetime, 7-day rotation overlap).
                </p>
              </div>
              <Button variant="primary" size="touch" onClick={() => setApiKeyModalOpen(true)}>
                <Plus className="size-4" aria-hidden="true" />
                <span>Mint Agent API Key</span>
              </Button>
            </div>

            <div className="mt-4 space-y-3">
              {apiKeys.length === 0 ? (
                <EmptyState
                  icon={<KeyRound className="size-5" aria-hidden="true" />}
                  title="No Agent API keys"
                  description="Mint a scoped key with explicit mailbox grants to connect external agents."
                />
              ) : (
                apiKeys.map((key) => (
                  <div
                    key={key.id}
                    className="rounded-lg border border-border bg-muted/35 p-3.5 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-foreground">{key.name}</span>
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
                              ? "0 mailboxes (default-deny)"
                              : key.mailboxIds
                                  .map((id) => mailboxes.find((m) => m.id === id)?.address ?? id)
                                  .join(", ")}
                          </strong>
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="outline"
                          size="touch"
                          onClick={() => void handleRotateApiKey(key.id)}
                        >
                          <RefreshCw className="size-4" aria-hidden="true" />
                          <span>Rotate (7d overlap)</span>
                        </Button>
                        <Button
                          variant="outline"
                          size="touch"
                          onClick={() => void handleRevokeApiKey(key)}
                        >
                          <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                          <span>Revoke</span>
                        </Button>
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
                ))
              )}
            </div>
          </Card>

          {/* OAuth 2.1 App Consents */}
          <Card className="p-5">
            <div>
              <div className="flex items-center gap-2">
                <ShieldCheck className="size-4 text-primary" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-foreground">OAuth 2.1 App Consents</h3>
                <Badge tone="neutral">{oauthConsents.length} connected</Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Single-resource audience-bound tokens (PKCE mandatory). Narrow granted scopes or
                revoke access at any time without re-consent.
              </p>
            </div>

            <div className="mt-4 space-y-3">
              {oauthConsents.length === 0 ? (
                <EmptyState
                  icon={<ShieldCheck className="size-5" aria-hidden="true" />}
                  title="No OAuth 2.1 apps connected"
                  description="Authorized OAuth 2.1 apps will appear here so you can inspect, narrow, or revoke their access."
                />
              ) : (
                oauthConsents.map((consent) => (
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
                          <Badge tone="info">Audience: {consent.audience}</Badge>
                          <Badge tone="neutral">{consent.clientType}</Badge>
                        </div>
                        <p className="mt-1 text-xs text-muted-foreground">
                          Consented {consent.grantedAt} · Mailboxes:{" "}
                          <strong className="text-foreground">
                            {consent.mailboxIds.length === 0
                              ? "0 mailboxes"
                              : consent.mailboxIds
                                  .map((id) => mailboxes.find((m) => m.id === id)?.address ?? id)
                                  .join(", ")}
                          </strong>
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="outline"
                          size="touch"
                          onClick={() => openNarrowConsent(consent)}
                        >
                          Narrow Scopes
                        </Button>
                        <Button
                          variant="outline"
                          size="touch"
                          onClick={() => {
                            setOauthConsents((prev) =>
                              prev.filter((item) => item.id !== consent.id),
                            );
                            emitNotice(`Revoked OAuth 2.1 consent for "${consent.appName}".`);
                          }}
                        >
                          <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                          <span>Revoke</span>
                        </Button>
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
                ))
              )}
            </div>
          </Card>

          {/* Device Passwords & Native Sync Protocols */}
          <Card className="p-5">
            <div>
              <div className="flex items-center gap-2">
                <Server className="size-4 text-primary" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-foreground">
                  Device Passwords &amp; Sync Clients (JMAP / CalDAV / CardDAV)
                </h3>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                HTTP Basic credentials for native mail, calendar, and contacts clients. Device
                passwords are strictly rejected on MCP and Public API endpoints.
              </p>
            </div>

            <form
              onSubmit={handleCreateDevicePassword}
              className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-[1fr_220px_auto] md:items-end"
            >
              <Input
                label="Device label"
                value={newDeviceLabel}
                onChange={(e) => setNewDeviceLabel(e.target.value)}
                placeholder="Thunderbird on Linux / iOS Calendar"
              />
              <Select
                label="Protocol scope"
                value={newDeviceScope}
                onChange={(e) =>
                  setNewDeviceScope(e.target.value as DevicePasswordRecord["protocolScope"])
                }
              >
                <option value="all_sync">JMAP + CalDAV + CardDAV</option>
                <option value="jmap">JMAP only (Mail)</option>
                <option value="caldav_carddav">CalDAV &amp; CardDAV only</option>
              </Select>
              <Button type="submit" variant="primary" size="touch">
                <Plus className="size-4" aria-hidden="true" />
                <span>Generate Password</span>
              </Button>
            </form>

            <div className="mt-4 space-y-2">
              {devicePasswords.map((dp) => (
                <div
                  key={dp.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/35 px-3.5 py-2.5"
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-foreground">{dp.label}</span>
                      <code className="font-mono text-xs text-muted-foreground">{dp.prefix}…</code>
                      <Badge tone="neutral">{dp.protocolScope.replace("_", " + ")}</Badge>
                    </div>
                    <p className="text-xs text-muted-foreground">Last used: {dp.lastUsedAt}</p>
                  </div>
                  <Button
                    variant="outline"
                    size="touch"
                    onClick={() => void handleRevokeDevicePassword(dp)}
                  >
                    Revoke
                  </Button>
                </div>
              ))}
            </div>

            {/* Native Cloudflare Endpoints */}
            <div className="mt-5 grid grid-cols-1 gap-3 md:grid-cols-3">
              {[
                {
                  id: "jmap-url",
                  title: "JMAP Session (RFC 8620)",
                  url: `https://${primaryDomain}/jmap/session`,
                },
                {
                  id: "caldav-url",
                  title: "CalDAV (RFC 4791)",
                  url: `https://${primaryDomain}/.well-known/caldav`,
                },
                {
                  id: "carddav-url",
                  title: "CardDAV (RFC 6352)",
                  url: `https://${primaryDomain}/.well-known/carddav`,
                },
              ].map((ep) => (
                <div
                  key={ep.id}
                  className="flex flex-col justify-between gap-2 rounded-lg border border-border bg-muted/30 p-3"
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
                    <span>Copy endpoint</span>
                  </Button>
                </div>
              ))}
            </div>

            {/* STRICTLY GATED Optional IMAP / SMTP Sidecar Gateway Instructions */}
            {hasLegacyGateways ? (
              <div className="mt-5 rounded-xl border border-primary/25 bg-accent/40 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold text-foreground">
                    Optional IMAP / SMTP Sidecar Gateway
                  </h4>
                  <Badge tone="info">Operator sidecar enabled</Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Connect legacy desktop mail clients using your email address as username and a
                  Device Password generated above.
                </p>
                <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {hasImapGateway ? (
                    <div className="rounded-lg border border-border bg-card p-3 text-xs">
                      <p className="font-semibold text-foreground">Inbound IMAP4rev1</p>
                      <dl className="mt-2 space-y-1 text-muted-foreground">
                        <div className="flex justify-between gap-2">
                          <dt>Host:</dt>
                          <dd className="font-mono text-foreground">{imapGatewayHost}</dd>
                        </div>
                        <div className="flex justify-between gap-2">
                          <dt>Ports:</dt>
                          <dd className="font-mono text-foreground">993 (TLS) / 143 (STARTTLS)</dd>
                        </div>
                        <div className="flex justify-between gap-2">
                          <dt>Username:</dt>
                          <dd className="font-mono text-foreground">{user.email}</dd>
                        </div>
                      </dl>
                    </div>
                  ) : null}
                  {hasSmtpGateway ? (
                    <div className="rounded-lg border border-border bg-card p-3 text-xs">
                      <p className="font-semibold text-foreground">Outbound SMTP Submission</p>
                      <dl className="mt-2 space-y-1 text-muted-foreground">
                        <div className="flex justify-between gap-2">
                          <dt>Host:</dt>
                          <dd className="font-mono text-foreground">{smtpGatewayHost}</dd>
                        </div>
                        <div className="flex justify-between gap-2">
                          <dt>Ports:</dt>
                          <dd className="font-mono text-foreground">465 (TLS) / 587 (STARTTLS)</dd>
                        </div>
                        <div className="flex justify-between gap-2">
                          <dt>Username:</dt>
                          <dd className="font-mono text-foreground">{user.email}</dd>
                        </div>
                      </dl>
                    </div>
                  ) : null}
                </div>
              </div>
            ) : null}
          </Card>
        </div>
      ) : null}

      {/* ================================================================= */}
      {/* TAB 3: MAIL & NOTIFICATIONS                                       */}
      {/* ================================================================= */}
      {activeTab === "mail" ? (
        <div className="space-y-5">
          {/* Signature Editor */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-foreground">Email Signature</h3>
                <p className="mt-1 text-xs text-muted-foreground">
                  Per-mailbox encrypted signature appended in the composer (max 10,000 characters).
                </p>
              </div>
              <Switch
                checked={signatureEnabled}
                onCheckedChange={(checked) => {
                  setSignatureEnabled(checked);
                  void persistMailSettings(
                    { signatureEnabled: checked },
                    checked ? "Email signature enabled." : "Email signature disabled.",
                  );
                }}
                aria-label="Enable email signature"
              />
            </div>
            <div className="mt-4 space-y-3">
              <Select
                label="Mailbox"
                value={signatureMailboxId}
                onChange={(e) => setSignatureMailboxId(e.target.value)}
              >
                {mailboxes.map((mb) => (
                  <option key={mb.id} value={mb.id}>
                    {mb.displayName} ({mb.address})
                  </option>
                ))}
              </Select>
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
                  onClick={() =>
                    void persistMailSettings({}, "Signature saved for selected mailbox.")
                  }
                >
                  Save Signature
                </Button>
              </div>
            </div>
          </Card>

          {/* Out-of-Office Auto-Reply */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-foreground">Out-of-Office Auto-Reply</h3>
                <p className="mt-1 text-xs text-muted-foreground">
                  Rolling 24-hour per-sender deduplication with automatic list, noreply, spam, and
                  calendar loop suppression. Never quotes incoming bodies.
                </p>
              </div>
              <Switch
                checked={oooEnabled}
                onCheckedChange={(checked) => {
                  setOooEnabled(checked);
                  void persistMailSettings(
                    { oooEnabled: checked },
                    checked
                      ? "Out-of-office auto-reply enabled."
                      : "Out-of-office auto-reply paused.",
                  );
                }}
                aria-label="Enable out-of-office auto-reply"
              />
            </div>

            <div className="mt-4 space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Input
                  label="Start date"
                  type="date"
                  value={oooStartDate}
                  onChange={(e) => setOooStartDate(e.target.value)}
                />
                <Input
                  label="End date"
                  type="date"
                  value={oooEndDate}
                  onChange={(e) => setOooEndDate(e.target.value)}
                />
              </div>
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
                  onClick={() =>
                    void persistMailSettings(
                      {},
                      oooEnabled
                        ? `Out-of-office auto-reply scheduled (${oooStartDate} to ${oooEndDate}).`
                        : "Out-of-office settings saved (currently paused).",
                    )
                  }
                >
                  Save Auto-Reply
                </Button>
              </div>
            </div>
          </Card>

          {/* Email Templates CRUD */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <FileText className="size-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">Email Templates</h3>
                  <Badge tone="neutral">{templates.length}</Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Reusable snippets inserted directly from the full-page or docked composer.
                </p>
              </div>
              <Button variant="primary" size="touch" onClick={openNewTemplateModal}>
                <Plus className="size-4" aria-hidden="true" />
                <span>New Template</span>
              </Button>
            </div>

            <div className="mt-4 space-y-2.5">
              {templates.length === 0 ? (
                <EmptyState
                  icon={<FileText className="size-5" aria-hidden="true" />}
                  title="No email templates yet"
                  description="Create reusable replies for client onboarding, support triage, or follow-ups."
                />
              ) : (
                templates.map((tpl) => (
                  <div
                    key={tpl.id}
                    className="flex flex-wrap items-start justify-between gap-3 rounded-lg border border-border bg-muted/35 p-3.5"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-semibold text-foreground">{tpl.name}</p>
                      <p className="text-xs font-medium text-muted-foreground">
                        Subject: {tpl.subject || "(no subject)"}
                      </p>
                      <p className="mt-1 line-clamp-2 text-xs text-muted-foreground">{tpl.body}</p>
                    </div>
                    <div className="flex items-center gap-2">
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
                        onClick={() => void handleDeleteTemplate(tpl)}
                      >
                        <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                        <span>Delete</span>
                      </Button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Card>

          {/* Custom Folders & Labels Manager */}
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
            {/* Custom Folders */}
            <Card className="p-5">
              <div className="flex items-center gap-2">
                <Folder className="size-4 text-primary" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-foreground">Custom Folders</h3>
                <Badge tone="neutral">{customFolders.length}</Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Flat per-mailbox folders shown in the sidebar tree. Deleting a folder moves messages
                back to Inbox.
              </p>

              <form onSubmit={handleAddFolder} className="mt-4 space-y-3">
                <div className="flex gap-2">
                  <Input
                    aria-label="New folder name"
                    value={newFolderName}
                    onChange={(e) => setNewFolderName(e.target.value)}
                    placeholder="Folder name (e.g. Vendors)"
                    containerClassName="flex-1"
                  />
                  <Button type="submit" variant="primary" size="touch">
                    <Plus className="size-4" aria-hidden="true" />
                    <span>Add</span>
                  </Button>
                </div>
                <fieldset
                  className="flex flex-wrap items-center gap-1.5 border-0 p-0"
                  aria-label="Folder color"
                >
                  {SWATCH_COLORS.map((hex) => (
                    <button
                      key={hex}
                      type="button"
                      aria-label={`Select folder color ${hex}`}
                      aria-pressed={newFolderColor === hex}
                      onClick={() => setNewFolderColor(hex)}
                      className={cn(
                        "inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-lg border transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
                        newFolderColor === hex
                          ? "border-foreground bg-accent"
                          : "border-transparent",
                      )}
                    >
                      <span
                        className="block size-5 rounded-full"
                        style={{ backgroundColor: hex }}
                      />
                    </button>
                  ))}
                </fieldset>
              </form>

              <div className="mt-4 space-y-2">
                {customFolders.map((folder, index) => (
                  <div
                    key={folder.id}
                    className="flex items-center justify-between gap-2 rounded-lg border border-border bg-muted/35 px-3 py-2"
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <span
                        className="size-3 shrink-0 rounded-full"
                        style={{ backgroundColor: folder.color }}
                        aria-hidden="true"
                      />
                      <span className="truncate text-sm font-medium text-foreground">
                        {folder.name}
                      </span>
                    </div>
                    <div className="flex items-center gap-1">
                      <Button
                        variant="ghost"
                        size="icon-touch"
                        aria-label={`Move ${folder.name} up`}
                        disabled={index === 0}
                        onClick={() => moveFolder(index, -1)}
                      >
                        <ArrowUp className="size-4" aria-hidden="true" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-touch"
                        aria-label={`Move ${folder.name} down`}
                        disabled={index === customFolders.length - 1}
                        onClick={() => moveFolder(index, 1)}
                      >
                        <ArrowDown className="size-4" aria-hidden="true" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-touch"
                        aria-label={`Delete folder ${folder.name}`}
                        onClick={() => void handleDeleteFolder(folder)}
                      >
                        <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </Card>

            {/* Labels */}
            <Card className="p-5">
              <div className="flex items-center gap-2">
                <Tag className="size-4 text-primary" aria-hidden="true" />
                <h3 className="text-sm font-semibold text-foreground">Labels</h3>
                <Badge tone="neutral">{labels.length} / 200</Badge>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                Many-to-many tags searchable via <code className="font-mono">label:</code> in mail
                search.
              </p>

              <form onSubmit={handleAddLabel} className="mt-4 space-y-3">
                <div className="flex gap-2">
                  <Input
                    aria-label="New label name"
                    value={newLabelName}
                    onChange={(e) => setNewLabelName(e.target.value)}
                    placeholder="Label name (e.g. Priority)"
                    containerClassName="flex-1"
                  />
                  <Button type="submit" variant="primary" size="touch">
                    <Plus className="size-4" aria-hidden="true" />
                    <span>Add</span>
                  </Button>
                </div>
                <fieldset
                  className="flex flex-wrap items-center gap-1.5 border-0 p-0"
                  aria-label="Label color"
                >
                  {SWATCH_COLORS.map((hex) => (
                    <button
                      key={hex}
                      type="button"
                      aria-label={`Select label color ${hex}`}
                      aria-pressed={newLabelColor === hex}
                      onClick={() => setNewLabelColor(hex)}
                      className={cn(
                        "inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-lg border transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
                        newLabelColor === hex
                          ? "border-foreground bg-accent"
                          : "border-transparent",
                      )}
                    >
                      <span
                        className="block size-5 rounded-full"
                        style={{ backgroundColor: hex }}
                      />
                    </button>
                  ))}
                </fieldset>
              </form>

              <div className="mt-4 flex flex-wrap gap-2">
                {labels.map((label) => (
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
                      aria-label={`Delete label ${label.name}`}
                      onClick={() => void handleDeleteLabel(label)}
                    >
                      <Trash2 className="size-3.5 text-muted-foreground" aria-hidden="true" />
                    </Button>
                  </div>
                ))}
              </div>
            </Card>
          </div>

          {/* Mail Rules Builder */}
          <Card className="p-5">
            <div className="flex items-center gap-2">
              <Filter className="size-4 text-primary" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-foreground">Mailbox Automation Rules</h3>
              <Badge tone="neutral">{mailRules.length} rules</Badge>
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              Post-ingest rules evaluated in descending priority (0–1000). Regex matching uses a
              bounded linear-time NFA engine (ReDoS-safe).
            </p>

            <form
              onSubmit={handleAddRule}
              className="mt-4 grid grid-cols-1 gap-3 rounded-xl border border-border bg-muted/30 p-4 md:grid-cols-2 lg:grid-cols-6"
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
                <option value="email">Any Email</option>
                <option value="title">Subject / Title</option>
                <option value="content">Body Content</option>
              </Select>
              <Select
                label="Operator"
                value={newRuleOperator}
                onChange={(e) => setNewRuleOperator(e.target.value as MailRuleRecord["operator"])}
              >
                <option value="contains">contains</option>
                <option value="exact">exact</option>
                <option value="starts_with">starts_with</option>
                <option value="ends_with">ends_with</option>
                <option value="regex">regex (linear NFA)</option>
                <option value="*">* (any)</option>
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
                  onChange={(e) => setNewRuleTargetFolderId(e.target.value)}
                  containerClassName="lg:col-span-2"
                >
                  {customFolders.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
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
                <Button type="submit" variant="primary" size="touch" className="w-full">
                  <Plus className="size-4" aria-hidden="true" />
                  <span>Add Rule</span>
                </Button>
              </div>
            </form>

            <div className="mt-4 space-y-2">
              {mailRules.map((rule) => (
                <div
                  key={rule.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/35 px-3.5 py-3"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-foreground">{rule.name}</span>
                      <Badge tone="neutral">Priority {rule.priority}</Badge>
                      <Badge tone="info">{rule.hitCount} hits</Badge>
                    </div>
                    <p className="mt-0.5 font-mono text-xs text-muted-foreground">
                      IF {rule.field} {rule.operator} &quot;{rule.value}&quot; →{" "}
                      {rule.action === "move_folder"
                        ? `folder:${customFolders.find((f) => f.id === rule.targetFolderId)?.name ?? rule.targetFolderId}`
                        : rule.action}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Switch
                      checked={rule.enabled}
                      onCheckedChange={(checked) =>
                        setMailRules((prev) =>
                          prev.map((r) => (r.id === rule.id ? { ...r, enabled: checked } : r)),
                        )
                      }
                      aria-label={`Toggle rule ${rule.name}`}
                    />
                    <Button
                      variant="ghost"
                      size="icon-touch"
                      aria-label={`Delete rule ${rule.name}`}
                      onClick={() => void handleDeleteRule(rule)}
                    >
                      <Trash2 className="size-4 text-destructive" aria-hidden="true" />
                    </Button>
                  </div>
                </div>
              ))}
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
                    setSpamFilterEnabled(checked);
                    void persistMailSettings(
                      { spamFilterEnabled: checked },
                      "Spam filtering preference saved.",
                    );
                  }}
                  label="Multi-signal spam scoring & per-mailbox Naive Bayes"
                  description="Evaluates trusted edge SPF/DKIM/DMARC, phishing heuristics, and your Spam/Not-Spam training."
                />
              </div>
              <div className="py-3">
                <Switch
                  checked={autoMoveHighSpam}
                  onCheckedChange={(checked) => {
                    setAutoMoveHighSpam(checked);
                    void persistMailSettings(
                      { autoMoveHighSpam: checked },
                      "High-score spam routing preference saved.",
                    );
                  }}
                  label="Auto-move high-score spam (≥ 70) to Spam folder"
                  description="Uncheck to keep flagged messages in Inbox with a warning banner."
                />
              </div>
              <div className="py-3">
                <Switch
                  checked={conversationViewEnabled}
                  onCheckedChange={(checked) => {
                    setConversationViewEnabled(checked);
                    void persistMailSettings(
                      { conversationViewEnabled: checked },
                      "Conversation grouping preference saved.",
                    );
                  }}
                  label="Conversation thread grouping"
                  description="Groups replies within the same mailbox via In-Reply-To and References headers."
                />
              </div>
              <div className="py-3">
                <Switch
                  checked={keyboardShortcutsEnabled}
                  onCheckedChange={(checked) => {
                    setKeyboardShortcutsEnabled(checked);
                    void persistMailSettings(
                      { keyboardShortcutsEnabled: checked },
                      "Keyboard shortcuts preference saved.",
                    );
                  }}
                  label="Workspace keyboard shortcuts"
                  description="Enable Cmd/Ctrl+K command palette, C to compose, J/K navigation, and / search."
                />
              </div>
              <div className="py-3 last:pb-0">
                <Switch
                  checked={blockRemoteImages}
                  onCheckedChange={(checked) => {
                    setBlockRemoteImages(checked);
                    void persistMailSettings(
                      { blockRemoteImages: checked },
                      "Remote image privacy preference saved.",
                    );
                  }}
                  label="Block remote images by default"
                  description="Prevents pixel tracking; opt-in per message loads images through the SSRF-safe proxy."
                />
              </div>
            </div>
          </Card>

          {/* PWA Push Notifications */}
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <BellRing className="size-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">PWA Push Notifications</h3>
                  <Badge tone={push.configured ? "success" : "warning"}>
                    {push.configured ? "VAPID ready" : "VAPID key pending"}
                  </Badge>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Cloudflare Workers-native Web Crypto VAPID delivery with active-tab suppression
                  and automatic stale-endpoint pruning (max{" "}
                  {MAIL_LIMITS.maxPushSubscriptionsPerUser} devices per user).
                </p>
              </div>
              <Button variant="primary" size="touch" onClick={() => void handleEnableDevicePush()}>
                <BellRing className="size-4" aria-hidden="true" />
                <span>Enable Push on This Device</span>
              </Button>
            </div>

            <div className="mt-4 space-y-2">
              {pushDevices.length === 0 ? (
                <EmptyState
                  icon={<BellRing className="size-5" aria-hidden="true" />}
                  title="No push-subscribed devices"
                  description="Enable notifications to receive new-mail, mention, DM, and incoming-call alerts."
                />
              ) : (
                pushDevices.map((dev) => (
                  <div
                    key={dev.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/35 px-3.5 py-2.5"
                  >
                    <div>
                      <p className="text-sm font-medium text-foreground">{dev.label}</p>
                      <p className="font-mono text-xs text-muted-foreground">
                        {dev.endpointHost} · Subscribed {dev.subscribedAt}
                      </p>
                    </div>
                    <Button
                      variant="outline"
                      size="touch"
                      onClick={() => void handleUnsubscribePush(dev)}
                    >
                      Unsubscribe
                    </Button>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      ) : null}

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
        title="Enroll Passkey (WebAuthn)"
        description="Register a platform authenticator or FIDO2 roaming security key for passwordless login and step-up MFA."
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
          <div className="flex justify-end gap-2 pt-2">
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
        description="Add this key to your authenticator app, then enter the 6-digit code to activate TOTP and generate 8 recovery codes."
        size="sm"
      >
        <form onSubmit={handleVerifyTotpEnroll} className="space-y-4">
          <div className="rounded-lg border border-border bg-muted/40 p-3.5 text-xs">
            <p className="font-medium text-foreground">Manual Setup Key (Base32)</p>
            <code className="mt-1.5 block font-mono text-sm tracking-wider text-primary">
              {totpSetupSecret}
            </code>
          </div>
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
          <div className="flex justify-end gap-2 pt-1">
            <Button variant="outline" size="touch" onClick={() => setTotpModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch" disabled={totpLoading}>
              {totpLoading ? "Verifying…" : "Verify & Activate"}
            </Button>
          </div>
        </form>
      </Modal>

      {/* Mint Agent API Key Modal */}
      <Modal
        open={apiKeyModalOpen}
        onClose={() => setApiKeyModalOpen(false)}
        title="Mint Agent API Key"
        description="Select explicit finite scopes (no wildcards) and explicitly choose allowed mailboxes."
        size="lg"
      >
        <form onSubmit={handleCreateApiKey} className="space-y-5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Key name"
              required
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
              placeholder="personal-harness MCP runner"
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
              <span className="text-xs font-semibold text-foreground">
                Mailbox Allowlist (Default-Deny)
              </span>
              <Badge tone={newKeyMailboxes.length === 0 ? "warning" : "success"}>
                {newKeyMailboxes.length === 0
                  ? "Default-deny: 0 mailboxes selected"
                  : `${newKeyMailboxes.length} mailbox(es) granted`}
              </Badge>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {mailboxes.map((mb) => {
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

          {/* Explicit finite scopes from @tower/contracts */}
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-foreground">
                Explicit Finite Scopes ({newKeyScopes.length} / {TOWER_SCOPES.length} selected)
              </span>
              <span className="text-xs text-muted-foreground">Zero wildcard scopes permitted</span>
            </div>
            <div className="space-y-3">
              {SCOPE_GROUPS.map((group) => (
                <div key={group.title} className="rounded-lg border border-border bg-muted/25 p-3">
                  <p className="mb-2 text-xs font-semibold text-foreground">{group.title}</p>
                  <div className="flex flex-wrap gap-2">
                    {group.scopes.map((scope) => {
                      const checked = newKeyScopes.includes(scope);
                      return (
                        <label
                          key={scope}
                          className={cn(
                            "inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border px-3 text-xs font-mono transition-colors duration-150",
                            checked
                              ? "border-primary bg-accent text-primary font-medium"
                              : "border-border bg-background text-muted-foreground hover:text-foreground",
                          )}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleNewKeyScope(scope)}
                            className="size-4 accent-primary"
                          />
                          <span>{scope}</span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" size="touch" onClick={() => setApiKeyModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch">
              Mint Key
            </Button>
          </div>
        </form>
      </Modal>

      {/* Narrow OAuth 2.1 Consent Modal */}
      <Modal
        open={Boolean(narrowingConsent)}
        onClose={() => setNarrowingConsentId(null)}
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
                    const mb = mailboxes.find((m) => m.id === mbId);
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

            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" size="touch" onClick={() => setNarrowingConsentId(null)}>
                Cancel
              </Button>
              <Button variant="primary" size="touch" onClick={handleSaveNarrowConsent}>
                Apply Narrowed Consent
              </Button>
            </div>
          </div>
        ) : null}
      </Modal>

      {/* Template Create/Edit Modal */}
      <Modal
        open={templateModalOpen}
        onClose={() => setTemplateModalOpen(false)}
        title={editingTemplateId ? "Edit Email Template" : "New Email Template"}
        description="Templates are stored encrypted per mailbox and available in the composer."
        size="md"
      >
        <form onSubmit={handleSaveTemplate} className="space-y-3.5">
          <Input
            label="Template name"
            required
            value={templateName}
            onChange={(e) => setTemplateName(e.target.value)}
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
            onChange={(e) => setTemplateBody(e.target.value)}
            placeholder="Hi there, ..."
          />
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" size="touch" onClick={() => setTemplateModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch">
              {editingTemplateId ? "Save Changes" : "Create Template"}
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}

export default SettingsConnectionsView;
