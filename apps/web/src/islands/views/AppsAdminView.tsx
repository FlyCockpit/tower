import {
  type DnsRecordStatusView,
  type DomainDnsStatusView,
  type IdpAppView,
  type MfaPolicy,
  PRESET_ROLES,
  type PresetRole,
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
  Activity,
  AlertTriangle,
  Archive,
  Bell,
  Check,
  CheckCircle2,
  Cloud,
  Copy,
  Database,
  Download,
  ExternalLink,
  Eye,
  FileCode2,
  Fingerprint,
  Globe,
  Hash,
  KeyRound,
  Lock,
  Mail,
  MailCheck,
  Palette,
  Pencil,
  Play,
  Plus,
  Power,
  RefreshCw,
  RotateCw,
  Search,
  Send,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Smartphone,
  Terminal,
  Trash2,
  Upload,
  Users,
  X,
  XCircle,
} from "lucide-react";
import {
  type ChangeEvent,
  type SyntheticEvent,
  useCallback,
  useEffect,
  useMemo,
  useState,
} from "react";
import { buildWorkspacePath, isModifiedLinkClick } from "../../lib/workspace-routes.ts";
import { getOrpcErrorMessage, towerRpc } from "../lib/orpc-client.ts";
import { PrincipalAutocomplete, type PrincipalOption } from "./PrincipalAutocomplete.tsx";

export type AdminTab = "overview" | "users" | "mailboxes" | "domains" | "security" | "compliance";

const ADMIN_TAB_LINK_BASE_CLASS =
  "inline-flex min-h-11 shrink-0 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-lg px-3.5 text-sm font-medium no-underline transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring";
const ADMIN_TAB_LINK_ACTIVE_CLASS = "bg-card text-foreground shadow-xs ring-1 ring-border";
const ADMIN_TAB_LINK_INACTIVE_CLASS =
  "text-muted-foreground hover:bg-background/60 hover:text-foreground";
type NotifyTone = "success" | "error" | "info" | "warning";
type NotifyFn = (msg: string, tone?: NotifyTone) => void;

// ==================== SHARED LIVE API TYPES ====================

interface AuditLogEntryItem {
  seq: number;
  actor: string;
  agentId: string | null;
  action: string;
  target: string;
  outcome: string;
  chainHash: string;
  createdAt: string;
}

interface AuditChainVerification {
  chainValid: boolean;
  count: number;
  brokenAtSeq?: number;
  verifiedAt?: string;
}

interface AuditResponsePayload {
  valid?: boolean;
  chainValid?: boolean;
  count?: number;
  entryCount?: number;
  brokenAtSeq?: number;
  verifiedAt?: string;
  checkpoint?: {
    chainValid?: boolean;
    entryCount?: number;
    lastVerifiedSeq?: number;
    verifiedAt?: string;
  } | null;
  auditChain?: {
    valid?: boolean;
    count?: number;
    brokenAtSeq?: number;
    verifiedAt?: string;
  } | null;
  entries?: Array<{
    seq: number;
    actorPseudonym?: string;
    actor?: string;
    agentId?: string | null;
    action: string;
    target: string;
    outcome: string;
    chainHash: string;
    createdAt: string;
  }>;
}

interface AdminCheckItem {
  id: string;
  label: string;
  status: string;
  detail: string;
}

interface UnknownSendJobItem {
  id: string;
  mailboxId: string;
  messageId: string | null;
  status: string;
  transportId: string | null;
  attempts: number;
  maxAttempts: number;
  lastError: string | null;
  providerMessageId: string | null;
  createdAt: string;
  updatedAt: string;
}

interface DeadLetterJobItem {
  id: string;
  queueName: string;
  payloadJson: string;
  errorMessage: string;
  status: "pending" | "redriven" | "cancelled";
  resolvedByUserId: string | null;
  resolvedAt: string | null;
  createdAt: string;
}

interface AdminUserItem {
  id: string;
  email: string;
  displayName: string;
  role: string;
  disabled: boolean;
  idpManaged: boolean;
  isBootstrapAdmin?: boolean;
  mfaRequired?: boolean;
  directoryOptIn: boolean;
  createdAt: string;
}

interface EffectiveCapabilitiesItem {
  userId: string;
  email: string;
  role: string;
  rank: number;
  isBootstrapAdmin: boolean;
  disabled: boolean;
  idpManaged: boolean;
  scopes: string[];
  managedDomains: Array<{ id: string; hostname: string; status: string }>;
  managedMailboxes: Array<{
    id: string;
    localPart: string;
    domainId: string;
    ownerUserId: string;
    disabled: boolean;
  }>;
  mfa: {
    required: boolean;
    totpEnabled: boolean;
    passkeyCount: number;
    enrolled: boolean;
  };
}

interface AuditEd25519CheckpointItem {
  id: string;
  lastSeq: number;
  chainHash: string;
  publicKeyB64: string;
  signatureB64: string;
  r2Key: string;
  createdAt: string;
}

interface CloudflareDnsRecordItem {
  id?: string;
  type: string;
  name: string;
  content: string;
  ttl?: number;
  priority?: number;
  proxied?: boolean;
}

interface CloudflareDnsProvisionResponse {
  status: "provisioned" | "partial" | "conflict";
  zoneId: string | null;
  records: CloudflareDnsRecordItem[];
  priorRecords: CloudflareDnsRecordItem[];
  conflicts: CloudflareDnsRecordItem[];
  errors: string[];
  snapshotId: string;
  message?: string;
}

interface InboundFeedbackQuarantineItem {
  id: string;
  kind: "dsn" | "arf";
  domainHostname: string;
  recipientEmail: string;
  reporterEmail: string;
  rawR2Key: string;
  summary: Record<string, unknown>;
  status: "quarantined" | "applied" | "rejected";
  reviewedByUserId: string | null;
  createdAt: string;
}

interface TransactionalCredentialItem {
  id: string;
  accountId: string;
  label: string;
  kind: "http" | "smtp";
  prefix: string;
  allowSendLogs: boolean;
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

interface TransactionalSendLogItem {
  id: string;
  accountId: string;
  credentialId: string | null;
  fromAddress: string;
  toCount: number;
  to?: string;
  subject?: string;
  status: string;
  transportKind: string;
  errorMessage: string | null;
  createdAt: string;
}

interface UpstreamSsoGroupBindingItem {
  id: string;
  providerId: string;
  externalGroup: string;
  targetType: "role" | "mailbox" | "calendar" | "address_book";
  targetId: string;
  accessLevel: string;
  createdAt: string;
}

interface EmergencyRevokeAllSummary {
  keptCurrentSession: boolean;
  usersUpdated: number;
  sessionsRevoked: number;
  apiKeysRevoked: number;
  idpTokensRevoked: number;
  idpAuthCodesRevoked: number;
  scimTokensRevoked: number;
  agentCredentialsRevoked: number;
  transactionalCredentialsRevoked: number;
}

interface AdminInviteItem {
  id: string;
  email: string;
  displayName: string;
  role: string;
  status: "pending" | "accepted" | "expired";
  expiresAt: string;
  acceptedAt: string | null;
  createdAt: string;
}

interface AdminMailboxItem {
  id: string;
  ownerUserId: string;
  domainId: string;
  localPart: string;
  primaryAddress: string;
  displayName: string;
  kind: "personal" | "shared";
  mirrorAllDomains: boolean;
  disabled: boolean;
  storageUsedBytes: number;
  storageQuotaBytes: number;
  createdAt: string;
}

interface MailboxAliasItem {
  id: string;
  mailboxId: string;
  domainId: string;
  localPart: string;
  address: string;
  mirrored: boolean;
  createdAt: string;
}

interface MailboxGrantItem {
  id: string;
  mailboxId: string;
  granteeType: string;
  granteeId: string;
  permission: string;
  grantedByUserId: string;
  createdAt: string;
}

interface AdminAgentItem {
  id: string;
  displayName: string;
  handle: string;
  paused?: boolean;
  status?: string;
}

interface ManagedDomainItem {
  id: string;
  hostname: string;
  status: "pending" | "active" | "disabled" | "deleting";
  inboundEnabled: boolean;
  outboundEnabled: boolean;
  defaultTransportId: string | null;
  dkimSelector: string;
  dnsAuditJson: string;
  createdAt: string;
}

interface DomainRuleItem {
  id: string;
  domainId: string;
  priority: number;
  matchField: string;
  matchOperator: string;
  matchValue: string;
  action: string;
  actionTarget: string | null;
  keepCopy: boolean;
  rejectReason: string | null;
  enabled: boolean;
  hitCount: number;
  createdAt: string;
}

interface DistributionListItem {
  id: string;
  domainId: string;
  localPart: string;
  address: string;
  displayName: string;
  visibility: string;
  sendPolicy: string;
  disabled: boolean;
  memberCount: number;
  members: Array<{ memberType: string; memberValue: string; canSend: boolean }>;
  createdAt: string;
}

interface OutboundTransportItem {
  id: string;
  name: string;
  kind: "edge_email" | "aws_ses" | "resend";
  config: Record<string, unknown>;
  secretRef: string | null;
  hasCredentials: boolean;
  hasWebhookSecret: boolean;
  isDefault: boolean;
  enabled: boolean;
  dataResidencyAccepted: boolean;
  createdAt: string;
}

interface TransactionalAccountItem {
  id: string;
  name: string;
  ownerUserId: string;
  approvedFrom: string[];
  transportId: string | null;
  rateLimitPerMinute: number;
  dailyQuota: number;
  sentToday: number;
  disabled: boolean;
  createdAt: string;
}

interface SuppressionItem {
  id: string;
  email: string;
  reason: string;
  source: string;
  expiresAt: string | null;
  createdAt: string;
}

interface DmarcSourceRecordItem {
  sourceIp: string;
  count: number;
  disposition: string;
  dkimPass: boolean;
  spfPass: boolean;
  aligned: boolean;
  headerFrom?: string;
  envelopeFrom?: string;
}

interface DmarcReportItem {
  id: string;
  domain: string;
  orgName: string;
  reportId: string;
  totalMessages: number;
  passedSpf: number;
  passedDkim: number;
  policy: string;
  summary?: {
    totalMessages: number;
    alignedMessages: number;
    failedMessages: number;
    dkimPassMessages: number;
    spfPassMessages: number;
    alignmentRate: number;
    uniqueSourceIps: number;
  } | null;
  records?: DmarcSourceRecordItem[];
  receivedAt: string;
}

interface DmarcQuarantineItem {
  id: string;
  domainHostname: string;
  rawR2Key: string;
  reason: string;
  status: "quarantined" | "rejected" | "accepted";
  reviewedByUserId: string | null;
  createdAt: string;
}

interface WebhookSubscriptionItem {
  id: string;
  url: string;
  events: string[];
  includeBody: boolean;
  mailboxId: string | null;
  enabled: boolean;
  failureCount: number;
  createdAt: string;
}

interface WebhookDeliveryItem {
  id: string;
  eventType: string;
  status: string;
  attempts: number;
  httpStatus: number | null;
  lastError: string | null;
  deliveredAt: string | null;
  createdAt: string;
}

interface UpstreamSsoProviderItem {
  id: string;
  name: string;
  protocol: "oidc" | "saml2";
  issuerUrl: string;
  clientId: string | null;
  hasClientSecret: boolean;
  jwksUri: string | null;
  hasSamlMetadataXml: boolean;
  samlCerts: string[];
  enabled: boolean;
  autoProvision: boolean;
  createdAt: string;
}

interface ScimTokenItem {
  id: string;
  name: string;
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

interface ScimMappingItem {
  id: string;
  scimGroupId: string;
  targetType: string;
  targetId: string;
  permission: string;
  createdAt: string;
}

interface IpAllowlistItem {
  id: string;
  scopeType: string;
  scopeId: string;
  cidr: string;
  description: string;
  enabled: boolean;
  createdAt: string;
}

interface SiemDestinationItem {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  lastSeqDelivered: number;
  lastDeliveredAt: string | null;
  failureCount: number;
  createdAt: string;
}

interface SiemDeliveryItem {
  id: string;
  destinationId: string;
  fromSeq: number;
  toSeq: number;
  status: string;
  httpStatus: number | null;
  attempts: number;
  lastError: string | null;
  createdAt: string;
}

interface AnomalyRuleItem {
  id: string;
  name: string;
  metric: string;
  threshold: number;
  windowMinutes: number;
  severity: "low" | "medium" | "high" | "critical";
  enabled: boolean;
  createdAt: string;
}

interface SecurityAlertItem {
  id: string;
  ruleId: string | null;
  severity: "low" | "medium" | "high" | "critical";
  title: string;
  details: Record<string, unknown>;
  status: "open" | "acknowledged" | "resolved";
  createdAt: string;
}

interface DlpPolicyItem {
  id: string;
  name: string;
  scopeType: "org" | "domain" | "mailbox";
  scopeId: string;
  rules: Array<Record<string, unknown>>;
  verdict: "block" | "require-approval" | "warn" | "allow";
  enabled: boolean;
  priority: number;
  createdAt: string;
}

interface DlpReviewItem {
  id: string;
  policyId: string | null;
  sendJobId: string | null;
  mailboxId: string | null;
  submittedByUserId: string;
  status: "pending" | "approved" | "rejected" | "invalidated";
  matchedRules: string[];
  reviewerUserId: string | null;
  reviewerNote: string | null;
  contentHash: string;
  createdAt: string;
}

interface RetentionPolicyItem {
  id: string;
  name: string;
  scopeType: "org" | "domain" | "mailbox";
  scopeId: string;
  targetKind: "general" | "spam_trash";
  retainDays: number;
  enabled: boolean;
  createdAt: string;
}

interface RetentionPreviewResult {
  policyId: string;
  matchingCount: number;
  eligibleForPurgeCount: number;
  protectedByHoldCount: number;
  cutoffIso: string;
}

interface LegalHoldItem {
  id: string;
  name: string;
  scopeType: "org" | "mailbox" | "query" | "message";
  scopeId: string;
  queryText: string | null;
  reason: string;
  status: "active" | "released";
  createdAt: string;
}

interface WormEntryItem {
  id: string;
  direction: "inbound" | "outbound";
  mailboxId: string;
  messageId: string;
  r2Key: string;
  contentSha256: string;
  manifestHash: string;
  sizeBytes: number;
  createdAt: string;
}

interface KekVersionItem {
  versionId: string;
  status: "active" | "decrypt_only" | "retired";
  algorithm: string;
  activatedAt: string;
  retiredAt: string | null;
}

interface KekRotationJobItem {
  id: string;
  fromVersion: string;
  toVersion: string;
  status: "running" | "completed" | "failed";
  totalMailboxes: number;
  rotatedMailboxes: number;
  lastError: string | null;
  createdAt: string;
  completedAt: string | null;
}

interface EdiscoveryCaseItem {
  id: string;
  name: string;
  description: string;
  status: "open" | "sealed" | "closed";
  custodianMailboxIds: string[];
  createdAt: string;
}

interface EdiscoverySnapshotItem {
  id: string;
  caseId: string;
  queryText: string;
  legalHoldId: string | null;
  messageCount: number;
  createdAt: string;
}

interface EdiscoveryExportItem {
  id: string;
  caseId: string;
  snapshotId: string;
  format: "ndjson" | "mbox" | "eml";
  omitContent: boolean;
  status: "pending" | "ready" | "expired" | "destroyed";
  manifestSha256: string;
  messageCount: number;
  sizeBytes: number;
  expiresAt: string;
  createdAt: string;
}

interface DsarRequestItem {
  id: string;
  kind: "access" | "erasure";
  subjectEmail: string;
  status: "pending" | "completed" | "failed";
  exportR2Key: string | null;
  manifestSha256: string | null;
  completedAt: string | null;
  createdAt: string;
}

interface DeletionLedgerItem {
  id: string;
  dsarRequestId: string;
  entityType: string;
  entityId: string;
  addressHmac: string;
  reason: string;
  signatureHex: string;
  createdAt: string;
}

interface ErasedReservationItem {
  addressHmac: string;
  dsarRequestId: string;
  releasedAt: string | null;
  releasedByUserId: string | null;
  createdAt: string;
}

interface BackupRunItem {
  id: string;
  kind: "manual" | "scheduled";
  status: "running" | "completed" | "verified" | "failed";
  manifestKey: string;
  manifestSha256: string;
  chunkCount: number;
  rowCount: number;
  totalBytes: number;
  verifiedAt: string | null;
  createdAt: string;
}

interface BackupScheduleItem {
  enabled: boolean;
  cadence: "daily" | "weekly" | "monthly";
  hourUtc: number;
  retentionCount: number;
  lastRunAt: string | null;
}

interface FtsRebuildJobItem {
  id: string;
  targetSlot: "a" | "b";
  status: "running" | "completed" | "failed";
  processedCount: number;
  totalCount: number;
  lastError: string | null;
  createdAt: string;
  completedAt: string | null;
}

interface FtsStatusItem {
  activeSlot: "a" | "b";
  rebuildingSlot: "a" | "b" | null;
  lastRebuiltAt: string | null;
  indexedCount: number;
  recentJobs: FtsRebuildJobItem[];
}

interface WorkspaceSettingsItem {
  appName: string;
  logoR2Key: string | null;
  logoMimeType: string | null;
  primaryDomain: string;
  wormJournalingEnabled: boolean;
  sendingLimitPerMinute: number;
  sendingLimitPerHour: number;
  sendingLimitPerDay: number;
  defaultStorageQuotaBytes: number;
  gdprDsarEnabled: boolean;
  updatedAt: string;
}

interface AppsAdminViewProps {
  mode: "apps" | "admin";
  activeTab?: AdminTab;
  onSelectTab?: (tab: AdminTab) => void;
  primaryDomain?: string;
  currentUserId?: string;
  idpApps: IdpAppView[];
  mfaMethods: string[];
  adminChecks: AdminCheckItem[];
  auditChain?: { valid: boolean; count: number; brokenAtSeq?: number } | null;
  push?: {
    configured: boolean;
    vapidPublicKey: string | null;
    subscriptionCount: number;
  };
  optionalGateways?: {
    imapHost: string | null;
    smtpHost: string | null;
  };
  auditLog: AuditLogEntryItem[];
  onRefresh?: () => Promise<void> | void;
  onNotify: NotifyFn;
}

// ==================== HELPERS ====================

const WEBHOOK_EVENT_OPTIONS = [
  "message.inbound",
  "message.outbound",
  "message.failed",
  "message.suppressed",
  "webhook.test",
  "chat.mention",
  "chat.dm",
  "chat.message",
] as const;

const MAILBOX_PERMISSIONS = [
  "read",
  "write",
  "send_as",
  "send_on_behalf",
  "full_access",
  "manage",
] as const;

function pluralize(count: number, singular: string, plural = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : plural}`;
}

const ROLE_LABELS: Record<string, string> = {
  user: "Member",
  helpdesk: "Helpdesk",
  mail_admin: "Mail Admin",
  super_admin: "Super Admin",
  compliance_manager: "Compliance Manager",
  hold_manager: "Legal Hold Manager",
  dsar_operator: "DSAR Operator",
  dlp_reviewer: "DLP Reviewer",
};

function formatRoleLabel(role: string): string {
  return ROLE_LABELS[role] ?? role.replace(/_/g, " ");
}

const HIGH_PRIVILEGE_ROLES = new Set(["super_admin", "compliance_manager", "mail_admin"]);

const MAILBOX_PERMISSION_LABELS: Record<string, string> = {
  read: "Read",
  write: "Read & Write",
  send_as: "Send As",
  send_on_behalf: "Send on Behalf",
  full_access: "Full Access",
  manage: "Manage Access",
};

function formatMailboxPermission(perm: string): string {
  return MAILBOX_PERMISSION_LABELS[perm] ?? perm.replace(/_/g, " ");
}

const DLP_MATCHER_LABELS: Record<string, string> = {
  luhn_credit_card: "Credit card number (Luhn)",
  iban: "IBAN bank account",
  literal: "Exact text match",
  bounded_regex: "Regex pattern",
  recipient_domain: "Recipient domain",
};

const DLP_VERDICT_LABELS: Record<string, string> = {
  "require-approval": "Require approval",
  block: "Block",
  warn: "Warn",
  allow: "Allow",
};

const ANOMALY_METRIC_LABELS: Record<string, string> = {
  failed_logins_ip: "Failed sign-ins (per IP)",
  failed_logins_global: "Failed sign-ins (workspace)",
  send_volume_spike: "Outbound volume spike",
  off_hours_api_key: "Off-hours API key use",
  bulk_export: "Bulk data export",
};

const SUPPRESSION_REASON_LABELS: Record<string, string> = {
  manual_admin: "Added by admin",
  hard_bounce: "Hard bounce",
  complaint: "Spam complaint",
  soft_bounce_threshold: "Repeated soft bounces",
};

const DOMAIN_OPERATOR_LABELS: Record<string, string> = {
  exact: "Exact match",
  contains: "Contains",
  starts_with: "Starts with",
  ends_with: "Ends with",
  wildcard: "Wildcard (*)",
  regex: "Regex pattern",
};

const RETENTION_TARGET_LABELS: Record<string, string> = {
  general: "All mailboxes (min 30 days)",
  spam_trash: "Spam & Trash",
};

const SCIM_TARGET_TYPE_LABELS: Record<string, string> = {
  role: "Workspace role",
  mailbox: "Mailbox",
  channel: "Chat channel",
  idp_app: "SSO application",
  calendar: "Calendar",
  address_book: "Address book",
};

const MFA_POLICY_LABELS: Record<string, string> = {
  "passkey-required": "Passkey required",
  "mfa-required": "MFA required",
  optional: "Optional MFA",
};

const CLIENT_TYPE_LABELS: Record<string, string> = {
  confidential: "Confidential",
  public: "Public (PKCE)",
};

const STEP_UP_ACTION_LABELS: Record<string, string> = {
  emergency_revoke_all: "emergency workspace credential revocation",
  "backups.download": "encrypted backup download",
};

async function apiJson<T>(
  url: string,
  init?: RequestInit,
): Promise<{ ok: boolean; status: number; data: T | null; error: string | null }> {
  try {
    const res = await fetch(url, init);
    const data = (await res.json().catch(() => null)) as
      | (T & { error?: string; message?: string })
      | null;
    if (!res.ok) {
      return {
        ok: false,
        status: res.status,
        data,
        error: data?.error ?? data?.message ?? `Request failed (${res.status})`,
      };
    }
    return { ok: true, status: res.status, data, error: null };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      data: null,
      error: err instanceof Error ? err.message : "Network error",
    };
  }
}

function formatBytes(bytes: number | null | undefined): string {
  const n = typeof bytes === "number" && Number.isFinite(bytes) ? bytes : 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function shortTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  return iso.length >= 16 ? iso.slice(0, 16).replace("T", " ") : iso;
}

function parseDnsAuditJson(raw: string): DomainDnsStatusView | null {
  if (!raw || raw.trim() === "" || raw.trim() === "{}") return null;
  try {
    const parsed = JSON.parse(raw) as Partial<DomainDnsStatusView>;
    if (parsed && typeof parsed.mx === "string" && Array.isArray(parsed.records)) {
      return parsed as DomainDnsStatusView;
    }
    return null;
  } catch {
    return null;
  }
}

function dnsStateTone(
  state: string | undefined,
): "success" | "warning" | "destructive" | "neutral" {
  if (state === "verified" || state === "pass") return "success";
  if (state === "mismatch") return "destructive";
  if (state === "missing" || state === "pending") return "warning";
  return "neutral";
}

function dnsRemediationHint(rec: DnsRecordStatusView): string {
  if (rec.state === "verified") {
    return "Record verified in public DNS.";
  }
  if (rec.type === "MX") {
    return `Publish an MX record on ${rec.name} pointing to ${rec.expectedValue} so inbound Cloudflare Email Routing delivers mail to Tower.`;
  }
  if (rec.name.startsWith("_dmarc.")) {
    return `Add a TXT record at ${rec.name} with "${rec.expectedValue}" to enforce DMARC alignment and receive aggregate reports.`;
  }
  if (rec.name.includes("._domainkey.")) {
    return `Publish the DKIM public key TXT record at ${rec.name} starting with "v=DKIM1; ..." matching your outbound signing selector.`;
  }
  return `Ensure exactly one SPF TXT record exists at ${rec.name} (e.g. "${rec.expectedValue}") with no duplicate v=spf1 entries.`;
}

function formatDnsObservedValue(val: string): string {
  return val.replace(/\bp=([^;\s]{49,})/g, (_match, key: string) => {
    return `p=${key.slice(0, 16)}…${key.slice(-10)}`;
  });
}

function extractAuditVerification(data: AuditResponsePayload): AuditChainVerification | null {
  if (typeof data.chainValid === "boolean") {
    return {
      chainValid: data.chainValid,
      count:
        typeof data.count === "number"
          ? data.count
          : typeof data.entryCount === "number"
            ? data.entryCount
            : (data.entries?.length ?? 0),
      brokenAtSeq: data.brokenAtSeq,
      verifiedAt: data.verifiedAt ?? data.checkpoint?.verifiedAt,
    };
  }
  if (typeof data.valid === "boolean") {
    return {
      chainValid: data.valid,
      count:
        typeof data.count === "number"
          ? data.count
          : typeof data.entryCount === "number"
            ? data.entryCount
            : (data.entries?.length ?? 0),
      brokenAtSeq: data.brokenAtSeq,
      verifiedAt: data.verifiedAt ?? data.checkpoint?.verifiedAt,
    };
  }
  if (data.checkpoint && typeof data.checkpoint.chainValid === "boolean") {
    return {
      chainValid: data.checkpoint.chainValid,
      count:
        typeof data.checkpoint.entryCount === "number"
          ? data.checkpoint.entryCount
          : (data.checkpoint.lastVerifiedSeq ?? 0),
      verifiedAt: data.checkpoint.verifiedAt,
    };
  }
  if (data.auditChain && typeof data.auditChain.valid === "boolean") {
    return {
      chainValid: data.auditChain.valid,
      count: typeof data.auditChain.count === "number" ? data.auditChain.count : 0,
      brokenAtSeq: data.auditChain.brokenAtSeq,
      verifiedAt: data.auditChain.verifiedAt,
    };
  }
  return null;
}

async function copyToClipboard(text: string, label: string, onNotify: NotifyFn) {
  try {
    await navigator.clipboard.writeText(text);
    onNotify(`Copied ${label} to clipboard.`, "success");
  } catch {
    onNotify(`Copy failed — select and copy ${label} manually.`, "warning");
  }
}

const IDP_SCOPE_PRESETS = [
  "openid",
  "profile",
  "email",
  "groups",
  "roles",
  "offline_access",
  "mail:read",
  "mail:send",
  "calendar:read",
  "chat:read",
] as const;

function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const mod = padded.length % 4;
  const full = mod === 0 ? padded : `${padded}${"=".repeat(4 - mod)}`;
  const binary = atob(full);
  const buf = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function encodeBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function isSafeExternalHttpUrl(raw: string | null | undefined): boolean {
  if (!raw) return false;
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function OneTimeSecretBanner({
  title,
  value,
  secondaryLabel,
  secondaryValue,
  onDismiss,
  onNotify,
}: {
  title: string;
  value: string;
  secondaryLabel?: string;
  secondaryValue?: string;
  onDismiss: () => void;
  onNotify: NotifyFn;
}) {
  const [hasCopied, setHasCopied] = useState(false);
  const [confirmingDismiss, setConfirmingDismiss] = useState(false);

  async function handleCopy(text: string, label: string) {
    await copyToClipboard(text, label, onNotify);
    setHasCopied(true);
    setConfirmingDismiss(false);
  }

  function handleDismissClick() {
    if (hasCopied || confirmingDismiss) {
      onDismiss();
    } else {
      setConfirmingDismiss(true);
    }
  }

  return (
    <div className="rounded-xl border border-state-warning/40 bg-state-warning-bg p-3.5 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1 space-y-1.5">
          <p className="font-semibold text-foreground">{title} — copy now, shown once</p>
          <p className="text-[11px] text-muted-foreground">
            Save this secret securely now — it cannot be viewed again after closing this banner.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <code className="max-w-full break-all rounded bg-background px-2 py-1 font-mono text-[11px] text-foreground">
              {value}
            </code>
            <Button variant="outline" size="touch" onClick={() => void handleCopy(value, title)}>
              {hasCopied ? (
                <Check className="size-3.5 text-state-success" aria-hidden="true" />
              ) : (
                <Copy className="size-3.5" aria-hidden="true" />
              )}
              <span>{hasCopied ? "Copied" : "Copy"}</span>
            </Button>
          </div>
          {secondaryLabel && secondaryValue ? (
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <span className="text-muted-foreground">{secondaryLabel}:</span>
              <code className="max-w-full break-all rounded bg-background px-2 py-1 font-mono text-[11px] text-foreground">
                {secondaryValue}
              </code>
              <Button
                variant="outline"
                size="touch"
                onClick={() => void handleCopy(secondaryValue, secondaryLabel)}
              >
                <Copy className="size-3.5" aria-hidden="true" />
                <span>Copy</span>
              </Button>
            </div>
          ) : null}
        </div>
        <Button
          variant={confirmingDismiss ? "destructive" : "ghost"}
          size="touch"
          onClick={handleDismissClick}
        >
          {hasCopied ? "I've Saved It" : confirmingDismiss ? "Dismiss without copying?" : "Dismiss"}
        </Button>
      </div>
    </div>
  );
}

// ==================== REUSABLE CONFIRMATION MODAL ====================

interface ConfirmActionRequest {
  title: string;
  description: string;
  consequences?: string[];
  confirmLabel: string;
  confirmVariant?: "destructive" | "primary";
  requireReason?: {
    label: string;
    placeholder?: string;
    hint?: string;
    minLength?: number;
  };
  onConfirm: (reason?: string) => Promise<void> | void;
}

function ConfirmActionModal({
  request,
  onClose,
}: {
  request: ConfirmActionRequest | null;
  onClose: () => void;
}) {
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setReason("");
    setSubmitting(false);
    setErrorMsg(null);
  }, [request]);

  const minLen = request?.requireReason?.minLength ?? 3;
  const reasonInvalid = Boolean(request?.requireReason && reason.trim().length < minLen);

  async function handleConfirmSubmit(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!request || submitting) return;
    if (reasonInvalid) {
      setErrorMsg(`Please enter at least ${minLen} characters.`);
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      await request.onConfirm(request.requireReason ? reason.trim() : undefined);
      onClose();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Action failed. Please try again.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      open={Boolean(request)}
      onClose={() => {
        if (!submitting) onClose();
      }}
      title={request?.title ?? "Confirm action"}
      description={request?.description}
      size="sm"
    >
      {request ? (
        <form onSubmit={handleConfirmSubmit} className="space-y-4">
          {request.consequences && request.consequences.length > 0 ? (
            <ul className="list-disc space-y-1 rounded-lg border border-border bg-muted/30 py-2.5 pe-3 ps-7 text-xs text-muted-foreground">
              {request.consequences.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          ) : null}

          {request.requireReason ? (
            <Input
              label={request.requireReason.label}
              required
              placeholder={request.requireReason.placeholder}
              hint={request.requireReason.hint}
              value={reason}
              onChange={(e) => {
                setReason(e.target.value);
                setErrorMsg(null);
              }}
            />
          ) : null}

          {errorMsg ? (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {errorMsg}
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
            <Button
              type="button"
              variant="outline"
              size="touch"
              disabled={submitting}
              onClick={onClose}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant={request.confirmVariant ?? "destructive"}
              size="touch"
              disabled={submitting || reasonInvalid}
            >
              <span>{submitting ? "Working…" : request.confirmLabel}</span>
            </Button>
          </div>
        </form>
      ) : null}
    </Modal>
  );
}

// ==================== REUSABLE STEP-UP VERIFICATION MODAL ====================

interface StepUpVerificationModalProps {
  open: boolean;
  action: string;
  title: string;
  description: string;
  onClose: () => void;
  onVerified: (proofId: string, verifiedMethod: string) => void;
  onNotify: NotifyFn;
}

function StepUpVerificationModal({
  open,
  action,
  title,
  description,
  onClose,
  onVerified,
  onNotify,
}: StepUpVerificationModalProps) {
  const [initializing, setInitializing] = useState(false);
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [allowedMethods, setAllowedMethods] = useState<string[]>([]);
  const [expiresAt, setExpiresAt] = useState<string | null>(null);
  const [method, setMethod] = useState<"totp" | "password" | "passkey">("totp");
  const [totpCode, setTotpCode] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setChallengeId(null);
      setAllowedMethods([]);
      setExpiresAt(null);
      setTotpCode("");
      setPassword("");
      setErrorMsg(null);
      setSubmitting(false);
      return;
    }

    let cancelled = false;
    async function beginStepUp() {
      setInitializing(true);
      setErrorMsg(null);
      const res = await apiJson<{
        challengeId?: string;
        allowedMethods?: string[];
        expiresAt?: string;
      }>("/api/v1/auth/step-up/begin", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action }),
      });
      if (cancelled) return;
      if (res.ok && res.data?.challengeId) {
        const methods = Array.isArray(res.data.allowedMethods) ? res.data.allowedMethods : [];
        setChallengeId(res.data.challengeId);
        setAllowedMethods(methods);
        setExpiresAt(res.data.expiresAt ?? null);
        if (methods.includes("totp")) setMethod("totp");
        else if (methods.includes("passkey")) setMethod("passkey");
        else setMethod("password");
      } else {
        setErrorMsg(res.error ?? "Failed to initialize step-up verification challenge.");
      }
      setInitializing(false);
    }

    void beginStepUp();
    return () => {
      cancelled = true;
    };
  }, [open, action]);

  async function handleVerifyCodeOrPassword(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!challengeId || submitting) return;
    setSubmitting(true);
    setErrorMsg(null);

    const body =
      method === "totp"
        ? { challengeId, method: "totp", code: totpCode.trim() }
        : { challengeId, method: "password", password };

    const res = await apiJson<{
      proofId?: string;
      verifiedMethod?: string;
    }>("/api/v1/auth/step-up/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });

    if (res.ok && res.data?.proofId) {
      onNotify("Step-up verification succeeded.", "success");
      onVerified(res.data.proofId, res.data.verifiedMethod ?? method);
    } else {
      setErrorMsg(res.error ?? "Verification failed. Please check your credentials and retry.");
    }
    setSubmitting(false);
  }

  async function handleVerifyPasskey() {
    if (!challengeId || submitting) return;
    if (
      typeof window === "undefined" ||
      !window.PublicKeyCredential ||
      !navigator.credentials?.get
    ) {
      setErrorMsg("WebAuthn passkeys are not supported in this browser.");
      return;
    }

    setSubmitting(true);
    setErrorMsg(null);
    try {
      const beginPk = await apiJson<{
        challengeId?: string;
        options?: {
          challenge: string;
          rpId?: string;
          timeout?: number;
          userVerification?: UserVerificationRequirement;
          allowCredentials?: Array<{
            id: string;
            type: PublicKeyCredentialType;
            transports?: AuthenticatorTransport[];
          }>;
        };
      }>("/api/v1/auth/passkeys/authenticate/begin", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });

      if (!beginPk.ok || !beginPk.data?.challengeId || !beginPk.data.options?.challenge) {
        setErrorMsg(beginPk.error ?? "Could not start passkey challenge.");
        setSubmitting(false);
        return;
      }

      const opts = beginPk.data.options;
      const assertion = (await navigator.credentials.get({
        publicKey: {
          challenge: decodeBase64Url(opts.challenge),
          rpId: opts.rpId,
          timeout: opts.timeout ?? 60_000,
          userVerification: opts.userVerification ?? "required",
          allowCredentials: opts.allowCredentials?.map((cred) => ({
            id: decodeBase64Url(cred.id),
            type: cred.type,
            transports: cred.transports,
          })),
        },
      })) as PublicKeyCredential | null;

      if (!assertion) {
        setErrorMsg("Passkey verification was cancelled.");
        setSubmitting(false);
        return;
      }

      const response = assertion.response as AuthenticatorAssertionResponse;
      const credentialId = assertion.id || encodeBase64Url(assertion.rawId);
      const clientDataJSON = encodeBase64Url(response.clientDataJSON);
      const authenticatorData = encodeBase64Url(response.authenticatorData);
      const signature = encodeBase64Url(response.signature);
      const userHandle = response.userHandle ? encodeBase64Url(response.userHandle) : undefined;

      const verifyRes = await apiJson<{ proofId?: string; verifiedMethod?: string }>(
        "/api/v1/auth/step-up/verify",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            challengeId,
            method: "passkey",
            passkeyAssertion: {
              challengeId: beginPk.data.challengeId,
              credentialId,
              clientDataJSON,
              authenticatorData,
              signature,
              ...(userHandle ? { userHandle } : {}),
            },
          }),
        },
      );

      if (verifyRes.ok && verifyRes.data?.proofId) {
        onNotify("Passkey step-up verification succeeded.", "success");
        onVerified(verifyRes.data.proofId, verifyRes.data.verifiedMethod ?? "passkey");
      } else {
        setErrorMsg(verifyRes.error ?? "Passkey assertion verification failed.");
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "NotAllowedError") {
        setErrorMsg("Passkey prompt was dismissed or timed out.");
      } else {
        setErrorMsg(err instanceof Error ? err.message : "Passkey verification failed.");
      }
    }
    setSubmitting(false);
  }

  const availableMethods =
    allowedMethods.length > 0 ? allowedMethods : (["totp", "password"] as string[]);

  return (
    <Modal open={open} onClose={onClose} title={title} description={description} size="sm">
      <div className="space-y-4">
        {initializing ? (
          <p className="text-xs text-muted-foreground">Starting step-up verification challenge…</p>
        ) : null}

        {errorMsg ? (
          <div className="rounded-lg border border-destructive/30 bg-destructive/10 p-2.5 text-xs text-destructive">
            {errorMsg}
          </div>
        ) : null}

        {!initializing && challengeId ? (
          <>
            <div className="flex flex-wrap items-center gap-1.5">
              {availableMethods.includes("totp") ? (
                <Button
                  type="button"
                  variant={method === "totp" ? "primary" : "outline"}
                  size="touch"
                  onClick={() => {
                    setMethod("totp");
                    setErrorMsg(null);
                  }}
                >
                  <Smartphone className="size-3.5" aria-hidden="true" />
                  <span>Authenticator (TOTP)</span>
                </Button>
              ) : null}
              {availableMethods.includes("passkey") ? (
                <Button
                  type="button"
                  variant={method === "passkey" ? "primary" : "outline"}
                  size="touch"
                  onClick={() => {
                    setMethod("passkey");
                    setErrorMsg(null);
                  }}
                >
                  <Fingerprint className="size-3.5" aria-hidden="true" />
                  <span>Passkey</span>
                </Button>
              ) : null}
              {availableMethods.includes("password") ? (
                <Button
                  type="button"
                  variant={method === "password" ? "primary" : "outline"}
                  size="touch"
                  onClick={() => {
                    setMethod("password");
                    setErrorMsg(null);
                  }}
                >
                  <Lock className="size-3.5" aria-hidden="true" />
                  <span>Password</span>
                </Button>
              ) : null}
            </div>

            {method === "passkey" ? (
              <div className="space-y-3 rounded-lg border border-border bg-muted/30 p-3 text-xs">
                <p className="text-muted-foreground">
                  Use your enrolled security key or platform passkey to authorize{" "}
                  <span className="font-medium text-foreground">
                    {STEP_UP_ACTION_LABELS[action] ?? action.replace(/[._]/g, " ")}
                  </span>
                  .
                </p>
                <div className="flex flex-wrap justify-end gap-2">
                  <Button type="button" variant="outline" size="touch" onClick={onClose}>
                    Cancel
                  </Button>
                  <Button
                    type="button"
                    variant="primary"
                    size="touch"
                    disabled={submitting}
                    onClick={() => void handleVerifyPasskey()}
                  >
                    <Fingerprint className="size-4" aria-hidden="true" />
                    <span>{submitting ? "Verifying…" : "Verify with Passkey"}</span>
                  </Button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleVerifyCodeOrPassword} className="space-y-3">
                {method === "totp" ? (
                  <Input
                    label="6-digit Authenticator Code"
                    required
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder="123456"
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                  />
                ) : (
                  <Input
                    label="Account Password"
                    type="password"
                    required
                    autoComplete="current-password"
                    placeholder="Enter your password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                )}
                {expiresAt ? (
                  <p className="text-[11px] text-muted-foreground">
                    Challenge expires {shortTimestamp(expiresAt)}
                  </p>
                ) : null}
                <div className="flex flex-wrap justify-end gap-2 pt-1">
                  <Button type="button" variant="outline" size="touch" onClick={onClose}>
                    Cancel
                  </Button>
                  <Button type="submit" variant="primary" size="touch" disabled={submitting}>
                    <ShieldCheck className="size-4" aria-hidden="true" />
                    <span>{submitting ? "Verifying…" : "Verify & Continue"}</span>
                  </Button>
                </div>
              </form>
            )}
          </>
        ) : !initializing ? (
          <div className="flex justify-end">
            <Button type="button" variant="outline" size="touch" onClick={onClose}>
              Close
            </Button>
          </div>
        ) : null}
      </div>
    </Modal>
  );
}

// ==================== SHARED IDP APPS LAUNCHER & MODAL ====================

interface LinkableChatChannelItem {
  id: string;
  slug: string;
  name: string;
  kind: string;
}

function normalizeChatChannelList(raw: unknown): LinkableChatChannelItem[] {
  if (!Array.isArray(raw)) return [];
  const items: LinkableChatChannelItem[] = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== "object") continue;
    const rec = entry as Record<string, unknown>;
    const id = typeof rec.id === "string" ? rec.id : "";
    const name = typeof rec.name === "string" ? rec.name : "";
    const slug = typeof rec.slug === "string" ? rec.slug : "";
    const kind = typeof rec.kind === "string" ? rec.kind : "public";
    if (!id || (!name && !slug)) continue;
    items.push({ id, slug, name: name || slug, kind });
  }
  return items;
}

const APP_ACCESS_ROLE_OPTIONS = [
  { selector: "role:admin", label: "Workspace Admins" },
  { selector: "role:member", label: "All Members" },
] as const;

function resolveEffectiveAppAccessPolicy(
  app: Pick<IdpAppView, "accessPolicy" | "assignedGroups">,
): "all_users" | "restricted" {
  if (app.accessPolicy === "all_users" || app.accessPolicy === "restricted") {
    return app.accessPolicy;
  }
  return app.assignedGroups.length > 0 ? "restricted" : "all_users";
}

function formatAppAccessSelector(
  selector: string,
  groups: WorkspaceGroup[],
  users: AdminUserItem[],
): { kind: "group" | "role" | "user" | "custom"; label: string } {
  const trimmed = selector.trim();
  const lower = trimmed.toLowerCase();
  if (lower.startsWith("group:")) {
    const target = trimmed.slice(6).trim();
    const targetLower = target.toLowerCase();
    const matched = groups.find(
      (g) => g.id.toLowerCase() === targetLower || g.displayName.toLowerCase() === targetLower,
    );
    return { kind: "group", label: matched ? matched.displayName : target };
  }
  if (lower.startsWith("role:")) {
    const roleName = trimmed.slice(5).trim();
    const roleLower = roleName.toLowerCase();
    return {
      kind: "role",
      label: roleLower === "admin" ? "Admins" : roleLower === "member" ? "Members" : roleName,
    };
  }
  if (lower.startsWith("user:")) {
    const userId = trimmed.slice(5).trim();
    const userIdLower = userId.toLowerCase();
    const matched = users.find((u) => u.id.toLowerCase() === userIdLower);
    return {
      kind: "user",
      label: matched ? `${matched.displayName} (${matched.email})` : userId,
    };
  }
  const matchedGroup = groups.find(
    (g) => g.id.toLowerCase() === lower || g.displayName.toLowerCase() === lower,
  );
  if (matchedGroup) {
    return { kind: "group", label: matchedGroup.displayName };
  }
  return { kind: "custom", label: trimmed };
}

interface AppAccessPolicyPickerProps {
  accessPolicy: "all_users" | "restricted";
  onAccessPolicyChange: (next: "all_users" | "restricted") => void;
  selectedSelectors: string[];
  onSelectedSelectorsChange: (next: string[]) => void;
  workspaceGroups: WorkspaceGroup[];
  workspaceUsers: AdminUserItem[];
}

function AppAccessPolicyPicker({
  accessPolicy,
  onAccessPolicyChange,
  selectedSelectors,
  onSelectedSelectorsChange,
  workspaceGroups,
  workspaceUsers,
}: AppAccessPolicyPickerProps) {
  const normalizedSet = new Set(selectedSelectors.map((s) => s.trim().toLowerCase()));

  function toggleSelector(canonicalSelector: string) {
    const key = canonicalSelector.trim().toLowerCase();
    if (normalizedSet.has(key)) {
      onSelectedSelectorsChange(
        selectedSelectors.filter((item) => item.trim().toLowerCase() !== key),
      );
    } else {
      onSelectedSelectorsChange([...selectedSelectors, canonicalSelector]);
    }
  }

  function removeSelector(target: string) {
    const key = target.trim().toLowerCase();
    onSelectedSelectorsChange(
      selectedSelectors.filter((item) => item.trim().toLowerCase() !== key),
    );
  }

  const availableUsers = workspaceUsers.filter(
    (u) => !normalizedSet.has(`user:${u.id}`.toLowerCase()),
  );

  return (
    <div className="space-y-3 rounded-lg border border-border bg-muted/25 p-3">
      <fieldset className="space-y-1.5 border-0 p-0">
        <legend className="text-xs font-semibold text-foreground">Access Policy</legend>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <button
            type="button"
            aria-pressed={accessPolicy === "restricted"}
            onClick={() => onAccessPolicyChange("restricted")}
            className={cn(
              "flex min-h-11 flex-col items-start gap-0.5 rounded-lg border px-3 py-2 text-left transition-colors duration-150",
              accessPolicy === "restricted"
                ? "border-primary bg-primary/10 text-foreground"
                : "border-border bg-background text-muted-foreground hover:bg-accent",
            )}
          >
            <span className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
              <Lock className="size-3.5 text-primary" aria-hidden="true" />
              <span>Restricted (selected groups, roles &amp; users)</span>
            </span>
            <span className="text-[11px] text-muted-foreground">
              Deny by default until matching groups, roles, or users are assigned.
            </span>
          </button>
          <button
            type="button"
            aria-pressed={accessPolicy === "all_users"}
            onClick={() => onAccessPolicyChange("all_users")}
            className={cn(
              "flex min-h-11 flex-col items-start gap-0.5 rounded-lg border px-3 py-2 text-left transition-colors duration-150",
              accessPolicy === "all_users"
                ? "border-primary bg-primary/10 text-foreground"
                : "border-border bg-background text-muted-foreground hover:bg-accent",
            )}
          >
            <span className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
              <Globe className="size-3.5 text-primary" aria-hidden="true" />
              <span>All workspace users</span>
            </span>
            <span className="text-[11px] text-muted-foreground">
              Any active member in this workspace can sign in to this app.
            </span>
          </button>
        </div>
      </fieldset>

      {accessPolicy === "restricted" ? (
        <div className="space-y-3 border-t border-border pt-3">
          {selectedSelectors.length === 0 ? (
            <div
              role="status"
              className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-foreground"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" aria-hidden="true" />
              <span>
                No groups, roles, or users assigned yet — sign-in will stay blocked until you assign
                access.
              </span>
            </div>
          ) : (
            <div className="space-y-1.5">
              <p className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                Assigned Access ({selectedSelectors.length})
              </p>
              <div className="flex flex-wrap gap-1.5">
                {selectedSelectors.map((sel) => {
                  const formatted = formatAppAccessSelector(sel, workspaceGroups, workspaceUsers);
                  const prefix =
                    formatted.kind === "group"
                      ? "Group"
                      : formatted.kind === "role"
                        ? "Role"
                        : formatted.kind === "user"
                          ? "User"
                          : "Selector";
                  return (
                    <span
                      key={sel}
                      className="inline-flex min-h-11 items-center gap-1.5 rounded-md border border-primary/30 bg-primary/10 pe-0.5 ps-2.5 text-xs font-medium text-foreground"
                    >
                      <span className="text-[10px] font-semibold uppercase text-primary">
                        {prefix}
                      </span>
                      <span>{formatted.label}</span>
                      <button
                        type="button"
                        aria-label={`Remove ${prefix} ${formatted.label}`}
                        onClick={() => removeSelector(sel)}
                        className="inline-flex min-h-11 min-w-11 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors duration-150 hover:bg-primary/20 hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                      >
                        <X className="size-3.5" aria-hidden="true" />
                      </button>
                    </span>
                  );
                })}
              </div>
            </div>
          )}

          {/* Workspace Groups */}
          <div className="space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              Workspace Groups
            </p>
            {workspaceGroups.length === 0 ? (
              <p className="text-xs text-muted-foreground">
                No workspace groups yet — create groups in Admin → Users &amp; Groups.
              </p>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {workspaceGroups.map((group) => {
                  const selector = `group:${group.id}`;
                  const active = normalizedSet.has(selector.toLowerCase());
                  return (
                    <button
                      key={group.id}
                      type="button"
                      aria-pressed={active}
                      onClick={() => toggleSelector(selector)}
                      className={cn(
                        "inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-md border px-3 py-2 text-xs font-medium transition-colors duration-150",
                        active
                          ? "border-primary bg-primary/15 text-primary"
                          : "border-border bg-background text-foreground hover:bg-accent",
                      )}
                    >
                      {active ? <Check className="size-3.5" aria-hidden="true" /> : null}
                      <span>{group.displayName}</span>
                      <span className="text-[10px] text-muted-foreground">
                        ({group.memberCount})
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {/* Workspace Roles */}
          <div className="space-y-1.5">
            <p className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              Workspace Roles
            </p>
            <div className="flex flex-wrap gap-1.5">
              {APP_ACCESS_ROLE_OPTIONS.map((roleOpt) => {
                const active = normalizedSet.has(roleOpt.selector.toLowerCase());
                return (
                  <button
                    key={roleOpt.selector}
                    type="button"
                    aria-pressed={active}
                    onClick={() => toggleSelector(roleOpt.selector)}
                    className={cn(
                      "inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-md border px-3 py-2 text-xs font-medium transition-colors duration-150",
                      active
                        ? "border-primary bg-primary/15 text-primary"
                        : "border-border bg-background text-foreground hover:bg-accent",
                    )}
                  >
                    {active ? <Check className="size-3.5" aria-hidden="true" /> : null}
                    <span>{roleOpt.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Individual Users */}
          <div className="space-y-1.5">
            <Select
              label="Add individual user"
              value=""
              disabled={availableUsers.length === 0}
              onChange={(e) => {
                if (e.target.value) {
                  toggleSelector(`user:${e.target.value}`);
                }
              }}
            >
              <option value="">
                {workspaceUsers.length === 0
                  ? "No workspace users loaded…"
                  : availableUsers.length === 0
                    ? "All workspace users already assigned"
                    : "Choose a user to grant access…"}
              </option>
              {availableUsers.map((user) => (
                <option key={user.id} value={user.id}>
                  {user.displayName} ({user.email})
                </option>
              ))}
            </Select>
          </div>
        </div>
      ) : null}
    </div>
  );
}

interface IdpAppsManagerProps {
  apps: IdpAppView[];
  workspaceGroups: WorkspaceGroup[];
  workspaceUsers: AdminUserItem[];
  onAppsChange: (updater: (prev: IdpAppView[]) => IdpAppView[]) => void;
  onRefresh?: () => Promise<void> | void;
  onRefreshDirectory?: () => Promise<void> | void;
  onNotify: NotifyFn;
  compact?: boolean;
}

function IdpAppsManager({
  apps,
  workspaceGroups,
  workspaceUsers,
  onAppsChange,
  onRefresh,
  onRefreshDirectory,
  onNotify,
  compact = false,
}: IdpAppsManagerProps) {
  const [registerModalOpen, setRegisterModalOpen] = useState(false);
  const [appName, setAppName] = useState("");
  const [appProtocol, setAppProtocol] = useState<"oidc" | "saml2">("oidc");
  const [appClientType, setAppClientType] = useState<"confidential" | "public">("confidential");
  const [appLaunchUrl, setAppLaunchUrl] = useState("");
  const [appRedirectOrEntity, setAppRedirectOrEntity] = useState("");
  const [appAllowedScopes, setAppAllowedScopes] = useState(
    "openid, profile, email, offline_access",
  );
  const [appDescription, setAppDescription] = useState("");
  const [appMfaPolicy, setAppMfaPolicy] = useState<MfaPolicy>("mfa-required");
  const [appAccessPolicy, setAppAccessPolicy] = useState<"all_users" | "restricted">("restricted");
  const [appAssignedSelectors, setAppAssignedSelectors] = useState<string[]>([]);
  const [registerSubmitting, setRegisterSubmitting] = useState(false);
  const [busyAppId, setBusyAppId] = useState<string | null>(null);
  const [confirmRequest, setConfirmRequest] = useState<ConfirmActionRequest | null>(null);
  const [createdCreds, setCreatedCreds] = useState<{
    title: string;
    clientId: string;
    clientSecret?: string;
  } | null>(null);

  // Edit IdP App modal state
  const [editingApp, setEditingApp] = useState<IdpAppView | null>(null);
  const [editName, setEditName] = useState("");
  const [editDescription, setEditDescription] = useState("");
  const [editLaunchUrl, setEditLaunchUrl] = useState("");
  const [editClientType, setEditClientType] = useState<"confidential" | "public">("confidential");
  const [editMfaPolicy, setEditMfaPolicy] = useState<MfaPolicy>("mfa-required");
  const [editAccessPolicy, setEditAccessPolicy] = useState<"all_users" | "restricted">(
    "restricted",
  );
  const [editAssignedSelectors, setEditAssignedSelectors] = useState<string[]>([]);
  const [editAllowedScopes, setEditAllowedScopes] = useState(
    "openid, profile, email, offline_access",
  );
  const [editRedirectUrisInput, setEditRedirectUrisInput] = useState("");
  const [editSamlAcsUrl, setEditSamlAcsUrl] = useState("");
  const [editSamlEntityId, setEditSamlEntityId] = useState("");
  const [editSubmitting, setEditSubmitting] = useState(false);

  // Cache extended metadata learned on create/edit so subsequent edits preserve scopes/URIs
  const [appMetaById, setAppMetaById] = useState<
    Record<
      string,
      {
        allowedScopes?: string[];
        redirectUris?: string[];
        samlAcsUrl?: string | null;
        samlEntityId?: string | null;
      }
    >
  >({});

  function parseScopesCsv(raw: string): string[] {
    return Array.from(
      new Set(
        raw
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
      ),
    );
  }

  function toggleScopeInCsv(current: string, scope: string): string {
    const set = new Set(parseScopesCsv(current));
    if (set.has(scope)) {
      if (set.size > 1) set.delete(scope);
    } else {
      set.add(scope);
    }
    return Array.from(set).join(", ");
  }

  function openRegisterModal() {
    setAppAccessPolicy("restricted");
    setAppAssignedSelectors([]);
    setRegisterModalOpen(true);
    void onRefreshDirectory?.();
  }

  function openEditModal(app: IdpAppView) {
    const cached = appMetaById[app.id];
    setEditingApp(app);
    setEditName(app.name);
    setEditDescription(app.description ?? "");
    setEditLaunchUrl(app.launchUrl);
    setEditClientType(app.clientType ?? "confidential");
    setEditMfaPolicy(app.mfaPolicy);
    setEditAccessPolicy(resolveEffectiveAppAccessPolicy(app));
    setEditAssignedSelectors([...app.assignedGroups]);
    setEditAllowedScopes(
      cached?.allowedScopes?.length
        ? cached.allowedScopes.join(", ")
        : "openid, profile, email, offline_access",
    );
    setEditRedirectUrisInput(cached?.redirectUris?.join(", ") ?? "");
    setEditSamlAcsUrl(cached?.samlAcsUrl ?? "");
    setEditSamlEntityId(cached?.samlEntityId ?? "");
    void onRefreshDirectory?.();
  }

  async function handleRegisterApp(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!appName.trim() || !appLaunchUrl.trim() || registerSubmitting) return;
    setRegisterSubmitting(true);

    const assignedGroups = appAccessPolicy === "all_users" ? [] : appAssignedSelectors;
    const allowedScopes = parseScopesCsv(appAllowedScopes);

    const payload = {
      name: appName.trim(),
      protocol: appProtocol,
      ...(appProtocol === "oidc" ? { clientType: appClientType } : {}),
      launchUrl: appLaunchUrl.trim(),
      description:
        appDescription.trim() ||
        `${appProtocol.toUpperCase()} SSO application registered in Cockpit Tower.`,
      mfaPolicy: appMfaPolicy,
      accessPolicy: appAccessPolicy,
      assignedGroups,
      ...(allowedScopes.length > 0 ? { allowedScopes } : {}),
      ...(appProtocol === "oidc"
        ? {
            redirectUris: [appRedirectOrEntity.trim() || `${appLaunchUrl.trim()}/callback`],
          }
        : {
            samlEntityId: appRedirectOrEntity.trim() || appLaunchUrl.trim(),
            samlAcsUrl: appLaunchUrl.trim(),
          }),
    };

    const res = await apiJson<{
      app?: IdpAppView;
      clientId?: string | null;
      clientSecret?: string;
      raw?: {
        allowedScopes?: string[];
        redirectUris?: string[];
        samlAcsUrl?: string | null;
        samlEntityId?: string | null;
      };
    }>("/api/v1/idp/apps", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (res.ok && res.data?.app) {
      const created = res.data.app;
      onAppsChange((prev) => [created, ...prev.filter((a) => a.id !== created.id)]);
      if (res.data.raw) {
        setAppMetaById((prev) => ({
          ...prev,
          [created.id]: {
            allowedScopes: res.data?.raw?.allowedScopes,
            redirectUris: res.data?.raw?.redirectUris,
            samlAcsUrl: res.data?.raw?.samlAcsUrl,
            samlEntityId: res.data?.raw?.samlEntityId,
          },
        }));
      }
      if (res.data.clientId) {
        setCreatedCreds({
          title: `IdP Client ID for ${created.name}`,
          clientId: res.data.clientId,
          clientSecret: res.data.clientSecret,
        });
      }
      await onRefresh?.();
      onNotify(
        `Registered ${created.name} (${created.protocol.toUpperCase()}) in Tower IdP.`,
        "success",
      );
      setAppName("");
      setAppLaunchUrl("");
      setAppRedirectOrEntity("");
      setAppAllowedScopes("openid, profile, email, offline_access");
      setAppClientType("confidential");
      setAppDescription("");
      setAppAccessPolicy("restricted");
      setAppAssignedSelectors([]);
      setRegisterModalOpen(false);
    } else {
      onNotify(res.error ?? "Failed to register IdP application.", "error");
    }
    setRegisterSubmitting(false);
  }

  async function handleSaveEditApp(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editingApp || !editName.trim() || !editLaunchUrl.trim() || editSubmitting) return;
    setEditSubmitting(true);

    const assignedGroups = editAccessPolicy === "all_users" ? [] : editAssignedSelectors;
    const allowedScopes = parseScopesCsv(editAllowedScopes);
    const redirectUris = editRedirectUrisInput
      .split(",")
      .map((u) => u.trim())
      .filter(Boolean);

    const patch: Record<string, unknown> = {
      name: editName.trim(),
      description: editDescription.trim(),
      launchUrl: editLaunchUrl.trim(),
      mfaPolicy: editMfaPolicy,
      accessPolicy: editAccessPolicy,
      assignedGroups,
      ...(allowedScopes.length > 0 ? { allowedScopes } : {}),
    };
    if (editingApp.protocol === "oidc") {
      patch.clientType = editClientType;
      if (redirectUris.length > 0) patch.redirectUris = redirectUris;
    } else {
      if (editSamlAcsUrl.trim()) patch.samlAcsUrl = editSamlAcsUrl.trim();
      if (editSamlEntityId.trim()) patch.samlEntityId = editSamlEntityId.trim();
    }

    const res = await apiJson<{
      app?: IdpAppView;
      raw?: {
        allowedScopes?: string[];
        redirectUris?: string[];
        samlAcsUrl?: string | null;
        samlEntityId?: string | null;
      };
    }>(`/api/v1/idp/apps/${encodeURIComponent(editingApp.id)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });

    if (res.ok && res.data?.app) {
      const updated = res.data.app;
      onAppsChange((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      if (res.data.raw) {
        setAppMetaById((prev) => ({
          ...prev,
          [updated.id]: {
            allowedScopes: res.data?.raw?.allowedScopes,
            redirectUris: res.data?.raw?.redirectUris,
            samlAcsUrl: res.data?.raw?.samlAcsUrl,
            samlEntityId: res.data?.raw?.samlEntityId,
          },
        }));
      }
      await onRefresh?.();
      onNotify(`Updated IdP application "${updated.name}".`, "success");
      setEditingApp(null);
    } else {
      onNotify(res.error ?? "Could not update IdP application.", "error");
    }
    setEditSubmitting(false);
  }

  async function handleRotateAppSecret(app: IdpAppView) {
    setBusyAppId(app.id);
    const res = await apiJson<{
      ok?: boolean;
      clientId?: string | null;
      clientSecret?: string;
    }>(`/api/v1/idp/apps/${encodeURIComponent(app.id)}/rotate-secret`, {
      method: "POST",
    });
    if (res.ok && res.data?.clientSecret) {
      setCreatedCreds({
        title: `Rotated OIDC Secret for ${app.name}`,
        clientId: res.data.clientId ?? app.id,
        clientSecret: res.data.clientSecret,
      });
      onNotify(`Rotated client secret for "${app.name}". Copy it now.`, "success");
    } else {
      onNotify(res.error ?? "Could not rotate client secret.", "error");
    }
    setBusyAppId(null);
  }

  async function handleToggleDisable(app: IdpAppView) {
    setBusyAppId(app.id);
    const nextDisabled = app.status !== "disabled";
    const res = await apiJson<{ app?: IdpAppView }>(
      `/api/v1/idp/apps/${encodeURIComponent(app.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ disabled: nextDisabled }),
      },
    );
    if (res.ok && res.data?.app) {
      const updated = res.data.app;
      onAppsChange((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      await onRefresh?.();
      onNotify(
        `${updated.name} ${nextDisabled ? "disabled" : "re-enabled"} in Tower IdP.`,
        "success",
      );
    } else {
      onNotify(res.error ?? "Could not update IdP application status.", "error");
    }
    setBusyAppId(null);
  }

  async function handleDeleteApp(app: IdpAppView) {
    setBusyAppId(app.id);
    const res = await apiJson<{ ok?: boolean }>(`/api/v1/idp/apps/${encodeURIComponent(app.id)}`, {
      method: "DELETE",
    });
    if (res.ok) {
      onAppsChange((prev) => prev.filter((item) => item.id !== app.id));
      await onRefresh?.();
      onNotify(`Deleted IdP application "${app.name}".`, "success");
    } else {
      onNotify(res.error ?? "Could not delete IdP application.", "error");
    }
    setBusyAppId(null);
  }

  return (
    <div className="space-y-4">
      {compact ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
              IdP App Launcher (OIDC / SAML 2.0)
            </h3>
            <p className="text-xs text-muted-foreground">
              Register, edit, rotate client secrets, enable/disable, or remove downstream SSO
              applications.
            </p>
          </div>
          <Button variant="primary" size="touch" onClick={openRegisterModal}>
            <Plus className="size-4" aria-hidden="true" />
            <span>Register OIDC / SAML App</span>
          </Button>
        </div>
      ) : (
        <div className="flex justify-end">
          <Button variant="primary" size="touch" onClick={openRegisterModal}>
            <Plus className="size-4" aria-hidden="true" />
            <span>Register OIDC / SAML App</span>
          </Button>
        </div>
      )}

      {createdCreds ? (
        <OneTimeSecretBanner
          title={createdCreds.title}
          value={createdCreds.clientId}
          secondaryLabel={createdCreds.clientSecret ? "Client Secret" : undefined}
          secondaryValue={createdCreds.clientSecret}
          onDismiss={() => setCreatedCreds(null)}
          onNotify={onNotify}
        />
      ) : null}

      {apps.length === 0 ? (
        <EmptyState
          icon={<KeyRound className="size-5" aria-hidden="true" />}
          title="No IdP applications registered"
          description="Register an OIDC or SAML 2.0 application to expose SSO launch cards and consent flows."
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {apps.map((app) => {
            const isDisabled = app.status === "disabled";
            const isBusy = busyAppId === app.id;
            const canLaunch = !isDisabled && isSafeExternalHttpUrl(app.launchUrl);
            const isConfidentialOidc = app.protocol === "oidc" && app.clientType !== "public";
            const accessPolicy = resolveEffectiveAppAccessPolicy(app);
            const isAllUsers = accessPolicy === "all_users" && app.assignedGroups.length === 0;
            return (
              <Card key={app.id} className="flex min-w-0 flex-col justify-between gap-3 p-4">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-foreground">{app.name}</h3>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone="primary">{app.protocol.toUpperCase()}</Badge>
                      {app.protocol === "oidc" && app.clientType ? (
                        <Badge tone="neutral">
                          {CLIENT_TYPE_LABELS[app.clientType] ?? app.clientType}
                        </Badge>
                      ) : null}
                      <Badge tone={isDisabled ? "warning" : "success"}>
                        {isDisabled ? "Disabled" : "Active"}
                      </Badge>
                      <Badge tone={app.mfaPolicy === "passkey-required" ? "info" : "neutral"}>
                        {MFA_POLICY_LABELS[app.mfaPolicy] ?? app.mfaPolicy}
                      </Badge>
                      {isAllUsers ? (
                        <Badge tone="info">All users</Badge>
                      ) : (
                        <Badge tone={app.assignedGroups.length === 0 ? "warning" : "neutral"}>
                          Restricted ({app.assignedGroups.length} assigned)
                        </Badge>
                      )}
                    </div>
                  </div>
                  <p className="mt-1.5 text-xs text-muted-foreground">
                    {app.description || "Registered SSO application."}
                  </p>
                  {app.protocol === "oidc" && !isConfidentialOidc ? (
                    <p className="mt-1 text-[11px] text-muted-foreground">
                      Public PKCE app — no client secret is issued or rotated.
                    </p>
                  ) : null}
                  {!isAllUsers ? (
                    app.assignedGroups.length > 0 ? (
                      <div className="mt-2 flex flex-wrap gap-1">
                        {app.assignedGroups.map((selector) => {
                          const formatted = formatAppAccessSelector(
                            selector,
                            workspaceGroups,
                            workspaceUsers,
                          );
                          const badgePrefix =
                            formatted.kind === "group"
                              ? "Group"
                              : formatted.kind === "role"
                                ? "Role"
                                : formatted.kind === "user"
                                  ? "User"
                                  : null;
                          return (
                            <Badge key={selector} tone="neutral">
                              {badgePrefix ? `${badgePrefix}: ${formatted.label}` : formatted.label}
                            </Badge>
                          );
                        })}
                      </div>
                    ) : (
                      <p className="mt-2 flex items-center gap-1 text-[11px] text-warning">
                        <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
                        <span>No access assigned yet — sign-in is blocked until configured.</span>
                      </p>
                    )
                  ) : null}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3">
                  <span className="min-w-0 flex-1 truncate font-mono text-xs text-muted-foreground">
                    {app.launchUrl}
                  </span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {canLaunch ? (
                      <a
                        href={app.launchUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        aria-label={`Launch ${app.name}`}
                        className="inline-flex min-h-11 items-center gap-1.5 rounded-lg bg-primary px-3.5 text-sm font-medium text-primary-foreground no-underline transition-colors duration-150 hover:bg-primary/90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                      >
                        <span>Launch</span>
                        <ExternalLink className="size-3.5" aria-hidden="true" />
                      </a>
                    ) : (
                      <Button variant="outline" size="touch" disabled>
                        <span>Launch</span>
                        <ExternalLink className="size-3.5" aria-hidden="true" />
                      </Button>
                    )}
                    <Button
                      variant="outline"
                      size="touch"
                      disabled={isBusy}
                      aria-label={`Edit ${app.name}`}
                      onClick={() => openEditModal(app)}
                    >
                      <Pencil className="size-3.5" aria-hidden="true" />
                      <span>Edit</span>
                    </Button>
                    {isConfidentialOidc ? (
                      <Button
                        variant="outline"
                        size="touch"
                        disabled={isBusy}
                        aria-label={`Rotate client secret for ${app.name}`}
                        onClick={() =>
                          setConfirmRequest({
                            title: `Rotate client secret for ${app.name}?`,
                            description:
                              "Rotating generates a new one-time client secret and immediately invalidates the current one.",
                            consequences: [
                              `Any running service using the current secret for ${app.name} will fail to authenticate until updated.`,
                            ],
                            confirmLabel: "Rotate Client Secret",
                            confirmVariant: "destructive",
                            onConfirm: () => handleRotateAppSecret(app),
                          })
                        }
                      >
                        <RotateCw className="size-3.5" aria-hidden="true" />
                        <span>Rotate Secret</span>
                      </Button>
                    ) : null}
                    <Button
                      variant="outline"
                      size="touch"
                      disabled={isBusy}
                      aria-label={`${isDisabled ? "Enable" : "Disable"} ${app.name}`}
                      onClick={() => {
                        if (isDisabled) {
                          void handleToggleDisable(app);
                        } else {
                          setConfirmRequest({
                            title: `Disable ${app.name}?`,
                            description:
                              "Users will no longer be able to sign in to this application through Cockpit Tower until re-enabled.",
                            confirmLabel: "Disable Application",
                            confirmVariant: "destructive",
                            onConfirm: () => handleToggleDisable(app),
                          });
                        }
                      }}
                    >
                      <Power className="size-3.5" aria-hidden="true" />
                      <span>{isDisabled ? "Enable" : "Disable"}</span>
                    </Button>
                    <Button
                      variant="destructive"
                      size="touch"
                      disabled={isBusy}
                      aria-label={`Delete ${app.name}`}
                      onClick={() =>
                        setConfirmRequest({
                          title: `Delete ${app.name}?`,
                          description:
                            "This permanently removes the application registration, OAuth/SAML configuration, and client credentials.",
                          consequences: [
                            `Users will lose single sign-on access to ${app.name}.`,
                            "Client ID and secret cannot be recovered after deletion.",
                          ],
                          confirmLabel: "Delete Application",
                          confirmVariant: "destructive",
                          onConfirm: () => handleDeleteApp(app),
                        })
                      }
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      <span>Delete</span>
                    </Button>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      <Modal
        open={registerModalOpen}
        onClose={() => setRegisterModalOpen(false)}
        title="Register OIDC / SAML 2.0 Application"
        description="Connect an application to Cockpit Tower single sign-on and choose who can access it."
        size="md"
      >
        <form onSubmit={handleRegisterApp} className="space-y-3.5">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label="Application name"
              required
              placeholder="e.g. Grafana Observability"
              value={appName}
              onChange={(e) => setAppName(e.target.value)}
            />
            <Select
              label="Federation protocol"
              value={appProtocol}
              onChange={(e) => setAppProtocol(e.target.value as "oidc" | "saml2")}
            >
              <option value="oidc">OIDC (OAuth 2.1 + PKCE)</option>
              <option value="saml2">SAML 2.0 (Signed Assertions)</option>
            </Select>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Input
              label={appProtocol === "oidc" ? "Launch URL (HTTPS)" : "ACS / Launch URL (HTTPS)"}
              type="url"
              required
              placeholder="https://app.example.com"
              value={appLaunchUrl}
              onChange={(e) => setAppLaunchUrl(e.target.value)}
            />
            <Input
              label={appProtocol === "oidc" ? "Redirect URI" : "Service Provider Entity ID"}
              placeholder={
                appProtocol === "oidc"
                  ? "https://app.example.com/oauth/callback"
                  : "urn:example:sp:grafana"
              }
              hint={
                appProtocol === "oidc"
                  ? "Sign-in callback URL (HTTPS or localhost loopback). Defaults to <launchUrl>/callback."
                  : "Unique SAML identifier from your app. Defaults to Launch URL if blank."
              }
              value={appRedirectOrEntity}
              onChange={(e) => setAppRedirectOrEntity(e.target.value)}
            />
          </div>
          <AppAccessPolicyPicker
            accessPolicy={appAccessPolicy}
            onAccessPolicyChange={setAppAccessPolicy}
            selectedSelectors={appAssignedSelectors}
            onSelectedSelectorsChange={setAppAssignedSelectors}
            workspaceGroups={workspaceGroups}
            workspaceUsers={workspaceUsers}
          />
          <Disclosure
            label="MFA policy, client type & scopes"
            summary={`${MFA_POLICY_LABELS[appMfaPolicy] ?? appMfaPolicy}${appProtocol === "oidc" ? ` · ${CLIENT_TYPE_LABELS[appClientType] ?? appClientType}` : ""} · ${pluralize(parseScopesCsv(appAllowedScopes).length, "scope")}`}
          >
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Select
                  label="MFA policy"
                  value={appMfaPolicy}
                  onChange={(e) => setAppMfaPolicy(e.target.value as MfaPolicy)}
                >
                  <option value="passkey-required">Passkey required</option>
                  <option value="mfa-required">MFA required (any factor)</option>
                  <option value="optional">Optional MFA</option>
                </Select>
                {appProtocol === "oidc" ? (
                  <Select
                    label="OIDC client type"
                    value={appClientType}
                    onChange={(e) => setAppClientType(e.target.value as "confidential" | "public")}
                  >
                    <option value="confidential">Confidential (server-side with secret)</option>
                    <option value="public">Public (browser or mobile, PKCE only)</option>
                  </Select>
                ) : null}
              </div>
              <div className="space-y-2">
                <Input
                  label="Allowed scopes (comma-separated)"
                  placeholder="openid, profile, email, offline_access"
                  value={appAllowedScopes}
                  onChange={(e) => setAppAllowedScopes(e.target.value)}
                />
                <div className="flex flex-wrap gap-1.5">
                  {IDP_SCOPE_PRESETS.map((sc) => {
                    const active = parseScopesCsv(appAllowedScopes).includes(sc);
                    return (
                      <button
                        key={sc}
                        type="button"
                        aria-pressed={active}
                        onClick={() => setAppAllowedScopes((prev) => toggleScopeInCsv(prev, sc))}
                        className={cn(
                          "inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-md border px-3 font-mono text-xs transition-colors duration-150",
                          active
                            ? "border-primary bg-primary/15 font-semibold text-primary"
                            : "border-border bg-muted/40 text-muted-foreground hover:bg-accent",
                        )}
                      >
                        {active ? <Check className="size-3.5" aria-hidden="true" /> : null}
                        <span>{sc}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
              <Textarea
                label="Description (optional)"
                rows={2}
                placeholder="Briefly describe who uses this app and its access scope."
                value={appDescription}
                onChange={(e) => setAppDescription(e.target.value)}
              />
            </div>
          </Disclosure>
          <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
            <Button
              type="button"
              variant="outline"
              size="touch"
              onClick={() => setRegisterModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch" disabled={registerSubmitting}>
              <Plus className="size-4" aria-hidden="true" />
              <span>{registerSubmitting ? "Registering…" : "Register App"}</span>
            </Button>
          </div>
        </form>
      </Modal>

      <Modal
        open={Boolean(editingApp)}
        onClose={() => setEditingApp(null)}
        title={editingApp ? `Edit ${editingApp.name}` : "Edit IdP Application"}
        description="Update launch URL, access policy, MFA requirements, and OAuth/SAML settings."
        size="md"
      >
        {editingApp ? (
          <form onSubmit={handleSaveEditApp} className="space-y-3.5">
            <Input
              label="Application name"
              required
              value={editName}
              onChange={(e) => setEditName(e.target.value)}
            />
            <Input
              label="Launch URL (HTTPS)"
              type="url"
              required
              value={editLaunchUrl}
              onChange={(e) => setEditLaunchUrl(e.target.value)}
            />
            {editingApp.protocol === "oidc" ? (
              <Input
                label="Redirect URIs (comma-separated)"
                placeholder="https://app.example.com/oauth/callback"
                hint="Leave blank to keep existing callback URLs."
                value={editRedirectUrisInput}
                onChange={(e) => setEditRedirectUrisInput(e.target.value)}
              />
            ) : (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Input
                  label="SAML ACS URL (optional)"
                  type="url"
                  placeholder="https://sp.example.com/saml/acs"
                  value={editSamlAcsUrl}
                  onChange={(e) => setEditSamlAcsUrl(e.target.value)}
                />
                <Input
                  label="SAML Entity ID (optional)"
                  placeholder="urn:example:sp"
                  value={editSamlEntityId}
                  onChange={(e) => setEditSamlEntityId(e.target.value)}
                />
              </div>
            )}
            <AppAccessPolicyPicker
              accessPolicy={editAccessPolicy}
              onAccessPolicyChange={setEditAccessPolicy}
              selectedSelectors={editAssignedSelectors}
              onSelectedSelectorsChange={setEditAssignedSelectors}
              workspaceGroups={workspaceGroups}
              workspaceUsers={workspaceUsers}
            />
            <Disclosure
              label="MFA policy, client type & scopes"
              summary={`${MFA_POLICY_LABELS[editMfaPolicy] ?? editMfaPolicy}${editingApp.protocol === "oidc" ? ` · ${CLIENT_TYPE_LABELS[editClientType] ?? editClientType}` : ""} · ${pluralize(parseScopesCsv(editAllowedScopes).length, "scope")}`}
            >
              <div className="space-y-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Select
                    label="MFA policy"
                    value={editMfaPolicy}
                    onChange={(e) => setEditMfaPolicy(e.target.value as MfaPolicy)}
                  >
                    <option value="passkey-required">Passkey required</option>
                    <option value="mfa-required">MFA required (any factor)</option>
                    <option value="optional">Optional MFA</option>
                  </Select>
                  {editingApp.protocol === "oidc" ? (
                    <Select
                      label="OIDC client type"
                      value={editClientType}
                      onChange={(e) =>
                        setEditClientType(e.target.value as "confidential" | "public")
                      }
                    >
                      <option value="confidential">Confidential (server-side with secret)</option>
                      <option value="public">Public (browser or mobile, PKCE only)</option>
                    </Select>
                  ) : null}
                </div>
                <div className="space-y-2">
                  <Input
                    label="Allowed scopes (comma-separated)"
                    value={editAllowedScopes}
                    onChange={(e) => setEditAllowedScopes(e.target.value)}
                  />
                  <div className="flex flex-wrap gap-1.5">
                    {IDP_SCOPE_PRESETS.map((sc) => {
                      const active = parseScopesCsv(editAllowedScopes).includes(sc);
                      return (
                        <button
                          key={sc}
                          type="button"
                          aria-pressed={active}
                          onClick={() => setEditAllowedScopes((prev) => toggleScopeInCsv(prev, sc))}
                          className={cn(
                            "inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-md border px-3 font-mono text-xs transition-colors duration-150",
                            active
                              ? "border-primary bg-primary/15 font-semibold text-primary"
                              : "border-border bg-muted/40 text-muted-foreground hover:bg-accent",
                          )}
                        >
                          {active ? <Check className="size-3.5" aria-hidden="true" /> : null}
                          <span>{sc}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
                <Textarea
                  label="Description (optional)"
                  rows={2}
                  value={editDescription}
                  onChange={(e) => setEditDescription(e.target.value)}
                />
              </div>
            </Disclosure>
            <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
              <Button
                type="button"
                variant="outline"
                size="touch"
                onClick={() => setEditingApp(null)}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="touch" disabled={editSubmitting}>
                <Check className="size-4" aria-hidden="true" />
                <span>{editSubmitting ? "Saving…" : "Save Changes"}</span>
              </Button>
            </div>
          </form>
        ) : null}
      </Modal>

      <ConfirmActionModal request={confirmRequest} onClose={() => setConfirmRequest(null)} />
    </div>
  );
}

// ==================== TAB 1: APPS & OVERVIEW ====================

interface OverviewAdminTabProps {
  initialChecks: AdminCheckItem[];
  apps: IdpAppView[];
  workspaceGroups: WorkspaceGroup[];
  workspaceUsers: AdminUserItem[];
  onAppsChange: (updater: (prev: IdpAppView[]) => IdpAppView[]) => void;
  push?: AppsAdminViewProps["push"];
  optionalGateways?: AppsAdminViewProps["optionalGateways"];
  onRefresh?: () => Promise<void> | void;
  onRefreshDirectory?: () => Promise<void> | void;
  onNotify: NotifyFn;
}

function OverviewAdminTab({
  initialChecks,
  apps,
  onAppsChange,
  push,
  optionalGateways,
  onNotify,
}: OverviewAdminTabProps) {
  const [checks, setChecks] = useState<AdminCheckItem[]>(initialChecks);
  const [unknownSends, setUnknownSends] = useState<UnknownSendJobItem[]>([]);
  const [dlqJobs, setDlqJobs] = useState<DeadLetterJobItem[]>([]);
  const [evidenceNotes, setEvidenceNotes] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [copiedCommand, setCopiedCommand] = useState(false);
  const [confirmRequest, setConfirmRequest] = useState<ConfirmActionRequest | null>(null);

  useEffect(() => {
    if (initialChecks.length > 0) {
      setChecks((prev) => (prev.length === 0 ? initialChecks : prev));
    }
  }, [initialChecks]);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    const [overviewRes, appsRes, unknownRes, dlqRes] = await Promise.all([
      apiJson<{ checks?: AdminCheckItem[] }>("/api/v1/admin/overview"),
      apiJson<{ apps?: IdpAppView[] }>("/api/v1/idp/apps"),
      apiJson<{ jobs?: UnknownSendJobItem[] }>("/api/v1/ops/unknown-sends"),
      apiJson<{ jobs?: DeadLetterJobItem[] }>("/api/v1/admin/dlq"),
    ]);

    if (overviewRes.ok && Array.isArray(overviewRes.data?.checks)) {
      setChecks(overviewRes.data.checks);
    }
    if (appsRes.ok && Array.isArray(appsRes.data?.apps)) {
      const liveApps = appsRes.data.apps;
      onAppsChange(() => liveApps);
    }
    if (unknownRes.ok && Array.isArray(unknownRes.data?.jobs)) {
      setUnknownSends(unknownRes.data.jobs);
    }
    if (dlqRes.ok && Array.isArray(dlqRes.data?.jobs)) {
      setDlqJobs(dlqRes.data.jobs);
    }
    setLoading(false);
  }, [onAppsChange]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  async function handleCopyOnboardingCmd() {
    const cmd = "pnpm setup:client";
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCommand(true);
      onNotify("Copied `pnpm setup:client` to clipboard.", "success");
      window.setTimeout(() => setCopiedCommand(false), 2000);
    } catch {
      onNotify("Run `pnpm setup:client` in your terminal to bootstrap a deployment.", "info");
    }
  }

  async function handleResolveUnknownSend(job: UnknownSendJobItem, resolution: "sent" | "failed") {
    const evidenceNote =
      (evidenceNotes[job.id] ?? "").trim() ||
      `Operator verified delivery status as ${resolution} in admin console`;
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/ops/unknown-sends/${encodeURIComponent(job.id)}/resolve`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ resolution, evidenceNote }),
      },
    );
    if (res.ok) {
      setUnknownSends((prev) => prev.filter((item) => item.id !== job.id));
      onNotify(`Resolved unknown send ${job.id} as ${resolution}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to resolve unknown send job.", "error");
    }
  }

  async function handleDlqAction(job: DeadLetterJobItem, action: "redrive" | "cancel") {
    const res = await apiJson<{ job?: DeadLetterJobItem; reEnqueued?: boolean }>(
      `/api/v1/admin/dlq/${encodeURIComponent(job.id)}/${action}`,
      { method: "POST" },
    );
    if (res.ok) {
      const updated = res.data?.job;
      setDlqJobs((prev) =>
        prev.map((item) =>
          item.id === job.id
            ? (updated ?? {
                ...item,
                status: action === "redrive" ? "redriven" : "cancelled",
              })
            : item,
        ),
      );
      onNotify(
        action === "redrive"
          ? `Redrove DLQ job ${job.id}${res.data?.reEnqueued ? " (re-enqueued)" : ""}.`
          : `Cancelled DLQ job ${job.id}.`,
        "success",
      );
    } else {
      onNotify(res.error ?? `Could not ${action} DLQ job.`, "error");
    }
  }

  const pendingDlqCount = dlqJobs.filter((j) => j.status === "pending").length;
  const activeAppsCount = apps.filter((a) => a.status !== "disabled").length;
  const unassignedAppsCount = apps.filter(
    (a) => resolveEffectiveAppAccessPolicy(a) === "restricted" && a.assignedGroups.length === 0,
  ).length;

  return (
    <div className="min-w-0 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={loading ? "info" : "success"}>
            {loading
              ? "Syncing runtime health…"
              : `${pluralize(checks.length, "health check")} live`}
          </Badge>
          {unknownSends.length > 0 ? (
            <Badge tone="warning">{pluralize(unknownSends.length, "unknown send")}</Badge>
          ) : null}
          {pendingDlqCount > 0 ? (
            <Badge tone="destructive">{pendingDlqCount} pending DLQ</Badge>
          ) : null}
        </div>
        <Button
          variant="outline"
          size="touch"
          disabled={loading}
          onClick={() => void loadOverview()}
        >
          <RefreshCw className="size-4" aria-hidden="true" />
          <span>Refresh Overview</span>
        </Button>
      </div>

      {/* Live Cloudflare Bindings & Services */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
        {checks.map((chk) => {
          const isOptionalUnconfigured =
            chk.status !== "ok" &&
            (chk.detail.toLowerCase().includes("optional") ||
              (chk.label.toLowerCase().includes("video") &&
                chk.detail.toLowerCase().includes("configure")));
          return (
            <Card key={chk.id} className="min-w-0 p-4">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <span className="flex min-w-0 items-center gap-2 text-sm font-semibold text-foreground">
                  <Server className="size-4 shrink-0 text-primary" aria-hidden="true" />
                  <span className="break-words">{chk.label}</span>
                </span>
                <Badge
                  tone={
                    chk.status === "ok" ? "success" : isOptionalUnconfigured ? "neutral" : "warning"
                  }
                >
                  {isOptionalUnconfigured ? "Optional · Not configured" : chk.status}
                </Badge>
              </div>
              <p className="mt-1.5 break-words text-xs text-muted-foreground">{chk.detail}</p>
            </Card>
          );
        })}
      </div>

      {/* Concise SSO Applications Summary (full manager lives on /apps) */}
      <Card className="flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <KeyRound className="size-4 text-primary" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-foreground">Single Sign-On Applications</h3>
            <Badge tone="neutral">{pluralize(apps.length, "registered app")}</Badge>
            {apps.length > 0 ? <Badge tone="success">{activeAppsCount} active</Badge> : null}
            {unassignedAppsCount > 0 ? (
              <Badge tone="warning">
                {pluralize(unassignedAppsCount, "app")} missing access assignment
              </Badge>
            ) : null}
          </div>
          <p className="text-xs text-muted-foreground">
            Register OIDC and SAML 2.0 applications, rotate client secrets, and configure group
            access policies in Apps &amp; SSO.
          </p>
        </div>
        <a
          href={buildWorkspacePath({ section: "apps" })}
          className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-input bg-background px-3.5 text-sm font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <KeyRound className="size-4 text-primary" aria-hidden="true" />
          <span>Open Apps &amp; SSO</span>
        </a>
      </Card>

      {/* Unknown Sends & Dead-Letter Queue */}
      {unknownSends.length > 0 || dlqJobs.length > 0 ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card className="p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <AlertTriangle className="size-4 text-primary" aria-hidden="true" />
                  Unknown Sends Console
                </h3>
                <p className="text-xs text-muted-foreground">
                  Outbound jobs whose transport timed out after submission. Confirm outcome with
                  provider logs before resolving.
                </p>
              </div>
              <Badge tone={unknownSends.length > 0 ? "warning" : "success"}>
                {unknownSends.length} open
              </Badge>
            </div>
            {unknownSends.length === 0 ? (
              <EmptyState
                icon={<CheckCircle2 className="size-5" aria-hidden="true" />}
                title="No unknown sends"
                description="All recent outbound emails confirmed sent or failed with no timed-out deliveries."
              />
            ) : (
              <div className="space-y-3">
                {unknownSends.map((job) => (
                  <div
                    key={job.id}
                    className="space-y-2.5 rounded-lg border border-border bg-muted/30 p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-foreground">
                        {job.id}
                      </span>
                      <Badge tone="warning">
                        attempts {job.attempts}/{job.maxAttempts}
                      </Badge>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      Mailbox <span className="font-mono">{job.mailboxId}</span> ·{" "}
                      {shortTimestamp(job.updatedAt)}
                    </p>
                    {job.lastError ? (
                      <p className="rounded bg-background px-2 py-1 font-mono text-[11px] text-destructive">
                        {job.lastError}
                      </p>
                    ) : null}
                    <Input
                      label="Provider evidence note"
                      placeholder="Confirm delivery status from provider logs (min 3 chars)"
                      value={evidenceNotes[job.id] ?? ""}
                      onChange={(e) =>
                        setEvidenceNotes((prev) => ({ ...prev, [job.id]: e.target.value }))
                      }
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        variant="primary"
                        size="touch"
                        onClick={() => void handleResolveUnknownSend(job, "sent")}
                      >
                        <Check className="size-4" aria-hidden="true" />
                        <span>Resolve Sent</span>
                      </Button>
                      <Button
                        variant="destructive"
                        size="touch"
                        onClick={() =>
                          setConfirmRequest({
                            title: `Mark send ${job.id} as failed?`,
                            description:
                              "Confirm that this timed-out email was not delivered by your mail provider.",
                            confirmLabel: "Mark Send Failed",
                            confirmVariant: "destructive",
                            onConfirm: () => handleResolveUnknownSend(job, "failed"),
                          })
                        }
                      >
                        <XCircle className="size-4" aria-hidden="true" />
                        <span>Resolve Failed</span>
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card className="p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <Activity className="size-4 text-primary" aria-hidden="true" />
                  Dead-Letter Queue (DLQ)
                </h3>
                <p className="text-xs text-muted-foreground">
                  Exhausted background queue jobs awaiting operator redrive or cancellation.
                </p>
              </div>
              <Badge tone={pendingDlqCount > 0 ? "destructive" : "success"}>
                {pendingDlqCount} pending
              </Badge>
            </div>
            {dlqJobs.length === 0 ? (
              <EmptyState
                icon={<CheckCircle2 className="size-5" aria-hidden="true" />}
                title="Dead-letter queue is clear"
                description="No failed background queue jobs are waiting for intervention."
              />
            ) : (
              <div className="space-y-3">
                {dlqJobs.map((job) => (
                  <div
                    key={job.id}
                    className="space-y-2 rounded-lg border border-border bg-muted/30 p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-foreground">
                          {job.queueName}
                        </span>
                        <Badge
                          tone={
                            job.status === "pending"
                              ? "warning"
                              : job.status === "redriven"
                                ? "success"
                                : "neutral"
                          }
                        >
                          {job.status}
                        </Badge>
                      </div>
                      <span className="text-[11px] text-muted-foreground">
                        {shortTimestamp(job.createdAt)}
                      </span>
                    </div>
                    <p className="break-all rounded bg-background px-2 py-1 font-mono text-[11px] text-destructive">
                      {job.errorMessage}
                    </p>
                    {job.status === "pending" ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="primary"
                          size="touch"
                          onClick={() => void handleDlqAction(job, "redrive")}
                        >
                          <RotateCw className="size-4" aria-hidden="true" />
                          <span>Redrive</span>
                        </Button>
                        <Button
                          variant="destructive"
                          size="touch"
                          onClick={() =>
                            setConfirmRequest({
                              title: `Cancel DLQ job on ${job.queueName}?`,
                              description:
                                "Cancelling permanently discards this failed background job without retrying it.",
                              confirmLabel: "Cancel Queue Job",
                              confirmVariant: "destructive",
                              onConfirm: () => handleDlqAction(job, "cancel"),
                            })
                          }
                        >
                          <XCircle className="size-4" aria-hidden="true" />
                          <span>Cancel Job</span>
                        </Button>
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </Card>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <Disclosure label="Unknown sends console" summary="0 open · all clear">
            <p className="text-xs text-muted-foreground">
              All recent outbound emails confirmed sent or failed with no timed-out deliveries.
            </p>
          </Disclosure>
          <Disclosure label="Dead-letter queue (DLQ)" summary="0 pending · clear">
            <p className="text-xs text-muted-foreground">
              No failed background queue jobs are waiting for operator redrive or cancellation.
            </p>
          </Disclosure>
        </div>
      )}

      {/* Runtime Push & Optional Gateways Summary */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card className="p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">Browser Push Notifications</h3>
            <Badge tone={push?.configured ? "success" : "warning"}>
              {push?.configured ? "VAPID Active" : "Needs VAPID Keys"}
            </Badge>
          </div>
          <p className="mt-1.5 text-xs text-muted-foreground">
            Delivers encrypted browser notifications to up to 20 devices per user and pauses alerts
            while the workspace tab is open.
          </p>
          <div className="mt-3 flex flex-wrap gap-2 text-xs text-muted-foreground">
            <Badge tone="neutral">Active subscriptions: {push?.subscriptionCount ?? 0}</Badge>
            <Badge tone="neutral">Expired subscriptions auto-cleaned</Badge>
          </div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">Optional Sidecar Gateways</h3>
            <Badge tone="info">
              {optionalGateways?.imapHost || optionalGateways?.smtpHost
                ? "Hybrid Mode"
                : "100% Serverless"}
            </Badge>
          </div>
          <p className="mt-1.5 text-xs text-muted-foreground">
            Core mail, JMAP, CalDAV, CardDAV, Team Chat, and Realtime Video run with zero VPS.
            Optional IMAP/SMTP gateways appear in user Connections only when configured.
          </p>
          <div className="mt-3 flex flex-wrap gap-2 text-xs">
            <Badge tone={optionalGateways?.imapHost ? "success" : "neutral"}>
              IMAP: {optionalGateways?.imapHost ?? "Disabled"}
            </Badge>
            <Badge tone={optionalGateways?.smtpHost ? "success" : "neutral"}>
              SMTP: {optionalGateways?.smtpHost ?? "Disabled"}
            </Badge>
          </div>
        </Card>
      </div>

      {/* Client Quick-Onboarding Callout (collapsed by default) */}
      <Disclosure label="CLI deployment bootstrap command" summary="pnpm setup:client">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex items-center gap-2">
              <Terminal className="size-4 text-primary" aria-hidden="true" />
              <p className="text-xs font-semibold text-foreground">
                Quick Client Onboarding &amp; Deployment Bootstrap
              </p>
            </div>
            <p className="text-xs text-muted-foreground">
              Provision a private client workspace with cloud storage, queues, encryption keys, and
              GitHub{" "}
              <code className="rounded bg-muted px-1 py-0.5 font-mono text-[11px]">production</code>{" "}
              environment secrets in one interactive command:
            </p>
          </div>
          <Button variant="outline" size="touch" onClick={handleCopyOnboardingCmd}>
            {copiedCommand ? (
              <Check className="size-4 text-state-success" aria-hidden="true" />
            ) : (
              <Copy className="size-4" aria-hidden="true" />
            )}
            <span className="font-mono text-xs">pnpm setup:client</span>
          </Button>
        </div>
      </Disclosure>

      <ConfirmActionModal request={confirmRequest} onClose={() => setConfirmRequest(null)} />
    </div>
  );
}

// ==================== TAB 2: USERS & GROUPS ====================

function UsersMailboxesAdminTab({
  currentUserId,
  workspaceGroups,
  onWorkspaceGroupsChange,
  onRefreshGroups,
  onUsersSynced,
  onNotify,
}: {
  currentUserId: string;
  workspaceGroups: WorkspaceGroup[];
  onWorkspaceGroupsChange: (updater: (prev: WorkspaceGroup[]) => WorkspaceGroup[]) => void;
  onRefreshGroups: () => Promise<void>;
  onUsersSynced?: (users: AdminUserItem[]) => void;
  onNotify: NotifyFn;
}) {
  const [loading, setLoading] = useState(true);
  const [users, setUsers] = useState<AdminUserItem[]>([]);
  const [userSearch, setUserSearch] = useState("");
  const [invites, setInvites] = useState<AdminInviteItem[]>([]);
  const [distributionLists, setDistributionLists] = useState<DistributionListItem[]>([]);
  const [chatChannels, setChatChannels] = useState<LinkableChatChannelItem[]>([]);
  const [confirmRequest, setConfirmRequest] = useState<ConfirmActionRequest | null>(null);

  // Groups & Teams create / edit modal state
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<WorkspaceGroup | null>(null);
  const [groupDisplayName, setGroupDisplayName] = useState("");
  const [groupDescription, setGroupDescription] = useState("");
  const [groupMemberUserIds, setGroupMemberUserIds] = useState<string[]>([]);
  const [groupMemberSearch, setGroupMemberSearch] = useState("");
  const [groupLinkedDistributionListId, setGroupLinkedDistributionListId] = useState("");
  const [groupLinkedChatChannelId, setGroupLinkedChatChannelId] = useState("");
  const [groupSubmitting, setGroupSubmitting] = useState(false);
  const [groupModalError, setGroupModalError] = useState<string | null>(null);
  const [deletingGroupId, setDeletingGroupId] = useState<string | null>(null);

  // Invite form
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteName, setInviteName] = useState("");
  const [inviteRole, setInviteRole] = useState<PresetRole>("user");
  const [inviteHours, setInviteHours] = useState("72");
  const [createdInvite, setCreatedInvite] = useState<{
    email: string;
    inviteUrl: string;
    token: string;
  } | null>(null);

  // User effective capabilities inspector
  const [capabilitiesUser, setCapabilitiesUser] = useState<AdminUserItem | null>(null);
  const [capabilitiesLoading, setCapabilitiesLoading] = useState(false);
  const [capabilitiesData, setCapabilitiesData] = useState<EffectiveCapabilitiesItem | null>(null);
  const [capabilitiesError, setCapabilitiesError] = useState<string | null>(null);

  const loadTabData = useCallback(async () => {
    setLoading(true);
    const [usersRes, invitesRes, dlRes, channelsRes] = await Promise.all([
      apiJson<{ users?: AdminUserItem[] }>("/api/v1/admin/users"),
      apiJson<{ invites?: AdminInviteItem[] }>("/api/v1/admin/invites"),
      apiJson<{ distributionLists?: DistributionListItem[] }>("/api/v1/mail/distribution-lists"),
      towerRpc.chat.channels.list().catch(() => null),
      onRefreshGroups(),
    ]);
    if (usersRes.ok && Array.isArray(usersRes.data?.users)) {
      setUsers(usersRes.data.users);
      onUsersSynced?.(usersRes.data.users);
    }
    if (invitesRes.ok && Array.isArray(invitesRes.data?.invites))
      setInvites(invitesRes.data.invites);
    if (dlRes.ok && Array.isArray(dlRes.data?.distributionLists)) {
      setDistributionLists(dlRes.data.distributionLists);
    }
    if (channelsRes && Array.isArray(channelsRes.channels)) {
      setChatChannels(normalizeChatChannelList(channelsRes.channels));
    }
    setLoading(false);
  }, [onRefreshGroups, onUsersSynced]);

  useEffect(() => {
    void loadTabData();
  }, [loadTabData]);

  async function handleUpdateUser(
    user: AdminUserItem,
    patch: { role?: PresetRole; disabled?: boolean; mfaRequired?: boolean },
  ) {
    const res = await apiJson<{ user?: AdminUserItem }>(
      `/api/v1/admin/users/${encodeURIComponent(user.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      },
    );
    if (res.ok && res.data?.user) {
      const updated = res.data.user;
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
      onNotify(`Updated ${updated.email}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to update user.", "error");
    }
  }

  async function handleInspectCapabilities(user: AdminUserItem) {
    setCapabilitiesUser(user);
    setCapabilitiesLoading(true);
    setCapabilitiesData(null);
    setCapabilitiesError(null);
    const res = await apiJson<EffectiveCapabilitiesItem>(
      `/api/v1/admin/users/${encodeURIComponent(user.id)}/effective-capabilities`,
    );
    if (res.ok && res.data) {
      setCapabilitiesData(res.data);
    } else {
      setCapabilitiesError(res.error ?? "Failed to load effective capabilities.");
    }
    setCapabilitiesLoading(false);
  }

  async function handleCreateInvite(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!inviteEmail.trim() || !inviteName.trim()) return;
    const res = await apiJson<{
      invite?: AdminInviteItem;
      inviteUrl?: string;
      token?: string;
      dispatched?: boolean;
    }>("/api/v1/admin/invites", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: inviteEmail.trim(),
        displayName: inviteName.trim(),
        roles: [inviteRole],
        expiresInHours: Math.max(1, Math.min(168, Number.parseInt(inviteHours, 10) || 72)),
      }),
    });
    if (res.ok && res.data?.invite) {
      const created = res.data.invite;
      setInvites((prev) => [created, ...prev]);
      if (res.data.inviteUrl && res.data.token) {
        setCreatedInvite({
          email: created.email,
          inviteUrl: res.data.inviteUrl,
          token: res.data.token,
        });
      }
      setInviteEmail("");
      setInviteName("");
      onNotify(
        `Created invite for ${created.email}${res.data.dispatched ? " and queued email." : "."}`,
        "success",
      );
    } else {
      onNotify(res.error ?? "Failed to create invite.", "error");
    }
  }

  async function handleRevokeInvite(invite: AdminInviteItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/admin/invites/${encodeURIComponent(invite.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setInvites((prev) => prev.filter((i) => i.id !== invite.id));
      onNotify(`Revoked invite for ${invite.email}.`, "success");
    } else {
      onNotify(res.error ?? "Could not revoke invite.", "error");
    }
  }

  function openCreateGroupModal() {
    setEditingGroup(null);
    setGroupDisplayName("");
    setGroupDescription("");
    setGroupMemberUserIds([]);
    setGroupMemberSearch("");
    setGroupLinkedDistributionListId("");
    setGroupLinkedChatChannelId("");
    setGroupModalError(null);
    setGroupModalOpen(true);
  }

  function openEditGroupModal(group: WorkspaceGroup) {
    setEditingGroup(group);
    setGroupDisplayName(group.displayName);
    setGroupDescription(group.description ?? "");
    setGroupMemberUserIds([...group.memberUserIds]);
    setGroupMemberSearch("");
    setGroupLinkedDistributionListId(group.linkedDistributionListId ?? "");
    setGroupLinkedChatChannelId(group.linkedChatChannelId ?? "");
    setGroupModalError(null);
    setGroupModalOpen(true);
  }

  function toggleGroupMember(userId: string) {
    setGroupMemberUserIds((prev) =>
      prev.includes(userId) ? prev.filter((id) => id !== userId) : [...prev, userId],
    );
  }

  async function handleSaveGroup(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    const displayName = groupDisplayName.trim();
    if (!displayName || groupSubmitting) return;

    setGroupSubmitting(true);
    setGroupModalError(null);
    const description = groupDescription.trim();
    const linkedDistributionListId = groupLinkedDistributionListId.trim() || null;
    const linkedChatChannelId = groupLinkedChatChannelId.trim() || null;

    try {
      if (editingGroup) {
        await towerRpc.groups.update({
          id: editingGroup.id,
          displayName,
          description,
          linkedDistributionListId,
          linkedChatChannelId,
        });
        const memberRes = await towerRpc.groups.members.set({
          id: editingGroup.id,
          memberUserIds: groupMemberUserIds,
        });
        const saved = memberRes.group;
        onWorkspaceGroupsChange((prev) =>
          prev.map((item) => (item.id === saved.id ? saved : item)),
        );
        onNotify(`Updated group "${saved.displayName}".`, "success");
      } else {
        const createdRes = await towerRpc.groups.create({
          displayName,
          description,
          memberUserIds: groupMemberUserIds,
          linkedDistributionListId,
          linkedChatChannelId,
        });
        const created = createdRes.group;
        onWorkspaceGroupsChange((prev) => [created, ...prev.filter((g) => g.id !== created.id)]);
        onNotify(`Created group "${created.displayName}".`, "success");
      }
      setGroupModalOpen(false);
      setEditingGroup(null);
    } catch (err) {
      const message = getOrpcErrorMessage(
        err,
        editingGroup ? "Failed to update workspace group." : "Failed to create workspace group.",
      );
      setGroupModalError(message);
      onNotify(message, "error");
    } finally {
      setGroupSubmitting(false);
    }
  }

  async function handleDeleteGroup(group: WorkspaceGroup) {
    if (deletingGroupId) return;
    setDeletingGroupId(group.id);
    try {
      await towerRpc.groups.delete({ id: group.id });
      onWorkspaceGroupsChange((prev) => prev.filter((item) => item.id !== group.id));
      onNotify(`Deleted group "${group.displayName}".`, "success");
    } catch (err) {
      onNotify(getOrpcErrorMessage(err, `Failed to delete group "${group.displayName}".`), "error");
    } finally {
      setDeletingGroupId(null);
    }
  }

  const distributionListById = new Map(distributionLists.map((dl) => [dl.id, dl]));
  const chatChannelById = new Map(chatChannels.map((ch) => [ch.id, ch]));
  const userById = new Map(users.map((u) => [u.id, u]));
  const filteredGroupUsers = users.filter((u) => {
    const q = groupMemberSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      u.displayName.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q) ||
      u.role.toLowerCase().includes(q)
    );
  });
  const linkableChatChannels = chatChannels.filter(
    (ch) => ch.kind !== "dm" || ch.id === groupLinkedChatChannelId,
  );
  const filteredUsers = users.filter((u) => {
    const q = userSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      u.displayName.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q) ||
      u.role.toLowerCase().includes(q) ||
      formatRoleLabel(u.role).toLowerCase().includes(q)
    );
  });

  return (
    <div className="min-w-0 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone="neutral">{pluralize(users.length, "user")}</Badge>
          <Badge tone="neutral">{pluralize(workspaceGroups.length, "group")}</Badge>
          <Badge tone="neutral">{pluralize(invites.length, "invite")}</Badge>
        </div>
        <Button
          variant="outline"
          size="touch"
          disabled={loading}
          onClick={() => void loadTabData()}
        >
          <RefreshCw className="size-4" aria-hidden="true" />
          <span>Refresh Users &amp; Groups</span>
        </Button>
      </div>

      {/* Users Table */}
      <Card className="min-w-0 space-y-3 p-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Users className="size-4 text-primary" aria-hidden="true" />
              Workspace Users &amp; Roles
            </h3>
            <p className="text-xs text-muted-foreground">
              Assign roles, require multi-factor authentication, or disable accounts (revokes active
              sessions and API keys immediately).
            </p>
          </div>
          {users.length > 0 ? (
            <div className="w-full sm:w-64">
              <Input
                label="Search users"
                type="search"
                placeholder="Name, email, or role…"
                value={userSearch}
                onChange={(e) => setUserSearch(e.target.value)}
              />
            </div>
          ) : null}
        </div>
        {users.length === 0 ? (
          <EmptyState
            icon={<Users className="size-5" aria-hidden="true" />}
            title={loading ? "Loading users…" : "No users found"}
          />
        ) : filteredUsers.length === 0 ? (
          <EmptyState
            icon={<Search className="size-5" aria-hidden="true" />}
            title={`No users match "${userSearch}"`}
            action={
              <Button variant="outline" size="touch" onClick={() => setUserSearch("")}>
                Clear search
              </Button>
            }
          />
        ) : (
          <div className="min-w-0 max-w-full overflow-x-auto overflow-y-hidden overscroll-x-contain">
            <table className="w-full min-w-[780px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border text-muted-foreground">
                  <th className="py-2 pe-3 font-medium">User</th>
                  <th className="py-2 pe-3 font-medium">Status</th>
                  <th className="py-2 pe-3 font-medium">Role</th>
                  <th className="py-2 pe-3 font-medium">Require MFA</th>
                  <th className="py-2 font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {filteredUsers.map((u) => {
                  const isSelf = u.id === currentUserId;
                  const disableBlocked = (isSelf || Boolean(u.isBootstrapAdmin)) && !u.disabled;
                  return (
                    <tr key={u.id}>
                      <td className="py-2.5 pe-3">
                        <p className="font-semibold text-foreground">{u.displayName}</p>
                        <p className="font-mono text-[11px] text-muted-foreground">{u.email}</p>
                      </td>
                      <td className="py-2.5 pe-3">
                        <div className="flex flex-wrap gap-1">
                          <Badge tone={u.disabled ? "destructive" : "success"}>
                            {u.disabled ? "Disabled" : "Active"}
                          </Badge>
                          {u.isBootstrapAdmin ? (
                            <Badge tone="warning">Bootstrap Admin</Badge>
                          ) : null}
                          {u.mfaRequired ? <Badge tone="primary">MFA Required</Badge> : null}
                          {u.idpManaged ? <Badge tone="info">SSO/SCIM</Badge> : null}
                          {isSelf ? <Badge tone="primary">You</Badge> : null}
                        </div>
                      </td>
                      <td className="py-2.5 pe-3">
                        <Select
                          aria-label={`Role for ${u.email}`}
                          value={u.role}
                          disabled={Boolean(u.isBootstrapAdmin)}
                          onChange={(e) => {
                            const nextRole = e.target.value as PresetRole;
                            if (
                              HIGH_PRIVILEGE_ROLES.has(nextRole) ||
                              HIGH_PRIVILEGE_ROLES.has(u.role)
                            ) {
                              setConfirmRequest({
                                title: `Change role for ${u.displayName}?`,
                                description: `Change ${u.email} from ${formatRoleLabel(u.role)} to ${formatRoleLabel(nextRole)}.`,
                                consequences: [
                                  "Administrative permissions update immediately for active sessions.",
                                ],
                                confirmLabel: "Change User Role",
                                confirmVariant: "primary",
                                onConfirm: () => handleUpdateUser(u, { role: nextRole }),
                              });
                            } else {
                              void handleUpdateUser(u, { role: nextRole });
                            }
                          }}
                          className="max-w-48"
                        >
                          {PRESET_ROLES.map((r) => (
                            <option key={r} value={r}>
                              {formatRoleLabel(r)}
                            </option>
                          ))}
                        </Select>
                      </td>
                      <td className="py-2.5 pe-3">
                        <Switch
                          checked={Boolean(u.mfaRequired)}
                          aria-label={`Require MFA for ${u.email}`}
                          onCheckedChange={(checked) =>
                            void handleUpdateUser(u, { mfaRequired: checked })
                          }
                        />
                      </td>
                      <td className="py-2.5">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Button
                              variant="outline"
                              size="touch"
                              aria-label={`Inspect effective capabilities for ${u.email}`}
                              onClick={() => void handleInspectCapabilities(u)}
                            >
                              <Eye className="size-3.5" aria-hidden="true" />
                              <span>Capabilities</span>
                            </Button>
                            <Button
                              variant={u.disabled ? "outline" : "destructive"}
                              size="touch"
                              disabled={disableBlocked}
                              aria-label={`${u.disabled ? "Enable" : "Disable"} ${u.email}`}
                              onClick={() => {
                                if (u.disabled) {
                                  void handleUpdateUser(u, { disabled: false });
                                } else {
                                  setConfirmRequest({
                                    title: `Disable ${u.displayName}?`,
                                    description: `Disabling ${u.email} immediately signs them out across all devices.`,
                                    consequences: [
                                      "Revokes all active browser sessions and API keys immediately.",
                                      "Mailbox data is preserved and the account can be re-enabled later.",
                                    ],
                                    confirmLabel: "Disable User",
                                    confirmVariant: "destructive",
                                    onConfirm: () => handleUpdateUser(u, { disabled: true }),
                                  });
                                }
                              }}
                            >
                              <Power className="size-3.5" aria-hidden="true" />
                              <span>{u.disabled ? "Enable" : "Disable"}</span>
                            </Button>
                          </div>
                          {disableBlocked ? (
                            <p className="text-[11px] text-muted-foreground">
                              {u.isBootstrapAdmin
                                ? "Bootstrap admin accounts cannot be disabled."
                                : "You cannot disable your own account."}
                            </p>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Groups & Teams */}
      <Card className="min-w-0 space-y-4 p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Users className="size-4 shrink-0 text-primary" aria-hidden="true" />
              Groups &amp; Teams
            </h3>
            <p className="mt-0.5 text-xs text-muted-foreground">
              Organize teammates to assign SSO apps, shared mailboxes, calendars, address books,
              distribution lists, and chat channels from one place.
            </p>
          </div>
          <Button variant="primary" size="touch" onClick={openCreateGroupModal}>
            <Plus className="size-4" aria-hidden="true" />
            <span>New Group / Team</span>
          </Button>
        </div>

        {workspaceGroups.length === 0 ? (
          <EmptyState
            icon={<Users className="size-5" aria-hidden="true" />}
            title={loading ? "Loading groups…" : "No workspace groups yet"}
            description="Create teams like Engineering, Support, or Finance to manage SSO apps, shared mailboxes, calendars, address books, distribution lists, and chat channels from one place."
          />
        ) : (
          <div className="space-y-2.5">
            {workspaceGroups.map((group) => {
              const linkedDl = group.linkedDistributionListId
                ? distributionListById.get(group.linkedDistributionListId)
                : undefined;
              const linkedCh = group.linkedChatChannelId
                ? chatChannelById.get(group.linkedChatChannelId)
                : undefined;
              const resolvedMembers = group.memberUserIds.map((uid) => {
                const matched = userById.get(uid);
                return matched ? matched.displayName : uid;
              });
              const previewMembers = resolvedMembers.slice(0, 5);
              const overflowCount = Math.max(0, resolvedMembers.length - previewMembers.length);
              const isDeleting = deletingGroupId === group.id;

              return (
                <div
                  key={group.id}
                  className="flex min-w-0 flex-wrap items-start justify-between gap-3 rounded-lg border border-border bg-muted/30 p-3 text-xs"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="break-words text-sm font-semibold text-foreground">
                        {group.displayName}
                      </span>
                      <Badge tone="info">{pluralize(group.memberCount, "member")}</Badge>
                      {group.linkedDistributionListId ? (
                        <Badge tone="primary" className="max-w-full">
                          <Mail className="me-1 inline size-3 shrink-0" aria-hidden="true" />
                          <span className="truncate">
                            {linkedDl ? linkedDl.address : group.linkedDistributionListId}
                          </span>
                        </Badge>
                      ) : null}
                      {group.linkedChatChannelId ? (
                        <Badge tone="success" className="max-w-full">
                          <Hash className="me-1 inline size-3 shrink-0" aria-hidden="true" />
                          <span className="truncate">
                            {linkedCh ? linkedCh.name : group.linkedChatChannelId}
                          </span>
                        </Badge>
                      ) : null}
                    </div>
                    {group.description ? (
                      <p className="break-words text-xs text-muted-foreground">
                        {group.description}
                      </p>
                    ) : null}
                    {previewMembers.length > 0 ? (
                      <p className="break-words text-[11px] text-muted-foreground">
                        Members: {previewMembers.join(", ")}
                        {overflowCount > 0 ? ` +${overflowCount} more` : ""}
                      </p>
                    ) : (
                      <p className="text-[11px] text-muted-foreground">No members assigned yet.</p>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      variant="outline"
                      size="touch"
                      disabled={isDeleting}
                      onClick={() => openEditGroupModal(group)}
                    >
                      <Pencil className="size-3.5" aria-hidden="true" />
                      <span>Edit Members / Details</span>
                    </Button>
                    <Button
                      variant="destructive"
                      size="touch"
                      disabled={isDeleting}
                      aria-label={`Delete group ${group.displayName}`}
                      onClick={() =>
                        setConfirmRequest({
                          title: `Delete group "${group.displayName}"?`,
                          description:
                            "Removing this group revokes any SSO app, shared mailbox, or resource access granted through it.",
                          consequences: [
                            `${pluralize(group.memberCount, "member")} will lose group-based access assignments.`,
                            "Individual user accounts are not affected.",
                          ],
                          confirmLabel: "Delete Group",
                          confirmVariant: "destructive",
                          onConfirm: () => handleDeleteGroup(group),
                        })
                      }
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      <span>{isDeleting ? "Deleting…" : "Delete"}</span>
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* Invites */}
      <Card className="space-y-4 p-4">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <Mail className="size-4 text-primary" aria-hidden="true" />
            Account Invites
          </h3>
          <p className="text-xs text-muted-foreground">
            Generate single-use invite links (dispatched automatically when an outbound transport is
            configured).
          </p>
        </div>

        <form onSubmit={handleCreateInvite} className="grid grid-cols-1 gap-3 md:grid-cols-5">
          <Input
            label="Email address"
            type="email"
            required
            placeholder="teammate@example.com"
            value={inviteEmail}
            onChange={(e) => setInviteEmail(e.target.value)}
          />
          <Input
            label="Display name"
            required
            placeholder="Alex Rivera"
            value={inviteName}
            onChange={(e) => setInviteName(e.target.value)}
          />
          <Select
            label="Role"
            value={inviteRole}
            onChange={(e) => setInviteRole(e.target.value as PresetRole)}
          >
            {PRESET_ROLES.map((r) => (
              <option key={r} value={r}>
                {formatRoleLabel(r)}
              </option>
            ))}
          </Select>
          <Input
            label="Expires (hours)"
            type="number"
            min={1}
            max={168}
            hint="1–168 hours (default 72h / 3 days)."
            value={inviteHours}
            onChange={(e) => setInviteHours(e.target.value)}
          />
          <div className="flex items-end">
            <Button type="submit" variant="primary" size="touch" className="w-full">
              <Plus className="size-4" aria-hidden="true" />
              <span>Create Invite</span>
            </Button>
          </div>
        </form>

        {createdInvite ? (
          <OneTimeSecretBanner
            title={`One-time invite link for ${createdInvite.email}`}
            value={createdInvite.inviteUrl}
            secondaryLabel="Invite token"
            secondaryValue={createdInvite.token}
            onDismiss={() => setCreatedInvite(null)}
            onNotify={onNotify}
          />
        ) : null}

        {invites.length === 0 ? (
          <EmptyState
            icon={<Mail className="size-5" aria-hidden="true" />}
            title="No pending or past invites"
          />
        ) : (
          <div className="space-y-2">
            {invites.map((inv) => (
              <div
                key={inv.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-foreground">{inv.displayName}</span>
                    <span className="font-mono text-muted-foreground">{inv.email}</span>
                    <Badge tone="neutral">{formatRoleLabel(inv.role)}</Badge>
                    <Badge
                      tone={
                        inv.status === "accepted"
                          ? "success"
                          : inv.status === "pending"
                            ? "info"
                            : "warning"
                      }
                    >
                      {inv.status}
                    </Badge>
                  </div>
                  <p className="mt-0.5 text-[11px] text-muted-foreground">
                    Expires {shortTimestamp(inv.expiresAt)}
                  </p>
                </div>
                {inv.status === "pending" ? (
                  <Button
                    variant="destructive"
                    size="touch"
                    aria-label={`Revoke invite for ${inv.email}`}
                    onClick={() =>
                      setConfirmRequest({
                        title: `Revoke invite for ${inv.email}?`,
                        description:
                          "The invite link will stop working immediately. You can send a new invite later.",
                        confirmLabel: "Revoke Invite",
                        confirmVariant: "destructive",
                        onConfirm: () => handleRevokeInvite(inv),
                      })
                    }
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                    <span>Revoke</span>
                  </Button>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Create / Edit Group Modal */}
      <Modal
        open={groupModalOpen}
        onClose={() => {
          setGroupModalOpen(false);
          setEditingGroup(null);
        }}
        title={editingGroup ? `Edit Group — ${editingGroup.displayName}` : "Create Group / Team"}
        description="Manage group details, member roster, and optional synced distribution lists or team chat channels."
        size="lg"
      >
        <form onSubmit={handleSaveGroup} className="space-y-4">
          {groupModalError ? (
            <div
              role="alert"
              className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs font-medium text-destructive"
            >
              {groupModalError}
            </div>
          ) : null}

          <Input
            label="Group / Team name"
            required
            placeholder="e.g. Engineering"
            value={groupDisplayName}
            onChange={(e) => setGroupDisplayName(e.target.value)}
          />

          <Textarea
            label="Description (optional)"
            rows={2}
            placeholder="e.g. Core platform engineering team"
            value={groupDescription}
            onChange={(e) => setGroupDescription(e.target.value)}
          />

          {/* Member Multi-Select Checklist */}
          <div className="space-y-2 rounded-lg border border-border bg-muted/25 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <p className="text-xs font-semibold text-foreground">Members</p>
                <Badge tone="info">{groupMemberUserIds.length} selected</Badge>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {filteredGroupUsers.length > 0 ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="touch"
                    onClick={() => {
                      const visibleIds = filteredGroupUsers.map((u) => u.id);
                      setGroupMemberUserIds((prev) =>
                        Array.from(new Set([...prev, ...visibleIds])),
                      );
                    }}
                  >
                    Select visible
                  </Button>
                ) : null}
                {groupMemberUserIds.length > 0 ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="touch"
                    onClick={() => setGroupMemberUserIds([])}
                  >
                    Clear
                  </Button>
                ) : null}
              </div>
            </div>

            <div className="relative">
              <Search
                className="pointer-events-none absolute start-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <input
                type="search"
                aria-label="Filter workspace members"
                placeholder="Search members by name, email, or role…"
                value={groupMemberSearch}
                onChange={(e) => setGroupMemberSearch(e.target.value)}
                className="min-h-11 w-full rounded-lg border border-input bg-background pe-3 ps-9 text-base text-foreground placeholder:text-muted-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring md:text-xs"
              />
            </div>

            {users.length === 0 ? (
              <p className="text-xs text-muted-foreground">No workspace users loaded.</p>
            ) : filteredGroupUsers.length === 0 ? (
              <p className="text-xs text-muted-foreground">No users match "{groupMemberSearch}".</p>
            ) : (
              <div className="max-h-56 space-y-1 overflow-y-auto pe-1">
                {filteredGroupUsers.map((u) => {
                  const checked = groupMemberUserIds.includes(u.id);
                  return (
                    <label
                      key={u.id}
                      className={cn(
                        "flex min-h-11 cursor-pointer items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition-colors duration-150",
                        checked
                          ? "border-primary/40 bg-primary/10"
                          : "border-border bg-background hover:bg-accent/50",
                      )}
                    >
                      <span className="flex min-w-0 items-center gap-2.5">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleGroupMember(u.id)}
                          className="size-4 shrink-0 rounded border-input accent-primary"
                        />
                        <span className="min-w-0">
                          <span className="block truncate font-semibold text-foreground">
                            {u.displayName}
                          </span>
                          <span className="block truncate font-mono text-[11px] text-muted-foreground">
                            {u.email}
                          </span>
                        </span>
                      </span>
                      <span className="flex shrink-0 items-center gap-1">
                        <Badge tone="neutral">{formatRoleLabel(u.role)}</Badge>
                        {u.disabled ? <Badge tone="destructive">Disabled</Badge> : null}
                      </span>
                    </label>
                  );
                })}
              </div>
            )}
          </div>

          {/* Linked Distribution List & Team Chat Channel */}
          <Disclosure
            label="Sync with distribution list & chat channel"
            summary={
              groupLinkedDistributionListId || groupLinkedChatChannelId ? "Linked" : "Optional"
            }
            defaultOpen={Boolean(groupLinkedDistributionListId || groupLinkedChatChannelId)}
          >
            <div className="space-y-2.5">
              <p className="text-[11px] text-muted-foreground">
                Members are automatically synced to linked distribution lists and team chat channels
                whenever this group&apos;s membership changes.
              </p>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Select
                  label="Linked distribution list"
                  value={groupLinkedDistributionListId}
                  onChange={(e) => setGroupLinkedDistributionListId(e.target.value)}
                >
                  <option value="">None (not linked)</option>
                  {distributionLists.map((dl) => (
                    <option key={dl.id} value={dl.id}>
                      {dl.displayName} ({dl.address})
                    </option>
                  ))}
                </Select>
                <Select
                  label="Linked team chat channel"
                  value={groupLinkedChatChannelId}
                  onChange={(e) => setGroupLinkedChatChannelId(e.target.value)}
                >
                  <option value="">None (not linked)</option>
                  {linkableChatChannels.map((ch) => (
                    <option key={ch.id} value={ch.id}>
                      #{ch.name} ({ch.kind})
                    </option>
                  ))}
                </Select>
              </div>
            </div>
          </Disclosure>

          <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
            <Button
              type="button"
              variant="outline"
              size="touch"
              onClick={() => {
                setGroupModalOpen(false);
                setEditingGroup(null);
              }}
            >
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="touch" disabled={groupSubmitting}>
              <Check className="size-4" aria-hidden="true" />
              <span>
                {groupSubmitting
                  ? editingGroup
                    ? "Saving…"
                    : "Creating…"
                  : editingGroup
                    ? "Save Group & Members"
                    : "Create Group"}
              </span>
            </Button>
          </div>
        </form>
      </Modal>

      {/* Effective Capabilities Inspector Modal */}
      <Modal
        open={Boolean(capabilitiesUser)}
        onClose={() => setCapabilitiesUser(null)}
        title={
          capabilitiesUser
            ? `Effective Capabilities — ${capabilitiesUser.displayName}`
            : "Effective Capabilities"
        }
        description={capabilitiesUser?.email}
        size="lg"
      >
        {capabilitiesLoading ? (
          <p className="text-xs text-muted-foreground">Loading effective capabilities…</p>
        ) : capabilitiesError ? (
          <div className="rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive">
            {capabilitiesError}
          </div>
        ) : capabilitiesData ? (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone="primary">Role: {formatRoleLabel(capabilitiesData.role)}</Badge>
              {capabilitiesData.isBootstrapAdmin ? (
                <Badge tone="warning">Bootstrap Admin</Badge>
              ) : null}
              <Badge tone={capabilitiesData.disabled ? "destructive" : "success"}>
                {capabilitiesData.disabled ? "Disabled" : "Active"}
              </Badge>
              <Badge tone={capabilitiesData.mfa.required ? "warning" : "neutral"}>
                MFA Required: {capabilitiesData.mfa.required ? "Yes" : "No"}
              </Badge>
              <Badge tone={capabilitiesData.mfa.enrolled ? "success" : "warning"}>
                MFA Enrolled: {capabilitiesData.mfa.enrolled ? "Yes" : "No"} (TOTP:{" "}
                {capabilitiesData.mfa.totpEnabled ? "on" : "off"}, Passkeys:{" "}
                {capabilitiesData.mfa.passkeyCount})
              </Badge>
            </div>

            <div className="space-y-1.5">
              <p className="font-semibold text-foreground">
                Granted Permissions ({capabilitiesData.scopes.length})
              </p>
              <div className="flex flex-wrap gap-1">
                {capabilitiesData.scopes.map((sc) => (
                  <Badge key={sc} tone="neutral">
                    {sc}
                  </Badge>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5 rounded-lg border border-border bg-muted/30 p-3">
                <p className="font-semibold text-foreground">
                  Managed Domains ({capabilitiesData.managedDomains.length})
                </p>
                {capabilitiesData.managedDomains.length === 0 ? (
                  <p className="text-muted-foreground">None</p>
                ) : (
                  <div className="space-y-1">
                    {capabilitiesData.managedDomains.map((d) => (
                      <div key={d.id} className="flex items-center justify-between gap-2">
                        <span className="font-mono text-foreground">{d.hostname}</span>
                        <Badge tone={d.status === "active" ? "success" : "neutral"}>
                          {d.status}
                        </Badge>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="space-y-1.5 rounded-lg border border-border bg-muted/30 p-3">
                <p className="font-semibold text-foreground">
                  Managed Mailboxes ({capabilitiesData.managedMailboxes.length})
                </p>
                {capabilitiesData.managedMailboxes.length === 0 ? (
                  <p className="text-muted-foreground">None</p>
                ) : (
                  <div className="space-y-1">
                    {capabilitiesData.managedMailboxes.map((m) => (
                      <div key={m.id} className="flex items-center justify-between gap-2">
                        <span className="font-mono text-foreground">{m.localPart}</span>
                        <Badge tone={m.disabled ? "destructive" : "success"}>
                          {m.disabled ? "Disabled" : "Active"}
                        </Badge>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="flex justify-end">
              <Button variant="outline" size="touch" onClick={() => setCapabilitiesUser(null)}>
                Close
              </Button>
            </div>
          </div>
        ) : null}
      </Modal>

      <ConfirmActionModal request={confirmRequest} onClose={() => setConfirmRequest(null)} />
    </div>
  );
}

// ==================== TAB 3: MAILBOXES ====================

function AdminMailboxesTab({
  workspaceGroups,
  onWorkspaceGroupsChange,
  onUsersSynced,
  onNotify,
}: {
  workspaceGroups: WorkspaceGroup[];
  onWorkspaceGroupsChange: (updater: (prev: WorkspaceGroup[]) => WorkspaceGroup[]) => void;
  onUsersSynced?: (users: AdminUserItem[]) => void;
  onNotify: NotifyFn;
}) {
  const [loading, setLoading] = useState(true);
  const [mailboxes, setMailboxes] = useState<AdminMailboxItem[]>([]);
  const [domains, setDomains] = useState<ManagedDomainItem[]>([]);
  const [users, setUsers] = useState<AdminUserItem[]>([]);
  const [groups, setGroups] = useState<WorkspaceGroup[]>(workspaceGroups);
  const [agents, setAgents] = useState<AdminAgentItem[]>([]);

  // Create mailbox form state
  const [mbxDomainId, setMbxDomainId] = useState("");
  const [mbxLocalPart, setMbxLocalPart] = useState("");
  const [mbxDisplayName, setMbxDisplayName] = useState("");
  const [mbxKind, setMbxKind] = useState<"personal" | "shared">("shared");
  const [mbxOwnerUserId, setMbxOwnerUserId] = useState("");
  const [mbxMirror, setMbxMirror] = useState(false);

  // Selected mailbox aliases & delegation grants state
  const [selectedMailboxId, setSelectedMailboxId] = useState<string | null>(null);
  const [aliases, setAliases] = useState<MailboxAliasItem[]>([]);
  const [grants, setGrants] = useState<MailboxGrantItem[]>([]);
  const [aliasDomainId, setAliasDomainId] = useState("");
  const [aliasLocalPart, setAliasLocalPart] = useState("");
  const [grantGranteeType, setGrantGranteeType] = useState<"user" | "group" | "agent">("user");
  const [grantGranteeId, setGrantGranteeId] = useState("");
  const [grantPermission, setGrantPermission] = useState<string>("read");

  // Mailbox quota override & legal-hold delete error state
  const [editingQuotaMailboxId, setEditingQuotaMailboxId] = useState<string | null>(null);
  const [quotaOverrideMb, setQuotaOverrideMb] = useState("5120");
  const [confirmRequest, setConfirmRequest] = useState<ConfirmActionRequest | null>(null);
  const [mailboxDeleteError, setMailboxDeleteError] = useState<{
    mailboxAddress: string;
    message: string;
    holdIds?: string[];
  } | null>(null);

  useEffect(() => {
    setGroups(workspaceGroups);
  }, [workspaceGroups]);

  const loadTabData = useCallback(async () => {
    setLoading(true);
    const [mailboxesRes, domainsRes, usersRes, groupsRes, agentsRes] = await Promise.all([
      apiJson<{ mailboxes?: AdminMailboxItem[] }>("/api/v1/mail/mailboxes"),
      apiJson<{ domains?: ManagedDomainItem[] }>("/api/v1/mail/domains"),
      apiJson<{ users?: AdminUserItem[] }>("/api/v1/admin/users"),
      towerRpc.groups.list().catch(() => null),
      apiJson<{ agents?: AdminAgentItem[] }>("/api/v1/agents"),
    ]);

    if (mailboxesRes.ok && Array.isArray(mailboxesRes.data?.mailboxes)) {
      setMailboxes(mailboxesRes.data.mailboxes);
    }
    if (domainsRes.ok && Array.isArray(domainsRes.data?.domains)) {
      const list = domainsRes.data.domains;
      setDomains(list);
      if (list[0]) {
        setMbxDomainId((prev) => prev || list[0].id);
        setAliasDomainId((prev) => prev || list[0].id);
      }
    }
    if (usersRes.ok && Array.isArray(usersRes.data?.users)) {
      setUsers(usersRes.data.users);
      onUsersSynced?.(usersRes.data.users);
    }
    if (groupsRes && Array.isArray(groupsRes.groups)) {
      const nextGroups = groupsRes.groups;
      setGroups(nextGroups);
      onWorkspaceGroupsChange(() => nextGroups);
    }
    if (agentsRes.ok && Array.isArray(agentsRes.data?.agents)) {
      setAgents(agentsRes.data.agents);
    }
    setLoading(false);
  }, [onUsersSynced, onWorkspaceGroupsChange]);

  useEffect(() => {
    void loadTabData();
  }, [loadTabData]);

  const loadMailboxDetails = useCallback(async (mailboxId: string) => {
    const [aliasRes, grantRes] = await Promise.all([
      apiJson<{ aliases?: MailboxAliasItem[] }>(
        `/api/v1/mail/mailboxes/${encodeURIComponent(mailboxId)}/aliases`,
      ),
      apiJson<{ grants?: MailboxGrantItem[] }>(
        `/api/v1/mail/mailboxes/${encodeURIComponent(mailboxId)}/grants`,
      ),
    ]);
    if (aliasRes.ok && Array.isArray(aliasRes.data?.aliases)) setAliases(aliasRes.data.aliases);
    if (grantRes.ok && Array.isArray(grantRes.data?.grants)) setGrants(grantRes.data.grants);
  }, []);

  useEffect(() => {
    if (selectedMailboxId) {
      void loadMailboxDetails(selectedMailboxId);
    } else {
      setAliases([]);
      setGrants([]);
    }
  }, [selectedMailboxId, loadMailboxDetails]);

  async function handleCreateMailbox(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!mbxDomainId || !mbxLocalPart.trim() || !mbxDisplayName.trim()) return;
    const res = await apiJson<{ mailbox?: AdminMailboxItem }>("/api/v1/mail/mailboxes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domainId: mbxDomainId,
        localPart: mbxLocalPart.trim().toLowerCase(),
        displayName: mbxDisplayName.trim(),
        kind: mbxKind,
        ...(mbxOwnerUserId ? { ownerUserId: mbxOwnerUserId } : {}),
        mirrorAllActiveDomains: mbxMirror,
      }),
    });
    if (res.ok && res.data?.mailbox) {
      const created = res.data.mailbox;
      setMailboxes((prev) => [created, ...prev]);
      setMbxLocalPart("");
      setMbxDisplayName("");
      setMbxOwnerUserId("");
      setSelectedMailboxId(created.id);
      onNotify(`Created mailbox ${created.primaryAddress}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to create mailbox.", "error");
    }
  }

  async function handlePatchMailbox(
    mbx: AdminMailboxItem,
    patch: {
      disabled?: boolean;
      kind?: "personal" | "shared";
      mirrorAllActiveDomains?: boolean;
      storageQuotaBytes?: number;
    },
  ) {
    const res = await apiJson<{ mailbox?: AdminMailboxItem }>(
      `/api/v1/mail/mailboxes/${encodeURIComponent(mbx.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      },
    );
    if (res.ok && res.data?.mailbox) {
      const updated = res.data.mailbox;
      setMailboxes((prev) => prev.map((m) => (m.id === updated.id ? updated : m)));
      if (patch.storageQuotaBytes !== undefined) {
        setEditingQuotaMailboxId(null);
      }
      onNotify(`Updated mailbox ${updated.primaryAddress}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to update mailbox.", "error");
    }
  }

  async function handleSaveMailboxQuota(mbx: AdminMailboxItem) {
    const mb = Number.parseInt(quotaOverrideMb, 10);
    if (!Number.isFinite(mb) || mb < 10) {
      onNotify("Storage quota must be at least 10 MB.", "warning");
      return;
    }
    await handlePatchMailbox(mbx, { storageQuotaBytes: mb * 1024 * 1024 });
  }

  async function handleDeleteMailbox(mbx: AdminMailboxItem) {
    setMailboxDeleteError(null);
    const res = await apiJson<{
      ok?: boolean;
      retentionDays?: number;
      code?: string;
      holdIds?: string[];
    }>(`/api/v1/mail/mailboxes/${encodeURIComponent(mbx.id)}`, {
      method: "DELETE",
    });
    if (res.ok) {
      setMailboxes((prev) => prev.filter((m) => m.id !== mbx.id));
      if (selectedMailboxId === mbx.id) setSelectedMailboxId(null);
      onNotify(
        `Soft-deleted mailbox ${mbx.primaryAddress} (${res.data?.retentionDays ?? 30}-day retention).`,
        "success",
      );
    } else if (res.status === 422) {
      const holdIds = Array.isArray(res.data?.holdIds) ? res.data.holdIds : undefined;
      const msg =
        res.error ??
        "Cannot delete mailbox because one or more active legal holds protect its messages.";
      setMailboxDeleteError({
        mailboxAddress: mbx.primaryAddress,
        message: msg,
        holdIds,
      });
      onNotify(`Legal hold blocked deletion of ${mbx.primaryAddress}: ${msg}`, "error");
    } else {
      onNotify(res.error ?? `Failed to delete mailbox ${mbx.primaryAddress}.`, "error");
    }
  }

  async function handleAddAlias(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!selectedMailboxId || !aliasDomainId || !aliasLocalPart.trim()) return;
    const res = await apiJson<{ alias?: MailboxAliasItem }>(
      `/api/v1/mail/mailboxes/${encodeURIComponent(selectedMailboxId)}/aliases`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domainId: aliasDomainId,
          localPart: aliasLocalPart.trim().toLowerCase(),
        }),
      },
    );
    if (res.ok && res.data?.alias) {
      const created = res.data.alias;
      setAliases((prev) => [created, ...prev]);
      setAliasLocalPart("");
      onNotify(`Added alias ${created.address}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to add alias.", "error");
    }
  }

  async function handleDeleteAlias(alias: MailboxAliasItem) {
    if (!selectedMailboxId) return;
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/mail/mailboxes/${encodeURIComponent(selectedMailboxId)}/aliases/${encodeURIComponent(alias.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setAliases((prev) => prev.filter((a) => a.id !== alias.id));
      onNotify(`Removed alias ${alias.address}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to remove alias.", "error");
    }
  }

  async function handleAddGrant(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!selectedMailboxId || !grantGranteeId.trim()) return;
    const res = await apiJson<{ grants?: MailboxGrantItem[]; grant?: MailboxGrantItem }>(
      `/api/v1/mail/mailboxes/${encodeURIComponent(selectedMailboxId)}/grants`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          granteeType: grantGranteeType,
          granteeId: grantGranteeId.trim(),
          permission: grantPermission,
        }),
      },
    );
    if (res.ok) {
      await loadMailboxDetails(selectedMailboxId);
      setGrantGranteeId("");
      onNotify(`Granted ${grantPermission} delegation.`, "success");
    } else {
      onNotify(res.error ?? "Failed to add delegation grant.", "error");
    }
  }

  async function handleDeleteGrant(grant: MailboxGrantItem) {
    if (!selectedMailboxId) return;
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/mail/mailboxes/${encodeURIComponent(selectedMailboxId)}/grants/${encodeURIComponent(grant.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setGrants((prev) => prev.filter((g) => g.id !== grant.id));
      onNotify("Revoked mailbox delegation.", "success");
    } else {
      onNotify(res.error ?? "Failed to revoke delegation.", "error");
    }
  }

  const userOptions = useMemo<PrincipalOption[]>(
    () =>
      users.map((u) => ({
        id: u.id,
        label: u.displayName,
        secondary: u.email,
        badge: u.role,
        keywords: `${u.displayName} ${u.email} ${u.role}`,
      })),
    [users],
  );

  const groupOptions = useMemo<PrincipalOption[]>(
    () =>
      groups.map((g) => ({
        id: g.id,
        label: g.displayName,
        secondary: `${g.memberCount} ${g.memberCount === 1 ? "member" : "members"}`,
        keywords: g.description ? `${g.displayName} ${g.description}` : g.displayName,
      })),
    [groups],
  );

  const agentOptions = useMemo<PrincipalOption[]>(
    () =>
      agents.map((a) => {
        const handleWithAt = a.handle.startsWith("@") ? a.handle : `@${a.handle}`;
        const statusBadge = a.status ?? (a.paused ? "paused" : "active");
        return {
          id: a.id,
          label: a.displayName,
          secondary: handleWithAt,
          badge: statusBadge,
          keywords: `${a.displayName} ${handleWithAt} ${a.handle} ${statusBadge}`,
        };
      }),
    [agents],
  );

  const grantOptions =
    grantGranteeType === "group"
      ? groupOptions
      : grantGranteeType === "agent"
        ? agentOptions
        : userOptions;

  const grantPlaceholder =
    grantGranteeType === "group"
      ? "Search group by name…"
      : grantGranteeType === "agent"
        ? "Search agent by name or @handle…"
        : "Search user by name or email…";

  const grantEmptyMessage =
    grantGranteeType === "group"
      ? "No matching workspace groups."
      : grantGranteeType === "agent"
        ? "No matching agents."
        : "No matching workspace users.";

  const selectedMailbox = mailboxes.find((m) => m.id === selectedMailboxId) ?? null;

  const userById = useMemo(() => new Map(users.map((u) => [u.id, u])), [users]);
  const groupById = useMemo(() => new Map(groups.map((g) => [g.id, g])), [groups]);
  const agentById = useMemo(() => new Map(agents.map((a) => [a.id, a])), [agents]);

  // Determine primary mailboxes (earliest personal mailbox per user or matching owner email)
  const userEmailById = useMemo(
    () => new Map(users.map((u) => [u.id, u.email.trim().toLowerCase()])),
    [users],
  );
  const earliestPersonalByOwner = useMemo(() => {
    const map = new Map<string, string>();
    for (const mbx of [...mailboxes].sort((a, b) => a.createdAt.localeCompare(b.createdAt))) {
      if (mbx.kind === "personal" && !map.has(mbx.ownerUserId)) {
        map.set(mbx.ownerUserId, mbx.id);
      }
    }
    return map;
  }, [mailboxes]);

  function isPrimaryMailbox(mbx: AdminMailboxItem): boolean {
    if (mbx.kind === "personal" && earliestPersonalByOwner.get(mbx.ownerUserId) === mbx.id) {
      return true;
    }
    const ownerEmail = userEmailById.get(mbx.ownerUserId);
    return Boolean(ownerEmail && mbx.primaryAddress.trim().toLowerCase() === ownerEmail);
  }

  const sharedCount = mailboxes.filter((m) => m.kind === "shared").length;
  const personalCount = mailboxes.filter((m) => m.kind === "personal").length;

  return (
    <div className="min-w-0 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone="neutral">
            {mailboxes.length} {mailboxes.length === 1 ? "mailbox" : "mailboxes"}
          </Badge>
          <Badge tone="info">
            {sharedCount} {sharedCount === 1 ? "shared inbox" : "shared inboxes"}
          </Badge>
          <Badge tone="neutral">{personalCount} personal</Badge>
        </div>
        <Button
          variant="outline"
          size="touch"
          disabled={loading}
          onClick={() => void loadTabData()}
        >
          <RefreshCw className="size-4" aria-hidden="true" />
          <span>Refresh Mailboxes</span>
        </Button>
      </div>

      {/* Create Personal or Shared Mailbox */}
      <Card className="space-y-4 p-4">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <MailCheck className="size-4 text-primary" aria-hidden="true" />
            Create Personal or Shared Mailbox
          </h3>
          <p className="text-xs text-muted-foreground">
            Provision personal user mailboxes or shared team inboxes, assign a mailbox owner, and
            optionally mirror aliases across all active workspace domains.
          </p>
        </div>

        <form
          onSubmit={handleCreateMailbox}
          className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3"
        >
          <Input
            label="Email username"
            required
            placeholder="support"
            hint="Text before @ (e.g. support for support@domain.com)."
            value={mbxLocalPart}
            onChange={(e) => setMbxLocalPart(e.target.value)}
          />
          <Select
            label="Domain"
            value={mbxDomainId}
            onChange={(e) => setMbxDomainId(e.target.value)}
          >
            {domains.length === 0 ? <option value="">No domains</option> : null}
            {domains.map((d) => (
              <option key={d.id} value={d.id}>
                @{d.hostname}
              </option>
            ))}
          </Select>
          <Input
            label="Display name"
            required
            placeholder="Support Desk"
            value={mbxDisplayName}
            onChange={(e) => setMbxDisplayName(e.target.value)}
          />
          <Select
            label="Mailbox type"
            value={mbxKind}
            onChange={(e) => setMbxKind(e.target.value as "personal" | "shared")}
          >
            <option value="shared">Shared inbox</option>
            <option value="personal">Personal mailbox</option>
          </Select>
          <PrincipalAutocomplete
            label="Mailbox Owner"
            placeholder="Search by name or email…"
            options={userOptions}
            value={mbxOwnerUserId}
            onChange={setMbxOwnerUserId}
            loading={loading}
            emptyMessage="No matching workspace users."
          />
          <div className="flex items-end">
            <Button
              type="submit"
              variant="primary"
              size="touch"
              className="w-full"
              disabled={!mbxDomainId}
            >
              <Plus className="size-4" aria-hidden="true" />
              <span>Create Mailbox</span>
            </Button>
          </div>
        </form>

        <Switch
          checked={mbxMirror}
          onCheckedChange={setMbxMirror}
          label="Mirror across all active domains"
          description="Automatically create matching aliases on all active workspace domains."
        />
      </Card>

      {/* Mailboxes & Shared Inboxes List + Aliases & Delegation Grants */}
      <Card className="space-y-4 p-4">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <Mail className="size-4 text-primary" aria-hidden="true" />
            Mailboxes &amp; Shared Inboxes
          </h3>
          <p className="text-xs text-muted-foreground">
            Manage storage quotas, personal/shared status, mailbox aliases, and delegation grants
            for users, groups, and AI agents.
          </p>
        </div>

        {mailboxDeleteError ? (
          <div className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
            <div className="min-w-0 space-y-1">
              <p className="font-semibold text-destructive">
                Legal Hold Blocked Mailbox Deletion ({mailboxDeleteError.mailboxAddress})
              </p>
              <p className="text-foreground">{mailboxDeleteError.message}</p>
              {mailboxDeleteError.holdIds && mailboxDeleteError.holdIds.length > 0 ? (
                <p className="font-mono text-[11px] text-muted-foreground">
                  Active Hold IDs: {mailboxDeleteError.holdIds.join(", ")}
                </p>
              ) : null}
            </div>
            <Button variant="ghost" size="touch" onClick={() => setMailboxDeleteError(null)}>
              Dismiss
            </Button>
          </div>
        ) : null}

        {mailboxes.length === 0 ? (
          <EmptyState
            icon={<MailCheck className="size-5" aria-hidden="true" />}
            title={loading ? "Loading mailboxes…" : "No mailboxes configured"}
          />
        ) : (
          <div className="space-y-2.5">
            {mailboxes.map((mbx) => {
              const isSelected = selectedMailboxId === mbx.id;
              const isPrimary = isPrimaryMailbox(mbx);
              const isEditingQuota = editingQuotaMailboxId === mbx.id;
              const owner = userById.get(mbx.ownerUserId);
              return (
                <div
                  key={mbx.id}
                  className="space-y-2.5 rounded-lg border border-border bg-muted/30 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-semibold text-foreground">
                          {mbx.primaryAddress}
                        </span>
                        <Badge tone={mbx.kind === "shared" ? "info" : "neutral"}>
                          {mbx.kind === "shared" ? "Shared" : "Personal"}
                        </Badge>
                        {isPrimary ? <Badge tone="warning">Primary</Badge> : null}
                        <Badge tone={mbx.disabled ? "destructive" : "success"}>
                          {mbx.disabled ? "Disabled" : "Active"}
                        </Badge>
                        {mbx.mirrorAllDomains ? <Badge tone="primary">Mirrored</Badge> : null}
                      </div>
                      <p className="mt-0.5 text-[11px] text-muted-foreground">
                        {mbx.displayName}
                        {owner ? ` · Owner: ${owner.displayName} (${owner.email})` : ""} · Storage{" "}
                        {formatBytes(mbx.storageUsedBytes)} / {formatBytes(mbx.storageQuotaBytes)}
                      </p>
                      {isPrimary ? (
                        <p className="mt-0.5 text-[11px] text-muted-foreground">
                          Primary mailbox cannot be deleted.
                        </p>
                      ) : null}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant={isSelected ? "primary" : "outline"}
                        size="touch"
                        onClick={() => setSelectedMailboxId(isSelected ? null : mbx.id)}
                      >
                        <span>
                          {isSelected ? "Hide Aliases & Access" : "Manage Aliases & Access"}
                        </span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => {
                          if (isEditingQuota) {
                            setEditingQuotaMailboxId(null);
                          } else {
                            setEditingQuotaMailboxId(mbx.id);
                            setQuotaOverrideMb(
                              String(
                                Math.max(10, Math.round(mbx.storageQuotaBytes / (1024 * 1024))),
                              ),
                            );
                          }
                        }}
                      >
                        <Pencil className="size-3.5" aria-hidden="true" />
                        <span>Quota</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() =>
                          void handlePatchMailbox(mbx, {
                            kind: mbx.kind === "shared" ? "personal" : "shared",
                          })
                        }
                      >
                        <span>Make {mbx.kind === "shared" ? "Personal" : "Shared"}</span>
                      </Button>
                      <Button
                        variant={mbx.disabled ? "outline" : "destructive"}
                        size="touch"
                        aria-label={`${mbx.disabled ? "Enable" : "Disable"} mailbox ${mbx.primaryAddress}`}
                        onClick={() => {
                          if (mbx.disabled) {
                            void handlePatchMailbox(mbx, { disabled: false });
                          } else {
                            setConfirmRequest({
                              title: `Disable ${mbx.primaryAddress}?`,
                              description:
                                "Inbound and outbound mail access for this mailbox will pause until it is re-enabled.",
                              confirmLabel: "Disable Mailbox",
                              confirmVariant: "destructive",
                              onConfirm: () => handlePatchMailbox(mbx, { disabled: true }),
                            });
                          }
                        }}
                      >
                        <Power className="size-3.5" aria-hidden="true" />
                        <span>{mbx.disabled ? "Enable" : "Disable"}</span>
                      </Button>
                      <Button
                        variant="destructive"
                        size="touch"
                        disabled={isPrimary}
                        aria-label={`Delete mailbox ${mbx.primaryAddress}`}
                        onClick={() =>
                          setConfirmRequest({
                            title: `Delete mailbox ${mbx.primaryAddress}?`,
                            description:
                              "This soft-deletes the mailbox with a 30-day retention window. Deletion is automatically blocked if an active legal hold applies.",
                            confirmLabel: "Delete Mailbox",
                            confirmVariant: "destructive",
                            onConfirm: () => handleDeleteMailbox(mbx),
                          })
                        }
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                        <span>Delete</span>
                      </Button>
                    </div>
                  </div>
                  {isEditingQuota ? (
                    <div className="flex flex-wrap items-end gap-2 rounded-lg border border-border bg-background p-2.5">
                      <Input
                        label="Quota override (MB)"
                        type="number"
                        min={10}
                        max={1048576}
                        value={quotaOverrideMb}
                        onChange={(e) => setQuotaOverrideMb(e.target.value)}
                        containerClassName="w-44"
                      />
                      <Button
                        variant="primary"
                        size="touch"
                        onClick={() => void handleSaveMailboxQuota(mbx)}
                      >
                        <Check className="size-3.5" aria-hidden="true" />
                        <span>Save Quota</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => setEditingQuotaMailboxId(null)}
                      >
                        Cancel
                      </Button>
                    </div>
                  ) : null}
                  {isSelected && selectedMailbox ? (
                    <div className="grid grid-cols-1 gap-4 rounded-xl border border-primary/25 bg-background p-4 lg:grid-cols-2">
                      {/* Aliases */}
                      <div className="space-y-3">
                        <h4 className="text-sm font-semibold text-foreground">
                          Aliases for{" "}
                          <span className="font-mono">{selectedMailbox.primaryAddress}</span>
                        </h4>
                        <form
                          onSubmit={handleAddAlias}
                          className="grid grid-cols-1 gap-2 sm:grid-cols-3"
                        >
                          <Input
                            label="Alias username"
                            placeholder="billing"
                            required
                            value={aliasLocalPart}
                            onChange={(e) => setAliasLocalPart(e.target.value)}
                          />
                          <Select
                            label="Alias domain"
                            value={aliasDomainId}
                            onChange={(e) => setAliasDomainId(e.target.value)}
                          >
                            {domains.map((d) => (
                              <option key={d.id} value={d.id}>
                                @{d.hostname}
                              </option>
                            ))}
                          </Select>
                          <div className="flex items-end">
                            <Button
                              type="submit"
                              variant="primary"
                              size="touch"
                              className="w-full"
                              disabled={!aliasDomainId}
                            >
                              <Plus className="size-4" aria-hidden="true" />
                              <span>Add Alias</span>
                            </Button>
                          </div>
                        </form>
                        {aliases.length === 0 ? (
                          <p className="text-xs text-muted-foreground">No aliases attached yet.</p>
                        ) : (
                          <div className="space-y-1.5">
                            {aliases.map((a) => (
                              <div
                                key={a.id}
                                className="flex items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-2.5 py-2 text-xs"
                              >
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-mono text-foreground">{a.address}</span>
                                  {a.mirrored ? <Badge tone="neutral">Mirror</Badge> : null}
                                </div>
                                <Button
                                  variant="destructive"
                                  size="touch"
                                  aria-label={`Remove alias ${a.address}`}
                                  onClick={() =>
                                    setConfirmRequest({
                                      title: `Remove alias ${a.address}?`,
                                      description: `Mail addressed to ${a.address} will no longer deliver to ${selectedMailbox.primaryAddress}.`,
                                      confirmLabel: "Remove Alias",
                                      confirmVariant: "destructive",
                                      onConfirm: () => handleDeleteAlias(a),
                                    })
                                  }
                                >
                                  <Trash2 className="size-3.5" aria-hidden="true" />
                                  <span>Remove</span>
                                </Button>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {/* Delegation Grants */}
                      <div className="space-y-3">
                        <h4 className="text-sm font-semibold text-foreground">
                          Delegation Grants for{" "}
                          <span className="font-mono">{selectedMailbox.primaryAddress}</span>
                        </h4>
                        <form
                          onSubmit={handleAddGrant}
                          className="grid grid-cols-1 gap-2 sm:grid-cols-12"
                        >
                          <div className="sm:col-span-4">
                            <Select
                              label="Share with"
                              value={grantGranteeType}
                              onChange={(e) => {
                                setGrantGranteeType(e.target.value as "user" | "group" | "agent");
                                setGrantGranteeId("");
                              }}
                            >
                              <option value="user">User</option>
                              <option value="group">Group</option>
                              <option value="agent">AI Agent</option>
                            </Select>
                          </div>
                          <div className="min-w-0 sm:col-span-8">
                            <PrincipalAutocomplete
                              key={grantGranteeType}
                              label="Recipient"
                              placeholder={grantPlaceholder}
                              options={grantOptions}
                              value={grantGranteeId}
                              onChange={setGrantGranteeId}
                              loading={loading}
                              required
                              emptyMessage={grantEmptyMessage}
                            />
                          </div>
                          <div className="sm:col-span-7">
                            <Select
                              label="Permission"
                              hint="Read: view · Send As: send as address · Full Access: manage mail · Manage: edit access"
                              value={grantPermission}
                              onChange={(e) => setGrantPermission(e.target.value)}
                            >
                              {MAILBOX_PERMISSIONS.map((perm) => (
                                <option key={perm} value={perm}>
                                  {formatMailboxPermission(perm)}
                                </option>
                              ))}
                            </Select>
                          </div>
                          <div className="flex items-end sm:col-span-5">
                            <Button
                              type="submit"
                              variant="primary"
                              size="touch"
                              className="w-full"
                              disabled={!grantGranteeId.trim()}
                            >
                              <Plus className="size-4" aria-hidden="true" />
                              <span>Grant Access</span>
                            </Button>
                          </div>
                        </form>
                        {grants.length === 0 ? (
                          <p className="text-xs text-muted-foreground">
                            No active delegation grants.
                          </p>
                        ) : (
                          <div className="space-y-1.5">
                            {grants.map((g) => {
                              const matchedUser =
                                g.granteeType === "user" ? userById.get(g.granteeId) : undefined;
                              const matchedGroup =
                                g.granteeType === "group" ? groupById.get(g.granteeId) : undefined;
                              const matchedAgent =
                                g.granteeType === "agent" ? agentById.get(g.granteeId) : undefined;
                              const granteeLabel = matchedGroup
                                ? `${matchedGroup.displayName} (${pluralize(matchedGroup.memberCount, "member")})`
                                : matchedUser
                                  ? `${matchedUser.displayName} (${matchedUser.email})`
                                  : matchedAgent
                                    ? `${matchedAgent.displayName} (${matchedAgent.handle.startsWith("@") ? matchedAgent.handle : `@${matchedAgent.handle}`})`
                                    : g.granteeId;
                              const resolved = Boolean(matchedGroup || matchedUser || matchedAgent);
                              return (
                                <div
                                  key={g.id}
                                  className="flex items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-2.5 py-2 text-xs"
                                >
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <Badge tone="neutral">{g.granteeType}</Badge>
                                    <span
                                      className={
                                        resolved
                                          ? "font-medium text-foreground"
                                          : "font-mono text-foreground"
                                      }
                                    >
                                      {granteeLabel}
                                    </span>
                                    <Badge tone="primary">
                                      {formatMailboxPermission(g.permission)}
                                    </Badge>
                                  </div>
                                  <Button
                                    variant="destructive"
                                    size="touch"
                                    aria-label={`Revoke ${formatMailboxPermission(g.permission)} access for ${granteeLabel}`}
                                    onClick={() =>
                                      setConfirmRequest({
                                        title: `Revoke access for ${granteeLabel}?`,
                                        description: `${granteeLabel} will immediately lose ${formatMailboxPermission(g.permission)} access to ${selectedMailbox.primaryAddress}.`,
                                        confirmLabel: "Revoke Access",
                                        confirmVariant: "destructive",
                                        onConfirm: () => handleDeleteGrant(g),
                                      })
                                    }
                                  >
                                    <Trash2 className="size-3.5" aria-hidden="true" />
                                    <span>Revoke</span>
                                  </Button>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <ConfirmActionModal request={confirmRequest} onClose={() => setConfirmRequest(null)} />
    </div>
  );
}

// ==================== TAB 4: DOMAINS & DELIVERABILITY ====================

function DomainsDeliverabilityAdminTab({
  onNotify,
  onRefreshAdmin,
}: {
  onNotify: NotifyFn;
  onRefreshAdmin?: () => Promise<void> | void;
}) {
  const [loading, setLoading] = useState(true);
  const [domains, setDomains] = useState<ManagedDomainItem[]>([]);
  const [dnsByDomainId, setDnsByDomainId] = useState<Record<string, DomainDnsStatusView>>({});
  const [verifyingDomainId, setVerifyingDomainId] = useState<string | null>(null);
  const [rules, setRules] = useState<DomainRuleItem[]>([]);
  const [distLists, setDistLists] = useState<DistributionListItem[]>([]);
  const [transports, setTransports] = useState<OutboundTransportItem[]>([]);
  const [txAccounts, setTxAccounts] = useState<TransactionalAccountItem[]>([]);
  const [suppressions, setSuppressions] = useState<SuppressionItem[]>([]);
  const [dmarcReports, setDmarcReports] = useState<DmarcReportItem[]>([]);
  const [quarantine, setQuarantine] = useState<DmarcQuarantineItem[]>([]);
  const [feedbackQuarantine, setFeedbackQuarantine] = useState<InboundFeedbackQuarantineItem[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookSubscriptionItem[]>([]);
  const [mailboxes, setMailboxes] = useState<AdminMailboxItem[]>([]);
  const [confirmRequest, setConfirmRequest] = useState<ConfirmActionRequest | null>(null);

  // Cloudflare DNS Provisioning Wizard state
  const [cfWizardDomain, setCfWizardDomain] = useState<ManagedDomainItem | null>(null);
  const [cfZoneId, setCfZoneId] = useState("");
  const [cfApiToken, setCfApiToken] = useState("");
  const [cfAccountId, setCfAccountId] = useState("");
  const [cfDkimPublicKey, setCfDkimPublicKey] = useState("");
  const [cfEnableInboundRouting, setCfEnableInboundRouting] = useState(false);
  const [cfAcknowledgeConflict, setCfAcknowledgeConflict] = useState(false);
  const [cfProvisioning, setCfProvisioning] = useState(false);
  const [cfProvisionResult, setCfProvisionResult] = useState<CloudflareDnsProvisionResponse | null>(
    null,
  );
  const [cfProvisionError, setCfProvisionError] = useState<string | null>(null);

  // Domain create form
  const [newDomainHost, setNewDomainHost] = useState("");
  const [newDomainInbound, setNewDomainInbound] = useState(true);
  const [newDomainOutbound, setNewDomainOutbound] = useState(false);

  // Domain rule form & inline edit state
  const [ruleDomainId, setRuleDomainId] = useState("");
  const [ruleField, setRuleField] = useState<"sender" | "recipient">("recipient");
  const [ruleOperator, setRuleOperator] = useState<
    "exact" | "contains" | "starts_with" | "ends_with" | "wildcard" | "regex"
  >("exact");
  const [rulePattern, setRulePattern] = useState("");
  const [ruleAction, setRuleAction] = useState<"reject" | "forward" | "store">("forward");
  const [ruleTarget, setRuleTarget] = useState("");
  const [ruleRejectReason, setRuleRejectReason] = useState("");
  const [rulePriority, setRulePriority] = useState("100");
  const [ruleKeepCopy, setRuleKeepCopy] = useState(false);

  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [editRulePriority, setEditRulePriority] = useState("100");
  const [editRuleKeepCopy, setEditRuleKeepCopy] = useState(false);
  const [editRuleEnabled, setEditRuleEnabled] = useState(true);
  const [editRuleTarget, setEditRuleTarget] = useState("");
  const [editRuleRejectReason, setEditRuleRejectReason] = useState("");

  // Distribution list form & inline edit state
  const [dlDomainId, setDlDomainId] = useState("");
  const [dlLocalPart, setDlLocalPart] = useState("");
  const [dlDisplayName, setDlDisplayName] = useState("");
  const [dlVisibility, setDlVisibility] = useState<"owner" | "members" | "organization">("members");
  const [dlSendPolicy, setDlSendPolicy] = useState<"senders" | "organization" | "public">(
    "organization",
  );
  const [dlMembersInput, setDlMembersInput] = useState("");

  const [editingDistListId, setEditingDistListId] = useState<string | null>(null);
  const [editDlDisplayName, setEditDlDisplayName] = useState("");
  const [editDlVisibility, setEditDlVisibility] = useState<"owner" | "members" | "organization">(
    "members",
  );
  const [editDlSendPolicy, setEditDlSendPolicy] = useState<"senders" | "organization" | "public">(
    "organization",
  );
  const [editDlDisabled, setEditDlDisabled] = useState(false);
  const [editDlMembersInput, setEditDlMembersInput] = useState("");

  // Outbound transport form & inline edit state
  const [trName, setTrName] = useState("");
  const [trKind, setTrKind] = useState<"edge_email" | "aws_ses" | "resend">("edge_email");
  const [trRegion, setTrRegion] = useState("us-east-1");
  const [trKeyId, setTrKeyId] = useState("");
  const [trSecretKey, setTrSecretKey] = useState("");
  const [trIsDefault, setTrIsDefault] = useState(false);
  const [trResidencyAccepted, setTrResidencyAccepted] = useState(false);
  const [testRecipient, setTestRecipient] = useState("");
  const [testDryRun, setTestDryRun] = useState(true);
  const [transportTestResult, setTransportTestResult] = useState<{
    transportId: string;
    ok: boolean;
    mode: string;
    issues: string[];
  } | null>(null);

  const [editingTransportId, setEditingTransportId] = useState<string | null>(null);
  const [editTrName, setEditTrName] = useState("");
  const [editTrEnabled, setEditTrEnabled] = useState(true);
  const [editTrIsDefault, setEditTrIsDefault] = useState(false);
  const [editTrPriority, setEditTrPriority] = useState("100");
  const [editTrWeight, setEditTrWeight] = useState("100");

  // Transactional accounts form, credentials & logs
  const [txName, setTxName] = useState("");
  const [txFromInput, setTxFromInput] = useState("");
  const [txPerMin, setTxPerMin] = useState("60");
  const [txDaily, setTxDaily] = useState("10000");
  const [expandedTxAccountId, setExpandedTxAccountId] = useState<string | null>(null);
  const [txCreds, setTxCreds] = useState<TransactionalCredentialItem[]>([]);
  const [txLogs, setTxLogs] = useState<TransactionalSendLogItem[]>([]);
  const [txDetailsLoading, setTxDetailsLoading] = useState(false);
  const [txCredLabel, setTxCredLabel] = useState("");
  const [txCredKind, setTxCredKind] = useState<"http" | "smtp">("http");
  const [txCredDays, setTxCredDays] = useState("90");
  const [txCredAllowLogs, setTxCredAllowLogs] = useState(false);
  const [mintedTxSecret, setMintedTxSecret] = useState<{
    label: string;
    kind: string;
    secret: string;
  } | null>(null);

  // DMARC manual XML ingest & failing-source analytics
  const [dmarcXmlInput, setDmarcXmlInput] = useState("");
  const [ingestingDmarc, setIngestingDmarc] = useState(false);
  const [expandedDmarcReportId, setExpandedDmarcReportId] = useState<string | null>(null);

  // Suppression form & release justification
  const [supEmail, setSupEmail] = useState("");
  const [supReason, setSupReason] = useState<
    "manual_admin" | "hard_bounce" | "complaint" | "soft_bounce_threshold"
  >("manual_admin");
  const [releaseNotes, setReleaseNotes] = useState<Record<string, string>>({});

  // Webhook form (multi-event) & deliveries
  const [whUrl, setWhUrl] = useState("");
  const [whEvents, setWhEvents] = useState<string[]>(["message.inbound"]);
  const [whSecretBanner, setWhSecretBanner] = useState<{
    title: string;
    secret: string;
  } | null>(null);
  const [expandedWebhookId, setExpandedWebhookId] = useState<string | null>(null);
  const [webhookDeliveries, setWebhookDeliveries] = useState<WebhookDeliveryItem[]>([]);
  const [retryingDeliveryId, setRetryingDeliveryId] = useState<string | null>(null);
  const [hasNativeSendEmailBinding, setHasNativeSendEmailBinding] = useState(false);

  const loadTabData = useCallback(async () => {
    setLoading(true);
    const [
      domRes,
      rulesRes,
      dlRes,
      trRes,
      txRes,
      supRes,
      dmarcRes,
      quarRes,
      fbQuarRes,
      whRes,
      mbxRes,
    ] = await Promise.all([
      apiJson<{ domains?: ManagedDomainItem[] }>("/api/v1/mail/domains"),
      apiJson<{ rules?: DomainRuleItem[] }>("/api/v1/mail/domain-rules"),
      apiJson<{ distributionLists?: DistributionListItem[] }>("/api/v1/mail/distribution-lists"),
      apiJson<{ transports?: OutboundTransportItem[]; hasNativeSendEmailBinding?: boolean }>(
        "/api/v1/ops/transports",
      ),
      apiJson<{ accounts?: TransactionalAccountItem[] }>("/api/v1/ops/transactional-accounts"),
      apiJson<{ suppressions?: Array<Record<string, unknown>> }>("/api/v1/ops/suppressions"),
      apiJson<{ reports?: DmarcReportItem[] }>("/api/v1/dmarc/reports"),
      apiJson<{ items?: DmarcQuarantineItem[] }>("/api/v1/dmarc/quarantine"),
      apiJson<{ items?: InboundFeedbackQuarantineItem[] }>("/api/v1/ops/feedback-quarantine"),
      apiJson<{ webhooks?: WebhookSubscriptionItem[] }>("/api/v1/ops/webhooks"),
      apiJson<{ mailboxes?: AdminMailboxItem[] }>("/api/v1/mail/mailboxes"),
    ]);

    if (domRes.ok && Array.isArray(domRes.data?.domains)) {
      const list = domRes.data.domains;
      setDomains(list);
      const parsedMap: Record<string, DomainDnsStatusView> = {};
      for (const dom of list) {
        const cached = parseDnsAuditJson(dom.dnsAuditJson);
        if (cached) parsedMap[dom.id] = cached;
      }
      setDnsByDomainId((prev) => ({ ...parsedMap, ...prev }));
      if (list[0]) {
        setRuleDomainId((prev) => prev || list[0].id);
        setDlDomainId((prev) => prev || list[0].id);
      }
    }
    if (rulesRes.ok && Array.isArray(rulesRes.data?.rules)) setRules(rulesRes.data.rules);
    if (dlRes.ok && Array.isArray(dlRes.data?.distributionLists))
      setDistLists(dlRes.data.distributionLists);
    if (trRes.ok && Array.isArray(trRes.data?.transports)) {
      setTransports(trRes.data.transports);
      setHasNativeSendEmailBinding(Boolean(trRes.data.hasNativeSendEmailBinding));
    }
    if (txRes.ok && Array.isArray(txRes.data?.accounts)) setTxAccounts(txRes.data.accounts);
    if (supRes.ok && Array.isArray(supRes.data?.suppressions)) {
      setSuppressions(
        supRes.data.suppressions.map((row) => ({
          id: String(row.id ?? ""),
          email: String(row.email ?? ""),
          reason: String(row.reason ?? "manual"),
          source: String(row.source ?? "admin"),
          expiresAt:
            typeof row.expiresAt === "string"
              ? row.expiresAt
              : typeof row.expires_at === "string"
                ? row.expires_at
                : null,
          createdAt:
            typeof row.createdAt === "string"
              ? row.createdAt
              : typeof row.created_at === "string"
                ? row.created_at
                : "",
        })),
      );
    }
    if (dmarcRes.ok && Array.isArray(dmarcRes.data?.reports))
      setDmarcReports(dmarcRes.data.reports);
    if (quarRes.ok && Array.isArray(quarRes.data?.items)) setQuarantine(quarRes.data.items);
    if (fbQuarRes.ok && Array.isArray(fbQuarRes.data?.items))
      setFeedbackQuarantine(fbQuarRes.data.items);
    if (whRes.ok && Array.isArray(whRes.data?.webhooks)) setWebhooks(whRes.data.webhooks);
    if (mbxRes.ok && Array.isArray(mbxRes.data?.mailboxes)) setMailboxes(mbxRes.data.mailboxes);
    setLoading(false);
  }, []);

  useEffect(() => {
    void loadTabData();
  }, [loadTabData]);

  async function handleCreateDomain(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!newDomainHost.trim()) return;
    const res = await apiJson<{ domain?: ManagedDomainItem }>("/api/v1/mail/domains", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domain: newDomainHost.trim().toLowerCase(),
        inboundEnabled: newDomainInbound,
        outboundEnabled: newDomainOutbound,
      }),
    });
    if (res.ok && res.data?.domain) {
      const created = res.data.domain;
      setDomains((prev) => [created, ...prev]);
      setNewDomainHost("");
      onNotify(`Added domain ${created.hostname}.`, "success");
    } else {
      onNotify(res.error ?? "Could not add domain.", "error");
    }
  }

  async function handlePatchDomain(
    dom: ManagedDomainItem,
    patch: { inboundEnabled?: boolean; outboundEnabled?: boolean; status?: "active" | "disabled" },
  ) {
    const res = await apiJson<{ domain?: ManagedDomainItem }>(
      `/api/v1/mail/domains/${encodeURIComponent(dom.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      },
    );
    if (res.ok && res.data?.domain) {
      const updated = res.data.domain;
      setDomains((prev) => prev.map((d) => (d.id === updated.id ? updated : d)));
      onNotify(`Updated domain ${updated.hostname}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to update domain.", "error");
    }
  }

  async function handleDeleteDomain(dom: ManagedDomainItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/mail/domains/${encodeURIComponent(dom.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setDomains((prev) => prev.filter((d) => d.id !== dom.id));
      onNotify(`Deleted domain ${dom.hostname}.`, "success");
    } else {
      onNotify(res.error ?? "Could not delete domain.", "error");
    }
  }

  async function handleVerifyDns(dom: ManagedDomainItem) {
    setVerifyingDomainId(dom.id);
    try {
      const data = await towerRpc.mail.domains.verifyDns({ id: dom.id });
      const dnsView = data.dns as unknown as DomainDnsStatusView;
      setDnsByDomainId((prev) => ({ ...prev, [dom.id]: dnsView }));
      const updated = data.domain as unknown as Partial<ManagedDomainItem> | undefined;
      if (updated && typeof updated.id === "string" && updated.id.length > 0) {
        const mergedUpdated = updated as ManagedDomainItem;
        setDomains((prev) => prev.map((d) => (d.id === mergedUpdated.id ? mergedUpdated : d)));
      }
      onNotify(
        `DNS verified for ${dom.hostname}: MX=${dnsView.mx}, SPF=${dnsView.spf}, DKIM=${dnsView.dkim}, DMARC=${dnsView.dmarc}.`,
        dnsView.mx === "verified" && dnsView.spf === "verified" ? "success" : "warning",
      );
      void onRefreshAdmin?.();
    } catch (err) {
      onNotify(getOrpcErrorMessage(err, `DNS verification failed for ${dom.hostname}.`), "error");
    } finally {
      setVerifyingDomainId(null);
    }
  }

  function openCloudflareWizard(dom: ManagedDomainItem) {
    setCfWizardDomain(dom);
    setCfZoneId("");
    setCfApiToken("");
    setCfAccountId("");
    setCfDkimPublicKey("");
    setCfEnableInboundRouting(false);
    setCfAcknowledgeConflict(false);
    setCfProvisionResult(null);
    setCfProvisionError(null);
  }

  async function handleProvisionCloudflareDns(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!cfWizardDomain || cfProvisioning) return;
    setCfProvisioning(true);
    setCfProvisionError(null);

    const res = await apiJson<CloudflareDnsProvisionResponse>(
      `/api/v1/mail/domains/${encodeURIComponent(cfWizardDomain.id)}/provision-dns`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...(cfZoneId.trim() ? { zoneId: cfZoneId.trim() } : {}),
          ...(cfApiToken.trim() ? { cfApiToken: cfApiToken.trim() } : {}),
          ...(cfAccountId.trim() ? { cfAccountId: cfAccountId.trim() } : {}),
          ...(cfDkimPublicKey.trim() ? { dkimPublicKey: cfDkimPublicKey.trim() } : {}),
          enableInboundRouting: cfEnableInboundRouting,
          acknowledgeConflict: cfAcknowledgeConflict,
        }),
      },
    );

    if (res.status === 409 && res.data) {
      setCfProvisionResult(res.data);
      setCfProvisionError(
        res.data.message ??
          "Existing MX/SPF/TXT DNS conflicts were detected. Review them below and check Acknowledge Conflicts to apply.",
      );
      onNotify(
        `Detected ${res.data.conflicts?.length ?? 0} DNS conflict(s) on ${cfWizardDomain.hostname}.`,
        "warning",
      );
    } else if (res.ok && res.data) {
      setCfProvisionResult(res.data);
      onNotify(
        `Cloudflare DNS provisioning ${res.data.status} for ${cfWizardDomain.hostname} (${res.data.records?.length ?? 0} record(s)).`,
        res.data.status === "provisioned" ? "success" : "warning",
      );
      void handleVerifyDns(cfWizardDomain);
    } else {
      setCfProvisionError(res.error ?? "Cloudflare DNS provisioning failed.");
      onNotify(res.error ?? "Cloudflare DNS provisioning failed.", "error");
    }
    setCfProvisioning(false);
  }

  async function handleCreateDomainRule(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!ruleDomainId || !rulePattern.trim()) return;
    const payload: Record<string, unknown> = {
      domainId: ruleDomainId,
      name: `${ruleField} ${ruleOperator} ${rulePattern.trim()}`,
      field: ruleField,
      operator: ruleOperator,
      pattern: rulePattern.trim(),
      action: ruleAction,
      priority: Math.max(0, Math.min(1000, Number.parseInt(rulePriority, 10) || 100)),
      keepCopy: ruleKeepCopy,
    };
    if (ruleAction === "forward") payload.forwardTo = ruleTarget.trim();
    if (ruleAction === "store") payload.targetMailboxId = ruleTarget.trim();
    if (ruleAction === "reject" && ruleRejectReason.trim()) {
      payload.rejectReason = ruleRejectReason.trim();
    }
    const res = await apiJson<{ rule?: DomainRuleItem }>("/api/v1/mail/domain-rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (res.ok && res.data?.rule) {
      const created = res.data.rule;
      setRules((prev) => [created, ...prev]);
      setRulePattern("");
      setRuleTarget("");
      setRuleRejectReason("");
      setRulePriority("100");
      setRuleKeepCopy(false);
      onNotify("Created domain routing rule.", "success");
    } else {
      onNotify(res.error ?? "Could not create domain routing rule.", "error");
    }
  }

  function startEditDomainRule(rule: DomainRuleItem) {
    setEditingRuleId(rule.id);
    setEditRulePriority(String(rule.priority));
    setEditRuleKeepCopy(Boolean(rule.keepCopy));
    setEditRuleEnabled(Boolean(rule.enabled));
    setEditRuleTarget(rule.actionTarget ?? "");
    setEditRuleRejectReason(rule.rejectReason ?? "");
  }

  async function handleSaveDomainRuleEdit(rule: DomainRuleItem) {
    const patch: Record<string, unknown> = {
      priority: Math.max(0, Math.min(1000, Number.parseInt(editRulePriority, 10) || 100)),
      keepCopy: editRuleKeepCopy,
      enabled: editRuleEnabled,
    };
    if (rule.action === "forward" && editRuleTarget.trim()) {
      patch.forwardTo = editRuleTarget.trim();
      patch.actionTarget = editRuleTarget.trim();
    } else if (rule.action === "store" && editRuleTarget.trim()) {
      patch.targetMailboxId = editRuleTarget.trim();
      patch.actionTarget = editRuleTarget.trim();
    } else if (rule.action === "reject") {
      patch.rejectReason = editRuleRejectReason.trim() || null;
    }

    const res = await apiJson<{ rule?: DomainRuleItem }>(
      `/api/v1/mail/domain-rules/${encodeURIComponent(rule.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      },
    );
    if (res.ok && res.data?.rule) {
      const updated = res.data.rule;
      setRules((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      setEditingRuleId(null);
      onNotify("Updated domain routing rule.", "success");
    } else {
      onNotify(res.error ?? "Failed to update domain routing rule.", "error");
    }
  }

  async function handleDeleteDomainRule(ruleId: string) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/mail/domain-rules/${encodeURIComponent(ruleId)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setRules((prev) => prev.filter((r) => r.id !== ruleId));
      if (editingRuleId === ruleId) setEditingRuleId(null);
      onNotify("Deleted domain routing rule.", "success");
    } else {
      onNotify(res.error ?? "Failed to delete rule.", "error");
    }
  }

  function startEditDistList(list: DistributionListItem) {
    setEditingDistListId(list.id);
    setEditDlDisplayName(list.displayName);
    setEditDlVisibility(
      list.visibility === "owner" || list.visibility === "organization"
        ? list.visibility
        : "members",
    );
    setEditDlSendPolicy(
      list.sendPolicy === "senders" || list.sendPolicy === "public"
        ? list.sendPolicy
        : "organization",
    );
    setEditDlDisabled(Boolean(list.disabled));
    setEditDlMembersInput(list.members.map((m) => m.memberValue).join(", "));
  }

  async function handleSaveDistListEdit(list: DistributionListItem) {
    const memberAddresses = editDlMembersInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const res = await apiJson<{ distributionList?: DistributionListItem }>(
      `/api/v1/mail/distribution-lists/${encodeURIComponent(list.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          displayName: editDlDisplayName.trim() || list.displayName,
          visibility: editDlVisibility,
          sendPolicy: editDlSendPolicy,
          disabled: editDlDisabled,
          memberAddresses,
        }),
      },
    );
    if (res.ok && res.data?.distributionList) {
      const updated = res.data.distributionList;
      setDistLists((prev) => prev.map((l) => (l.id === updated.id ? updated : l)));
      setEditingDistListId(null);
      onNotify(`Updated distribution list ${updated.address}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to update distribution list.", "error");
    }
  }

  async function handleCreateDistList(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!dlDomainId || !dlLocalPart.trim() || !dlDisplayName.trim()) return;
    const memberAddresses = dlMembersInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const res = await apiJson<{ distributionList?: DistributionListItem }>(
      "/api/v1/mail/distribution-lists",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domainId: dlDomainId,
          localPart: dlLocalPart.trim().toLowerCase(),
          displayName: dlDisplayName.trim(),
          visibility: dlVisibility,
          sendPolicy: dlSendPolicy,
          memberAddresses,
        }),
      },
    );
    if (res.ok && res.data?.distributionList) {
      const created = res.data.distributionList;
      setDistLists((prev) => [created, ...prev]);
      setDlLocalPart("");
      setDlDisplayName("");
      setDlMembersInput("");
      onNotify(`Created distribution list ${created.address}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to create distribution list.", "error");
    }
  }

  async function handleDeleteDistList(list: DistributionListItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/mail/distribution-lists/${encodeURIComponent(list.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setDistLists((prev) => prev.filter((l) => l.id !== list.id));
      onNotify(`Deleted distribution list ${list.address}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to delete distribution list.", "error");
    }
  }

  async function handleCreateTransport(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!trName.trim()) return;
    const config: Record<string, unknown> = {};
    if (trKind === "aws_ses") {
      config.region = trRegion.trim() || "us-east-1";
      if (trKeyId.trim()) config.accessKeyId = trKeyId.trim();
      if (trSecretKey.trim()) config.secretAccessKey = trSecretKey.trim();
    } else if (trKind === "resend") {
      if (trSecretKey.trim()) config.apiKey = trSecretKey.trim();
    } else if (trKeyId.trim() && trSecretKey.trim()) {
      config.accountId = trKeyId.trim();
      config.apiToken = trSecretKey.trim();
    }

    const res = await apiJson<{ transport?: OutboundTransportItem }>("/api/v1/ops/transports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: trName.trim(),
        kind: trKind,
        config,
        isDefault: trIsDefault,
        dataResidencyAccepted: trKind === "resend" ? trResidencyAccepted : false,
      }),
    });
    if (res.ok && res.data?.transport) {
      const created = res.data.transport;
      setTransports((prev) => [created, ...prev]);
      setTrName("");
      setTrKeyId("");
      setTrSecretKey("");
      onNotify(`Added outbound transport "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to create outbound transport.", "error");
    }
  }

  async function handleTestTransport(tr: OutboundTransportItem) {
    const res = await apiJson<{ ok: boolean; mode: string; issues: string[] }>(
      `/api/v1/ops/transports/${encodeURIComponent(tr.id)}/test`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...(testRecipient.trim() ? { to: testRecipient.trim() } : {}),
          dryRun: testDryRun,
        }),
      },
    );
    if (res.ok && res.data) {
      setTransportTestResult({
        transportId: tr.id,
        ok: res.data.ok,
        mode: res.data.mode,
        issues: res.data.issues ?? [],
      });
      onNotify(
        res.data.ok
          ? `Transport "${tr.name}" passed ${res.data.mode} test.`
          : `Transport "${tr.name}" reported ${res.data.issues.length} issue(s).`,
        res.data.ok ? "success" : "warning",
      );
    } else {
      onNotify(res.error ?? "Transport test failed.", "error");
    }
  }

  async function handleDeleteTransport(tr: OutboundTransportItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/ops/transports/${encodeURIComponent(tr.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setTransports((prev) => prev.filter((t) => t.id !== tr.id));
      if (editingTransportId === tr.id) setEditingTransportId(null);
      onNotify(`Deleted transport "${tr.name}".`, "success");
    } else {
      onNotify(res.error ?? "Could not delete transport.", "error");
    }
  }

  function startEditTransport(tr: OutboundTransportItem) {
    setEditingTransportId(tr.id);
    setEditTrName(tr.name);
    setEditTrEnabled(Boolean(tr.enabled));
    setEditTrIsDefault(Boolean(tr.isDefault));
    setEditTrPriority(String(typeof tr.config.priority === "number" ? tr.config.priority : 100));
    setEditTrWeight(String(typeof tr.config.weight === "number" ? tr.config.weight : 100));
  }

  async function handleSaveTransportEdit(tr: OutboundTransportItem) {
    const priority = Math.max(0, Math.min(10000, Number.parseInt(editTrPriority, 10) || 100));
    const weight = Math.max(1, Math.min(10000, Number.parseInt(editTrWeight, 10) || 100));
    const res = await apiJson<{ transport?: OutboundTransportItem }>(
      `/api/v1/ops/transports/${encodeURIComponent(tr.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: editTrName.trim() || tr.name,
          enabled: editTrEnabled,
          isDefault: editTrIsDefault,
          priority,
          weight,
        }),
      },
    );
    if (res.ok && res.data?.transport) {
      const updated = res.data.transport;
      setTransports((prev) =>
        prev.map((item) =>
          item.id === updated.id
            ? updated
            : updated.isDefault
              ? { ...item, isDefault: false }
              : item,
        ),
      );
      setEditingTransportId(null);
      onNotify(`Updated outbound transport "${updated.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to update outbound transport.", "error");
    }
  }

  async function handleCreateTxAccount(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!txName.trim()) return;
    const approvedFrom = txFromInput
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const res = await apiJson<{ account?: TransactionalAccountItem }>(
      "/api/v1/ops/transactional-accounts",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: txName.trim(),
          approvedFrom,
          rateLimitPerMinute: Number.parseInt(txPerMin, 10) || 60,
          dailyQuota: Number.parseInt(txDaily, 10) || 10000,
        }),
      },
    );
    if (res.ok && res.data?.account) {
      const created = res.data.account;
      setTxAccounts((prev) => [created, ...prev]);
      setTxName("");
      setTxFromInput("");
      onNotify(`Created transactional account "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to create transactional account.", "error");
    }
  }

  async function handleDeleteTxAccount(acc: TransactionalAccountItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/ops/transactional-accounts/${encodeURIComponent(acc.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setTxAccounts((prev) => prev.filter((a) => a.id !== acc.id));
      if (expandedTxAccountId === acc.id) setExpandedTxAccountId(null);
      onNotify(`Deleted transactional account "${acc.name}".`, "success");
    } else {
      onNotify(res.error ?? "Could not delete transactional account.", "error");
    }
  }

  async function loadTxAccountDetails(accountId: string) {
    setTxDetailsLoading(true);
    const [credRes, logRes] = await Promise.all([
      apiJson<{ credentials?: TransactionalCredentialItem[] }>(
        `/api/v1/transactional/accounts/${encodeURIComponent(accountId)}/credentials`,
      ),
      apiJson<{ logs?: TransactionalSendLogItem[] }>(
        `/api/v1/transactional/accounts/${encodeURIComponent(accountId)}/logs?limit=50`,
      ),
    ]);
    if (credRes.ok && Array.isArray(credRes.data?.credentials)) {
      setTxCreds(credRes.data.credentials);
    } else {
      setTxCreds([]);
    }
    if (logRes.ok && Array.isArray(logRes.data?.logs)) {
      setTxLogs(logRes.data.logs);
    } else {
      setTxLogs([]);
    }
    setTxDetailsLoading(false);
  }

  async function handleToggleTxAccountDetails(accountId: string) {
    if (expandedTxAccountId === accountId) {
      setExpandedTxAccountId(null);
      return;
    }
    setExpandedTxAccountId(accountId);
    setMintedTxSecret(null);
    await loadTxAccountDetails(accountId);
  }

  async function handleMintTxCredential(e: SyntheticEvent<HTMLFormElement>, accountId: string) {
    e.preventDefault();
    if (!txCredLabel.trim()) return;
    const res = await apiJson<{
      credential?: TransactionalCredentialItem;
      secret?: string;
      apiKey?: string;
    }>(`/api/v1/transactional/accounts/${encodeURIComponent(accountId)}/credentials`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        label: txCredLabel.trim(),
        kind: txCredKind,
        expiresInDays: Math.max(1, Math.min(365, Number.parseInt(txCredDays, 10) || 90)),
        allowSendLogs: txCredAllowLogs,
      }),
    });
    if (res.ok && res.data?.credential) {
      const created = res.data.credential;
      setTxCreds((prev) => [created, ...prev]);
      const rawSecret = res.data.secret ?? res.data.apiKey;
      if (rawSecret) {
        setMintedTxSecret({
          label: created.label,
          kind: created.kind.toUpperCase(),
          secret: rawSecret,
        });
      }
      setTxCredLabel("");
      onNotify(`Minted ${created.kind.toUpperCase()} credential "${created.label}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to mint transactional credential.", "error");
    }
  }

  async function handleRevokeTxCredential(accountId: string, cred: TransactionalCredentialItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/transactional/accounts/${encodeURIComponent(accountId)}/credentials/${encodeURIComponent(cred.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setTxCreds((prev) =>
        prev.map((c) => (c.id === cred.id ? { ...c, revokedAt: new Date().toISOString() } : c)),
      );
      onNotify(`Revoked credential "${cred.label}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to revoke transactional credential.", "error");
    }
  }

  async function handleAddSuppression(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!supEmail.trim()) return;
    const res = await apiJson<{ suppression?: SuppressionItem }>("/api/v1/ops/suppressions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: supEmail.trim().toLowerCase(),
        reason: supReason,
      }),
    });
    if (res.ok && res.data?.suppression) {
      const created = res.data.suppression;
      setSuppressions((prev) => [created, ...prev.filter((s) => s.email !== created.email)]);
      setSupEmail("");
      onNotify(`Suppressed ${created.email}.`, "success");
    } else {
      onNotify(res.error ?? "Could not add suppression.", "error");
    }
  }

  async function handleReleaseSuppression(item: SuppressionItem) {
    const justification =
      (releaseNotes[item.id] ?? "").trim() || "Recipient confirmed opt-in via admin console";
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/ops/suppressions/${encodeURIComponent(item.id)}/release`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ justification, optInConfirmed: true }),
      },
    );
    if (res.ok) {
      setSuppressions((prev) => prev.filter((s) => s.id !== item.id));
      onNotify(`Released suppression for ${item.email}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to release suppression.", "error");
    }
  }

  async function handleReviewQuarantine(
    item: DmarcQuarantineItem,
    status: "accepted" | "rejected",
  ) {
    const res = await apiJson<{ item?: DmarcQuarantineItem }>(
      `/api/v1/dmarc/quarantine/${encodeURIComponent(item.id)}/review`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      },
    );
    if (res.ok) {
      setQuarantine((prev) =>
        prev.map((q) => (q.id === item.id ? (res.data?.item ?? { ...q, status }) : q)),
      );
      onNotify(`Marked DMARC quarantine item as ${status}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to review quarantine item.", "error");
    }
  }

  async function handleResolveFeedbackQuarantine(
    item: InboundFeedbackQuarantineItem,
    action: "approve_suppress" | "dismiss",
  ) {
    const res = await apiJson<{
      ok?: boolean;
      item?: InboundFeedbackQuarantineItem;
      suppressed?: boolean;
      suppression?: SuppressionItem;
    }>(`/api/v1/ops/feedback-quarantine/${encodeURIComponent(item.id)}/resolve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    });
    if (res.ok) {
      const nextStatus = action === "approve_suppress" ? "applied" : "rejected";
      setFeedbackQuarantine((prev) =>
        prev.map((entry) =>
          entry.id === item.id ? (res.data?.item ?? { ...entry, status: nextStatus }) : entry,
        ),
      );
      if (res.data?.suppression) {
        const createdSup = res.data.suppression;
        setSuppressions((prev) => [
          createdSup,
          ...prev.filter((s) => s.email !== createdSup.email),
        ]);
      }
      onNotify(
        action === "approve_suppress"
          ? `Approved ${item.kind.toUpperCase()} report and suppressed ${item.recipientEmail}.`
          : `Dismissed ${item.kind.toUpperCase()} quarantine entry for ${item.recipientEmail}.`,
        "success",
      );
    } else {
      onNotify(res.error ?? "Failed to resolve feedback quarantine entry.", "error");
    }
  }

  async function handleIngestDmarcXml(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!dmarcXmlInput.trim() || ingestingDmarc) return;
    setIngestingDmarc(true);
    const res = await apiJson<{
      id?: string;
      deduplicated?: boolean;
      summary?: { totalMessages?: number; alignmentRate?: number };
    }>("/api/v1/dmarc/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ xml: dmarcXmlInput.trim() }),
    });
    if (res.ok) {
      setDmarcXmlInput("");
      const reportsRes = await apiJson<{ reports?: DmarcReportItem[] }>("/api/v1/dmarc/reports");
      if (reportsRes.ok && Array.isArray(reportsRes.data?.reports)) {
        setDmarcReports(reportsRes.data.reports);
      }
      onNotify(
        res.data?.deduplicated
          ? "DMARC report already ingested (deduplicated)."
          : `Ingested DMARC XML report (${res.data?.summary?.totalMessages ?? 0} messages).`,
        "success",
      );
    } else {
      onNotify(res.error ?? "Failed to ingest DMARC XML report.", "error");
    }
    setIngestingDmarc(false);
  }

  function toggleWhEvent(ev: string) {
    setWhEvents((prev) => {
      if (prev.includes(ev)) {
        return prev.length > 1 ? prev.filter((item) => item !== ev) : prev;
      }
      return [...prev, ev];
    });
  }

  async function handleCreateWebhook(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!whUrl.trim() || whEvents.length === 0) return;
    const res = await apiJson<{ webhook?: WebhookSubscriptionItem; signingSecret?: string }>(
      "/api/v1/ops/webhooks",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: whUrl.trim(),
          events: whEvents,
          includeBody: false,
        }),
      },
    );
    if (res.ok && res.data?.webhook) {
      const created = res.data.webhook;
      setWebhooks((prev) => [created, ...prev]);
      if (res.data.signingSecret) {
        setWhSecretBanner({
          title: `Signing secret for ${created.url}`,
          secret: res.data.signingSecret,
        });
      }
      setWhUrl("");
      onNotify("Created webhook subscription.", "success");
    } else {
      onNotify(res.error ?? "Failed to create webhook.", "error");
    }
  }

  async function handleRotateWebhookSecret(wh: WebhookSubscriptionItem) {
    const res = await apiJson<{
      ok?: boolean;
      webhook?: WebhookSubscriptionItem;
      signingSecret?: string;
      overlapExpiresAt?: string;
    }>(`/api/v1/ops/webhooks/${encodeURIComponent(wh.id)}/rotate`, {
      method: "POST",
    });
    if (res.ok && res.data?.signingSecret) {
      if (res.data.webhook) {
        const updated = res.data.webhook;
        setWebhooks((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      }
      setWhSecretBanner({
        title: `Rotated signing secret for ${wh.url}${res.data.overlapExpiresAt ? ` (24h overlap until ${shortTimestamp(res.data.overlapExpiresAt)})` : ""}`,
        secret: res.data.signingSecret,
      });
      onNotify("Rotated webhook signing secret. Copy the new secret now.", "success");
    } else {
      onNotify(res.error ?? "Failed to rotate webhook secret.", "error");
    }
  }

  async function handleRetryWebhookDelivery(webhookId: string, delivery: WebhookDeliveryItem) {
    setRetryingDeliveryId(delivery.id);
    const res = await apiJson<{
      ok?: boolean;
      queued?: boolean;
      delivery?: WebhookDeliveryItem;
    }>(
      `/api/v1/ops/webhooks/${encodeURIComponent(webhookId)}/deliveries/${encodeURIComponent(delivery.id)}/retry`,
      { method: "POST" },
    );
    if (res.ok) {
      if (res.data?.delivery) {
        const updated = res.data.delivery;
        setWebhookDeliveries((prev) => prev.map((d) => (d.id === delivery.id ? updated : d)));
      }
      onNotify(
        res.data?.queued
          ? `Queued retry for webhook delivery ${delivery.id}.`
          : `Retried webhook delivery ${delivery.id}.`,
        "success",
      );
    } else {
      onNotify(res.error ?? "Failed to retry webhook delivery.", "error");
    }
    setRetryingDeliveryId(null);
  }

  async function handleToggleWebhook(wh: WebhookSubscriptionItem) {
    const res = await apiJson<{ webhook?: WebhookSubscriptionItem }>(
      `/api/v1/ops/webhooks/${encodeURIComponent(wh.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: !wh.enabled }),
      },
    );
    if (res.ok && res.data?.webhook) {
      const updated = res.data.webhook;
      setWebhooks((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      onNotify(`Webhook ${updated.enabled ? "enabled" : "paused"}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to update webhook.", "error");
    }
  }

  async function handleTestWebhook(wh: WebhookSubscriptionItem) {
    const res = await apiJson<{ ok?: boolean; httpStatus?: number | null }>(
      `/api/v1/ops/webhooks/${encodeURIComponent(wh.id)}/test`,
      { method: "POST" },
    );
    if (res.ok) {
      onNotify(
        `Webhook test dispatched${res.data?.httpStatus ? ` (HTTP ${res.data.httpStatus})` : ""}.`,
        "success",
      );
      if (expandedWebhookId === wh.id) {
        void loadWebhookDeliveries(wh.id);
      }
    } else {
      onNotify(res.error ?? "Webhook test failed.", "error");
    }
  }

  async function handleDeleteWebhook(wh: WebhookSubscriptionItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/ops/webhooks/${encodeURIComponent(wh.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setWebhooks((prev) => prev.filter((item) => item.id !== wh.id));
      if (expandedWebhookId === wh.id) setExpandedWebhookId(null);
      onNotify("Deleted webhook subscription.", "success");
    } else {
      onNotify(res.error ?? "Failed to delete webhook.", "error");
    }
  }

  async function loadWebhookDeliveries(webhookId: string) {
    if (expandedWebhookId === webhookId) {
      setExpandedWebhookId(null);
      return;
    }
    setExpandedWebhookId(webhookId);
    const res = await apiJson<{ deliveries?: WebhookDeliveryItem[] }>(
      `/api/v1/ops/webhooks/${encodeURIComponent(webhookId)}/deliveries?limit=25`,
    );
    if (res.ok && Array.isArray(res.data?.deliveries)) {
      setWebhookDeliveries(res.data.deliveries);
    } else {
      setWebhookDeliveries([]);
    }
  }

  const domainHostnameMap = new Map(domains.map((d) => [d.id, d.hostname]));
  const pendingFeedbackCount = feedbackQuarantine.filter(
    (item) => item.status === "quarantined",
  ).length;

  return (
    <div className="min-w-0 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone="neutral">{pluralize(domains.length, "domain")}</Badge>
          <Badge tone={transports.length > 0 || hasNativeSendEmailBinding ? "success" : "neutral"}>
            {transports.length > 0
              ? pluralize(transports.length, "transport")
              : hasNativeSendEmailBinding
                ? "1 transport (Cloudflare Email)"
                : "0 transports"}
          </Badge>
          <Badge tone="neutral">{pluralize(suppressions.length, "suppression")}</Badge>
          <Badge tone="neutral">{pluralize(webhooks.length, "webhook")}</Badge>
        </div>
        <Button
          variant="outline"
          size="touch"
          disabled={loading}
          onClick={() => void loadTabData()}
        >
          <RefreshCw className="size-4" aria-hidden="true" />
          <span>Refresh Deliverability</span>
        </Button>
      </div>

      {/* Managed Domains & Live DNS Verification */}
      <Card className="min-w-0 space-y-4 p-4">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <Globe className="size-4 text-primary" aria-hidden="true" />
            Managed Domains &amp; Live DNS Authentication
          </h3>
          <p className="text-xs text-muted-foreground">
            Add domains, toggle inbound and outbound routing, and run live verification for MX, SPF,
            DKIM, and DMARC records.
          </p>
        </div>

        <Disclosure
          label="Add a new domain"
          summary={pluralize(domains.length, "configured")}
          defaultOpen={domains.length === 0}
        >
          <form onSubmit={handleCreateDomain} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Input
                label="Domain hostname"
                required
                placeholder="mail.example.com"
                value={newDomainHost}
                onChange={(e) => setNewDomainHost(e.target.value)}
                containerClassName="sm:col-span-2"
              />
              <div className="flex items-end">
                <Button type="submit" variant="primary" size="touch" className="w-full">
                  <Plus className="size-4" aria-hidden="true" />
                  <span>Add Domain</span>
                </Button>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-5">
              <Switch
                checked={newDomainInbound}
                onCheckedChange={setNewDomainInbound}
                label="Enable inbound mail"
              />
              <Switch
                checked={newDomainOutbound}
                onCheckedChange={setNewDomainOutbound}
                label="Enable outbound mail"
              />
            </div>
          </form>
        </Disclosure>

        {domains.length === 0 ? (
          <EmptyState
            icon={<Globe className="size-5" aria-hidden="true" />}
            title={loading ? "Loading domains…" : "No managed domains yet"}
            description="Add your organization's domain to configure inbound/outbound mail and verify DNS records."
          />
        ) : (
          <div className="space-y-3">
            {domains.map((dom) => {
              const dns = dnsByDomainId[dom.id];
              const isVerifying = verifyingDomainId === dom.id;
              const allDnsVerified =
                Boolean(dns && dns.records.length > 0) &&
                Boolean(dns?.records.every((r) => r.state === "verified"));
              const renderDnsTable = (records: DnsRecordStatusView[]) => (
                <div className="min-w-0 space-y-2 rounded-lg border border-border bg-background p-3">
                  <div className="w-full min-w-0 max-w-full overflow-x-auto overflow-y-hidden overscroll-x-contain">
                    <table className="w-full min-w-[760px] border-collapse text-left text-xs">
                      <thead>
                        <tr className="border-b border-border text-muted-foreground">
                          <th className="w-14 py-1.5 pe-3 font-medium">Type</th>
                          <th className="w-[22%] min-w-[140px] py-1.5 pe-3 font-medium">Host</th>
                          <th className="w-24 py-1.5 pe-3 font-medium">State</th>
                          <th className="w-[32%] min-w-[200px] py-1.5 pe-3 font-medium">
                            Expected
                          </th>
                          <th className="w-[34%] min-w-[220px] py-1.5 font-medium">Observed</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border">
                        {records.map((rec) => (
                          <tr key={`${rec.type}:${rec.name}`}>
                            <td className="w-14 py-2 pe-3 align-top font-mono font-semibold text-foreground">
                              {rec.type}
                            </td>
                            <td className="w-[22%] min-w-[140px] py-2 pe-3 align-top break-words [overflow-wrap:anywhere] font-mono text-muted-foreground">
                              {rec.name}
                            </td>
                            <td className="w-24 py-2 pe-3 align-top">
                              <Badge tone={dnsStateTone(rec.state)}>{rec.state}</Badge>
                            </td>
                            <td className="w-[32%] min-w-[200px] py-2 pe-3 align-top font-mono text-[11px] text-foreground">
                              <div className="flex items-start gap-1.5">
                                <span className="min-w-0 flex-1 break-words [overflow-wrap:anywhere]">
                                  {rec.expectedValue}
                                </span>
                                <Button
                                  variant="ghost"
                                  size="icon-touch"
                                  className="shrink-0"
                                  aria-label={`Copy expected ${rec.type} value`}
                                  onClick={() =>
                                    void copyToClipboard(
                                      rec.expectedValue,
                                      `${rec.type} record`,
                                      onNotify,
                                    )
                                  }
                                >
                                  <Copy className="size-3.5" aria-hidden="true" />
                                </Button>
                              </div>
                            </td>
                            <td className="w-[34%] min-w-[220px] py-2 align-top font-mono text-[11px] text-muted-foreground">
                              {rec.observedValues.length > 0 ? (
                                <div className="space-y-1">
                                  {rec.observedValues.map((val) => {
                                    const display = formatDnsObservedValue(val);
                                    return (
                                      <div
                                        key={`${rec.type}:${rec.name}:${val}`}
                                        className="flex items-start gap-1.5"
                                      >
                                        <span
                                          className="min-w-0 flex-1 break-words [overflow-wrap:anywhere]"
                                          title={val}
                                        >
                                          {display}
                                        </span>
                                        <Button
                                          variant="ghost"
                                          size="icon-touch"
                                          className="shrink-0"
                                          aria-label={`Copy observed ${rec.type} value`}
                                          onClick={() =>
                                            void copyToClipboard(
                                              val,
                                              `observed ${rec.type} record`,
                                              onNotify,
                                            )
                                          }
                                        >
                                          <Copy className="size-3.5" aria-hidden="true" />
                                        </Button>
                                      </div>
                                    );
                                  })}
                                </div>
                              ) : (
                                <span>None found</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {records.some((r) => r.state !== "verified") ? (
                    <div className="space-y-1 rounded-md border border-state-warning/30 bg-state-warning-bg p-2.5 text-xs">
                      <p className="font-semibold text-foreground">Remediation Hints</p>
                      {records
                        .filter((r) => r.state !== "verified")
                        .map((r) => (
                          <p
                            key={`hint:${r.type}:${r.name}`}
                            className="text-[11px] text-muted-foreground"
                          >
                            <span className="font-mono font-semibold text-foreground">
                              [{r.type} {r.name}]
                            </span>{" "}
                            {dnsRemediationHint(r)}
                          </p>
                        ))}
                    </div>
                  ) : null}
                </div>
              );

              return (
                <div
                  key={dom.id}
                  className="min-w-0 space-y-3 rounded-lg border border-border bg-muted/30 p-3.5"
                >
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="break-all font-mono text-sm font-semibold text-foreground">
                          {dom.hostname}
                        </span>
                        <Badge tone={dom.status === "active" ? "success" : "warning"}>
                          {dom.status}
                        </Badge>
                        <Badge tone="neutral">Selector: {dom.dkimSelector}</Badge>
                        <Badge tone={dom.inboundEnabled ? "success" : "neutral"}>
                          Inbound: {dom.inboundEnabled ? "on" : "off"}
                        </Badge>
                        <Badge tone={dom.outboundEnabled ? "success" : "neutral"}>
                          Outbound: {dom.outboundEnabled ? "on" : "off"}
                        </Badge>
                      </div>
                      {dns ? (
                        <div className="flex flex-wrap items-center gap-1.5 pt-1">
                          <Badge tone={dnsStateTone(dns.mx)}>MX: {dns.mx}</Badge>
                          <Badge tone={dnsStateTone(dns.spf)}>SPF: {dns.spf}</Badge>
                          <Badge tone={dnsStateTone(dns.dkim)}>DKIM: {dns.dkim}</Badge>
                          <Badge tone={dnsStateTone(dns.dmarc)}>DMARC: {dns.dmarc}</Badge>
                          {dns.lastCheckedAt ? (
                            <span className="text-[11px] text-muted-foreground">
                              Checked {shortTimestamp(dns.lastCheckedAt)}
                            </span>
                          ) : null}
                        </div>
                      ) : null}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant="primary"
                        size="touch"
                        disabled={isVerifying}
                        onClick={() => void handleVerifyDns(dom)}
                      >
                        <CheckCircle2 className="size-4" aria-hidden="true" />
                        <span>{isVerifying ? "Verifying…" : "Verify DNS"}</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => openCloudflareWizard(dom)}
                      >
                        <Cloud className="size-4" aria-hidden="true" />
                        <span>Provision Cloudflare DNS</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => {
                          if (!dom.inboundEnabled) {
                            void handlePatchDomain(dom, { inboundEnabled: true });
                          } else {
                            setConfirmRequest({
                              title: `Disable inbound mail for ${dom.hostname}?`,
                              description: `Incoming email addressed to @${dom.hostname} will stop being accepted until inbound routing is re-enabled.`,
                              confirmLabel: "Disable Inbound Mail",
                              confirmVariant: "destructive",
                              onConfirm: () => handlePatchDomain(dom, { inboundEnabled: false }),
                            });
                          }
                        }}
                      >
                        <span>{dom.inboundEnabled ? "Disable Inbound" : "Enable Inbound"}</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => {
                          if (!dom.outboundEnabled) {
                            void handlePatchDomain(dom, { outboundEnabled: true });
                          } else {
                            setConfirmRequest({
                              title: `Disable outbound mail for ${dom.hostname}?`,
                              description: `Users and apps will not be able to send email from @${dom.hostname} until outbound routing is re-enabled.`,
                              confirmLabel: "Disable Outbound Mail",
                              confirmVariant: "destructive",
                              onConfirm: () => handlePatchDomain(dom, { outboundEnabled: false }),
                            });
                          }
                        }}
                      >
                        <span>{dom.outboundEnabled ? "Disable Outbound" : "Enable Outbound"}</span>
                      </Button>
                      <Button
                        variant="destructive"
                        size="touch"
                        aria-label={`Delete domain ${dom.hostname}`}
                        onClick={() =>
                          setConfirmRequest({
                            title: `Delete domain ${dom.hostname}?`,
                            description:
                              "Removing this domain stops mail routing and removes its DNS verification configuration.",
                            consequences: [
                              `Inbound and outbound mail for @${dom.hostname} will immediately fail.`,
                            ],
                            confirmLabel: "Delete Domain",
                            confirmVariant: "destructive",
                            onConfirm: () => handleDeleteDomain(dom),
                          })
                        }
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                        <span>Delete</span>
                      </Button>
                    </div>
                  </div>

                  {dns && dns.records.length > 0 ? (
                    allDnsVerified ? (
                      <Disclosure
                        label="Verified DNS records"
                        summary={`${dns.records.length}/${dns.records.length} verified`}
                      >
                        {renderDnsTable(dns.records)}
                      </Disclosure>
                    ) : (
                      renderDnsTable(dns.records)
                    )
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* Outbound Transports (Core Layer 1 Deliverability) */}
      <Card className="space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Send className="size-4 text-primary" aria-hidden="true" />
              Outbound Mail Transports
            </h3>
            <p className="text-xs text-muted-foreground">
              Configure Cloudflare Edge Mail, Amazon SES, or Resend relays. Credentials are
              encrypted at rest.
            </p>
          </div>
          <Badge tone="neutral">Duplicate-send protection active</Badge>
        </div>

        {transports.length === 0 ? (
          hasNativeSendEmailBinding ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-state-success/35 bg-state-success-bg px-4 py-3 text-xs text-foreground">
              <div className="flex items-center gap-2.5">
                <Send className="size-4 shrink-0 text-state-success" aria-hidden="true" />
                <div>
                  <div className="font-semibold text-foreground">
                    Cloudflare Email Service (Native <code className="font-mono">SEND_EMAIL</code>{" "}
                    Binding)
                  </div>
                  <div className="text-muted-foreground">
                    Active default outbound sender on this Worker. Add a custom transport below only
                    if you want to override or weight traffic across Resend or Amazon SES.
                  </div>
                </div>
              </div>
              <Badge tone="success">Active Default</Badge>
            </div>
          ) : (
            <EmptyState
              icon={<Send className="size-5" aria-hidden="true" />}
              title="No outbound transports configured"
            />
          )
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {transports.map((tr) => {
              const testRes =
                transportTestResult?.transportId === tr.id ? transportTestResult : null;
              const isEditing = editingTransportId === tr.id;
              const trPriority =
                typeof tr.config.priority === "number" ? tr.config.priority : undefined;
              const trWeight = typeof tr.config.weight === "number" ? tr.config.weight : undefined;
              return (
                <div
                  key={tr.id}
                  className="flex flex-col justify-between gap-3 rounded-lg border border-border bg-muted/30 p-3.5"
                >
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-foreground">{tr.name}</span>
                      <div className="flex flex-wrap gap-1">
                        {tr.isDefault ? <Badge tone="primary">Default</Badge> : null}
                        <Badge tone={tr.enabled ? "success" : "warning"}>
                          {tr.enabled ? "Enabled" : "Disabled"}
                        </Badge>
                        {trPriority !== undefined ? (
                          <Badge tone="neutral">P{trPriority}</Badge>
                        ) : null}
                        {trWeight !== undefined ? <Badge tone="neutral">W{trWeight}</Badge> : null}
                      </div>
                    </div>
                    <p className="font-mono text-[11px] text-muted-foreground">
                      {tr.kind}
                      {typeof tr.config.region === "string" ? ` · ${tr.config.region}` : ""} ·{" "}
                      {tr.hasCredentials ? "credentials encrypted" : "native Worker binding"}
                    </p>
                    {testRes ? (
                      <div className="rounded bg-background p-2 text-[11px]">
                        <Badge tone={testRes.ok ? "success" : "warning"}>
                          {testRes.mode}: {testRes.ok ? "passed" : "issues found"}
                        </Badge>
                        {testRes.issues.length > 0 ? (
                          <p className="mt-1 text-destructive">{testRes.issues.join("; ")}</p>
                        ) : null}
                      </div>
                    ) : null}
                    {isEditing ? (
                      <div className="space-y-2 rounded-lg border border-border bg-background p-2.5 text-xs">
                        <Input
                          label="Transport name"
                          value={editTrName}
                          onChange={(e) => setEditTrName(e.target.value)}
                        />
                        <div className="grid grid-cols-2 gap-2">
                          <Input
                            label="Priority"
                            type="number"
                            min={0}
                            max={10000}
                            value={editTrPriority}
                            onChange={(e) => setEditTrPriority(e.target.value)}
                          />
                          <Input
                            label="Weight"
                            type="number"
                            min={1}
                            max={10000}
                            value={editTrWeight}
                            onChange={(e) => setEditTrWeight(e.target.value)}
                          />
                        </div>
                        <div className="flex flex-wrap items-center gap-3">
                          <Switch
                            checked={editTrEnabled}
                            onCheckedChange={setEditTrEnabled}
                            label="Enabled"
                          />
                          <Switch
                            checked={editTrIsDefault}
                            onCheckedChange={setEditTrIsDefault}
                            label="Default"
                          />
                        </div>
                        <div className="flex flex-wrap justify-end gap-1.5">
                          <Button
                            variant="outline"
                            size="touch"
                            onClick={() => setEditingTransportId(null)}
                          >
                            Cancel
                          </Button>
                          <Button
                            variant="primary"
                            size="touch"
                            onClick={() => void handleSaveTransportEdit(tr)}
                          >
                            <Check className="size-3.5" aria-hidden="true" />
                            <span>Save Transport</span>
                          </Button>
                        </div>
                      </div>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 border-t border-border pt-2.5">
                    <Button
                      variant="outline"
                      size="touch"
                      onClick={() => void handleTestTransport(tr)}
                    >
                      <Play className="size-3.5" aria-hidden="true" />
                      <span>Test Send</span>
                    </Button>
                    <Button
                      variant="outline"
                      size="touch"
                      onClick={() =>
                        isEditing ? setEditingTransportId(null) : startEditTransport(tr)
                      }
                    >
                      <Pencil className="size-3.5" aria-hidden="true" />
                      <span>{isEditing ? "Close" : "Edit"}</span>
                    </Button>
                    <Button
                      variant="destructive"
                      size="touch"
                      aria-label={`Delete transport ${tr.name}`}
                      onClick={() =>
                        setConfirmRequest({
                          title: `Delete outbound transport "${tr.name}"?`,
                          description:
                            "Outbound mail routed through this transport will fall back to remaining transports or fail if none are active.",
                          confirmLabel: "Delete Transport",
                          confirmVariant: "destructive",
                          onConfirm: () => handleDeleteTransport(tr),
                        })
                      }
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      <span>Delete</span>
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        <Disclosure
          label="Add custom outbound transport"
          summary={
            transports.length > 0
              ? pluralize(transports.length, "custom transport")
              : hasNativeSendEmailBinding
                ? "Using native Cloudflare Email"
                : "Configure sender"
          }
          defaultOpen={transports.length === 0 && !hasNativeSendEmailBinding}
        >
          <form onSubmit={handleCreateTransport} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
              <Input
                label="Transport name"
                required
                placeholder="Primary Amazon SES"
                value={trName}
                onChange={(e) => setTrName(e.target.value)}
              />
              <Select
                label="Provider"
                value={trKind}
                onChange={(e) => setTrKind(e.target.value as "edge_email" | "aws_ses" | "resend")}
              >
                <option value="edge_email">Cloudflare Edge Mail</option>
                <option value="aws_ses">Amazon SES v2</option>
                <option value="resend">Resend API</option>
              </Select>
              {trKind === "aws_ses" ? (
                <Input
                  label="AWS Region"
                  placeholder="us-east-1"
                  value={trRegion}
                  onChange={(e) => setTrRegion(e.target.value)}
                />
              ) : null}
              {trKind !== "resend" ? (
                <Input
                  label={trKind === "aws_ses" ? "Access Key ID" : "CF Account ID (optional)"}
                  placeholder={trKind === "aws_ses" ? "AKIA..." : "Uses SEND_EMAIL binding"}
                  value={trKeyId}
                  onChange={(e) => setTrKeyId(e.target.value)}
                />
              ) : null}
              <Input
                label={
                  trKind === "aws_ses"
                    ? "Secret Access Key"
                    : trKind === "resend"
                      ? "Resend API Key"
                      : "CF API Token (optional)"
                }
                type="password"
                placeholder="Encrypted at rest"
                value={trSecretKey}
                onChange={(e) => setTrSecretKey(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap items-center gap-4">
              <Switch
                checked={trIsDefault}
                onCheckedChange={setTrIsDefault}
                label="Set as default transport"
              />
              {trKind === "resend" ? (
                <Switch
                  checked={trResidencyAccepted}
                  onCheckedChange={setTrResidencyAccepted}
                  label="Acknowledge Resend third-party data residency disclosure"
                />
              ) : null}
              <Button type="submit" variant="primary" size="touch">
                <Plus className="size-4" aria-hidden="true" />
                <span>Add Transport</span>
              </Button>
            </div>
          </form>
        </Disclosure>

        {transports.length > 0 ? (
          <Disclosure
            label="Test send options"
            summary={testDryRun ? "Dry-run validation" : "Live probe"}
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Input
                label="Test Send recipient (optional)"
                type="email"
                placeholder="Defaults to your admin email"
                value={testRecipient}
                onChange={(e) => setTestRecipient(e.target.value)}
              />
              <div className="flex items-end pb-1">
                <Switch
                  checked={testDryRun}
                  onCheckedChange={setTestDryRun}
                  label="Dry-run only (validate config)"
                />
              </div>
              <div className="flex items-end text-xs text-muted-foreground">
                Click Test Send on any transport card above to validate credentials or send a probe.
              </div>
            </div>
          </Disclosure>
        ) : null}
      </Card>

      {/* Secondary Routing, Lists, Transactional & Suppression Controls (Layer 2 Disclosures) */}
      <div className="space-y-3">
        <Disclosure
          label="Domain routing rules"
          summary={pluralize(rules.length, "rule")}
          defaultOpen={rules.length > 0}
        >
          <div className="space-y-4">
            <p className="text-xs text-muted-foreground">
              Match inbound sender or recipient patterns to forward, catch-all store, or reject
              messages.
            </p>
            <form onSubmit={handleCreateDomainRule} className="space-y-2.5">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Select
                  label="Domain"
                  value={ruleDomainId}
                  onChange={(e) => setRuleDomainId(e.target.value)}
                >
                  {domains.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.hostname}
                    </option>
                  ))}
                </Select>
                <Select
                  label="Field"
                  value={ruleField}
                  onChange={(e) => setRuleField(e.target.value as "sender" | "recipient")}
                >
                  <option value="recipient">Recipient</option>
                  <option value="sender">Sender</option>
                </Select>
                <Select
                  label="Operator"
                  value={ruleOperator}
                  onChange={(e) =>
                    setRuleOperator(
                      e.target.value as
                        | "exact"
                        | "contains"
                        | "starts_with"
                        | "ends_with"
                        | "wildcard"
                        | "regex",
                    )
                  }
                >
                  <option value="exact">{DOMAIN_OPERATOR_LABELS.exact}</option>
                  <option value="contains">{DOMAIN_OPERATOR_LABELS.contains}</option>
                  <option value="starts_with">{DOMAIN_OPERATOR_LABELS.starts_with}</option>
                  <option value="ends_with">{DOMAIN_OPERATOR_LABELS.ends_with}</option>
                  <option value="wildcard">{DOMAIN_OPERATOR_LABELS.wildcard}</option>
                  <option value="regex">{DOMAIN_OPERATOR_LABELS.regex}</option>
                </Select>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Input
                  label="Pattern"
                  required
                  placeholder="press@example.com or *"
                  value={rulePattern}
                  onChange={(e) => setRulePattern(e.target.value)}
                />
                <Select
                  label="Action"
                  value={ruleAction}
                  onChange={(e) => setRuleAction(e.target.value as "reject" | "forward" | "store")}
                >
                  <option value="forward">Forward</option>
                  <option value="store">Store (catch-all)</option>
                  <option value="reject">Reject</option>
                </Select>
                {ruleAction === "store" ? (
                  <Select
                    label="Target mailbox"
                    value={ruleTarget}
                    onChange={(e) => setRuleTarget(e.target.value)}
                  >
                    <option value="">Select mailbox…</option>
                    {mailboxes.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.primaryAddress}
                      </option>
                    ))}
                  </Select>
                ) : ruleAction === "forward" ? (
                  <Input
                    label="Forward to email"
                    type="email"
                    required
                    placeholder="ops@example.com"
                    value={ruleTarget}
                    onChange={(e) => setRuleTarget(e.target.value)}
                  />
                ) : (
                  <Input
                    label="Reject reason"
                    placeholder="Rejected by domain policy"
                    value={ruleRejectReason}
                    onChange={(e) => setRuleRejectReason(e.target.value)}
                  />
                )}
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <Input
                  label="Priority (lower runs first)"
                  type="number"
                  min={0}
                  max={1000}
                  value={rulePriority}
                  onChange={(e) => setRulePriority(e.target.value)}
                />
                <div className="flex items-end pb-1">
                  <Switch
                    checked={ruleKeepCopy}
                    onCheckedChange={setRuleKeepCopy}
                    label="Keep local copy"
                  />
                </div>
              </div>
              <Button type="submit" variant="primary" size="touch" disabled={!ruleDomainId}>
                <Plus className="size-4" aria-hidden="true" />
                <span>Add Routing Rule</span>
              </Button>
            </form>

            {rules.length === 0 ? (
              <p className="text-xs text-muted-foreground">No domain routing rules configured.</p>
            ) : (
              <div className="space-y-2">
                {rules.map((r) => {
                  const isEditing = editingRuleId === r.id;
                  return (
                    <div
                      key={r.id}
                      className="space-y-2 rounded-lg border border-border bg-background px-3 py-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge tone="neutral">
                              {domainHostnameMap.get(r.domainId) ?? r.domainId}
                            </Badge>
                            <Badge tone="neutral">P{r.priority}</Badge>
                            <span className="font-mono text-foreground">
                              {r.matchField}{" "}
                              {DOMAIN_OPERATOR_LABELS[r.matchOperator] ?? r.matchOperator} "
                              {r.matchValue}"
                            </span>
                            <Badge tone="primary">{r.action}</Badge>
                            {r.keepCopy ? <Badge tone="info">Keep copy</Badge> : null}
                            <Badge tone={r.enabled ? "success" : "warning"}>
                              {r.enabled ? "Enabled" : "Disabled"}
                            </Badge>
                          </div>
                          {r.actionTarget ? (
                            <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                              → {r.actionTarget}
                            </p>
                          ) : null}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            variant="outline"
                            size="touch"
                            onClick={() =>
                              isEditing ? setEditingRuleId(null) : startEditDomainRule(r)
                            }
                          >
                            <Pencil className="size-3.5" aria-hidden="true" />
                            <span>{isEditing ? "Close" : "Edit"}</span>
                          </Button>
                          <Button
                            variant="destructive"
                            size="touch"
                            aria-label={`Delete routing rule for ${r.matchValue}`}
                            onClick={() =>
                              setConfirmRequest({
                                title: "Delete domain routing rule?",
                                description: `Messages matching ${r.matchField} "${r.matchValue}" will no longer trigger this ${r.action} rule.`,
                                confirmLabel: "Delete Routing Rule",
                                confirmVariant: "destructive",
                                onConfirm: () => handleDeleteDomainRule(r.id),
                              })
                            }
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                            <span>Delete</span>
                          </Button>
                        </div>
                      </div>
                      {isEditing ? (
                        <div className="space-y-2 rounded-lg border border-border bg-muted/20 p-2.5">
                          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                            <Input
                              label="Priority"
                              type="number"
                              min={0}
                              max={1000}
                              value={editRulePriority}
                              onChange={(e) => setEditRulePriority(e.target.value)}
                            />
                            {r.action === "store" ? (
                              <Select
                                label="Target mailbox"
                                value={editRuleTarget}
                                onChange={(e) => setEditRuleTarget(e.target.value)}
                              >
                                <option value="">Keep existing</option>
                                {mailboxes.map((m) => (
                                  <option key={m.id} value={m.id}>
                                    {m.primaryAddress}
                                  </option>
                                ))}
                              </Select>
                            ) : r.action === "forward" ? (
                              <Input
                                label="Forward to email"
                                type="email"
                                value={editRuleTarget}
                                onChange={(e) => setEditRuleTarget(e.target.value)}
                              />
                            ) : (
                              <Input
                                label="Reject reason"
                                value={editRuleRejectReason}
                                onChange={(e) => setEditRuleRejectReason(e.target.value)}
                              />
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-4">
                            <Switch
                              checked={editRuleKeepCopy}
                              onCheckedChange={setEditRuleKeepCopy}
                              label="Keep copy"
                            />
                            <Switch
                              checked={editRuleEnabled}
                              onCheckedChange={setEditRuleEnabled}
                              label="Rule enabled"
                            />
                          </div>
                          <div className="flex flex-wrap justify-end gap-2">
                            <Button
                              variant="outline"
                              size="touch"
                              onClick={() => setEditingRuleId(null)}
                            >
                              Cancel
                            </Button>
                            <Button
                              variant="primary"
                              size="touch"
                              onClick={() => void handleSaveDomainRuleEdit(r)}
                            >
                              <Check className="size-3.5" aria-hidden="true" />
                              <span>Save Rule</span>
                            </Button>
                          </div>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </Disclosure>

        <Disclosure
          label="Distribution lists"
          summary={pluralize(distLists.length, "list")}
          defaultOpen={distLists.length > 0}
        >
          <div className="space-y-4">
            <p className="text-xs text-muted-foreground">
              Group addresses that fan out inbound mail to multiple recipients with visibility and
              sender controls.
            </p>
            <form onSubmit={handleCreateDistList} className="space-y-2.5">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Input
                  label="Email username"
                  required
                  placeholder="engineering"
                  hint="Text before @ (e.g. engineering)."
                  value={dlLocalPart}
                  onChange={(e) => setDlLocalPart(e.target.value)}
                />
                <Select
                  label="Domain"
                  value={dlDomainId}
                  onChange={(e) => setDlDomainId(e.target.value)}
                >
                  {domains.map((d) => (
                    <option key={d.id} value={d.id}>
                      @{d.hostname}
                    </option>
                  ))}
                </Select>
                <Input
                  label="Display name"
                  required
                  placeholder="Engineering Team"
                  value={dlDisplayName}
                  onChange={(e) => setDlDisplayName(e.target.value)}
                />
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Select
                  label="Visibility"
                  value={dlVisibility}
                  onChange={(e) =>
                    setDlVisibility(e.target.value as "owner" | "members" | "organization")
                  }
                >
                  <option value="members">List members</option>
                  <option value="organization">Workspace organization</option>
                  <option value="owner">Owner only</option>
                </Select>
                <Select
                  label="Send policy"
                  value={dlSendPolicy}
                  onChange={(e) =>
                    setDlSendPolicy(e.target.value as "senders" | "organization" | "public")
                  }
                >
                  <option value="organization">Workspace members</option>
                  <option value="senders">Approved senders only</option>
                  <option value="public">Anyone (public)</option>
                </Select>
                <Input
                  label="Members (comma-separated)"
                  placeholder="a@example.com, b@example.com"
                  value={dlMembersInput}
                  onChange={(e) => setDlMembersInput(e.target.value)}
                />
              </div>
              <Button type="submit" variant="primary" size="touch" disabled={!dlDomainId}>
                <Plus className="size-4" aria-hidden="true" />
                <span>Create Distribution List</span>
              </Button>
            </form>

            {distLists.length === 0 ? (
              <p className="text-xs text-muted-foreground">No distribution lists created yet.</p>
            ) : (
              <div className="space-y-2">
                {distLists.map((list) => {
                  const isEditing = editingDistListId === list.id;
                  return (
                    <div
                      key={list.id}
                      className="space-y-2 rounded-lg border border-border bg-background px-3 py-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono font-semibold text-foreground">
                              {list.address}
                            </span>
                            <Badge tone="neutral">{pluralize(list.memberCount, "member")}</Badge>
                            <Badge tone="info">{list.sendPolicy}</Badge>
                            {list.disabled ? <Badge tone="warning">Disabled</Badge> : null}
                          </div>
                          <p className="mt-0.5 text-[11px] text-muted-foreground">
                            {list.displayName}
                            {list.members.length > 0
                              ? ` · ${list.members.map((m) => m.memberValue).join(", ")}`
                              : ""}
                          </p>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            variant="outline"
                            size="touch"
                            onClick={() =>
                              isEditing ? setEditingDistListId(null) : startEditDistList(list)
                            }
                          >
                            <Pencil className="size-3.5" aria-hidden="true" />
                            <span>{isEditing ? "Close" : "Edit"}</span>
                          </Button>
                          <Button
                            variant="destructive"
                            size="touch"
                            aria-label={`Delete distribution list ${list.address}`}
                            onClick={() =>
                              setConfirmRequest({
                                title: `Delete distribution list ${list.address}?`,
                                description: `Email sent to ${list.address} will no longer be delivered to its ${pluralize(list.memberCount, "member")}.`,
                                confirmLabel: "Delete Distribution List",
                                confirmVariant: "destructive",
                                onConfirm: () => handleDeleteDistList(list),
                              })
                            }
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                            <span>Delete</span>
                          </Button>
                        </div>
                      </div>
                      {isEditing ? (
                        <div className="space-y-2 rounded-lg border border-border bg-muted/20 p-2.5">
                          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                            <Input
                              label="Display name"
                              value={editDlDisplayName}
                              onChange={(e) => setEditDlDisplayName(e.target.value)}
                            />
                            <Select
                              label="Visibility"
                              value={editDlVisibility}
                              onChange={(e) =>
                                setEditDlVisibility(
                                  e.target.value as "owner" | "members" | "organization",
                                )
                              }
                            >
                              <option value="members">List members</option>
                              <option value="organization">Workspace organization</option>
                              <option value="owner">Owner only</option>
                            </Select>
                            <Select
                              label="Send policy"
                              value={editDlSendPolicy}
                              onChange={(e) =>
                                setEditDlSendPolicy(
                                  e.target.value as "senders" | "organization" | "public",
                                )
                              }
                            >
                              <option value="organization">Workspace members</option>
                              <option value="senders">Approved senders only</option>
                              <option value="public">Anyone (public)</option>
                            </Select>
                          </div>
                          <Input
                            label="Member addresses (comma-separated)"
                            placeholder="a@example.com, b@example.com"
                            value={editDlMembersInput}
                            onChange={(e) => setEditDlMembersInput(e.target.value)}
                          />
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <Switch
                              checked={editDlDisabled}
                              onCheckedChange={setEditDlDisabled}
                              label="Disabled"
                            />
                            <div className="flex items-center gap-2">
                              <Button
                                variant="outline"
                                size="touch"
                                onClick={() => setEditingDistListId(null)}
                              >
                                Cancel
                              </Button>
                              <Button
                                variant="primary"
                                size="touch"
                                onClick={() => void handleSaveDistListEdit(list)}
                              >
                                <Check className="size-3.5" aria-hidden="true" />
                                <span>Save List</span>
                              </Button>
                            </div>
                          </div>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </Disclosure>

        <Disclosure
          label="Transactional mail accounts"
          summary={pluralize(txAccounts.length, "account")}
          defaultOpen={txAccounts.length > 0}
        >
          <div className="space-y-4">
            <p className="text-xs text-muted-foreground">
              Send-only application accounts with approved From addresses and per-minute/daily
              quotas.
            </p>
            <form onSubmit={handleCreateTxAccount} className="space-y-2.5">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <Input
                  label="Account name"
                  required
                  placeholder="Billing Notifications"
                  value={txName}
                  onChange={(e) => setTxName(e.target.value)}
                />
                <Input
                  label="Approved From (comma-separated)"
                  placeholder="no-reply@example.com"
                  value={txFromInput}
                  onChange={(e) => setTxFromInput(e.target.value)}
                />
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Input
                  label="Rate / min"
                  type="number"
                  min={1}
                  value={txPerMin}
                  onChange={(e) => setTxPerMin(e.target.value)}
                />
                <Input
                  label="Daily quota"
                  type="number"
                  min={1}
                  value={txDaily}
                  onChange={(e) => setTxDaily(e.target.value)}
                />
                <div className="flex items-end">
                  <Button type="submit" variant="primary" size="touch" className="w-full">
                    <Plus className="size-4" aria-hidden="true" />
                    <span>Create Account</span>
                  </Button>
                </div>
              </div>
            </form>
            {txAccounts.length === 0 ? (
              <p className="text-xs text-muted-foreground">No transactional accounts configured.</p>
            ) : (
              <div className="space-y-2.5">
                {txAccounts.map((acc) => {
                  const isExpanded = expandedTxAccountId === acc.id;
                  return (
                    <div
                      key={acc.id}
                      className="space-y-3 rounded-lg border border-border bg-background px-3 py-2.5 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-semibold text-foreground">{acc.name}</span>
                            <Badge tone={acc.disabled ? "warning" : "success"}>
                              {acc.disabled ? "Suspended" : "Active"}
                            </Badge>
                          </div>
                          <p className="mt-0.5 text-[11px] text-muted-foreground">
                            From: {acc.approvedFrom.join(", ") || "any"} · {acc.sentToday}/
                            {acc.dailyQuota} today ({acc.rateLimitPerMinute}/min)
                          </p>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            variant={isExpanded ? "primary" : "outline"}
                            size="touch"
                            onClick={() => void handleToggleTxAccountDetails(acc.id)}
                          >
                            <KeyRound className="size-3.5" aria-hidden="true" />
                            <span>
                              {isExpanded ? "Hide Credentials & Logs" : "Credentials & Logs"}
                            </span>
                          </Button>
                          <Button
                            variant="destructive"
                            size="touch"
                            aria-label={`Delete transactional account ${acc.name}`}
                            onClick={() =>
                              setConfirmRequest({
                                title: `Delete transactional account "${acc.name}"?`,
                                description:
                                  "All API keys and SMTP credentials for this account will immediately stop working.",
                                confirmLabel: "Delete Transactional Account",
                                confirmVariant: "destructive",
                                onConfirm: () => handleDeleteTxAccount(acc),
                              })
                            }
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                            <span>Delete</span>
                          </Button>
                        </div>
                      </div>

                      {isExpanded ? (
                        <div className="space-y-4 rounded-lg border border-border bg-muted/20 p-3">
                          {/* Mint Credential Form */}
                          <div className="space-y-2.5">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <p className="font-semibold text-foreground">
                                API Keys &amp; SMTP Credentials ({txCreds.length})
                              </p>
                              <Button
                                variant="outline"
                                size="touch"
                                disabled={txDetailsLoading}
                                onClick={() => void loadTxAccountDetails(acc.id)}
                              >
                                <RefreshCw className="size-3.5" aria-hidden="true" />
                                <span>Refresh</span>
                              </Button>
                            </div>
                            <form
                              onSubmit={(e) => void handleMintTxCredential(e, acc.id)}
                              className="space-y-2"
                            >
                              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                                <Input
                                  label="Credential label"
                                  required
                                  placeholder="Production Billing API"
                                  value={txCredLabel}
                                  onChange={(e) => setTxCredLabel(e.target.value)}
                                />
                                <Select
                                  label="Credential type"
                                  value={txCredKind}
                                  onChange={(e) => setTxCredKind(e.target.value as "http" | "smtp")}
                                >
                                  <option value="http">HTTP API Key (txk_)</option>
                                  <option value="smtp">SMTP Credential (txs_)</option>
                                </Select>
                                <Input
                                  label="TTL (days)"
                                  type="number"
                                  min={1}
                                  max={365}
                                  value={txCredDays}
                                  onChange={(e) => setTxCredDays(e.target.value)}
                                />
                              </div>
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <Switch
                                  checked={txCredAllowLogs}
                                  onCheckedChange={setTxCredAllowLogs}
                                  label="Allow send logs read scope"
                                />
                                <Button type="submit" variant="primary" size="touch">
                                  <Plus className="size-3.5" aria-hidden="true" />
                                  <span>Mint Credential</span>
                                </Button>
                              </div>
                            </form>

                            {mintedTxSecret ? (
                              <OneTimeSecretBanner
                                title={`${mintedTxSecret.kind} Secret (${mintedTxSecret.label})`}
                                value={mintedTxSecret.secret}
                                onDismiss={() => setMintedTxSecret(null)}
                                onNotify={onNotify}
                              />
                            ) : null}

                            {txCreds.length === 0 ? (
                              <p className="text-muted-foreground">
                                {txDetailsLoading
                                  ? "Loading credentials…"
                                  : "No credentials minted for this account yet."}
                              </p>
                            ) : (
                              <div className="space-y-1.5">
                                {txCreds.map((cred) => (
                                  <div
                                    key={cred.id}
                                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-background px-2.5 py-2"
                                  >
                                    <div className="min-w-0">
                                      <div className="flex flex-wrap items-center gap-1.5">
                                        <span className="font-semibold text-foreground">
                                          {cred.label}
                                        </span>
                                        <Badge tone="primary">{cred.kind.toUpperCase()}</Badge>
                                        <code className="font-mono text-[11px] text-muted-foreground">
                                          {cred.prefix}…
                                        </code>
                                        <Badge tone={cred.revokedAt ? "destructive" : "success"}>
                                          {cred.revokedAt ? "Revoked" : "Active"}
                                        </Badge>
                                        {cred.allowSendLogs ? (
                                          <Badge tone="info">logs:read</Badge>
                                        ) : null}
                                      </div>
                                      <p className="mt-0.5 text-[11px] text-muted-foreground">
                                        Expires {shortTimestamp(cred.expiresAt)} · Last used{" "}
                                        {shortTimestamp(cred.lastUsedAt)}
                                      </p>
                                    </div>
                                    {!cred.revokedAt ? (
                                      <Button
                                        variant="destructive"
                                        size="touch"
                                        aria-label={`Revoke credential ${cred.label}`}
                                        onClick={() =>
                                          setConfirmRequest({
                                            title: `Revoke credential "${cred.label}"?`,
                                            description:
                                              "Services sending mail with this credential will fail immediately.",
                                            confirmLabel: "Revoke Credential",
                                            confirmVariant: "destructive",
                                            onConfirm: () => handleRevokeTxCredential(acc.id, cred),
                                          })
                                        }
                                      >
                                        <Trash2 className="size-3.5" aria-hidden="true" />
                                        <span>Revoke</span>
                                      </Button>
                                    ) : null}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>

                          {/* Recent Send Logs */}
                          <div className="space-y-2 border-t border-border pt-3">
                            <p className="font-semibold text-foreground">
                              Recent Transactional Send Logs ({txLogs.length})
                            </p>
                            {txLogs.length === 0 ? (
                              <p className="text-muted-foreground">
                                {txDetailsLoading
                                  ? "Loading send logs…"
                                  : "No transactional sends recorded yet."}
                              </p>
                            ) : (
                              <div className="min-w-0 max-w-full overflow-x-auto overflow-y-hidden overscroll-x-contain">
                                <table className="w-full min-w-[520px] border-collapse text-left text-[11px]">
                                  <thead>
                                    <tr className="border-b border-border text-muted-foreground">
                                      <th className="py-1.5 pe-2 font-medium">From</th>
                                      <th className="py-1.5 pe-2 font-medium">To</th>
                                      <th className="py-1.5 pe-2 font-medium">
                                        Subject / Transport
                                      </th>
                                      <th className="py-1.5 pe-2 font-medium">Status</th>
                                      <th className="py-1.5 font-medium">Timestamp</th>
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-border">
                                    {txLogs.map((log) => (
                                      <tr key={log.id}>
                                        <td className="py-1.5 pe-2 font-mono text-foreground">
                                          {log.fromAddress}
                                        </td>
                                        <td className="py-1.5 pe-2 font-mono text-muted-foreground">
                                          {log.to ?? pluralize(log.toCount, "recipient")}
                                        </td>
                                        <td className="py-1.5 pe-2 text-muted-foreground">
                                          <span>{log.subject ?? log.transportKind}</span>
                                          {log.errorMessage ? (
                                            <p className="font-mono text-[10px] text-destructive">
                                              {log.errorMessage}
                                            </p>
                                          ) : null}
                                        </td>
                                        <td className="py-1.5 pe-2">
                                          <Badge
                                            tone={
                                              log.status === "sent" || log.status === "queued"
                                                ? "success"
                                                : log.status === "failed" ||
                                                    log.status === "suppressed"
                                                  ? "destructive"
                                                  : "warning"
                                            }
                                          >
                                            {log.status}
                                          </Badge>
                                        </td>
                                        <td className="py-1.5 font-mono text-muted-foreground">
                                          {shortTimestamp(log.createdAt)}
                                        </td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            )}
                          </div>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </Disclosure>

        <Disclosure
          label="Bounce & complaint suppressions"
          summary={pluralize(suppressions.length, "suppressed address", "suppressed addresses")}
          defaultOpen={suppressions.length > 0}
        >
          <div className="space-y-4">
            <p className="text-xs text-muted-foreground">
              Blocked recipient addresses. Releasing an address requires an auditable justification.
            </p>
            <form onSubmit={handleAddSuppression} className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Input
                label="Recipient email"
                type="email"
                required
                placeholder="bounced@example.com"
                value={supEmail}
                onChange={(e) => setSupEmail(e.target.value)}
              />
              <Select
                label="Reason"
                value={supReason}
                onChange={(e) =>
                  setSupReason(
                    e.target.value as
                      | "manual_admin"
                      | "hard_bounce"
                      | "complaint"
                      | "soft_bounce_threshold",
                  )
                }
              >
                <option value="manual_admin">{SUPPRESSION_REASON_LABELS.manual_admin}</option>
                <option value="hard_bounce">{SUPPRESSION_REASON_LABELS.hard_bounce}</option>
                <option value="complaint">{SUPPRESSION_REASON_LABELS.complaint}</option>
                <option value="soft_bounce_threshold">
                  {SUPPRESSION_REASON_LABELS.soft_bounce_threshold}
                </option>
              </Select>
              <div className="flex items-end">
                <Button type="submit" variant="primary" size="touch" className="w-full">
                  <Plus className="size-4" aria-hidden="true" />
                  <span>Suppress Recipient</span>
                </Button>
              </div>
            </form>

            {suppressions.length === 0 ? (
              <p className="text-xs text-muted-foreground">No active recipient suppressions.</p>
            ) : (
              <div className="space-y-2">
                {suppressions.map((s) => (
                  <div
                    key={s.id}
                    className="space-y-2 rounded-lg border border-border bg-background p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-foreground">{s.email}</span>
                      <Badge tone="warning">
                        {SUPPRESSION_REASON_LABELS[s.reason] ?? s.reason}
                      </Badge>
                    </div>
                    <div className="flex flex-wrap items-end gap-2">
                      <Input
                        label="Release justification"
                        placeholder="Reason for re-allowing delivery (min 3 chars)"
                        value={releaseNotes[s.id] ?? ""}
                        onChange={(e) =>
                          setReleaseNotes((prev) => ({ ...prev, [s.id]: e.target.value }))
                        }
                        containerClassName="min-w-0 flex-1"
                      />
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => void handleReleaseSuppression(s)}
                      >
                        <span>Release Suppression</span>
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Disclosure>

        <Disclosure
          label="Inbound bounce & complaint quarantine (DSN / ARF)"
          summary={pendingFeedbackCount > 0 ? `${pendingFeedbackCount} pending` : "0 pending"}
          defaultOpen={pendingFeedbackCount > 0}
        >
          <div className="space-y-3">
            <p className="text-xs text-muted-foreground">
              Review quarantined inbound bounce (DSN) and abuse complaint (ARF) reports before
              adding recipients to the suppression list.
            </p>
            {feedbackQuarantine.length === 0 ? (
              <p className="text-xs text-muted-foreground">
                No inbound bounce or complaint feedback items waiting for review.
              </p>
            ) : (
              <div className="space-y-2">
                {feedbackQuarantine.map((item) => (
                  <div
                    key={item.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background p-3 text-xs"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge tone={item.kind === "arf" ? "destructive" : "warning"}>
                          {item.kind.toUpperCase()}
                        </Badge>
                        <span className="font-mono font-semibold text-foreground">
                          {item.recipientEmail}
                        </span>
                        <Badge
                          tone={
                            item.status === "applied"
                              ? "success"
                              : item.status === "rejected"
                                ? "neutral"
                                : "warning"
                          }
                        >
                          {item.status}
                        </Badge>
                      </div>
                      <p className="text-[11px] text-muted-foreground">
                        Domain: <span className="font-mono">{item.domainHostname}</span> · Reporter:{" "}
                        <span className="font-mono">{item.reporterEmail || "unknown"}</span> ·{" "}
                        {shortTimestamp(item.createdAt)}
                      </p>
                      {typeof item.summary.diagnosticCode === "string" ||
                      typeof item.summary.reason === "string" ? (
                        <p className="font-mono text-[11px] text-muted-foreground">
                          {String(item.summary.diagnosticCode ?? item.summary.reason)}
                        </p>
                      ) : null}
                    </div>
                    {item.status === "quarantined" ? (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          variant="primary"
                          size="touch"
                          onClick={() =>
                            void handleResolveFeedbackQuarantine(item, "approve_suppress")
                          }
                        >
                          <Check className="size-3.5" aria-hidden="true" />
                          <span>Approve &amp; Suppress</span>
                        </Button>
                        <Button
                          variant="outline"
                          size="touch"
                          onClick={() => void handleResolveFeedbackQuarantine(item, "dismiss")}
                        >
                          <XCircle className="size-3.5" aria-hidden="true" />
                          <span>Dismiss</span>
                        </Button>
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </div>
        </Disclosure>

        <Disclosure
          label="DMARC aggregate reports & quarantine"
          summary={`${pluralize(dmarcReports.length, "report")} · ${quarantine.length} quarantined`}
          defaultOpen={dmarcReports.length > 0 || quarantine.length > 0}
        >
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-muted-foreground">
                Inspect failing-source IP alignment breakdowns, export CSV summaries, import XML
                reports manually, and review quarantined DMARC items.
              </p>
              <a
                href="/api/v1/dmarc/reports.csv"
                download="dmarc-reports.csv"
                className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-input bg-background px-3.5 text-sm font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent"
              >
                <Download className="size-4" aria-hidden="true" />
                <span>Export Reports CSV</span>
              </a>
            </div>

            <Disclosure label="Import DMARC XML report manually" summary="Paste raw XML">
              <form onSubmit={handleIngestDmarcXml} className="space-y-2.5">
                <Textarea
                  label="DMARC aggregate XML"
                  rows={4}
                  placeholder="<feedback><report_metadata>...</report_metadata><policy_published>...</policy_published><record>...</record></feedback>"
                  hint="Paste a DMARC aggregate XML report. Duplicate report IDs are skipped automatically."
                  value={dmarcXmlInput}
                  onChange={(e) => setDmarcXmlInput(e.target.value)}
                />
                <div className="flex justify-end">
                  <Button
                    type="submit"
                    variant="primary"
                    size="touch"
                    disabled={ingestingDmarc || !dmarcXmlInput.trim()}
                  >
                    <Upload className="size-4" aria-hidden="true" />
                    <span>{ingestingDmarc ? "Importing…" : "Import DMARC XML"}</span>
                  </Button>
                </div>
              </form>
            </Disclosure>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="min-w-0 space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  Reports ({dmarcReports.length})
                </h4>
                {dmarcReports.length === 0 ? (
                  <p className="text-xs text-muted-foreground">No DMARC reports ingested yet.</p>
                ) : (
                  <div className="min-w-0 max-w-full overflow-x-auto overflow-y-hidden overscroll-x-contain">
                    <table className="w-full min-w-[460px] border-collapse text-left text-xs">
                      <thead>
                        <tr className="border-b border-border text-muted-foreground">
                          <th className="py-1.5 pe-2 font-medium">Domain / Org</th>
                          <th className="py-1.5 pe-2 font-medium">Total</th>
                          <th className="py-1.5 pe-2 font-medium">SPF / DKIM</th>
                          <th className="py-1.5 pe-2 font-medium">Policy</th>
                          <th className="py-1.5 font-medium">Sources</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border">
                        {dmarcReports.map((rep) => {
                          const isExpanded = expandedDmarcReportId === rep.id;
                          const recordCount = rep.records?.length ?? 0;
                          return (
                            <tr key={rep.id}>
                              <td className="py-2 pe-2">
                                <p className="font-mono font-medium text-foreground">
                                  {rep.domain}
                                </p>
                                <p className="text-[11px] text-muted-foreground">{rep.orgName}</p>
                              </td>
                              <td className="py-2 pe-2 font-mono">{rep.totalMessages}</td>
                              <td className="py-2 pe-2 font-mono">
                                {rep.passedSpf} / {rep.passedDkim}
                              </td>
                              <td className="py-2 pe-2">
                                <Badge tone="neutral">{rep.policy}</Badge>
                              </td>
                              <td className="py-2">
                                <Button
                                  variant="outline"
                                  size="touch"
                                  disabled={recordCount === 0}
                                  onClick={() =>
                                    setExpandedDmarcReportId(isExpanded ? null : rep.id)
                                  }
                                >
                                  <span>{isExpanded ? "Hide" : pluralize(recordCount, "IP")}</span>
                                </Button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}

                {/* Failing-Source Analytics */}
                {(() => {
                  const selectedReport = expandedDmarcReportId
                    ? dmarcReports.find((r) => r.id === expandedDmarcReportId)
                    : null;
                  const failingSources = (
                    selectedReport
                      ? (selectedReport.records ?? []).map((rec) => ({
                          ...rec,
                          domain: selectedReport.domain,
                          orgName: selectedReport.orgName,
                        }))
                      : dmarcReports.flatMap((rep) =>
                          (rep.records ?? [])
                            .filter((rec) => !rec.aligned || !rec.dkimPass || !rec.spfPass)
                            .map((rec) => ({
                              ...rec,
                              domain: rep.domain,
                              orgName: rep.orgName,
                            })),
                        )
                  ).slice(0, 25);

                  if (failingSources.length === 0) return null;
                  return (
                    <div className="space-y-2 rounded-lg border border-border bg-background p-3">
                      <p className="text-xs font-semibold text-foreground">
                        {selectedReport
                          ? `Source IP Breakdown for ${selectedReport.domain} (${selectedReport.orgName})`
                          : `Failing-Source Analytics (${failingSources.length})`}
                      </p>
                      <div className="min-w-0 max-w-full overflow-x-auto overflow-y-hidden overscroll-x-contain">
                        <table className="w-full min-w-[440px] border-collapse text-left text-[11px]">
                          <thead>
                            <tr className="border-b border-border text-muted-foreground">
                              <th className="py-1.5 pe-2 font-medium">Source IP</th>
                              <th className="py-1.5 pe-2 font-medium">Count</th>
                              <th className="py-1.5 pe-2 font-medium">DKIM</th>
                              <th className="py-1.5 pe-2 font-medium">SPF</th>
                              <th className="py-1.5 font-medium">Disposition</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-border">
                            {failingSources.map((src, idx) => (
                              <tr key={`${src.domain}:${src.sourceIp}:${idx}`}>
                                <td className="py-1.5 pe-2 font-mono text-foreground">
                                  {src.sourceIp}
                                </td>
                                <td className="py-1.5 pe-2 font-mono">{src.count}</td>
                                <td className="py-1.5 pe-2">
                                  <Badge tone={src.dkimPass ? "success" : "destructive"}>
                                    {src.dkimPass ? "pass" : "fail"}
                                  </Badge>
                                </td>
                                <td className="py-1.5 pe-2">
                                  <Badge tone={src.spfPass ? "success" : "destructive"}>
                                    {src.spfPass ? "pass" : "fail"}
                                  </Badge>
                                </td>
                                <td className="py-1.5">
                                  <Badge tone="neutral">{src.disposition}</Badge>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  );
                })()}
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                  DMARC Quarantine ({quarantine.length})
                </h4>
                {quarantine.length === 0 ? (
                  <p className="text-xs text-muted-foreground">No quarantined DMARC payloads.</p>
                ) : (
                  <div className="space-y-2">
                    {quarantine.map((q) => (
                      <div
                        key={q.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background p-3 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono font-semibold text-foreground">
                              {q.domainHostname}
                            </span>
                            <Badge
                              tone={
                                q.status === "accepted"
                                  ? "success"
                                  : q.status === "rejected"
                                    ? "destructive"
                                    : "warning"
                              }
                            >
                              {q.status}
                            </Badge>
                          </div>
                          <p className="mt-0.5 text-[11px] text-muted-foreground">{q.reason}</p>
                        </div>
                        {q.status === "quarantined" ? (
                          <div className="flex items-center gap-1.5">
                            <Button
                              variant="primary"
                              size="touch"
                              onClick={() => void handleReviewQuarantine(q, "accepted")}
                            >
                              <span>Accept</span>
                            </Button>
                            <Button
                              variant="destructive"
                              size="touch"
                              onClick={() =>
                                setConfirmRequest({
                                  title: `Reject quarantined DMARC report for ${q.domainHostname}?`,
                                  description:
                                    "The quarantined payload will be discarded and excluded from DMARC analytics.",
                                  confirmLabel: "Reject Report",
                                  confirmVariant: "destructive",
                                  onConfirm: () => handleReviewQuarantine(q, "rejected"),
                                })
                              }
                            >
                              <span>Reject</span>
                            </Button>
                          </div>
                        ) : null}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </Disclosure>

        <Disclosure
          label="Outbound webhooks"
          summary={pluralize(webhooks.length, "webhook")}
          defaultOpen={webhooks.length > 0}
        >
          <div className="space-y-4">
            <p className="text-xs text-muted-foreground">
              Deliver signed HMAC-SHA256 HTTPS notifications for mail and chat events, rotate
              signing secrets with 24-hour overlap, and retry failed deliveries.
            </p>

            <form onSubmit={handleCreateWebhook} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <Input
                  label="Endpoint URL (HTTPS)"
                  type="url"
                  required
                  placeholder="https://hooks.example.com/tower"
                  value={whUrl}
                  onChange={(e) => setWhUrl(e.target.value)}
                  containerClassName="md:col-span-2"
                />
                <div className="flex items-end">
                  <Button
                    type="submit"
                    variant="primary"
                    size="touch"
                    className="w-full"
                    disabled={whEvents.length === 0}
                  >
                    <Plus className="size-4" aria-hidden="true" />
                    <span>Add Webhook ({pluralize(whEvents.length, "event")})</span>
                  </Button>
                </div>
              </div>
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-foreground">
                  Subscribed Events (select one or more)
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {WEBHOOK_EVENT_OPTIONS.map((ev) => {
                    const selected = whEvents.includes(ev);
                    return (
                      <button
                        key={ev}
                        type="button"
                        aria-pressed={selected}
                        onClick={() => toggleWhEvent(ev)}
                        className={`inline-flex min-h-11 cursor-pointer items-center gap-1.5 rounded-lg border px-3 font-mono text-xs transition-colors duration-150 ${
                          selected
                            ? "border-primary bg-primary/15 font-semibold text-primary"
                            : "border-border bg-background text-muted-foreground hover:bg-accent"
                        }`}
                      >
                        {selected ? <Check className="size-3.5" aria-hidden="true" /> : null}
                        <span>{ev}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </form>

            {whSecretBanner ? (
              <OneTimeSecretBanner
                title={whSecretBanner.title}
                value={whSecretBanner.secret}
                onDismiss={() => setWhSecretBanner(null)}
                onNotify={onNotify}
              />
            ) : null}

            {webhooks.length === 0 ? (
              <p className="text-xs text-muted-foreground">No webhook subscriptions configured.</p>
            ) : (
              <div className="space-y-2.5">
                {webhooks.map((wh) => {
                  const isExpanded = expandedWebhookId === wh.id;
                  return (
                    <div
                      key={wh.id}
                      className="space-y-2.5 rounded-lg border border-border bg-background p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <p className="break-all font-mono font-semibold text-foreground">
                            {wh.url}
                          </p>
                          <div className="mt-1 flex flex-wrap gap-1.5">
                            <Badge tone={wh.enabled ? "success" : "warning"}>
                              {wh.enabled ? "Enabled" : "Paused"}
                            </Badge>
                            {wh.events.map((ev) => (
                              <Badge key={ev} tone="neutral">
                                {ev}
                              </Badge>
                            ))}
                            {wh.failureCount > 0 ? (
                              <Badge tone="destructive">
                                {pluralize(wh.failureCount, "failure")}
                              </Badge>
                            ) : null}
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Button
                            variant="outline"
                            size="touch"
                            onClick={() => void handleTestWebhook(wh)}
                          >
                            <Play className="size-3.5" aria-hidden="true" />
                            <span>Test</span>
                          </Button>
                          <Button
                            variant="outline"
                            size="touch"
                            aria-label={`Rotate signing secret for ${wh.url}`}
                            onClick={() =>
                              setConfirmRequest({
                                title: "Rotate webhook signing secret?",
                                description: `Generates a new signing secret for ${wh.url}. Update your webhook receiver within the 24-hour overlap window.`,
                                confirmLabel: "Rotate Webhook Secret",
                                confirmVariant: "destructive",
                                onConfirm: () => handleRotateWebhookSecret(wh),
                              })
                            }
                          >
                            <RotateCw className="size-3.5" aria-hidden="true" />
                            <span>Rotate Secret</span>
                          </Button>
                          <Button
                            variant="outline"
                            size="touch"
                            onClick={() => void loadWebhookDeliveries(wh.id)}
                          >
                            <span>{isExpanded ? "Hide Deliveries" : "Deliveries"}</span>
                          </Button>
                          <Button
                            variant="outline"
                            size="touch"
                            onClick={() => void handleToggleWebhook(wh)}
                          >
                            <span>{wh.enabled ? "Pause" : "Resume"}</span>
                          </Button>
                          <Button
                            variant="destructive"
                            size="touch"
                            aria-label={`Delete webhook ${wh.url}`}
                            onClick={() =>
                              setConfirmRequest({
                                title: "Delete outbound webhook?",
                                description: `Tower will stop sending signed event deliveries to ${wh.url}.`,
                                confirmLabel: "Delete Webhook",
                                confirmVariant: "destructive",
                                onConfirm: () => handleDeleteWebhook(wh),
                              })
                            }
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                            <span>Delete</span>
                          </Button>
                        </div>
                      </div>

                      {isExpanded ? (
                        <div className="rounded-md border border-border bg-muted/20 p-2.5">
                          <p className="mb-1.5 font-semibold text-foreground">Recent Deliveries</p>
                          {webhookDeliveries.length === 0 ? (
                            <p className="text-muted-foreground">No deliveries recorded yet.</p>
                          ) : (
                            <div className="space-y-1">
                              {webhookDeliveries.map((del) => (
                                <div
                                  key={del.id}
                                  className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 py-1.5 last:border-b-0"
                                >
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    <Badge
                                      tone={del.status === "delivered" ? "success" : "warning"}
                                    >
                                      {del.status}
                                    </Badge>
                                    <span className="font-mono">{del.eventType}</span>
                                    {del.httpStatus ? (
                                      <span className="font-mono text-muted-foreground">
                                        HTTP {del.httpStatus}
                                      </span>
                                    ) : null}
                                    <span className="text-[11px] text-muted-foreground">
                                      {del.lastError ??
                                        shortTimestamp(del.deliveredAt ?? del.createdAt)}
                                    </span>
                                  </div>
                                  <Button
                                    variant="outline"
                                    size="touch"
                                    disabled={retryingDeliveryId === del.id}
                                    onClick={() => void handleRetryWebhookDelivery(wh.id, del)}
                                  >
                                    <RotateCw className="size-3.5" aria-hidden="true" />
                                    <span>
                                      {retryingDeliveryId === del.id
                                        ? "Retrying…"
                                        : "Retry Delivery"}
                                    </span>
                                  </Button>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </Disclosure>
      </div>

      {/* Cloudflare DNS Provisioning Wizard Modal */}
      <Modal
        open={Boolean(cfWizardDomain)}
        onClose={() => setCfWizardDomain(null)}
        title={
          cfWizardDomain
            ? `Provision Cloudflare DNS — ${cfWizardDomain.hostname}`
            : "Provision Cloudflare DNS"
        }
        description="Automatically configure MX, SPF, DMARC, and optional DKIM DNS records in Cloudflare with pre-existing conflict detection."
        size="lg"
      >
        {cfWizardDomain ? (
          <form onSubmit={handleProvisionCloudflareDns} className="space-y-3.5">
            <Input
              label="Cloudflare API Token"
              type="password"
              placeholder="Required unless CF_API_TOKEN is bound on Worker"
              value={cfApiToken}
              onChange={(e) => setCfApiToken(e.target.value)}
            />
            <Switch
              checked={cfEnableInboundRouting}
              onCheckedChange={setCfEnableInboundRouting}
              label="Enable Cloudflare Email Routing inbound"
            />
            <Disclosure
              label="Manual Zone ID, Account ID & custom DKIM key"
              summary="Optional overrides"
            >
              <div className="space-y-3">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Input
                    label="Cloudflare Zone ID (optional)"
                    placeholder="Auto-detected if left blank"
                    value={cfZoneId}
                    onChange={(e) => setCfZoneId(e.target.value)}
                  />
                  <Input
                    label="Cloudflare Account ID (optional)"
                    placeholder="Used for Email Routing enablement"
                    value={cfAccountId}
                    onChange={(e) => setCfAccountId(e.target.value)}
                  />
                </div>
                <Input
                  label="DKIM Public Key TXT value (optional)"
                  placeholder="v=DKIM1; k=rsa; p=..."
                  value={cfDkimPublicKey}
                  onChange={(e) => setCfDkimPublicKey(e.target.value)}
                />
              </div>
            </Disclosure>

            {cfProvisionError ? (
              <div className="rounded-lg border border-state-warning/40 bg-state-warning-bg p-3 text-xs text-foreground">
                {cfProvisionError}
              </div>
            ) : null}

            {cfProvisionResult && cfProvisionResult.conflicts.length > 0 ? (
              <div className="space-y-2.5 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-xs">
                <p className="font-semibold text-destructive">
                  Detected Pre-Existing DNS Conflicts ({cfProvisionResult.conflicts.length})
                </p>
                <div className="space-y-1">
                  {cfProvisionResult.conflicts.map((conf, idx) => (
                    <div
                      key={`${conf.type}:${conf.name}:${idx}`}
                      className="rounded border border-border bg-background px-2.5 py-1.5 font-mono text-[11px]"
                    >
                      <span className="font-semibold text-foreground">{conf.type}</span>{" "}
                      <span className="text-muted-foreground">{conf.name}</span> →{" "}
                      <span className="break-all text-foreground">{conf.content}</span>
                    </div>
                  ))}
                </div>
                <label className="flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border border-border bg-background px-3 py-2 text-xs font-medium text-foreground">
                  <input
                    type="checkbox"
                    checked={cfAcknowledgeConflict}
                    onChange={(e) => setCfAcknowledgeConflict(e.target.checked)}
                    className="size-4 accent-primary"
                  />
                  <span>
                    I acknowledge these pre-existing MX/SPF conflicts and want to proceed with
                    provisioning
                  </span>
                </label>
              </div>
            ) : null}

            {cfProvisionResult && cfProvisionResult.records.length > 0 ? (
              <div className="space-y-1.5 rounded-lg border border-state-success/30 bg-state-success-bg p-3 text-xs">
                <p className="font-semibold text-foreground">
                  Provisioned Records ({cfProvisionResult.records.length}) · Status:{" "}
                  {cfProvisionResult.status}
                </p>
                {cfProvisionResult.records.map((rec, idx) => (
                  <p key={`${rec.type}:${rec.name}:${idx}`} className="font-mono text-[11px]">
                    [{rec.type}] {rec.name} → {rec.content}
                  </p>
                ))}
              </div>
            ) : null}

            <div className="flex flex-wrap justify-end gap-2 pt-2">
              <Button
                type="button"
                variant="outline"
                size="touch"
                onClick={() => setCfWizardDomain(null)}
              >
                Close
              </Button>
              <Button type="submit" variant="primary" size="touch" disabled={cfProvisioning}>
                <Cloud className="size-4" aria-hidden="true" />
                <span>
                  {cfProvisioning
                    ? "Provisioning…"
                    : cfAcknowledgeConflict
                      ? "Apply with Conflict Acknowledgement"
                      : "Run Cloudflare DNS Provisioning"}
                </span>
              </Button>
            </div>
          </form>
        ) : null}
      </Modal>

      <ConfirmActionModal request={confirmRequest} onClose={() => setConfirmRequest(null)} />
    </div>
  );
}

// ==================== TAB 4: IDENTITY & SECURITY ====================

function IdentitySecurityAdminTab({
  workspaceGroups,
  onNotify,
}: {
  workspaceGroups: WorkspaceGroup[];
  onNotify: NotifyFn;
}) {
  const [loading, setLoading] = useState(true);
  const [confirmRequest, setConfirmRequest] = useState<ConfirmActionRequest | null>(null);
  const [ssoProviders, setSsoProviders] = useState<UpstreamSsoProviderItem[]>([]);
  const [scimTokens, setScimTokens] = useState<ScimTokenItem[]>([]);
  const [scimMappings, setScimMappings] = useState<ScimMappingItem[]>([]);
  const [allowlists, setAllowlists] = useState<IpAllowlistItem[]>([]);
  const [siemDests, setSiemDests] = useState<SiemDestinationItem[]>([]);
  const [siemDeliveries, setSiemDeliveries] = useState<SiemDeliveryItem[]>([]);
  const [anomalyRules, setAnomalyRules] = useState<AnomalyRuleItem[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlertItem[]>([]);

  // Upstream SSO form & group bindings
  const [ssoName, setSsoName] = useState("");
  const [ssoProtocol, setSsoProtocol] = useState<"oidc" | "saml2">("oidc");
  const [ssoIssuerUrl, setSsoIssuerUrl] = useState("");
  const [ssoClientId, setSsoClientId] = useState("");
  const [ssoClientSecret, setSsoClientSecret] = useState("");
  const [ssoSamlCert, setSsoSamlCert] = useState("");
  const [ssoAutoProvision, setSsoAutoProvision] = useState(false);

  const [expandedSsoId, setExpandedSsoId] = useState<string | null>(null);
  const [ssoBindings, setSsoBindings] = useState<UpstreamSsoGroupBindingItem[]>([]);
  const [ssoBindingsLoading, setSsoBindingsLoading] = useState(false);
  const [bindingExternalGroup, setBindingExternalGroup] = useState("");
  const [bindingTargetType, setBindingTargetType] = useState<
    "role" | "mailbox" | "calendar" | "address_book"
  >("role");
  const [bindingTargetId, setBindingTargetId] = useState<string>("user");
  const [bindingAccessLevel, setBindingAccessLevel] = useState("read");

  // SCIM forms
  const [scimTokenName, setScimTokenName] = useState("");
  const [scimTokenDays, setScimTokenDays] = useState("90");
  const [createdScimToken, setCreatedScimToken] = useState<{ name: string; token: string } | null>(
    null,
  );
  const [mapGroupId, setMapGroupId] = useState("");
  const [mapTargetType, setMapTargetType] = useState<
    "role" | "mailbox" | "channel" | "idp_app" | "calendar" | "address_book"
  >("role");
  const [mapTargetId, setMapTargetId] = useState("");
  const [mapPermission, setMapPermission] = useState("read");

  // IP Allowlist form
  const [ipScope, setIpScope] = useState<"org" | "admin" | "credential">("admin");
  const [ipScopeId, setIpScopeId] = useState("");
  const [ipCidr, setIpCidr] = useState("");
  const [ipDesc, setIpDesc] = useState("");

  // Emergency Revoke-All (Super Admin + Step-Up)
  const [revokeConfirmPhrase, setRevokeConfirmPhrase] = useState("");
  const [revokeKeepCurrent, setRevokeKeepCurrent] = useState(true);
  const [revokeStepUpOpen, setRevokeStepUpOpen] = useState(false);
  const [revokingAll, setRevokingAll] = useState(false);
  const [revokeAllResult, setRevokeAllResult] = useState<EmergencyRevokeAllSummary | null>(null);

  // SIEM form
  const [siemName, setSiemName] = useState("");
  const [siemUrl, setSiemUrl] = useState("");
  const [createdSiemSecret, setCreatedSiemSecret] = useState<{
    name: string;
    secret: string;
  } | null>(null);

  // Anomaly rule form
  const [anomName, setAnomName] = useState("");
  const [anomMetric, setAnomMetric] = useState<
    | "failed_logins_ip"
    | "failed_logins_global"
    | "send_volume_spike"
    | "off_hours_api_key"
    | "bulk_export"
  >("failed_logins_ip");
  const [anomThreshold, setAnomThreshold] = useState("10");
  const [anomWindow, setAnomWindow] = useState("15");
  const [anomSeverity, setAnomSeverity] = useState<"low" | "medium" | "high" | "critical">("high");

  const loadTabData = useCallback(async () => {
    setLoading(true);
    const [ssoRes, tokRes, mapRes, ipRes, siemRes, ruleRes, alertRes] = await Promise.all([
      apiJson<{ providers?: UpstreamSsoProviderItem[] }>("/api/v1/admin/upstream-sso"),
      apiJson<{ tokens?: ScimTokenItem[] }>("/api/v1/admin/scim/tokens"),
      apiJson<{ mappings?: ScimMappingItem[] }>("/api/v1/admin/scim/mappings"),
      apiJson<{ allowlists?: IpAllowlistItem[] }>("/api/v1/admin/ip-allowlists"),
      apiJson<{ destinations?: SiemDestinationItem[]; deliveries?: SiemDeliveryItem[] }>(
        "/api/v1/admin/siem",
      ),
      apiJson<{ rules?: AnomalyRuleItem[] }>("/api/v1/admin/anomaly-rules"),
      apiJson<{ alerts?: SecurityAlertItem[] }>("/api/v1/admin/security-alerts"),
    ]);
    if (ssoRes.ok && Array.isArray(ssoRes.data?.providers)) setSsoProviders(ssoRes.data.providers);
    if (tokRes.ok && Array.isArray(tokRes.data?.tokens)) setScimTokens(tokRes.data.tokens);
    if (mapRes.ok && Array.isArray(mapRes.data?.mappings)) setScimMappings(mapRes.data.mappings);
    if (ipRes.ok && Array.isArray(ipRes.data?.allowlists)) setAllowlists(ipRes.data.allowlists);
    if (siemRes.ok) {
      if (Array.isArray(siemRes.data?.destinations)) setSiemDests(siemRes.data.destinations);
      if (Array.isArray(siemRes.data?.deliveries)) setSiemDeliveries(siemRes.data.deliveries);
    }
    if (ruleRes.ok && Array.isArray(ruleRes.data?.rules)) setAnomalyRules(ruleRes.data.rules);
    if (alertRes.ok && Array.isArray(alertRes.data?.alerts)) setAlerts(alertRes.data.alerts);
    setLoading(false);
  }, []);

  useEffect(() => {
    void loadTabData();
  }, [loadTabData]);

  async function handleCreateSso(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!ssoName.trim() || !ssoIssuerUrl.trim()) return;
    const body: Record<string, unknown> = {
      name: ssoName.trim(),
      protocol: ssoProtocol,
      issuerUrl: ssoIssuerUrl.trim(),
      enabled: true,
      autoProvision: ssoAutoProvision,
    };
    if (ssoProtocol === "oidc") {
      body.clientId = ssoClientId.trim();
      if (ssoClientSecret.trim()) body.clientSecret = ssoClientSecret.trim();
    } else if (ssoSamlCert.trim()) {
      body.samlCerts = [ssoSamlCert.trim()];
    }
    const res = await apiJson<{ provider?: UpstreamSsoProviderItem }>(
      "/api/v1/admin/upstream-sso",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
    );
    if (res.ok && res.data?.provider) {
      const created = res.data.provider;
      setSsoProviders((prev) => [created, ...prev]);
      setSsoName("");
      setSsoIssuerUrl("");
      setSsoClientId("");
      setSsoClientSecret("");
      setSsoSamlCert("");
      onNotify(`Configured upstream SSO provider "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to create upstream SSO provider.", "error");
    }
  }

  async function handlePatchSso(
    p: UpstreamSsoProviderItem,
    patch: { enabled?: boolean; autoProvision?: boolean },
  ) {
    const res = await apiJson<{ provider?: UpstreamSsoProviderItem }>(
      `/api/v1/admin/upstream-sso/${encodeURIComponent(p.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      },
    );
    if (res.ok && res.data?.provider) {
      const updated = res.data.provider;
      setSsoProviders((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      onNotify(`Updated upstream SSO "${updated.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to update upstream SSO provider.", "error");
    }
  }

  async function handleDeleteSso(p: UpstreamSsoProviderItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/admin/upstream-sso/${encodeURIComponent(p.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setSsoProviders((prev) => prev.filter((item) => item.id !== p.id));
      if (expandedSsoId === p.id) setExpandedSsoId(null);
      onNotify(`Removed upstream SSO "${p.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to remove upstream SSO provider.", "error");
    }
  }

  async function loadSsoBindings(providerId: string) {
    setSsoBindingsLoading(true);
    const res = await apiJson<{ bindings?: UpstreamSsoGroupBindingItem[] }>(
      `/api/v1/admin/upstream-sso/${encodeURIComponent(providerId)}/bindings`,
    );
    if (res.ok && Array.isArray(res.data?.bindings)) {
      setSsoBindings(res.data.bindings);
    } else {
      setSsoBindings([]);
    }
    setSsoBindingsLoading(false);
  }

  async function handleToggleSsoBindings(providerId: string) {
    if (expandedSsoId === providerId) {
      setExpandedSsoId(null);
      return;
    }
    setExpandedSsoId(providerId);
    await loadSsoBindings(providerId);
  }

  async function handleAddSsoBinding(e: SyntheticEvent<HTMLFormElement>, providerId: string) {
    e.preventDefault();
    if (!bindingExternalGroup.trim() || !bindingTargetId.trim()) return;
    const res = await apiJson<{ binding?: UpstreamSsoGroupBindingItem }>(
      `/api/v1/admin/upstream-sso/${encodeURIComponent(providerId)}/bindings`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          externalGroup: bindingExternalGroup.trim(),
          targetType: bindingTargetType,
          targetId: bindingTargetId.trim(),
          accessLevel: bindingAccessLevel.trim() || "read",
        }),
      },
    );
    if (res.ok && res.data?.binding) {
      const created = res.data.binding;
      setSsoBindings((prev) => [created, ...prev]);
      setBindingExternalGroup("");
      if (bindingTargetType !== "role") setBindingTargetId("");
      onNotify(
        `Bound external group "${created.externalGroup}" → ${created.targetType}:${created.targetId}.`,
        "success",
      );
    } else {
      onNotify(res.error ?? "Failed to create upstream SSO group binding.", "error");
    }
  }

  async function handleDeleteSsoBinding(providerId: string, binding: UpstreamSsoGroupBindingItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/admin/upstream-sso/${encodeURIComponent(providerId)}/bindings/${encodeURIComponent(binding.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setSsoBindings((prev) => prev.filter((item) => item.id !== binding.id));
      onNotify(`Removed group binding for "${binding.externalGroup}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to remove group binding.", "error");
    }
  }

  async function handleCreateScimToken(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!scimTokenName.trim()) return;
    const res = await apiJson<{ token?: string; scimToken?: ScimTokenItem }>(
      "/api/v1/admin/scim/tokens",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: scimTokenName.trim(),
          expiresInDays: Math.max(1, Math.min(730, Number.parseInt(scimTokenDays, 10) || 90)),
        }),
      },
    );
    if (res.ok && res.data?.scimToken) {
      const created = res.data.scimToken;
      setScimTokens((prev) => [created, ...prev]);
      if (res.data.token) {
        setCreatedScimToken({ name: created.name, token: res.data.token });
      }
      setScimTokenName("");
      onNotify(`Minted SCIM token "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to mint SCIM token.", "error");
    }
  }

  async function handleRevokeScimToken(tok: ScimTokenItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/admin/scim/tokens/${encodeURIComponent(tok.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setScimTokens((prev) =>
        prev.map((t) => (t.id === tok.id ? { ...t, revokedAt: new Date().toISOString() } : t)),
      );
      onNotify(`Revoked SCIM token "${tok.name}".`, "success");
    } else {
      onNotify(res.error ?? "Could not revoke SCIM token.", "error");
    }
  }

  async function handleCreateScimMapping(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!mapGroupId.trim() || !mapTargetId.trim()) return;
    const res = await apiJson<{ mapping?: ScimMappingItem }>("/api/v1/admin/scim/mappings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scimGroupId: mapGroupId.trim(),
        targetType: mapTargetType,
        targetId: mapTargetId.trim(),
        permission: mapPermission.trim() || "read",
      }),
    });
    if (res.ok && res.data?.mapping) {
      const created = res.data.mapping;
      setScimMappings((prev) => [created, ...prev]);
      setMapGroupId("");
      setMapTargetId("");
      onNotify("Created SCIM group mapping.", "success");
    } else {
      onNotify(res.error ?? "Failed to create SCIM group mapping.", "error");
    }
  }

  async function handleDeleteScimMapping(mappingId: string) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/admin/scim/mappings/${encodeURIComponent(mappingId)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setScimMappings((prev) => prev.filter((m) => m.id !== mappingId));
      onNotify("Deleted SCIM group mapping.", "success");
    } else {
      onNotify(res.error ?? "Failed to delete SCIM mapping.", "error");
    }
  }

  async function handleAddAllowlist(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!ipCidr.trim()) return;
    if (ipScope === "credential" && !ipScopeId.trim()) {
      onNotify(
        "Credential ID (scopeId) is required for credential-scoped IP allowlists.",
        "warning",
      );
      return;
    }
    const res = await apiJson<{ allowlist?: IpAllowlistItem }>("/api/v1/admin/ip-allowlists", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scopeType: ipScope,
        ...(ipScopeId.trim() ? { scopeId: ipScopeId.trim() } : {}),
        cidr: ipCidr.trim(),
        description: ipDesc.trim(),
        enabled: true,
      }),
    });
    if (res.ok && res.data?.allowlist) {
      const created = res.data.allowlist;
      setAllowlists((prev) => [created, ...prev]);
      setIpCidr("");
      setIpDesc("");
      setIpScopeId("");
      onNotify(`Added IP allowlist CIDR ${created.cidr}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to add IP allowlist rule.", "error");
    }
  }

  async function executeEmergencyRevokeAll(stepUpProofId: string) {
    setRevokeStepUpOpen(false);
    setRevokingAll(true);
    const res = await apiJson<EmergencyRevokeAllSummary & { ok?: boolean }>(
      "/api/v1/admin/emergency/revoke-all",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stepUpProof: stepUpProofId,
          stepUpProofId,
          confirmPhrase: "REVOKE ALL",
          keepCurrentSession: revokeKeepCurrent,
        }),
      },
    );
    if (res.ok && res.data) {
      setRevokeAllResult(res.data);
      setRevokeConfirmPhrase("");
      onNotify(
        `Emergency revoke-all completed: ${res.data.sessionsRevoked} session(s) and ${res.data.apiKeysRevoked} API key(s) revoked.`,
        "warning",
      );
    } else {
      onNotify(res.error ?? "Emergency revoke-all failed.", "error");
    }
    setRevokingAll(false);
  }

  async function handleDeleteAllowlist(entry: IpAllowlistItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/admin/ip-allowlists/${encodeURIComponent(entry.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setAllowlists((prev) => prev.filter((item) => item.id !== entry.id));
      onNotify(`Removed CIDR ${entry.cidr}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to delete IP allowlist entry.", "error");
    }
  }

  async function handleCreateSiem(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!siemName.trim() || !siemUrl.trim()) return;
    const res = await apiJson<{ destination?: SiemDestinationItem; signingSecret?: string }>(
      "/api/v1/admin/siem",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: siemName.trim(),
          url: siemUrl.trim(),
          enabled: true,
        }),
      },
    );
    if (res.ok && res.data?.destination) {
      const created = res.data.destination;
      setSiemDests((prev) => [created, ...prev]);
      if (res.data.signingSecret) {
        setCreatedSiemSecret({ name: created.name, secret: res.data.signingSecret });
      }
      setSiemName("");
      setSiemUrl("");
      onNotify(`Added SIEM destination "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to create SIEM destination.", "error");
    }
  }

  async function handleFlushSiem(dest: SiemDestinationItem) {
    const res = await apiJson<{ ok?: boolean; flushed?: number; delivery?: SiemDeliveryItem }>(
      `/api/v1/admin/siem/${encodeURIComponent(dest.id)}/flush`,
      { method: "POST" },
    );
    if (res.ok) {
      if (res.data?.delivery) {
        const delivery = res.data.delivery;
        setSiemDeliveries((prev) => [delivery, ...prev]);
      }
      onNotify(
        `Flushed ${res.data?.flushed ?? 0} audit event(s) to "${dest.name}".`,
        res.data?.ok === false ? "warning" : "success",
      );
      void loadTabData();
    } else {
      onNotify(res.error ?? "SIEM flush failed.", "error");
    }
  }

  async function handleDeleteSiem(dest: SiemDestinationItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/admin/siem/${encodeURIComponent(dest.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setSiemDests((prev) => prev.filter((d) => d.id !== dest.id));
      onNotify(`Deleted SIEM destination "${dest.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to delete SIEM destination.", "error");
    }
  }

  async function handleCreateAnomalyRule(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!anomName.trim()) return;
    const res = await apiJson<{ rule?: AnomalyRuleItem }>("/api/v1/admin/anomaly-rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: anomName.trim(),
        metric: anomMetric,
        threshold: Math.max(1, Number.parseInt(anomThreshold, 10) || 10),
        windowMinutes: Math.max(1, Number.parseInt(anomWindow, 10) || 15),
        severity: anomSeverity,
        enabled: true,
      }),
    });
    if (res.ok && res.data?.rule) {
      const created = res.data.rule;
      setAnomalyRules((prev) => [created, ...prev]);
      setAnomName("");
      onNotify(`Created anomaly rule "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to create anomaly rule.", "error");
    }
  }

  async function handleDeleteAnomalyRule(rule: AnomalyRuleItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/admin/anomaly-rules/${encodeURIComponent(rule.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setAnomalyRules((prev) => prev.filter((r) => r.id !== rule.id));
      onNotify(`Deleted anomaly rule "${rule.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to delete anomaly rule.", "error");
    }
  }

  async function handleUpdateAlert(alert: SecurityAlertItem, status: "acknowledged" | "resolved") {
    const res = await apiJson<{ alert?: SecurityAlertItem }>(
      `/api/v1/admin/security-alerts/${encodeURIComponent(alert.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      },
    );
    if (res.ok && res.data?.alert) {
      const updated = res.data.alert;
      setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
      onNotify(`Alert "${alert.title}" marked ${status}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to update security alert.", "error");
    }
  }

  const openAlerts = alerts.filter((a) => a.status === "open").length;

  return (
    <div className="min-w-0 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={openAlerts > 0 ? "destructive" : "success"}>
            {pluralize(openAlerts, "open alert")}
          </Badge>
          <Badge tone="neutral">{pluralize(ssoProviders.length, "external SSO provider")}</Badge>
          <Badge tone="neutral">{pluralize(scimTokens.length, "SCIM token")}</Badge>
          <Badge tone="neutral">{pluralize(allowlists.length, "IP rule")}</Badge>
        </div>
        <Button
          variant="outline"
          size="touch"
          disabled={loading}
          onClick={() => void loadTabData()}
        >
          <RefreshCw className="size-4" aria-hidden="true" />
          <span>Refresh Security</span>
        </Button>
      </div>

      {/* Position #1: Security Alerts (Layer 1 Incident Visibility) */}
      <Card className="space-y-4 p-4">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Bell className="size-4 text-primary" aria-hidden="true" />
              Security Alerts
            </h3>
            <p className="text-xs text-muted-foreground">
              Review, acknowledge, or resolve active security and anomaly alerts.
            </p>
          </div>
          <Badge tone={openAlerts > 0 ? "destructive" : "success"}>{openAlerts} open</Badge>
        </div>
        {alerts.length === 0 ? (
          <EmptyState
            icon={<ShieldCheck className="size-5" aria-hidden="true" />}
            title="No security alerts"
            description="No anomaly rules have triggered."
          />
        ) : (
          <div className="space-y-2">
            {alerts.map((al) => (
              <div
                key={al.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 p-3 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-semibold text-foreground">{al.title}</span>
                    <Badge
                      tone={
                        al.severity === "critical" || al.severity === "high"
                          ? "destructive"
                          : "warning"
                      }
                    >
                      {al.severity}
                    </Badge>
                    <Badge
                      tone={
                        al.status === "resolved"
                          ? "success"
                          : al.status === "acknowledged"
                            ? "info"
                            : "warning"
                      }
                    >
                      {al.status}
                    </Badge>
                  </div>
                  <p className="mt-0.5 text-[11px] text-muted-foreground">
                    {shortTimestamp(al.createdAt)}
                  </p>
                </div>
                {al.status !== "resolved" ? (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {al.status === "open" ? (
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => void handleUpdateAlert(al, "acknowledged")}
                      >
                        <span>Acknowledge</span>
                      </Button>
                    ) : null}
                    <Button
                      variant="primary"
                      size="touch"
                      onClick={() => void handleUpdateAlert(al, "resolved")}
                    >
                      <span>Resolve</span>
                    </Button>
                  </div>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* External Sign-In Providers (SSO) */}
      <Card className="space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Shield className="size-4 text-primary" aria-hidden="true" />
              External Sign-In Providers (SSO)
            </h3>
            <p className="text-xs text-muted-foreground">
              Let teammates sign in to Cockpit Tower using Okta, Microsoft Entra ID, Google
              Workspace, or Authentik. To connect external apps to Tower, open Apps &amp; SSO.
            </p>
          </div>
          <a
            href="/saml/sp/metadata"
            download="tower-saml-sp-metadata.xml"
            className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-input bg-background px-3.5 text-sm font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent"
          >
            <Download className="size-4" aria-hidden="true" />
            <span>Download SAML SP Metadata</span>
          </a>
        </div>

        <Disclosure
          label="Add upstream SSO provider"
          summary={pluralize(ssoProviders.length, "provider")}
        >
          <form onSubmit={handleCreateSso} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <Input
                label="Provider name"
                required
                placeholder="Okta Workforce"
                value={ssoName}
                onChange={(e) => setSsoName(e.target.value)}
              />
              <Select
                label="Protocol"
                value={ssoProtocol}
                onChange={(e) => setSsoProtocol(e.target.value as "oidc" | "saml2")}
              >
                <option value="oidc">OIDC (PKCE)</option>
                <option value="saml2">SAML 2.0 (Pinned X.509)</option>
              </Select>
              <Input
                label={
                  ssoProtocol === "oidc" ? "Issuer URL (HTTPS)" : "IdP SSO / Entity URL (HTTPS)"
                }
                type="url"
                required
                placeholder="https://idp.example.com"
                value={ssoIssuerUrl}
                onChange={(e) => setSsoIssuerUrl(e.target.value)}
              />
            </div>
            {ssoProtocol === "oidc" ? (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <Input
                  label="OIDC Client ID"
                  required
                  placeholder="0oa..."
                  value={ssoClientId}
                  onChange={(e) => setSsoClientId(e.target.value)}
                />
                <Input
                  label="OIDC Client Secret (optional for public PKCE)"
                  type="password"
                  placeholder="Optional for public PKCE apps"
                  value={ssoClientSecret}
                  onChange={(e) => setSsoClientSecret(e.target.value)}
                />
              </div>
            ) : (
              <Textarea
                label="Pinned X.509 PEM Certificate"
                required
                rows={3}
                placeholder="-----BEGIN CERTIFICATE-----..."
                hint="Paste the public signing certificate from your identity provider, including BEGIN/END CERTIFICATE lines."
                value={ssoSamlCert}
                onChange={(e) => setSsoSamlCert(e.target.value)}
              />
            )}
            <div className="flex flex-wrap items-center justify-between gap-4">
              <Switch
                checked={ssoAutoProvision}
                onCheckedChange={setSsoAutoProvision}
                label="JIT auto-provision new users"
                description="Automatically create a Tower account the first time a user signs in through this provider."
              />
              <Button type="submit" variant="primary" size="touch">
                <Plus className="size-4" aria-hidden="true" />
                <span>Add Upstream SSO</span>
              </Button>
            </div>
          </form>
        </Disclosure>

        {ssoProviders.length === 0 ? (
          <p className="text-xs text-muted-foreground">No external SSO providers configured.</p>
        ) : (
          <div className="space-y-2.5">
            {ssoProviders.map((p) => {
              const isExpanded = expandedSsoId === p.id;
              return (
                <div
                  key={p.id}
                  className="space-y-3 rounded-lg border border-border bg-muted/30 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-foreground">{p.name}</span>
                        <Badge tone="primary">{p.protocol.toUpperCase()}</Badge>
                        <Badge tone={p.enabled ? "success" : "warning"}>
                          {p.enabled ? "Enabled" : "Disabled"}
                        </Badge>
                        {p.autoProvision ? <Badge tone="info">JIT</Badge> : null}
                      </div>
                      <p className="mt-0.5 break-all font-mono text-[11px] text-muted-foreground">
                        {p.issuerUrl}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant={isExpanded ? "primary" : "outline"}
                        size="touch"
                        onClick={() => void handleToggleSsoBindings(p.id)}
                      >
                        <Users className="size-3.5" aria-hidden="true" />
                        <span>{isExpanded ? "Hide Group Bindings" : "Group Bindings"}</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => {
                          if (!p.enabled) {
                            void handlePatchSso(p, { enabled: true });
                          } else {
                            setConfirmRequest({
                              title: `Disable SSO provider "${p.name}"?`,
                              description:
                                "Teammates who sign in through this provider will not be able to log in until it is re-enabled.",
                              confirmLabel: "Disable Provider",
                              confirmVariant: "destructive",
                              onConfirm: () => handlePatchSso(p, { enabled: false }),
                            });
                          }
                        }}
                      >
                        <span>{p.enabled ? "Disable" : "Enable"}</span>
                      </Button>
                      <Button
                        variant="outline"
                        size="touch"
                        onClick={() => void handlePatchSso(p, { autoProvision: !p.autoProvision })}
                      >
                        <span>{p.autoProvision ? "Disable JIT" : "Enable JIT"}</span>
                      </Button>
                      <Button
                        variant="destructive"
                        size="touch"
                        aria-label={`Delete SSO provider ${p.name}`}
                        onClick={() =>
                          setConfirmRequest({
                            title: `Delete SSO provider "${p.name}"?`,
                            description:
                              "Removes this external sign-in provider and all of its group bindings.",
                            confirmLabel: "Delete Provider",
                            confirmVariant: "destructive",
                            onConfirm: () => handleDeleteSso(p),
                          })
                        }
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                        <span>Delete</span>
                      </Button>
                    </div>
                  </div>

                  {isExpanded ? (
                    <div className="space-y-3 rounded-lg border border-border bg-background p-3">
                      <p className="font-semibold text-foreground">
                        Upstream SSO Group Bindings ({ssoBindings.length})
                      </p>
                      <form
                        onSubmit={(e) => void handleAddSsoBinding(e, p.id)}
                        className="grid grid-cols-1 gap-2 md:grid-cols-5"
                      >
                        <Input
                          label="External group"
                          required
                          placeholder="Engineering"
                          value={bindingExternalGroup}
                          onChange={(e) => setBindingExternalGroup(e.target.value)}
                        />
                        <Select
                          label="Target type"
                          value={bindingTargetType}
                          onChange={(e) => {
                            const nextType = e.target.value as
                              | "role"
                              | "mailbox"
                              | "calendar"
                              | "address_book";
                            setBindingTargetType(nextType);
                            setBindingTargetId(nextType === "role" ? "user" : "");
                          }}
                        >
                          <option value="role">{SCIM_TARGET_TYPE_LABELS.role}</option>
                          <option value="mailbox">{SCIM_TARGET_TYPE_LABELS.mailbox}</option>
                          <option value="calendar">{SCIM_TARGET_TYPE_LABELS.calendar}</option>
                          <option value="address_book">
                            {SCIM_TARGET_TYPE_LABELS.address_book}
                          </option>
                        </Select>
                        {bindingTargetType === "role" ? (
                          <Select
                            label="Target role"
                            value={bindingTargetId}
                            onChange={(e) => setBindingTargetId(e.target.value)}
                          >
                            {PRESET_ROLES.map((r) => (
                              <option key={r} value={r}>
                                {formatRoleLabel(r)}
                              </option>
                            ))}
                          </Select>
                        ) : (
                          <Input
                            label="Target ID"
                            required
                            placeholder="mbx_... / cal_... / ab_..."
                            value={bindingTargetId}
                            onChange={(e) => setBindingTargetId(e.target.value)}
                          />
                        )}
                        <Input
                          label="Access level"
                          placeholder="read"
                          value={bindingAccessLevel}
                          onChange={(e) => setBindingAccessLevel(e.target.value)}
                        />
                        <div className="flex items-end">
                          <Button type="submit" variant="primary" size="touch" className="w-full">
                            <Plus className="size-3.5" aria-hidden="true" />
                            <span>Add Binding</span>
                          </Button>
                        </div>
                      </form>

                      {ssoBindingsLoading ? (
                        <p className="text-muted-foreground">Loading group bindings…</p>
                      ) : ssoBindings.length === 0 ? (
                        <p className="text-muted-foreground">
                          No group bindings configured for {p.name}.
                        </p>
                      ) : (
                        <div className="space-y-1.5">
                          {ssoBindings.map((b) => (
                            <div
                              key={b.id}
                              className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-muted/20 px-2.5 py-2"
                            >
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-mono font-semibold text-foreground">
                                  {b.externalGroup}
                                </span>
                                <span>→</span>
                                <Badge tone="primary">
                                  {SCIM_TARGET_TYPE_LABELS[b.targetType] ?? b.targetType}:{" "}
                                  {b.targetType === "role"
                                    ? formatRoleLabel(b.targetId)
                                    : b.targetId}
                                </Badge>
                                <Badge tone="neutral">{b.accessLevel}</Badge>
                              </div>
                              <Button
                                variant="destructive"
                                size="touch"
                                aria-label={`Remove binding for ${b.externalGroup}`}
                                onClick={() =>
                                  setConfirmRequest({
                                    title: `Remove binding for "${b.externalGroup}"?`,
                                    description:
                                      "Future sign-ins from this external group will no longer grant the bound role or resource.",
                                    confirmLabel: "Remove Group Binding",
                                    confirmVariant: "destructive",
                                    onConfirm: () => handleDeleteSsoBinding(p.id, b),
                                  })
                                }
                              >
                                <Trash2 className="size-3.5" aria-hidden="true" />
                                <span>Remove</span>
                              </Button>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* IP Allowlists (Impact=3 Active List Layer 1; Setup Form Collapsible) */}
      <Card className="space-y-4 p-4">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
            <Lock className="size-4 text-primary" aria-hidden="true" />
            IP Allowlists
          </h3>
          <p className="text-xs text-muted-foreground">
            Restrict workspace, admin console, or credential access by IPv4/IPv6 CIDR range
            (includes automatic self-lockout protection).
          </p>
        </div>

        <Disclosure
          label="Add IP allowlist entry"
          summary={pluralize(allowlists.length, "active rule")}
        >
          <form onSubmit={handleAddAllowlist} className="space-y-2.5">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Select
                label="Scope"
                value={ipScope}
                onChange={(e) => {
                  const next = e.target.value as "org" | "admin" | "credential";
                  setIpScope(next);
                  if (next !== "credential") setIpScopeId("");
                }}
              >
                <option value="admin">Admin console</option>
                <option value="org">Entire workspace</option>
                <option value="credential">Specific credential</option>
              </Select>
              <Input
                label="CIDR block"
                required
                placeholder="203.0.113.0/24"
                hint="IPv4 or IPv6 range (e.g. 203.0.113.0/24 or 203.0.113.5/32). Your current IP is protected."
                value={ipCidr}
                onChange={(e) => setIpCidr(e.target.value)}
              />
              <Input
                label="Description"
                placeholder="HQ VPN egress"
                value={ipDesc}
                onChange={(e) => setIpDesc(e.target.value)}
              />
            </div>
            {ipScope === "credential" ? (
              <Input
                label="Credential or API Key ID"
                required
                placeholder="key_... or cred_..."
                value={ipScopeId}
                onChange={(e) => setIpScopeId(e.target.value)}
              />
            ) : null}
            <Button type="submit" variant="primary" size="touch">
              <Plus className="size-4" aria-hidden="true" />
              <span>Add CIDR Rule</span>
            </Button>
          </form>
        </Disclosure>

        {allowlists.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            No IP allowlist rules active (open to authenticated traffic).
          </p>
        ) : (
          <div className="space-y-2">
            {allowlists.map((item) => (
              <div
                key={item.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs"
              >
                <div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone="primary">{item.scopeType}</Badge>
                    {item.scopeId ? <Badge tone="info">scope:{item.scopeId}</Badge> : null}
                    <span className="font-mono font-semibold text-foreground">{item.cidr}</span>
                  </div>
                  {item.description ? (
                    <p className="mt-0.5 text-[11px] text-muted-foreground">{item.description}</p>
                  ) : null}
                </div>
                <Button
                  variant="destructive"
                  size="touch"
                  aria-label={`Remove IP allowlist rule ${item.cidr}`}
                  onClick={() =>
                    setConfirmRequest({
                      title: `Remove IP rule ${item.cidr}?`,
                      description:
                        "Traffic from this CIDR range may lose access if other allowlist rules remain active for the same scope.",
                      confirmLabel: "Remove IP Rule",
                      confirmVariant: "destructive",
                      onConfirm: () => handleDeleteAllowlist(item),
                    })
                  }
                >
                  <Trash2 className="size-3.5" aria-hidden="true" />
                  <span>Remove</span>
                </Button>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* SCIM 2.0 Provisioning, SIEM Streaming & Anomaly Rules (Collapsed Setup Forms) */}
      <div className="space-y-3">
        <Disclosure
          label="SCIM 2.0 provisioning tokens & group mappings"
          summary={`${pluralize(scimTokens.length, "token")} · ${pluralize(scimMappings.length, "mapping")}`}
          defaultOpen={
            scimTokens.length > 0 || scimMappings.length > 0 || Boolean(createdScimToken)
          }
        >
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="space-y-3 rounded-lg border border-border bg-background p-3.5">
              <div>
                <h4 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <KeyRound className="size-4 text-primary" aria-hidden="true" />
                  SCIM 2.0 Provisioning Tokens
                </h4>
                <p className="text-xs text-muted-foreground">
                  Bearer tokens for <code className="font-mono">/scim/v2/Users</code> and{" "}
                  <code className="font-mono">/scim/v2/Groups</code>.
                </p>
              </div>
              <form
                onSubmit={handleCreateScimToken}
                className="grid grid-cols-1 gap-2 sm:grid-cols-3"
              >
                <Input
                  label="Token name"
                  required
                  placeholder="Okta SCIM Sync"
                  value={scimTokenName}
                  onChange={(e) => setScimTokenName(e.target.value)}
                />
                <Input
                  label="TTL (days)"
                  type="number"
                  min={1}
                  max={730}
                  value={scimTokenDays}
                  onChange={(e) => setScimTokenDays(e.target.value)}
                />
                <div className="flex items-end">
                  <Button type="submit" variant="primary" size="touch" className="w-full">
                    <Plus className="size-4" aria-hidden="true" />
                    <span>Mint Token</span>
                  </Button>
                </div>
              </form>
              {createdScimToken ? (
                <OneTimeSecretBanner
                  title={`SCIM Bearer Token (${createdScimToken.name})`}
                  value={createdScimToken.token}
                  onDismiss={() => setCreatedScimToken(null)}
                  onNotify={onNotify}
                />
              ) : null}
              {scimTokens.length === 0 ? (
                <p className="text-xs text-muted-foreground">No SCIM tokens issued.</p>
              ) : (
                <div className="space-y-2">
                  {scimTokens.map((t) => (
                    <div
                      key={t.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs"
                    >
                      <div>
                        <div className="flex items-center gap-1.5">
                          <span className="font-semibold text-foreground">{t.name}</span>
                          <Badge tone={t.revokedAt ? "destructive" : "success"}>
                            {t.revokedAt ? "Revoked" : "Active"}
                          </Badge>
                        </div>
                        <p className="text-[11px] text-muted-foreground">
                          Expires {shortTimestamp(t.expiresAt)} · Last used{" "}
                          {shortTimestamp(t.lastUsedAt)}
                        </p>
                      </div>
                      {!t.revokedAt ? (
                        <Button
                          variant="destructive"
                          size="touch"
                          aria-label={`Revoke SCIM token ${t.name}`}
                          onClick={() =>
                            setConfirmRequest({
                              title: `Revoke SCIM token "${t.name}"?`,
                              description:
                                "Directory sync jobs using this bearer token will fail immediately.",
                              confirmLabel: "Revoke SCIM Token",
                              confirmVariant: "destructive",
                              onConfirm: () => handleRevokeScimToken(t),
                            })
                          }
                        >
                          <Trash2 className="size-3.5" aria-hidden="true" />
                          <span>Revoke</span>
                        </Button>
                      ) : null}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-3 rounded-lg border border-border bg-background p-3.5">
              <div>
                <h4 className="text-sm font-semibold text-foreground">SCIM Group Mappings</h4>
                <p className="text-xs text-muted-foreground">
                  Map provisioned SCIM groups to Tower roles, shared mailboxes, channels, or SSO
                  apps.
                </p>
              </div>
              <form onSubmit={handleCreateScimMapping} className="space-y-2.5">
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {workspaceGroups.length > 0 ? (
                    <Select
                      label="SCIM Group"
                      value={mapGroupId}
                      onChange={(e) => setMapGroupId(e.target.value)}
                    >
                      <option value="">Select workspace group…</option>
                      {workspaceGroups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.displayName} ({g.id})
                        </option>
                      ))}
                    </Select>
                  ) : (
                    <Input
                      label="SCIM Group ID"
                      required
                      placeholder="grp_..."
                      value={mapGroupId}
                      onChange={(e) => setMapGroupId(e.target.value)}
                    />
                  )}
                  <Select
                    label="Target type"
                    value={mapTargetType}
                    onChange={(e) =>
                      setMapTargetType(
                        e.target.value as
                          | "role"
                          | "mailbox"
                          | "channel"
                          | "idp_app"
                          | "calendar"
                          | "address_book",
                      )
                    }
                  >
                    <option value="role">{SCIM_TARGET_TYPE_LABELS.role}</option>
                    <option value="mailbox">{SCIM_TARGET_TYPE_LABELS.mailbox}</option>
                    <option value="channel">{SCIM_TARGET_TYPE_LABELS.channel}</option>
                    <option value="idp_app">{SCIM_TARGET_TYPE_LABELS.idp_app}</option>
                    <option value="calendar">{SCIM_TARGET_TYPE_LABELS.calendar}</option>
                    <option value="address_book">{SCIM_TARGET_TYPE_LABELS.address_book}</option>
                  </Select>
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                  {mapTargetType === "role" ? (
                    <Select
                      label="Target role"
                      value={mapTargetId}
                      onChange={(e) => setMapTargetId(e.target.value)}
                    >
                      <option value="">Select role…</option>
                      {PRESET_ROLES.map((r) => (
                        <option key={r} value={r}>
                          {formatRoleLabel(r)}
                        </option>
                      ))}
                    </Select>
                  ) : (
                    <Input
                      label="Target ID"
                      required
                      placeholder="mbx_... or resource ID"
                      value={mapTargetId}
                      onChange={(e) => setMapTargetId(e.target.value)}
                    />
                  )}
                  <Input
                    label="Permission"
                    placeholder="read"
                    value={mapPermission}
                    onChange={(e) => setMapPermission(e.target.value)}
                  />
                  <div className="flex items-end">
                    <Button type="submit" variant="primary" size="touch" className="w-full">
                      <Plus className="size-4" aria-hidden="true" />
                      <span>Add Mapping</span>
                    </Button>
                  </div>
                </div>
              </form>
              {scimMappings.length === 0 ? (
                <p className="text-xs text-muted-foreground">No SCIM group mappings configured.</p>
              ) : (
                <div className="space-y-2">
                  {scimMappings.map((m) => (
                    <div
                      key={m.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono font-semibold text-foreground">
                          {m.scimGroupId}
                        </span>
                        <span>→</span>
                        <Badge tone="primary">
                          {SCIM_TARGET_TYPE_LABELS[m.targetType] ?? m.targetType}:{" "}
                          {m.targetType === "role" ? formatRoleLabel(m.targetId) : m.targetId}
                        </Badge>
                        <Badge tone="neutral">{m.permission}</Badge>
                      </div>
                      <Button
                        variant="destructive"
                        size="touch"
                        aria-label={`Delete SCIM mapping for ${m.scimGroupId}`}
                        onClick={() =>
                          setConfirmRequest({
                            title: "Delete SCIM group mapping?",
                            description: `SCIM group ${m.scimGroupId} will no longer automatically sync access to ${m.targetId}.`,
                            confirmLabel: "Delete Mapping",
                            confirmVariant: "destructive",
                            onConfirm: () => handleDeleteScimMapping(m.id),
                          })
                        }
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                        <span>Delete</span>
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </Disclosure>

        <Disclosure
          label="SIEM audit streaming"
          summary={pluralize(siemDests.length, "destination")}
          defaultOpen={siemDests.length > 0 || Boolean(createdSiemSecret)}
        >
          <div className="space-y-4">
            <p className="text-xs text-muted-foreground">
              Stream signed audit log batches to Splunk, Datadog, or custom HTTPS collectors.
            </p>
            <form onSubmit={handleCreateSiem} className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Input
                label="Destination name"
                required
                placeholder="Datadog SIEM"
                value={siemName}
                onChange={(e) => setSiemName(e.target.value)}
              />
              <Input
                label="Collector URL (HTTPS)"
                type="url"
                required
                placeholder="https://siem.example.com/ingest"
                value={siemUrl}
                onChange={(e) => setSiemUrl(e.target.value)}
              />
              <div className="flex items-end">
                <Button type="submit" variant="primary" size="touch" className="w-full">
                  <Plus className="size-4" aria-hidden="true" />
                  <span>Add SIEM</span>
                </Button>
              </div>
            </form>
            {createdSiemSecret ? (
              <OneTimeSecretBanner
                title={`SIEM HMAC signing secret (${createdSiemSecret.name})`}
                value={createdSiemSecret.secret}
                onDismiss={() => setCreatedSiemSecret(null)}
                onNotify={onNotify}
              />
            ) : null}
            {siemDests.length === 0 ? (
              <p className="text-xs text-muted-foreground">No SIEM destinations configured.</p>
            ) : (
              <div className="space-y-2">
                {siemDests.map((d) => (
                  <div
                    key={d.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background p-3 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-foreground">{d.name}</span>
                        <Badge tone="neutral">Last seq #{d.lastSeqDelivered}</Badge>
                        {d.failureCount > 0 ? (
                          <Badge tone="destructive">{pluralize(d.failureCount, "failure")}</Badge>
                        ) : null}
                      </div>
                      <p className="mt-0.5 break-all font-mono text-[11px] text-muted-foreground">
                        {d.url}
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button
                        variant="primary"
                        size="touch"
                        onClick={() => void handleFlushSiem(d)}
                      >
                        <Play className="size-3.5" aria-hidden="true" />
                        <span>Flush Now</span>
                      </Button>
                      <Button
                        variant="destructive"
                        size="touch"
                        aria-label={`Delete SIEM destination ${d.name}`}
                        onClick={() =>
                          setConfirmRequest({
                            title: `Delete SIEM destination "${d.name}"?`,
                            description: `Audit log streaming to ${d.url} will stop immediately.`,
                            confirmLabel: "Delete SIEM Destination",
                            confirmVariant: "destructive",
                            onConfirm: () => handleDeleteSiem(d),
                          })
                        }
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                        <span>Delete</span>
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
            {siemDeliveries.length > 0 ? (
              <Disclosure
                label="Recent SIEM delivery batches"
                summary={pluralize(siemDeliveries.length, "batch", "batches")}
              >
                <div className="space-y-1 text-[11px] text-muted-foreground">
                  {siemDeliveries.slice(0, 5).map((del) => (
                    <div key={del.id} className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono">
                        seq #{del.fromSeq}–#{del.toSeq}
                      </span>
                      <Badge tone={del.status === "delivered" ? "success" : "warning"}>
                        {del.status} {del.httpStatus ? `(${del.httpStatus})` : ""}
                      </Badge>
                    </div>
                  ))}
                </div>
              </Disclosure>
            ) : null}
          </div>
        </Disclosure>

        <Disclosure
          label="Security anomaly detection rules"
          summary={pluralize(anomalyRules.length, "rule")}
          defaultOpen={anomalyRules.length > 0}
        >
          <div className="space-y-4">
            <p className="text-xs text-muted-foreground">
              Threshold detectors for brute-force bursts, send volume spikes, and bulk exports.
            </p>
            <form onSubmit={handleCreateAnomalyRule} className="space-y-2.5">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <Input
                  label="Rule name"
                  required
                  placeholder="Login Brute-Force Guard"
                  value={anomName}
                  onChange={(e) => setAnomName(e.target.value)}
                />
                <Select
                  label="Metric"
                  value={anomMetric}
                  onChange={(e) =>
                    setAnomMetric(
                      e.target.value as
                        | "failed_logins_ip"
                        | "failed_logins_global"
                        | "send_volume_spike"
                        | "off_hours_api_key"
                        | "bulk_export",
                    )
                  }
                >
                  <option value="failed_logins_ip">{ANOMALY_METRIC_LABELS.failed_logins_ip}</option>
                  <option value="failed_logins_global">
                    {ANOMALY_METRIC_LABELS.failed_logins_global}
                  </option>
                  <option value="send_volume_spike">
                    {ANOMALY_METRIC_LABELS.send_volume_spike}
                  </option>
                  <option value="off_hours_api_key">
                    {ANOMALY_METRIC_LABELS.off_hours_api_key}
                  </option>
                  <option value="bulk_export">{ANOMALY_METRIC_LABELS.bulk_export}</option>
                </Select>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
                <Input
                  label="Threshold"
                  type="number"
                  min={1}
                  value={anomThreshold}
                  onChange={(e) => setAnomThreshold(e.target.value)}
                />
                <Input
                  label="Window (min)"
                  type="number"
                  min={1}
                  max={1440}
                  value={anomWindow}
                  onChange={(e) => setAnomWindow(e.target.value)}
                />
                <Select
                  label="Severity"
                  value={anomSeverity}
                  onChange={(e) =>
                    setAnomSeverity(e.target.value as "low" | "medium" | "high" | "critical")
                  }
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </Select>
                <div className="flex items-end">
                  <Button type="submit" variant="primary" size="touch" className="w-full">
                    <Plus className="size-4" aria-hidden="true" />
                    <span>Add Anomaly Rule</span>
                  </Button>
                </div>
              </div>
            </form>
            {anomalyRules.length === 0 ? (
              <p className="text-xs text-muted-foreground">No anomaly rules configured.</p>
            ) : (
              <div className="space-y-2">
                {anomalyRules.map((r) => (
                  <div
                    key={r.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background px-3 py-2 text-xs"
                  >
                    <div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-foreground">{r.name}</span>
                        <Badge
                          tone={
                            r.severity === "critical" || r.severity === "high"
                              ? "destructive"
                              : "warning"
                          }
                        >
                          {r.severity}
                        </Badge>
                      </div>
                      <p className="mt-0.5 text-[11px] text-muted-foreground">
                        {ANOMALY_METRIC_LABELS[r.metric] ?? r.metric} &gt;= {r.threshold} per{" "}
                        {r.windowMinutes}m
                      </p>
                    </div>
                    <Button
                      variant="destructive"
                      size="touch"
                      aria-label={`Delete anomaly rule ${r.name}`}
                      onClick={() =>
                        setConfirmRequest({
                          title: `Delete anomaly rule "${r.name}"?`,
                          description:
                            "Tower will stop raising alerts when this threshold is exceeded.",
                          confirmLabel: "Delete Anomaly Rule",
                          confirmVariant: "destructive",
                          onConfirm: () => handleDeleteAnomalyRule(r),
                        })
                      }
                    >
                      <Trash2 className="size-3.5" aria-hidden="true" />
                      <span>Delete</span>
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Disclosure>
      </div>

      {/* Emergency Revoke-All Sessions & Credentials (Super Admin — Impact 3 stays Layer 1) */}
      <Card className="space-y-4 border-destructive/40 bg-destructive/5 p-4">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-destructive">
              <ShieldOff className="size-4" aria-hidden="true" />
              Emergency Revoke-All Sessions &amp; Credentials (Super Admin)
            </h3>
            <p className="text-xs text-muted-foreground">
              Immediately revokes all browser sessions, API keys, IdP OAuth tokens/auth codes, SCIM
              tokens, agent credentials, and transactional credentials across the entire workspace
              and forces every user to sign in again. Requires interactive Super Admin step-up
              verification.
            </p>
          </div>
          <Badge tone="destructive">Incident Response</Badge>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <Input
            label='Type "REVOKE ALL" to confirm'
            placeholder="REVOKE ALL"
            value={revokeConfirmPhrase}
            onChange={(e) => setRevokeConfirmPhrase(e.target.value)}
          />
          <div className="flex items-end pb-1">
            <Switch
              checked={revokeKeepCurrent}
              onCheckedChange={setRevokeKeepCurrent}
              label="Keep current browser session"
            />
          </div>
          <div className="flex items-end">
            <Button
              type="button"
              variant="destructive"
              size="touch"
              className="w-full"
              disabled={revokingAll || revokeConfirmPhrase.trim() !== "REVOKE ALL"}
              onClick={() => setRevokeStepUpOpen(true)}
            >
              <ShieldOff className="size-4" aria-hidden="true" />
              <span>{revokingAll ? "Revoking All…" : "Revoke All Workspace Credentials"}</span>
            </Button>
          </div>
        </div>

        {revokeAllResult ? (
          <div className="rounded-lg border border-state-warning/40 bg-state-warning-bg p-3 text-xs">
            <p className="font-semibold text-foreground">
              Emergency Revoke-All Executed (
              {revokeAllResult.keptCurrentSession
                ? "current session preserved"
                : "current session cleared"}
              )
            </p>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              <Badge tone="neutral">Users updated: {revokeAllResult.usersUpdated}</Badge>
              <Badge tone="neutral">Sessions: {revokeAllResult.sessionsRevoked}</Badge>
              <Badge tone="neutral">API keys: {revokeAllResult.apiKeysRevoked}</Badge>
              <Badge tone="neutral">IdP tokens: {revokeAllResult.idpTokensRevoked}</Badge>
              <Badge tone="neutral">IdP codes: {revokeAllResult.idpAuthCodesRevoked}</Badge>
              <Badge tone="neutral">SCIM tokens: {revokeAllResult.scimTokensRevoked}</Badge>
              <Badge tone="neutral">Agents: {revokeAllResult.agentCredentialsRevoked}</Badge>
              <Badge tone="neutral">
                Transactional: {revokeAllResult.transactionalCredentialsRevoked}
              </Badge>
            </div>
          </div>
        ) : null}
      </Card>

      <StepUpVerificationModal
        open={revokeStepUpOpen}
        action="emergency_revoke_all"
        title="Step-Up Verification Required"
        description="Verify your identity to execute emergency workspace-wide session and credential revocation."
        onClose={() => setRevokeStepUpOpen(false)}
        onVerified={(proofId) => void executeEmergencyRevokeAll(proofId)}
        onNotify={onNotify}
      />

      <ConfirmActionModal request={confirmRequest} onClose={() => setConfirmRequest(null)} />
    </div>
  );
}

// ==================== TAB 5: COMPLIANCE, BACKUPS & OPS ====================

interface ComplianceOpsAdminTabProps {
  currentUserId: string;
  hasMfaEnrolled: boolean;
  auditChain?: AppsAdminViewProps["auditChain"];
  auditLog: AuditLogEntryItem[];
  onRefresh?: () => Promise<void> | void;
  onNotify: NotifyFn;
  onPendingDlpChange: (count: number) => void;
}

function ComplianceOpsAdminTab({
  currentUserId,
  hasMfaEnrolled,
  auditChain,
  auditLog,
  onRefresh,
  onNotify,
  onPendingDlpChange,
}: ComplianceOpsAdminTabProps) {
  const [loading, setLoading] = useState(true);
  const [confirmRequest, setConfirmRequest] = useState<ConfirmActionRequest | null>(null);

  // DLP
  const [dlpPolicies, setDlpPolicies] = useState<DlpPolicyItem[]>([]);
  const [dlpQueue, setDlpQueue] = useState<DlpReviewItem[]>([]);
  const [dlpName, setDlpName] = useState("");
  const [dlpVerdict, setDlpVerdict] = useState<"block" | "require-approval" | "warn" | "allow">(
    "require-approval",
  );
  const [dlpMatcher, setDlpMatcher] = useState<
    "luhn_credit_card" | "iban" | "literal" | "bounded_regex" | "recipient_domain"
  >("luhn_credit_card");
  const [dlpPattern, setDlpPattern] = useState("");

  // Retention & Holds
  const [retentionPolicies, setRetentionPolicies] = useState<RetentionPolicyItem[]>([]);
  const [retentionPreview, setRetentionPreview] = useState<RetentionPreviewResult | null>(null);
  const [retName, setRetName] = useState("");
  const [retTarget, setRetTarget] = useState<"general" | "spam_trash">("general");
  const [retDays, setRetDays] = useState("365");

  const [legalHolds, setLegalHolds] = useState<LegalHoldItem[]>([]);
  const [holdName, setHoldName] = useState("");
  const [holdScope, setHoldScope] = useState<"org" | "mailbox" | "query">("org");
  const [holdScopeId, setHoldScopeId] = useState("");
  const [holdQuery, setHoldQuery] = useState("");
  const [holdReason, setHoldReason] = useState("");

  // WORM & KEK
  const [wormEntries, setWormEntries] = useState<WormEntryItem[]>([]);
  const [kekVersions, setKekVersions] = useState<KekVersionItem[]>([]);
  const [kekJobs, setKekJobs] = useState<KekRotationJobItem[]>([]);
  const [rotatingKek, setRotatingKek] = useState(false);

  // eDiscovery
  const [ediscoveryCases, setEdiscoveryCases] = useState<EdiscoveryCaseItem[]>([]);
  const [mailboxes, setMailboxes] = useState<AdminMailboxItem[]>([]);
  const [caseName, setCaseName] = useState("");
  const [caseDesc, setCaseDesc] = useState("");
  const [caseCustodianId, setCaseCustodianId] = useState("");
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [caseSnapshots, setCaseSnapshots] = useState<EdiscoverySnapshotItem[]>([]);
  const [caseExports, setCaseExports] = useState<EdiscoveryExportItem[]>([]);
  const [snapQuery, setSnapQuery] = useState("");
  const [exportFormat, setExportFormat] = useState<"ndjson" | "mbox" | "eml">("ndjson");

  // GDPR / DSAR
  const [dsarRequests, setDsarRequests] = useState<DsarRequestItem[]>([]);
  const [deletionLedger, setDeletionLedger] = useState<DeletionLedgerItem[]>([]);
  const [reservations, setReservations] = useState<ErasedReservationItem[]>([]);
  const [dsarKind, setDsarKind] = useState<"access" | "erasure">("access");
  const [dsarEmail, setDsarEmail] = useState("");

  // Audit Chain & Ed25519 Signed Checkpoints
  const [auditVerification, setAuditVerification] = useState<AuditChainVerification | null>(
    auditChain
      ? {
          chainValid: auditChain.valid,
          count: auditChain.count,
          brokenAtSeq: auditChain.brokenAtSeq,
        }
      : null,
  );
  const [auditEntriesLive, setAuditEntriesLive] = useState<AuditLogEntryItem[] | null>(null);
  const [verifyingAudit, setVerifyingAudit] = useState(false);
  const [auditCheckpoints, setAuditCheckpoints] = useState<AuditEd25519CheckpointItem[]>([]);
  const [signingCheckpoint, setSigningCheckpoint] = useState(false);

  // Backups, Stepped-Up Download, FTS5 Search Index & Branding/Settings
  const [backupRuns, setBackupRuns] = useState<BackupRunItem[]>([]);
  const [backupSchedule, setBackupSchedule] = useState<BackupScheduleItem | null>(null);
  const [backupBusy, setBackupBusy] = useState(false);
  const [restoreSummary, setRestoreSummary] = useState<string | null>(null);
  const [backupDownloadTarget, setBackupDownloadTarget] = useState<BackupRunItem | null>(null);
  const [backupStepUpOpen, setBackupStepUpOpen] = useState(false);

  const [ftsStatus, setFtsStatus] = useState<FtsStatusItem | null>(null);
  const [rebuildingFts, setRebuildingFts] = useState(false);

  const [settings, setSettings] = useState<WorkspaceSettingsItem | null>(null);
  const [brandAppName, setBrandAppName] = useState("");
  const [brandDomain, setBrandDomain] = useState("");
  const [limitMin, setLimitMin] = useState("60");
  const [limitHour, setLimitHour] = useState("500");
  const [limitDay, setLimitDay] = useState("5000");
  const [quotaMb, setQuotaMb] = useState("5120");
  const [logoVersion, setLogoVersion] = useState(0);
  const [savingSettings, setSavingSettings] = useState(false);

  useEffect(() => {
    onPendingDlpChange(dlpQueue.filter((item) => item.status === "pending").length);
  }, [dlpQueue, onPendingDlpChange]);

  useEffect(() => {
    if (auditChain) {
      setAuditVerification((prev) =>
        prev
          ? prev
          : {
              chainValid: auditChain.valid,
              count: auditChain.count,
              brokenAtSeq: auditChain.brokenAtSeq,
            },
      );
    }
  }, [auditChain]);

  const loadAuditCheckpoint = useCallback(async () => {
    const [res, cpRes] = await Promise.all([
      apiJson<AuditResponsePayload>("/api/v1/admin/audit?limit=50"),
      apiJson<{ checkpoints?: AuditEd25519CheckpointItem[] }>(
        "/api/v1/admin/audit/checkpoints?limit=25",
      ),
    ]);
    if (cpRes.ok && Array.isArray(cpRes.data?.checkpoints)) {
      setAuditCheckpoints(cpRes.data.checkpoints);
    }
    if (!res.ok || !res.data) return;
    const verification = extractAuditVerification(res.data);
    if (verification) setAuditVerification(verification);
    if (Array.isArray(res.data.entries)) {
      setAuditEntriesLive(
        res.data.entries.map((entry) => ({
          seq: entry.seq,
          actor: entry.actor ?? entry.actorPseudonym ?? "system",
          agentId: entry.agentId ?? null,
          action: entry.action,
          target: entry.target,
          outcome: entry.outcome,
          chainHash: entry.chainHash,
          createdAt: entry.createdAt,
        })),
      );
    }
  }, []);

  const loadTabData = useCallback(async () => {
    setLoading(true);
    const [
      dlpPolRes,
      dlpRevRes,
      retRes,
      holdRes,
      wormRes,
      kekRes,
      caseRes,
      dsarRes,
      ledgerRes,
      backupRes,
      ftsRes,
      settingsRes,
      mbxRes,
    ] = await Promise.all([
      apiJson<{ policies?: DlpPolicyItem[] }>("/api/v1/compliance/dlp/policies"),
      apiJson<{ reviews?: DlpReviewItem[] }>("/api/v1/compliance/dlp/reviews"),
      apiJson<{ policies?: RetentionPolicyItem[] }>("/api/v1/compliance/retention"),
      apiJson<{ holds?: LegalHoldItem[] }>("/api/v1/compliance/holds"),
      apiJson<{ entries?: WormEntryItem[] }>("/api/v1/compliance/worm/entries?limit=30"),
      apiJson<{ versions?: KekVersionItem[]; jobs?: KekRotationJobItem[] }>(
        "/api/v1/admin/encryption/keks",
      ),
      apiJson<{ cases?: EdiscoveryCaseItem[] }>("/api/v1/compliance/ediscovery/cases"),
      apiJson<{ requests?: DsarRequestItem[] }>("/api/v1/compliance/dsar"),
      apiJson<{ entries?: DeletionLedgerItem[]; reservations?: ErasedReservationItem[] }>(
        "/api/v1/compliance/dsar/ledger",
      ),
      apiJson<{ runs?: BackupRunItem[]; schedule?: BackupScheduleItem | null }>("/api/v1/backups"),
      apiJson<{ status?: FtsStatusItem }>("/api/v1/admin/search-index"),
      apiJson<{ settings?: WorkspaceSettingsItem }>("/api/v1/admin/settings"),
      apiJson<{ mailboxes?: AdminMailboxItem[] }>("/api/v1/mail/mailboxes"),
    ]);

    if (dlpPolRes.ok && Array.isArray(dlpPolRes.data?.policies))
      setDlpPolicies(dlpPolRes.data.policies);
    if (dlpRevRes.ok && Array.isArray(dlpRevRes.data?.reviews)) setDlpQueue(dlpRevRes.data.reviews);
    if (retRes.ok && Array.isArray(retRes.data?.policies))
      setRetentionPolicies(retRes.data.policies);
    if (holdRes.ok && Array.isArray(holdRes.data?.holds)) setLegalHolds(holdRes.data.holds);
    if (wormRes.ok && Array.isArray(wormRes.data?.entries)) setWormEntries(wormRes.data.entries);
    if (kekRes.ok) {
      if (Array.isArray(kekRes.data?.versions)) setKekVersions(kekRes.data.versions);
      if (Array.isArray(kekRes.data?.jobs)) setKekJobs(kekRes.data.jobs);
    }
    if (caseRes.ok && Array.isArray(caseRes.data?.cases)) setEdiscoveryCases(caseRes.data.cases);
    if (dsarRes.ok && Array.isArray(dsarRes.data?.requests)) setDsarRequests(dsarRes.data.requests);
    if (ledgerRes.ok) {
      if (Array.isArray(ledgerRes.data?.entries)) setDeletionLedger(ledgerRes.data.entries);
      if (Array.isArray(ledgerRes.data?.reservations)) setReservations(ledgerRes.data.reservations);
    }
    if (backupRes.ok) {
      if (Array.isArray(backupRes.data?.runs)) setBackupRuns(backupRes.data.runs);
      if (backupRes.data?.schedule) setBackupSchedule(backupRes.data.schedule);
    }
    if (ftsRes.ok && ftsRes.data?.status) setFtsStatus(ftsRes.data.status);
    if (settingsRes.ok && settingsRes.data?.settings) {
      const s = settingsRes.data.settings;
      setSettings(s);
      setBrandAppName(s.appName);
      setBrandDomain(s.primaryDomain);
      setLimitMin(String(s.sendingLimitPerMinute));
      setLimitHour(String(s.sendingLimitPerHour));
      setLimitDay(String(s.sendingLimitPerDay));
      setQuotaMb(String(Math.round(s.defaultStorageQuotaBytes / (1024 * 1024))));
    }
    if (mbxRes.ok && Array.isArray(mbxRes.data?.mailboxes)) {
      const list = mbxRes.data.mailboxes;
      setMailboxes(list);
      if (list[0]) setCaseCustodianId((prev) => prev || list[0].id);
    }
    await loadAuditCheckpoint();
    setLoading(false);
  }, [loadAuditCheckpoint]);

  useEffect(() => {
    void loadTabData();
  }, [loadTabData]);

  const loadCaseDetails = useCallback(async (caseId: string) => {
    const [snapRes, expRes] = await Promise.all([
      apiJson<{ snapshots?: EdiscoverySnapshotItem[] }>(
        `/api/v1/compliance/ediscovery/cases/${encodeURIComponent(caseId)}/snapshots`,
      ),
      apiJson<{ exports?: EdiscoveryExportItem[] }>(
        `/api/v1/compliance/ediscovery/cases/${encodeURIComponent(caseId)}/exports`,
      ),
    ]);
    if (snapRes.ok && Array.isArray(snapRes.data?.snapshots))
      setCaseSnapshots(snapRes.data.snapshots);
    if (expRes.ok && Array.isArray(expRes.data?.exports)) setCaseExports(expRes.data.exports);
  }, []);

  useEffect(() => {
    if (selectedCaseId) {
      void loadCaseDetails(selectedCaseId);
    } else {
      setCaseSnapshots([]);
      setCaseExports([]);
    }
  }, [selectedCaseId, loadCaseDetails]);

  async function patchWorkspaceSettings(patch: Record<string, unknown>, successMsg: string) {
    setSavingSettings(true);
    const res = await apiJson<{ settings?: WorkspaceSettingsItem }>("/api/v1/admin/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    if (res.ok && res.data?.settings) {
      setSettings(res.data.settings);
      onNotify(successMsg, "success");
    } else {
      onNotify(res.error ?? "Failed to update workspace settings.", "error");
    }
    setSavingSettings(false);
  }

  // ---- DLP Handlers ----
  async function handleCreateDlpPolicy(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!dlpName.trim()) return;
    const rule: Record<string, unknown> = {
      type: dlpMatcher,
      matcher: dlpMatcher,
      ...(dlpPattern.trim() ? { pattern: dlpPattern.trim() } : {}),
    };
    const res = await apiJson<{ policy?: DlpPolicyItem }>("/api/v1/compliance/dlp/policies", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: dlpName.trim(),
        scopeType: "org",
        scopeId: "",
        verdict: dlpVerdict,
        rules: [rule],
      }),
    });
    if (res.ok && res.data?.policy) {
      const created = res.data.policy;
      setDlpPolicies((prev) => [created, ...prev]);
      setDlpName("");
      setDlpPattern("");
      onNotify(`Created DLP policy "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to create DLP policy.", "error");
    }
  }

  async function handleDlpDecision(item: DlpReviewItem, decision: "approved" | "rejected") {
    if (decision === "approved" && item.submittedByUserId === currentUserId) {
      onNotify(
        "Self-approval blocked: a different authorized reviewer must approve this message.",
        "error",
      );
      return;
    }
    const note =
      decision === "approved"
        ? "Verified business justification in admin console"
        : "Blocked outbound sensitive payload in admin console";
    const res = await apiJson<{ review?: DlpReviewItem }>(
      `/api/v1/compliance/dlp/reviews/${encodeURIComponent(item.id)}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision, note }),
      },
    );
    if (res.ok) {
      setDlpQueue((prev) =>
        prev.map((row) =>
          row.id === item.id
            ? (res.data?.review ?? { ...row, status: decision, reviewerUserId: currentUserId })
            : row,
        ),
      );
      await onRefresh?.();
      void loadAuditCheckpoint();
      onNotify(
        decision === "approved"
          ? `Approved DLP review ${item.id} for release.`
          : `Rejected DLP review ${item.id}.`,
        "success",
      );
    } else {
      onNotify(res.error ?? "Could not record DLP decision.", "error");
    }
  }

  // ---- Retention & Legal Holds ----
  async function handleCreateRetention(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!retName.trim()) return;
    const res = await apiJson<{ policy?: RetentionPolicyItem }>("/api/v1/compliance/retention", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: retName.trim(),
        scopeType: "org",
        scopeId: "",
        targetKind: retTarget,
        retainDays: Number.parseInt(retDays, 10) || 365,
        enabled: true,
      }),
    });
    if (res.ok && res.data?.policy) {
      const created = res.data.policy;
      setRetentionPolicies((prev) => [created, ...prev]);
      setRetName("");
      onNotify(`Created retention policy "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to create retention policy.", "error");
    }
  }

  async function handlePreviewRetention(pol: RetentionPolicyItem) {
    const res = await apiJson<{
      matchingCount: number;
      eligibleForPurgeCount: number;
      protectedByHoldCount: number;
      cutoffIso: string;
    }>(`/api/v1/compliance/retention/${encodeURIComponent(pol.id)}/preview`, {
      method: "POST",
    });
    if (res.ok && res.data) {
      setRetentionPreview({
        policyId: pol.id,
        matchingCount: res.data.matchingCount,
        eligibleForPurgeCount: res.data.eligibleForPurgeCount,
        protectedByHoldCount: res.data.protectedByHoldCount,
        cutoffIso: res.data.cutoffIso,
      });
      onNotify(
        `Dry-run preview: ${res.data.eligibleForPurgeCount} eligible, ${res.data.protectedByHoldCount} protected by legal hold.`,
        "info",
      );
    } else {
      onNotify(res.error ?? "Retention preview failed.", "error");
    }
  }

  async function handleRunRetentionNow() {
    const res = await apiJson<{ purgedCount?: number; protectedByHoldCount?: number }>(
      "/api/v1/compliance/retention/run",
      { method: "POST" },
    );
    if (res.ok) {
      onNotify(
        `Retention run complete: purged ${res.data?.purgedCount ?? 0}, hold-protected ${res.data?.protectedByHoldCount ?? 0}.`,
        "success",
      );
      void loadAuditCheckpoint();
    } else {
      onNotify(res.error ?? "Retention execution failed.", "error");
    }
  }

  async function handleCreateHold(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!holdName.trim() || !holdReason.trim()) return;
    const res = await apiJson<{ hold?: LegalHoldItem }>("/api/v1/compliance/holds", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: holdName.trim(),
        scopeType: holdScope,
        scopeId: holdScope === "mailbox" ? holdScopeId.trim() : "",
        queryText: holdScope === "query" ? holdQuery.trim() : null,
        reason: holdReason.trim(),
      }),
    });
    if (res.ok && res.data?.hold) {
      const created = res.data.hold;
      setLegalHolds((prev) => [created, ...prev]);
      setHoldName("");
      setHoldReason("");
      setHoldQuery("");
      onNotify(`Placed legal hold "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to create legal hold.", "error");
    }
  }

  async function handleReleaseHold(hold: LegalHoldItem, reason: string) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/compliance/holds/${encodeURIComponent(hold.id)}/release`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          disposition: "apply_retention",
          reason: reason.trim() || "Released via admin console",
        }),
      },
    );
    if (res.ok) {
      setLegalHolds((prev) => prev.filter((h) => h.id !== hold.id));
      onNotify(`Released legal hold "${hold.name}".`, "success");
      void loadAuditCheckpoint();
    } else {
      onNotify(res.error ?? "Failed to release legal hold.", "error");
    }
  }

  // ---- KEK Rotation ----
  async function handleRotateKek() {
    setRotatingKek(true);
    const res = await apiJson<{
      fromVersion?: string;
      toVersion?: string;
      rotatedMailboxes?: number;
      totalMailboxes?: number;
    }>("/api/v1/admin/encryption/rotate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    if (res.ok) {
      onNotify(
        `Rotated KEK ${res.data?.fromVersion ?? ""} → ${res.data?.toVersion ?? ""} (${res.data?.rotatedMailboxes ?? 0}/${res.data?.totalMailboxes ?? 0} mailboxes re-wrapped).`,
        "success",
      );
      const kekRes = await apiJson<{ versions?: KekVersionItem[]; jobs?: KekRotationJobItem[] }>(
        "/api/v1/admin/encryption/keks",
      );
      if (kekRes.ok) {
        if (Array.isArray(kekRes.data?.versions)) setKekVersions(kekRes.data.versions);
        if (Array.isArray(kekRes.data?.jobs)) setKekJobs(kekRes.data.jobs);
      }
      void loadAuditCheckpoint();
    } else {
      onNotify(res.error ?? "KEK rotation failed.", "error");
    }
    setRotatingKek(false);
  }

  // ---- eDiscovery ----
  async function handleCreateCase(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!caseName.trim() || !caseCustodianId) return;
    const res = await apiJson<{ case?: EdiscoveryCaseItem }>(
      "/api/v1/compliance/ediscovery/cases",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: caseName.trim(),
          description: caseDesc.trim(),
          custodianMailboxIds: [caseCustodianId],
        }),
      },
    );
    if (res.ok && res.data?.case) {
      const created = res.data.case;
      setEdiscoveryCases((prev) => [created, ...prev]);
      setSelectedCaseId(created.id);
      setCaseName("");
      setCaseDesc("");
      onNotify(`Created eDiscovery case "${created.name}".`, "success");
    } else {
      onNotify(res.error ?? "Failed to create eDiscovery case.", "error");
    }
  }

  async function handleCaseStatus(c: EdiscoveryCaseItem, status: "open" | "sealed" | "closed") {
    const res = await apiJson<{ case?: EdiscoveryCaseItem }>(
      `/api/v1/compliance/ediscovery/cases/${encodeURIComponent(c.id)}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      },
    );
    if (res.ok && res.data?.case) {
      const updated = res.data.case;
      setEdiscoveryCases((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      onNotify(`Case "${updated.name}" marked ${updated.status}.`, "success");
    } else {
      onNotify(res.error ?? "Could not update case status.", "error");
    }
  }

  async function handleCreateSnapshot(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!selectedCaseId) return;
    const res = await apiJson<{ snapshot?: EdiscoverySnapshotItem }>(
      `/api/v1/compliance/ediscovery/cases/${encodeURIComponent(selectedCaseId)}/snapshots`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ queryText: snapQuery.trim(), createHold: true }),
      },
    );
    if (res.ok && res.data?.snapshot) {
      const created = res.data.snapshot;
      setCaseSnapshots((prev) => [created, ...prev]);
      setSnapQuery("");
      onNotify(`Created snapshot (${created.messageCount} message(s)).`, "success");
    } else {
      onNotify(res.error ?? "Snapshot creation failed.", "error");
    }
  }

  async function handleCreateExport(snapshotId: string) {
    if (!selectedCaseId) return;
    const res = await apiJson<{ export?: EdiscoveryExportItem }>(
      `/api/v1/compliance/ediscovery/cases/${encodeURIComponent(selectedCaseId)}/exports`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ snapshotId, format: exportFormat, omitContent: false }),
      },
    );
    if (res.ok && res.data?.export) {
      const created = res.data.export;
      setCaseExports((prev) => [created, ...prev]);
      onNotify(`Built encrypted ${created.format.toUpperCase()} export.`, "success");
    } else {
      onNotify(res.error ?? "Export creation failed.", "error");
    }
  }

  async function handleDestroyExport(exp: EdiscoveryExportItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/compliance/ediscovery/exports/${encodeURIComponent(exp.id)}`,
      { method: "DELETE" },
    );
    if (res.ok) {
      setCaseExports((prev) =>
        prev.map((item) => (item.id === exp.id ? { ...item, status: "destroyed" } : item)),
      );
      onNotify(`Destroyed eDiscovery export ${exp.id}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to destroy export.", "error");
    }
  }

  // ---- GDPR / DSAR ----
  async function handleCreateDsar(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!dsarEmail.trim()) return;
    const res = await apiJson<{ request?: DsarRequestItem }>("/api/v1/compliance/dsar", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ kind: dsarKind, subjectEmail: dsarEmail.trim().toLowerCase() }),
    });
    if (res.ok && res.data?.request) {
      const created = res.data.request;
      setDsarRequests((prev) => [created, ...prev]);
      setDsarEmail("");
      onNotify(`Logged DSAR ${created.kind} request for ${created.subjectEmail}.`, "success");
    } else {
      onNotify(res.error ?? "Failed to create DSAR request.", "error");
    }
  }

  async function handleExecuteDsar(req: DsarRequestItem) {
    const res = await apiJson<{
      request?: DsarRequestItem;
      recordCount?: number;
      scrubbedMessageCount?: number;
    }>(`/api/v1/compliance/dsar/${encodeURIComponent(req.id)}/execute`, { method: "POST" });
    if (res.ok) {
      if (res.data?.request) {
        const updated = res.data.request;
        setDsarRequests((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      }
      const ledgerRes = await apiJson<{
        entries?: DeletionLedgerItem[];
        reservations?: ErasedReservationItem[];
      }>("/api/v1/compliance/dsar/ledger");
      if (ledgerRes.ok) {
        if (Array.isArray(ledgerRes.data?.entries)) setDeletionLedger(ledgerRes.data.entries);
        if (Array.isArray(ledgerRes.data?.reservations))
          setReservations(ledgerRes.data.reservations);
      }
      onNotify(
        req.kind === "access"
          ? `DSAR access export completed (${res.data?.recordCount ?? 0} records).`
          : `DSAR erasure executed (${res.data?.scrubbedMessageCount ?? 0} messages scrubbed).`,
        "success",
      );
    } else {
      onNotify(res.error ?? "DSAR execution failed.", "error");
    }
  }

  async function handleReleaseReservation(r: ErasedReservationItem) {
    const res = await apiJson<{ ok?: boolean }>(
      `/api/v1/compliance/dsar/reservations/${encodeURIComponent(r.addressHmac)}/release`,
      { method: "POST" },
    );
    if (res.ok) {
      setReservations((prev) =>
        prev.map((item) =>
          item.addressHmac === r.addressHmac
            ? { ...item, releasedAt: new Date().toISOString() }
            : item,
        ),
      );
      onNotify("Released erased address reservation.", "success");
    } else {
      onNotify(res.error ?? "Failed to release reservation.", "error");
    }
  }

  // ---- Audit Chain Verify ----
  const verifyAuditChainNow = useCallback(async () => {
    setVerifyingAudit(true);
    const res = await apiJson<AuditResponsePayload>("/api/v1/admin/audit/verify", {
      method: "POST",
    });
    if (!res.ok || !res.data) {
      onNotify(res.error ?? "Audit chain verification failed.", "error");
      setVerifyingAudit(false);
      return;
    }
    const verification = extractAuditVerification(res.data);
    if (verification) {
      setAuditVerification(verification);
      onNotify(
        verification.chainValid
          ? `Audit hash-chain verified (${verification.count} entries intact).`
          : `Audit chain integrity failure detected${
              verification.brokenAtSeq !== undefined ? ` at seq #${verification.brokenAtSeq}` : ""
            }.`,
        verification.chainValid ? "success" : "error",
      );
    }
    if (Array.isArray(res.data.entries) && res.data.entries.length > 0) {
      setAuditEntriesLive(
        res.data.entries.map((entry) => ({
          seq: entry.seq,
          actor: entry.actor ?? entry.actorPseudonym ?? "system",
          agentId: entry.agentId ?? null,
          action: entry.action,
          target: entry.target,
          outcome: entry.outcome,
          chainHash: entry.chainHash,
          createdAt: entry.createdAt,
        })),
      );
    }
    setVerifyingAudit(false);
  }, [onNotify]);

  async function handleSignAuditCheckpoint() {
    if (signingCheckpoint) return;
    setSigningCheckpoint(true);
    const res = await apiJson<{
      checkpoint?: AuditEd25519CheckpointItem;
      verified?: boolean;
    }>("/api/v1/admin/audit/checkpoints/sign", { method: "POST" });
    if (res.ok && res.data?.checkpoint) {
      const created = res.data.checkpoint;
      setAuditCheckpoints((prev) => [created, ...prev.filter((cp) => cp.id !== created.id)]);
      onNotify(
        `Signed & verified Ed25519 audit checkpoint through seq #${created.lastSeq}.`,
        "success",
      );
      void loadAuditCheckpoint();
    } else {
      onNotify(res.error ?? "Failed to sign Ed25519 audit checkpoint.", "error");
    }
    setSigningCheckpoint(false);
  }

  function triggerBrowserDownload(downloadUrl: string, filename: string) {
    const link = document.createElement("a");
    link.href = downloadUrl;
    link.download = filename;
    link.rel = "noopener noreferrer";
    document.body.appendChild(link);
    link.click();
    link.remove();
  }

  async function requestBackupDownloadTicket(run: BackupRunItem, stepUpProofId?: string) {
    setBackupBusy(true);
    const res = await apiJson<{
      ticket?: string;
      downloadUrl?: string;
      expiresAt?: string;
      code?: string;
    }>(`/api/v1/backups/${encodeURIComponent(run.id)}/download-ticket`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(stepUpProofId ? { stepUpProofId } : {}),
    });
    setBackupBusy(false);

    if (res.ok && res.data?.downloadUrl) {
      triggerBrowserDownload(res.data.downloadUrl, `tower-backup-${run.id}.json`);
      onNotify(
        `Issued short-lived download ticket for backup ${run.id} — download started.`,
        "success",
      );
      setBackupDownloadTarget(null);
      return;
    }

    if (
      res.status === 403 &&
      (res.data?.code === "STEP_UP_REQUIRED" || res.data?.code === "STEP_UP_INVALID") &&
      !stepUpProofId
    ) {
      setBackupDownloadTarget(run);
      setBackupStepUpOpen(true);
      return;
    }

    onNotify(res.error ?? "Could not issue backup download ticket.", "error");
  }

  function handleStartBackupDownload(run: BackupRunItem) {
    if (hasMfaEnrolled) {
      setBackupDownloadTarget(run);
      setBackupStepUpOpen(true);
    } else {
      void requestBackupDownloadTicket(run);
    }
  }

  // ---- Backups & Search Index ----
  async function handleCreateBackup() {
    setBackupBusy(true);
    const res = await apiJson<{ backupId?: string }>("/api/v1/backups/create", { method: "POST" });
    if (res.ok) {
      onNotify(`Created encrypted backup ${res.data?.backupId ?? ""}.`, "success");
      const listRes = await apiJson<{ runs?: BackupRunItem[] }>("/api/v1/backups");
      if (listRes.ok && Array.isArray(listRes.data?.runs)) setBackupRuns(listRes.data.runs);
    } else {
      onNotify(res.error ?? "Backup creation failed.", "error");
    }
    setBackupBusy(false);
  }

  async function handleVerifyBackup(run: BackupRunItem) {
    setBackupBusy(true);
    const res = await apiJson<{ verified?: boolean; chunkCount?: number }>(
      "/api/v1/backups/verify",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ backupId: run.id }),
      },
    );
    if (res.ok && res.data?.verified) {
      onNotify(
        `Backup ${run.id} verified (${res.data.chunkCount ?? run.chunkCount} chunks intact).`,
        "success",
      );
      setBackupRuns((prev) =>
        prev.map((r) =>
          r.id === run.id ? { ...r, status: "verified", verifiedAt: new Date().toISOString() } : r,
        ),
      );
    } else {
      onNotify(res.error ?? "Backup verification failed.", "error");
    }
    setBackupBusy(false);
  }

  async function handleRestoreDryRun(run: BackupRunItem) {
    setBackupBusy(true);
    const res = await apiJson<{
      totalRestoredRows?: number;
      tableNames?: string[];
      ledgerEntriesReplayed?: number;
    }>("/api/v1/backups/restore", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ backupId: run.id, mode: "dry_run" }),
    });
    if (res.ok && res.data) {
      const msg = `Dry-run restore of ${run.id}: ${res.data.totalRestoredRows ?? 0} rows across ${res.data.tableNames?.length ?? 0} tables (${res.data.ledgerEntriesReplayed ?? 0} GDPR deletion ledger entries replayed).`;
      setRestoreSummary(msg);
      onNotify(msg, "success");
    } else {
      onNotify(res.error ?? "Restore dry-run failed.", "error");
    }
    setBackupBusy(false);
  }

  async function handleSaveBackupSchedule(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!backupSchedule) return;
    const res = await apiJson<{ schedule?: BackupScheduleItem }>("/api/v1/backups/schedule", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        enabled: backupSchedule.enabled,
        cadence: backupSchedule.cadence,
        hourUtc: backupSchedule.hourUtc,
        retentionCount: backupSchedule.retentionCount,
      }),
    });
    if (res.ok && res.data?.schedule) {
      setBackupSchedule(res.data.schedule);
      onNotify("Saved backup schedule.", "success");
    } else {
      onNotify(res.error ?? "Failed to update backup schedule.", "error");
    }
  }

  async function handleRebuildFts() {
    setRebuildingFts(true);
    const res = await apiJson<{ status?: FtsStatusItem }>("/api/v1/admin/search-index/rebuild", {
      method: "POST",
    });
    if (res.ok && res.data?.status) {
      setFtsStatus(res.data.status);
      onNotify(
        `FTS5 A/B rebuild complete — active slot is now ${res.data.status.activeSlot.toUpperCase()}.`,
        "success",
      );
    } else {
      onNotify(res.error ?? "Search index rebuild failed.", "error");
    }
    setRebuildingFts(false);
  }

  // ---- Branding & Logo ----
  async function handleSaveBrandingAndQuotas(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    const quotaBytes = Math.max(10, Number.parseInt(quotaMb, 10) || 5120) * 1024 * 1024;
    await patchWorkspaceSettings(
      {
        appName: brandAppName.trim() || "Cockpit Tower",
        primaryDomain: brandDomain.trim(),
        sendingLimitPerMinute: Math.max(1, Number.parseInt(limitMin, 10) || 60),
        sendingLimitPerHour: Math.max(1, Number.parseInt(limitHour, 10) || 500),
        sendingLimitPerDay: Math.max(1, Number.parseInt(limitDay, 10) || 5000),
        defaultStorageQuotaBytes: quotaBytes,
      },
      "Saved workspace branding and quota defaults.",
    );
  }

  async function handleLogoUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    const res = await apiJson<{ settings?: WorkspaceSettingsItem }>("/api/v1/admin/branding/logo", {
      method: "POST",
      body: form,
    });
    if (res.ok) {
      if (res.data?.settings) setSettings(res.data.settings);
      setLogoVersion((v) => v + 1);
      onNotify("Uploaded workspace branding logo.", "success");
    } else {
      onNotify(res.error ?? "Logo upload failed.", "error");
    }
    e.target.value = "";
  }

  async function handleDeleteLogo() {
    const res = await apiJson<{ settings?: WorkspaceSettingsItem }>("/api/v1/admin/branding/logo", {
      method: "DELETE",
    });
    if (res.ok) {
      if (res.data?.settings) setSettings(res.data.settings);
      setLogoVersion((v) => v + 1);
      onNotify("Removed custom branding logo.", "success");
    } else {
      onNotify(res.error ?? "Failed to remove logo.", "error");
    }
  }

  const pendingDlpCount = dlpQueue.filter((item) => item.status === "pending").length;
  const displayedAuditRows = auditEntriesLive ?? auditLog;

  return (
    <div className="min-w-0 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={pendingDlpCount > 0 ? "warning" : "success"}>
            {pendingDlpCount} DLP pending
          </Badge>
          <Badge tone="neutral">{pluralize(retentionPolicies.length, "retention rule")}</Badge>
          <Badge tone="neutral">{pluralize(legalHolds.length, "active hold")}</Badge>
          <Badge tone="neutral">{pluralize(backupRuns.length, "backup")}</Badge>
        </div>
        <Button
          variant="outline"
          size="touch"
          disabled={loading}
          onClick={() => void loadTabData()}
        >
          <RefreshCw className="size-4" aria-hidden="true" />
          <span>Refresh Compliance &amp; Ops</span>
        </Button>
      </div>

      {/* Position #1: Append-Only Hash-Chained Audit Log (E2E Scenario 7 locked on Layer 1!) */}
      <Card className="p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              {auditVerification?.chainValid === false ? (
                <ShieldAlert className="size-4 text-destructive" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="size-4 text-state-success" aria-hidden="true" />
              )}
              Append-Only Audit Log (SHA-256 Hash-Chained)
            </h3>
            {auditVerification ? (
              <Badge tone={auditVerification.chainValid ? "success" : "destructive"}>
                {auditVerification.chainValid
                  ? `Chain Valid (${auditVerification.count} verified)`
                  : `Chain Integrity Error${
                      auditVerification.brokenAtSeq !== undefined
                        ? ` at #${auditVerification.brokenAtSeq}`
                        : ""
                    }`}
              </Badge>
            ) : (
              <Badge tone="neutral">Checkpoint pending</Badge>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="neutral">Latest {displayedAuditRows.length} events</Badge>
            <Button
              variant="outline"
              size="touch"
              disabled={verifyingAudit}
              onClick={() => void verifyAuditChainNow()}
            >
              <RefreshCw className="size-4" aria-hidden="true" />
              <span>{verifyingAudit ? "Verifying…" : "Verify Chain"}</span>
            </Button>
          </div>
        </div>
        <div className="min-w-0 max-w-full overflow-x-auto overflow-y-hidden overscroll-x-contain">
          <table className="w-full min-w-[640px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-border text-muted-foreground">
                <th className="py-2 pe-3 font-medium">#</th>
                <th className="py-2 pe-3 font-medium">Action</th>
                <th className="py-2 pe-3 font-medium">Actor / Agent</th>
                <th className="py-2 pe-3 font-medium">Target</th>
                <th className="py-2 pe-3 font-medium">Outcome</th>
                <th className="py-2 font-medium">Chain Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {displayedAuditRows.map((row) => (
                <tr key={row.seq}>
                  <td className="py-2.5 pe-3 font-mono text-muted-foreground">{row.seq}</td>
                  <td className="py-2.5 pe-3 font-mono font-medium text-foreground">
                    {row.action}
                  </td>
                  <td className="py-2.5 pe-3 text-foreground">
                    {row.actor}
                    {row.agentId ? (
                      <span className="ms-1.5 rounded bg-accent px-1.5 py-0.5 font-mono text-[10px] text-primary">
                        agent:{row.agentId}
                      </span>
                    ) : null}
                  </td>
                  <td className="py-2.5 pe-3 font-mono text-muted-foreground">{row.target}</td>
                  <td className="py-2.5 pe-3">
                    <Badge tone={row.outcome === "ok" ? "success" : "destructive"}>
                      {row.outcome}
                    </Badge>
                  </td>
                  <td className="py-2.5 font-mono text-muted-foreground">
                    {row.chainHash.slice(0, 16)}…
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Ed25519 Signed Audit Checkpoints (Layer 2 Disclosure) */}
        <div className="mt-4">
          <Disclosure
            label="Ed25519 signed audit checkpoints"
            summary={`${auditCheckpoints.length} signed`}
          >
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs text-muted-foreground">
                  Cryptographically signed checkpoints anchoring the SHA-256 audit chain head
                  (archived to cloud storage when configured).
                </p>
                <Button
                  variant="primary"
                  size="touch"
                  disabled={signingCheckpoint}
                  onClick={() => void handleSignAuditCheckpoint()}
                >
                  <ShieldCheck className="size-4" aria-hidden="true" />
                  <span>{signingCheckpoint ? "Signing…" : "Sign Checkpoint Now"}</span>
                </Button>
              </div>
              {auditCheckpoints.length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  No Ed25519 audit checkpoints signed yet. Click Sign Checkpoint Now to anchor the
                  current chain head.
                </p>
              ) : (
                <div className="space-y-2">
                  {auditCheckpoints.slice(0, 8).map((cp, idx) => {
                    const older = auditCheckpoints[idx + 1];
                    const rangeStart = older ? older.lastSeq + 1 : 1;
                    const seqRange =
                      cp.lastSeq >= rangeStart
                        ? `seq #${rangeStart}–#${cp.lastSeq}`
                        : `seq #${cp.lastSeq}`;
                    return (
                      <div
                        key={cp.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background px-3 py-2 text-xs"
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge tone="primary">{seqRange}</Badge>
                            <Badge tone="success">Ed25519 Verified</Badge>
                            {cp.r2Key ? <Badge tone="info">Cloud Archived</Badge> : null}
                            <span className="text-[11px] text-muted-foreground">
                              {shortTimestamp(cp.createdAt)}
                            </span>
                          </div>
                          <p className="break-all font-mono text-[11px] text-muted-foreground">
                            Head:{" "}
                            <span className="text-foreground">{cp.chainHash.slice(0, 20)}…</span> ·
                            Sig:{" "}
                            <span className="text-foreground">{cp.signatureB64.slice(0, 22)}…</span>{" "}
                            · PubKey:{" "}
                            <span className="text-foreground">{cp.publicKeyB64.slice(0, 14)}…</span>
                          </p>
                        </div>
                        <Button
                          variant="outline"
                          size="touch"
                          onClick={() =>
                            void copyToClipboard(
                              JSON.stringify(cp),
                              `Ed25519 checkpoint ${cp.id}`,
                              onNotify,
                            )
                          }
                        >
                          <Copy className="size-3.5" aria-hidden="true" />
                          <span>Copy Proof</span>
                        </Button>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </Disclosure>
        </div>
      </Card>

      {/* Position #2: Outbound DLP Review Queue & Policies */}
      <Card className="space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <ShieldAlert className="size-4 text-primary" aria-hidden="true" />
              Outbound DLP Review Queue &amp; Policies
            </h3>
            <p className="text-xs text-muted-foreground">
              Review outbound messages held by Data Loss Prevention rules and manage active
              policies.
            </p>
          </div>
          <Badge tone={pendingDlpCount > 0 ? "warning" : "success"}>
            {pendingDlpCount} pending review
          </Badge>
        </div>

        <div className="flex items-start gap-2.5 rounded-lg border border-state-warning/30 bg-state-warning-bg p-3 text-xs text-foreground">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-state-warning" aria-hidden="true" />
          <div>
            <span className="font-semibold">Two-person approval guardrail:</span> Senders cannot
            approve their own DLP-held outbound messages. Self-approval attempts are blocked
            automatically by the server.
          </div>
        </div>

        {dlpQueue.length === 0 ? (
          <EmptyState
            icon={<ShieldCheck className="size-5" aria-hidden="true" />}
            title="No DLP review items"
            description="All outbound mail cleared DLP inspection without requiring manual review."
          />
        ) : (
          <div className="space-y-3">
            {dlpQueue.map((item) => {
              const isSelfAuthored = item.submittedByUserId === currentUserId;
              return (
                <div key={item.id} className="rounded-lg border border-border bg-muted/30 p-3.5">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-semibold text-foreground">
                          DLP Review {item.id}
                        </span>
                        <Badge
                          tone={
                            item.status === "approved"
                              ? "success"
                              : item.status === "rejected"
                                ? "destructive"
                                : "warning"
                          }
                        >
                          {item.status}
                        </Badge>
                        {isSelfAuthored && item.status === "pending" ? (
                          <Badge tone="info">Self-approval blocked</Badge>
                        ) : null}
                      </div>
                      <p className="text-xs text-muted-foreground">
                        Submitted by <span className="font-mono">{item.submittedByUserId}</span>
                        {item.mailboxId ? ` · Mailbox ${item.mailboxId}` : ""} ·{" "}
                        {shortTimestamp(item.createdAt)}
                      </p>
                      {isSelfAuthored && item.status === "pending" ? (
                        <p className="text-[11px] text-muted-foreground">
                          Another compliance reviewer must approve this message.
                        </p>
                      ) : null}
                    </div>
                    {item.status === "pending" ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <Button
                          variant="primary"
                          size="touch"
                          disabled={isSelfAuthored}
                          onClick={() => void handleDlpDecision(item, "approved")}
                        >
                          <Check className="size-4" aria-hidden="true" />
                          <span>Approve</span>
                        </Button>
                        <Button
                          variant="destructive"
                          size="touch"
                          aria-label={`Reject DLP review ${item.id}`}
                          onClick={() =>
                            setConfirmRequest({
                              title: `Reject outbound message ${item.id}?`,
                              description:
                                "The held message will be permanently blocked from delivery and logged in the audit trail.",
                              confirmLabel: "Reject Outbound Message",
                              confirmVariant: "destructive",
                              onConfirm: () => handleDlpDecision(item, "rejected"),
                            })
                          }
                        >
                          <XCircle className="size-4" aria-hidden="true" />
                          <span>Reject</span>
                        </Button>
                      </div>
                    ) : null}
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {item.matchedRules.map((rule) => (
                      <Badge key={rule} tone="neutral">
                        {rule}
                      </Badge>
                    ))}
                  </div>
                  <p className="mt-2 rounded-md border border-border bg-background px-2.5 py-1.5 font-mono text-[11px] text-muted-foreground">
                    {item.reviewerNote
                      ? item.reviewerNote
                      : `SHA-256 content hash ${item.contentHash.slice(0, 20)}…`}
                  </p>
                </div>
              );
            })}
          </div>
        )}

        {dlpPolicies.length > 0 ? (
          <div className="space-y-2 border-t border-border pt-3">
            <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
              Active DLP Policies ({dlpPolicies.length})
            </h4>
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
              {dlpPolicies.map((pol) => (
                <div
                  key={pol.id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs"
                >
                  <div>
                    <p className="font-semibold text-foreground">{pol.name}</p>
                    <p className="text-[11px] text-muted-foreground">
                      Scope: {pol.scopeType} · {pluralize(pol.rules.length, "rule")}
                    </p>
                  </div>
                  <Badge tone={pol.verdict === "block" ? "destructive" : "warning"}>
                    {DLP_VERDICT_LABELS[pol.verdict] ?? pol.verdict}
                  </Badge>
                </div>
              ))}
            </div>
          </div>
        ) : null}

        <Disclosure
          label="Create DLP policy"
          summary={pluralize(dlpPolicies.length, "active policy", "active policies")}
        >
          <form onSubmit={handleCreateDlpPolicy} className="grid grid-cols-1 gap-2 md:grid-cols-5">
            <Input
              label="Policy name"
              required
              placeholder="PCI Credit Card Guard"
              value={dlpName}
              onChange={(e) => setDlpName(e.target.value)}
            />
            <Select
              label="Matcher"
              value={dlpMatcher}
              onChange={(e) =>
                setDlpMatcher(
                  e.target.value as
                    | "luhn_credit_card"
                    | "iban"
                    | "literal"
                    | "bounded_regex"
                    | "recipient_domain",
                )
              }
            >
              <option value="luhn_credit_card">{DLP_MATCHER_LABELS.luhn_credit_card}</option>
              <option value="iban">{DLP_MATCHER_LABELS.iban}</option>
              <option value="literal">{DLP_MATCHER_LABELS.literal}</option>
              <option value="bounded_regex">{DLP_MATCHER_LABELS.bounded_regex}</option>
              <option value="recipient_domain">{DLP_MATCHER_LABELS.recipient_domain}</option>
            </Select>
            <Input
              label="Pattern (optional)"
              placeholder="CONFIDENTIAL"
              value={dlpPattern}
              onChange={(e) => setDlpPattern(e.target.value)}
            />
            <Select
              label="Verdict"
              value={dlpVerdict}
              onChange={(e) =>
                setDlpVerdict(e.target.value as "block" | "require-approval" | "warn" | "allow")
              }
            >
              <option value="require-approval">{DLP_VERDICT_LABELS["require-approval"]}</option>
              <option value="block">{DLP_VERDICT_LABELS.block}</option>
              <option value="warn">{DLP_VERDICT_LABELS.warn}</option>
              <option value="allow">{DLP_VERDICT_LABELS.allow}</option>
            </Select>
            <div className="flex items-end">
              <Button type="submit" variant="primary" size="touch" className="w-full">
                <Plus className="size-4" aria-hidden="true" />
                <span>Add DLP Policy</span>
              </Button>
            </div>
          </form>
        </Disclosure>
      </Card>

      {/* Position #3: Retention Policies & Active Legal Holds */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Archive className="size-4 text-primary" aria-hidden="true" />
              Retention Policies
            </h3>
            <Button
              variant="destructive"
              size="touch"
              onClick={() =>
                setConfirmRequest({
                  title: "Run retention purge now?",
                  description:
                    "Permanently deletes messages eligible under active retention policies. Run Dry-Run Preview on a policy first to verify message counts.",
                  consequences: [
                    "Eligible messages older than the configured retention window are permanently purged.",
                    "Messages protected by active legal holds are automatically skipped.",
                  ],
                  confirmLabel: "Purge Eligible Messages",
                  confirmVariant: "destructive",
                  onConfirm: () => handleRunRetentionNow(),
                })
              }
            >
              <Play className="size-3.5" aria-hidden="true" />
              <span>Run Retention Purge</span>
            </Button>
          </div>

          {retentionPreview ? (
            <div className="rounded-lg border border-primary/25 bg-accent/40 p-3 text-xs">
              <p className="font-semibold text-foreground">Dry-Run Impact Preview</p>
              <p className="mt-1 text-muted-foreground">
                Matching: <strong>{retentionPreview.matchingCount}</strong> · Eligible for purge:{" "}
                <strong>{retentionPreview.eligibleForPurgeCount}</strong> · Hold-protected:{" "}
                <strong>{retentionPreview.protectedByHoldCount}</strong> · Cutoff{" "}
                <span className="font-mono">{shortTimestamp(retentionPreview.cutoffIso)}</span>
              </p>
            </div>
          ) : null}

          {retentionPolicies.length === 0 ? (
            <p className="text-xs text-muted-foreground">No retention policies configured yet.</p>
          ) : (
            <div className="space-y-2">
              {retentionPolicies.map((pol) => (
                <div
                  key={pol.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <p className="truncate font-semibold text-foreground">{pol.name}</p>
                    <p className="text-[11px] text-muted-foreground">
                      Scope: {pol.scopeType} · Target:{" "}
                      {RETENTION_TARGET_LABELS[pol.targetKind] ?? pol.targetKind} ·{" "}
                      <span className="font-mono">{pol.retainDays}d</span>
                    </p>
                  </div>
                  <Button
                    variant="outline"
                    size="touch"
                    onClick={() => void handlePreviewRetention(pol)}
                  >
                    <span>Dry-Run Preview</span>
                  </Button>
                </div>
              ))}
            </div>
          )}

          <Disclosure
            label="Create retention policy"
            summary={pluralize(retentionPolicies.length, "policy", "policies")}
          >
            <form
              onSubmit={handleCreateRetention}
              className="grid grid-cols-1 gap-2 sm:grid-cols-2"
            >
              <Input
                label="Policy name"
                required
                placeholder="Spam Auto-Purge"
                value={retName}
                onChange={(e) => setRetName(e.target.value)}
              />
              <Select
                label="Target"
                value={retTarget}
                onChange={(e) => setRetTarget(e.target.value as "general" | "spam_trash")}
              >
                <option value="general">{RETENTION_TARGET_LABELS.general}</option>
                <option value="spam_trash">{RETENTION_TARGET_LABELS.spam_trash}</option>
              </Select>
              <Input
                label="Retain days"
                type="number"
                min={1}
                value={retDays}
                onChange={(e) => setRetDays(e.target.value)}
              />
              <div className="flex items-end">
                <Button type="submit" variant="primary" size="touch" className="w-full">
                  <Plus className="size-4" aria-hidden="true" />
                  <span>Add Retention Policy</span>
                </Button>
              </div>
            </form>
          </Disclosure>
        </Card>

        <Card className="space-y-4 p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Lock className="size-4 text-primary" aria-hidden="true" />
              Active Legal Holds
            </h3>
            <Badge tone="info">{legalHolds.length} active</Badge>
          </div>

          {legalHolds.length === 0 ? (
            <p className="text-xs text-muted-foreground">No active legal holds.</p>
          ) : (
            <div className="space-y-2">
              {legalHolds.map((hold) => (
                <div
                  key={hold.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-foreground">{hold.name}</span>
                      <Badge tone="success">{hold.scopeType}</Badge>
                    </div>
                    <p className="mt-0.5 text-[11px] text-muted-foreground">
                      {hold.reason} · {shortTimestamp(hold.createdAt)}
                    </p>
                  </div>
                  <Button
                    variant="destructive"
                    size="touch"
                    aria-label={`Release legal hold ${hold.name}`}
                    onClick={() =>
                      setConfirmRequest({
                        title: `Release legal hold "${hold.name}"?`,
                        description:
                          "Releasing this hold allows standard retention policies and deletions to apply to previously preserved messages.",
                        consequences: [
                          "Preservation protection ends immediately upon release.",
                          "Your release reason is permanently recorded in the audit log.",
                        ],
                        requireReason: {
                          label: "Release reason",
                          placeholder: "e.g. Litigation matter closed per legal counsel",
                          hint: "Recorded in the immutable audit log (minimum 3 characters).",
                          minLength: 3,
                        },
                        confirmLabel: "Release Legal Hold",
                        confirmVariant: "destructive",
                        onConfirm: (reason) => handleReleaseHold(hold, reason ?? ""),
                      })
                    }
                  >
                    <span>Release Hold</span>
                  </Button>
                </div>
              ))}
            </div>
          )}

          <Disclosure
            label="Create legal hold"
            summary={pluralize(legalHolds.length, "active hold")}
          >
            <form onSubmit={handleCreateHold} className="space-y-2.5">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <Input
                  label="Hold name"
                  required
                  placeholder="Litigation Matter 2026-01"
                  value={holdName}
                  onChange={(e) => setHoldName(e.target.value)}
                />
                <Select
                  label="Scope"
                  value={holdScope}
                  onChange={(e) => setHoldScope(e.target.value as "org" | "mailbox" | "query")}
                >
                  <option value="org">Entire workspace</option>
                  <option value="mailbox">Specific mailbox</option>
                  <option value="query">Search query</option>
                </Select>
              </div>
              {holdScope === "mailbox" ? (
                <Select
                  label="Target mailbox"
                  value={holdScopeId}
                  onChange={(e) => setHoldScopeId(e.target.value)}
                >
                  <option value="">Select mailbox…</option>
                  {mailboxes.map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.primaryAddress}
                    </option>
                  ))}
                </Select>
              ) : holdScope === "query" ? (
                <Input
                  label="Preservation query"
                  placeholder="subject:settlement"
                  hint="Optional search filter (e.g. subject:settlement or from:legal@example.com)."
                  value={holdQuery}
                  onChange={(e) => setHoldQuery(e.target.value)}
                />
              ) : null}
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <Input
                  label="Legal reason"
                  required
                  placeholder="Regulatory inquiry preservation"
                  value={holdReason}
                  onChange={(e) => setHoldReason(e.target.value)}
                  containerClassName="sm:col-span-2"
                />
                <div className="flex items-end">
                  <Button type="submit" variant="primary" size="touch" className="w-full">
                    <Plus className="size-4" aria-hidden="true" />
                    <span>Place Hold</span>
                  </Button>
                </div>
              </div>
            </form>
          </Disclosure>
        </Card>
      </div>

      {/* Position #4: GDPR / DSAR & eDiscovery */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="space-y-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                <ShieldCheck className="size-4 text-primary" aria-hidden="true" />
                GDPR / DSAR Requests
              </h3>
              <p className="text-xs text-muted-foreground">
                Execute Data Subject Access exports and permanent erasures with cryptographic
                deletion proofs.
              </p>
            </div>
            <Switch
              checked={Boolean(settings?.gdprDsarEnabled)}
              disabled={savingSettings || !settings}
              aria-label="Enable GDPR/DSAR execution"
              onCheckedChange={(checked) =>
                void patchWorkspaceSettings(
                  { gdprDsarEnabled: checked },
                  `GDPR/DSAR execution ${checked ? "enabled" : "disabled"}.`,
                )
              }
            />
          </div>

          {dsarRequests.length === 0 ? (
            <p className="text-xs text-muted-foreground">No DSAR requests logged.</p>
          ) : (
            <div className="space-y-2">
              {dsarRequests.map((req) => (
                <div
                  key={req.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 p-3 text-xs"
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={req.kind === "erasure" ? "destructive" : "info"}>
                        {req.kind === "erasure" ? "Erasure" : "Access Export"}
                      </Badge>
                      <span className="font-mono font-semibold text-foreground">
                        {req.subjectEmail}
                      </span>
                      <Badge tone={req.status === "completed" ? "success" : "warning"}>
                        {req.status}
                      </Badge>
                    </div>
                    <p className="mt-0.5 text-[11px] text-muted-foreground">
                      Created {shortTimestamp(req.createdAt)}
                      {req.manifestSha256 ? ` · SHA-256 ${req.manifestSha256.slice(0, 14)}…` : ""}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {req.status === "pending" ? (
                      <Button
                        variant={req.kind === "erasure" ? "destructive" : "primary"}
                        size="touch"
                        disabled={!settings?.gdprDsarEnabled}
                        onClick={() => {
                          if (req.kind === "erasure") {
                            setConfirmRequest({
                              title: `Execute permanent GDPR erasure for ${req.subjectEmail}?`,
                              description:
                                "This irreversibly scrubs matching personal data and records a signed entry in the deletion ledger.",
                              consequences: [
                                `Data belonging to ${req.subjectEmail} will be permanently erased and cannot be restored from backups.`,
                                "The email address will be reserved to prevent accidental reuse.",
                              ],
                              confirmLabel: "Execute Permanent Erasure",
                              confirmVariant: "destructive",
                              onConfirm: () => handleExecuteDsar(req),
                            });
                          } else {
                            void handleExecuteDsar(req);
                          }
                        }}
                      >
                        <Play className="size-3.5" aria-hidden="true" />
                        <span>Execute {req.kind === "access" ? "Access" : "Erasure"}</span>
                      </Button>
                    ) : null}
                    {req.kind === "access" && req.status === "completed" ? (
                      <a
                        href={`/api/v1/compliance/dsar/${encodeURIComponent(req.id)}/download`}
                        download={`dsar-${req.id}.ndjson`}
                        className="inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-input bg-background px-3.5 text-sm font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent"
                      >
                        <Download className="size-3.5" aria-hidden="true" />
                        <span>Download Export</span>
                      </a>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          )}

          <Disclosure
            label="New GDPR / DSAR request"
            summary={pluralize(dsarRequests.length, "request")}
          >
            <form onSubmit={handleCreateDsar} className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <Select
                label="Request kind"
                value={dsarKind}
                onChange={(e) => setDsarKind(e.target.value as "access" | "erasure")}
              >
                <option value="access">Data export (Access)</option>
                <option value="erasure">Permanent erasure</option>
              </Select>
              <Input
                label="Data subject email"
                type="email"
                required
                placeholder="person@example.com"
                value={dsarEmail}
                onChange={(e) => setDsarEmail(e.target.value)}
              />
              <div className="flex items-end">
                <Button type="submit" variant="primary" size="touch" className="w-full">
                  <Plus className="size-4" aria-hidden="true" />
                  <span>Log DSAR</span>
                </Button>
              </div>
            </form>
          </Disclosure>

          <Disclosure
            label="Deletion ledger & erased address reservations"
            summary={`${deletionLedger.length} ledger · ${reservations.length} reserved`}
          >
            <div className="grid grid-cols-1 gap-4 text-xs sm:grid-cols-2">
              <div className="space-y-1.5">
                <p className="font-semibold text-foreground">
                  Signed Deletion Ledger ({deletionLedger.length})
                </p>
                {deletionLedger.length === 0 ? (
                  <p className="text-muted-foreground">No erasure ledger entries recorded.</p>
                ) : (
                  deletionLedger.slice(0, 6).map((entry) => (
                    <div
                      key={entry.id}
                      className="rounded border border-border bg-background px-2.5 py-2"
                    >
                      <p className="font-mono text-[11px] text-foreground">
                        {entry.entityType}:{entry.entityId} · sig {entry.signatureHex.slice(0, 14)}…
                      </p>
                      <p className="text-[11px] text-muted-foreground">
                        {entry.reason} · {shortTimestamp(entry.createdAt)}
                      </p>
                    </div>
                  ))
                )}
              </div>
              <div className="space-y-1.5">
                <p className="font-semibold text-foreground">
                  Erased Address Reservations ({reservations.length})
                </p>
                {reservations.length === 0 ? (
                  <p className="text-muted-foreground">No reserved erased addresses.</p>
                ) : (
                  reservations.map((r) => (
                    <div
                      key={r.addressHmac}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-background px-2.5 py-2"
                    >
                      <span className="font-mono text-[11px] text-foreground">
                        HMAC {r.addressHmac.slice(0, 16)}…
                      </span>
                      {r.releasedAt ? (
                        <Badge tone="neutral">Released</Badge>
                      ) : (
                        <Button
                          variant="outline"
                          size="touch"
                          onClick={() =>
                            setConfirmRequest({
                              title: "Release erased address reservation?",
                              description:
                                "Allowing reuse of a previously erased email address may expose future mail to a new owner.",
                              confirmLabel: "Release Address",
                              confirmVariant: "destructive",
                              onConfirm: () => handleReleaseReservation(r),
                            })
                          }
                        >
                          <span>Release Address</span>
                        </Button>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          </Disclosure>
        </Card>

        <Card className="space-y-4 p-4">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Search className="size-4 text-primary" aria-hidden="true" />
              eDiscovery Cases &amp; Exports
            </h3>
            <p className="text-xs text-muted-foreground">
              Manage custodian cases, capture immutable message snapshots, and export NDJSON, MBOX,
              or EML archives.
            </p>
          </div>

          {ediscoveryCases.length === 0 ? (
            <p className="text-xs text-muted-foreground">No eDiscovery cases open.</p>
          ) : (
            <div className="space-y-2.5">
              {ediscoveryCases.map((c) => {
                const isSelected = selectedCaseId === c.id;
                return (
                  <div
                    key={c.id}
                    className="space-y-3 rounded-lg border border-border bg-muted/30 p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-foreground">{c.name}</span>
                          <Badge
                            tone={
                              c.status === "open"
                                ? "success"
                                : c.status === "sealed"
                                  ? "info"
                                  : "neutral"
                            }
                          >
                            {c.status}
                          </Badge>
                          <Badge tone="neutral">
                            {pluralize(c.custodianMailboxIds.length, "custodian")}
                          </Badge>
                        </div>
                        {c.description ? (
                          <p className="mt-0.5 text-[11px] text-muted-foreground">
                            {c.description}
                          </p>
                        ) : null}
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          variant={isSelected ? "primary" : "outline"}
                          size="touch"
                          onClick={() => setSelectedCaseId(isSelected ? null : c.id)}
                        >
                          <span>{isSelected ? "Hide Snapshots" : "Snapshots & Exports"}</span>
                        </Button>
                        {c.status === "open" ? (
                          <Button
                            variant="outline"
                            size="touch"
                            onClick={() =>
                              setConfirmRequest({
                                title: `Seal eDiscovery case "${c.name}"?`,
                                description:
                                  "Sealing locks the case metadata and marks its evidence chain ready for external review.",
                                confirmLabel: "Seal Case",
                                confirmVariant: "destructive",
                                onConfirm: () => handleCaseStatus(c, "sealed"),
                              })
                            }
                          >
                            <span>Seal</span>
                          </Button>
                        ) : null}
                        {c.status !== "closed" ? (
                          <Button
                            variant="outline"
                            size="touch"
                            onClick={() =>
                              setConfirmRequest({
                                title: `Close eDiscovery case "${c.name}"?`,
                                description:
                                  "Closed cases cannot capture new message snapshots. Existing exports remain downloadable until destroyed.",
                                confirmLabel: "Close Case",
                                confirmVariant: "destructive",
                                onConfirm: () => handleCaseStatus(c, "closed"),
                              })
                            }
                          >
                            <span>Close</span>
                          </Button>
                        ) : null}
                      </div>
                    </div>

                    {isSelected ? (
                      <div className="space-y-3 rounded-lg border border-border bg-background p-3">
                        <form
                          onSubmit={handleCreateSnapshot}
                          className="grid grid-cols-1 gap-2 sm:grid-cols-3"
                        >
                          <Input
                            label="Snapshot query filter (optional)"
                            placeholder="invoice OR wire"
                            value={snapQuery}
                            onChange={(e) => setSnapQuery(e.target.value)}
                            containerClassName="sm:col-span-2"
                          />
                          <div className="flex items-end">
                            <Button
                              type="submit"
                              variant="primary"
                              size="touch"
                              className="w-full"
                              disabled={c.status === "closed"}
                            >
                              <Plus className="size-4" aria-hidden="true" />
                              <span>Create Snapshot</span>
                            </Button>
                          </div>
                        </form>

                        <div className="flex flex-wrap items-center gap-2">
                          <Select
                            label="Export format"
                            value={exportFormat}
                            onChange={(e) =>
                              setExportFormat(e.target.value as "ndjson" | "mbox" | "eml")
                            }
                            className="max-w-36"
                          >
                            <option value="ndjson">NDJSON</option>
                            <option value="mbox">MBOX</option>
                            <option value="eml">EML</option>
                          </Select>
                        </div>

                        {caseSnapshots.length > 0 ? (
                          <div className="space-y-1.5">
                            <p className="font-semibold text-foreground">
                              Snapshots ({caseSnapshots.length})
                            </p>
                            {caseSnapshots.map((s) => (
                              <div
                                key={s.id}
                                className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-muted/20 px-2.5 py-2"
                              >
                                <span>
                                  <code className="font-mono">{s.id}</code> · {s.messageCount}{" "}
                                  messages {s.queryText ? `· "${s.queryText}"` : ""}
                                </span>
                                <Button
                                  variant="outline"
                                  size="touch"
                                  onClick={() => void handleCreateExport(s.id)}
                                >
                                  <Download className="size-3.5" aria-hidden="true" />
                                  <span>Create Export</span>
                                </Button>
                              </div>
                            ))}
                          </div>
                        ) : null}

                        {caseExports.length > 0 ? (
                          <div className="space-y-1.5">
                            <p className="font-semibold text-foreground">
                              Exports ({caseExports.length})
                            </p>
                            {caseExports.map((exp) => (
                              <div
                                key={exp.id}
                                className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-muted/20 px-2.5 py-2"
                              >
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <Badge tone="primary">{exp.format.toUpperCase()}</Badge>
                                  <Badge tone={exp.status === "ready" ? "success" : "neutral"}>
                                    {exp.status}
                                  </Badge>
                                  <span className="font-mono text-[11px]">
                                    {exp.messageCount} msgs · {formatBytes(exp.sizeBytes)}
                                  </span>
                                </div>
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {exp.status === "ready" ? (
                                    <a
                                      href={`/api/v1/compliance/ediscovery/exports/${encodeURIComponent(exp.id)}/download`}
                                      download={`ediscovery-${exp.id}.${exp.format}`}
                                      className="inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-input bg-background px-3.5 text-sm font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent"
                                    >
                                      <Download className="size-3.5" aria-hidden="true" />
                                      <span>Download</span>
                                    </a>
                                  ) : null}
                                  {exp.status !== "destroyed" ? (
                                    <Button
                                      variant="destructive"
                                      size="touch"
                                      aria-label={`Destroy eDiscovery export ${exp.id}`}
                                      onClick={() =>
                                        setConfirmRequest({
                                          title: `Destroy export ${exp.id}?`,
                                          description:
                                            "Permanently deletes this exported archive from cloud storage. You will need to regenerate it from a snapshot if needed later.",
                                          confirmLabel: "Destroy Export",
                                          confirmVariant: "destructive",
                                          onConfirm: () => handleDestroyExport(exp),
                                        })
                                      }
                                    >
                                      <Trash2 className="size-3.5" aria-hidden="true" />
                                      <span>Destroy Export</span>
                                    </Button>
                                  ) : null}
                                </div>
                              </div>
                            ))}
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}

          <Disclosure
            label="New eDiscovery case"
            summary={pluralize(ediscoveryCases.length, "case")}
          >
            <form onSubmit={handleCreateCase} className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <Input
                label="Case name"
                required
                placeholder="2026 Audit Investigation"
                value={caseName}
                onChange={(e) => setCaseName(e.target.value)}
              />
              <Select
                label="Custodian mailbox"
                value={caseCustodianId}
                onChange={(e) => setCaseCustodianId(e.target.value)}
              >
                {mailboxes.length === 0 ? <option value="">No mailboxes</option> : null}
                {mailboxes.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.primaryAddress}
                  </option>
                ))}
              </Select>
              <Input
                label="Description"
                placeholder="Scope notes"
                value={caseDesc}
                onChange={(e) => setCaseDesc(e.target.value)}
              />
              <div className="flex items-end">
                <Button
                  type="submit"
                  variant="primary"
                  size="touch"
                  className="w-full"
                  disabled={!caseCustodianId}
                >
                  <Plus className="size-4" aria-hidden="true" />
                  <span>Create Case</span>
                </Button>
              </div>
            </form>
          </Disclosure>
        </Card>
      </div>

      {/* Position #5: Encrypted Backups */}
      <Card className="space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
              <Database className="size-4 text-primary" aria-hidden="true" />
              Encrypted Backups &amp; Restore Dry-Run
            </h3>
            <p className="text-xs text-muted-foreground">
              Encrypted workspace backups stored in cloud storage with automatic GDPR deletion
              replay on restore.
            </p>
          </div>
          <Button
            variant="primary"
            size="touch"
            disabled={backupBusy}
            onClick={() => void handleCreateBackup()}
          >
            <Plus className="size-4" aria-hidden="true" />
            <span>Create Backup</span>
          </Button>
        </div>

        {restoreSummary ? (
          <div className="rounded-lg border border-state-success/30 bg-state-success-bg p-3 text-xs text-foreground">
            {restoreSummary}
          </div>
        ) : null}

        {backupRuns.length === 0 ? (
          <p className="text-xs text-muted-foreground">No backup snapshots recorded yet.</p>
        ) : (
          <div className="space-y-2">
            {backupRuns.slice(0, 6).map((run) => (
              <div
                key={run.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 p-3 text-xs"
              >
                <div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono font-semibold text-foreground">{run.id}</span>
                    <Badge tone={run.status === "verified" ? "success" : "info"}>
                      {run.status}
                    </Badge>
                  </div>
                  <p className="mt-0.5 text-[11px] text-muted-foreground">
                    {run.rowCount} rows · {run.chunkCount} chunks · {formatBytes(run.totalBytes)}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {run.status === "completed" || run.status === "verified" ? (
                    <Button
                      variant="primary"
                      size="touch"
                      disabled={backupBusy}
                      onClick={() => handleStartBackupDownload(run)}
                    >
                      <Download className="size-3.5" aria-hidden="true" />
                      <span>Download Backup</span>
                    </Button>
                  ) : null}
                  <Button
                    variant="outline"
                    size="touch"
                    disabled={backupBusy}
                    onClick={() => void handleVerifyBackup(run)}
                  >
                    <span>Verify</span>
                  </Button>
                  <Button
                    variant="outline"
                    size="touch"
                    disabled={backupBusy}
                    onClick={() => void handleRestoreDryRun(run)}
                  >
                    <span>Restore Dry-Run</span>
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}

        {backupSchedule ? (
          <Disclosure
            label="Automated backup schedule"
            summary={
              backupSchedule.enabled
                ? `${backupSchedule.cadence} at ${backupSchedule.hourUtc}:00 UTC · retain ${backupSchedule.retentionCount}`
                : "Disabled"
            }
          >
            <form onSubmit={handleSaveBackupSchedule} className="space-y-2.5">
              <Switch
                checked={backupSchedule.enabled}
                onCheckedChange={(enabled) =>
                  setBackupSchedule((prev) => (prev ? { ...prev, enabled } : prev))
                }
                label="Enable automated backups"
              />
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
                <Select
                  label="Cadence"
                  value={backupSchedule.cadence}
                  onChange={(e) =>
                    setBackupSchedule((prev) =>
                      prev
                        ? { ...prev, cadence: e.target.value as "daily" | "weekly" | "monthly" }
                        : prev,
                    )
                  }
                >
                  <option value="daily">Daily</option>
                  <option value="weekly">Weekly</option>
                  <option value="monthly">Monthly</option>
                </Select>
                <Input
                  label="Hour (UTC)"
                  type="number"
                  min={0}
                  max={23}
                  value={String(backupSchedule.hourUtc)}
                  onChange={(e) =>
                    setBackupSchedule((prev) =>
                      prev
                        ? {
                            ...prev,
                            hourUtc: Math.max(
                              0,
                              Math.min(23, Number.parseInt(e.target.value, 10) || 0),
                            ),
                          }
                        : prev,
                    )
                  }
                />
                <Input
                  label="Retain count"
                  type="number"
                  min={1}
                  max={365}
                  value={String(backupSchedule.retentionCount)}
                  onChange={(e) =>
                    setBackupSchedule((prev) =>
                      prev
                        ? {
                            ...prev,
                            retentionCount: Math.max(
                              1,
                              Math.min(365, Number.parseInt(e.target.value, 10) || 14),
                            ),
                          }
                        : prev,
                    )
                  }
                />
                <div className="flex items-end">
                  <Button type="submit" variant="primary" size="touch" className="w-full">
                    <span>Save Backup Schedule</span>
                  </Button>
                </div>
              </div>
            </form>
          </Disclosure>
        ) : null}
      </Card>

      {/* Position #6: Secondary Compliance & Infrastructure Operations (Layer 2 Disclosures) */}
      <div className="space-y-3">
        <Disclosure
          label="Immutable mail journal (WORM)"
          summary={`${settings?.wormJournalingEnabled ? "Enabled" : "Disabled"} · ${pluralize(wormEntries.length, "entry", "entries")}`}
        >
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-muted-foreground">
                Tamper-evident encrypted copy of inbound and outbound mail with chained SHA-256
                manifest hashes.
              </p>
              <Switch
                checked={Boolean(settings?.wormJournalingEnabled)}
                disabled={savingSettings || !settings}
                aria-label="Enable WORM Journaling"
                onCheckedChange={(checked) =>
                  void patchWorkspaceSettings(
                    { wormJournalingEnabled: checked },
                    `WORM journaling ${checked ? "enabled" : "disabled"}.`,
                  )
                }
              />
            </div>
            {wormEntries.length === 0 ? (
              <p className="text-xs text-muted-foreground">No journal entries recorded yet.</p>
            ) : (
              <div className="space-y-1.5 text-xs">
                {wormEntries.slice(0, 8).map((entry) => (
                  <div
                    key={entry.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background px-2.5 py-2"
                  >
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={entry.direction === "inbound" ? "info" : "primary"}>
                        {entry.direction}
                      </Badge>
                      <span className="font-mono text-[11px] text-foreground">
                        {entry.manifestHash.slice(0, 16)}…
                      </span>
                    </div>
                    <span className="text-[11px] text-muted-foreground">
                      {formatBytes(entry.sizeBytes)} · {shortTimestamp(entry.createdAt)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Disclosure>

        <Disclosure
          label="Encryption key rotation (KEK)"
          summary={kekVersions[0]?.versionId ?? "kek_v1 (active)"}
        >
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-muted-foreground">
                Re-encrypt mailbox keys using the next master encryption key version with zero
                downtime.
              </p>
              <Button
                variant="destructive"
                size="touch"
                disabled={rotatingKek}
                onClick={() =>
                  setConfirmRequest({
                    title: "Rotate workspace encryption key (KEK)?",
                    description:
                      "Mailbox data encryption keys will be re-wrapped under a new master key version with zero downtime.",
                    consequences: [
                      "A new active key version will be created and applied across all mailboxes.",
                      "The rotation event is permanently recorded in the audit log.",
                    ],
                    confirmLabel: "Rotate Encryption Key",
                    confirmVariant: "destructive",
                    onConfirm: () => handleRotateKek(),
                  })
                }
              >
                <RotateCw className="size-4" aria-hidden="true" />
                <span>{rotatingKek ? "Rotating…" : "Rotate KEK"}</span>
              </Button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {kekVersions.length === 0 ? (
                <Badge tone="neutral">kek_v1 (default)</Badge>
              ) : (
                kekVersions.map((v) => (
                  <Badge key={v.versionId} tone={v.status === "active" ? "success" : "neutral"}>
                    {v.versionId} ({v.status})
                  </Badge>
                ))
              )}
            </div>
            {kekJobs.length > 0 ? (
              <div className="space-y-1.5">
                {kekJobs.slice(0, 5).map((job) => (
                  <div
                    key={job.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-background px-2.5 py-2"
                  >
                    <span className="font-mono text-foreground">
                      {job.fromVersion} → {job.toVersion} ({job.rotatedMailboxes}/
                      {job.totalMailboxes})
                    </span>
                    <Badge tone={job.status === "completed" ? "success" : "warning"}>
                      {job.status}
                    </Badge>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground">No key rotation jobs recorded yet.</p>
            )}
          </div>
        </Disclosure>

        <Disclosure
          label="Mail search index status & rebuild (FTS5)"
          summary={ftsStatus ? `${ftsStatus.indexedCount} indexed docs` : "Status unavailable"}
        >
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-muted-foreground">
                Rebuild the full-text mail search index with zero downtime using blue/green index
                slots.
              </p>
              <Button
                variant="primary"
                size="touch"
                disabled={rebuildingFts}
                onClick={() => void handleRebuildFts()}
              >
                <RefreshCw className="size-4" aria-hidden="true" />
                <span>{rebuildingFts ? "Rebuilding…" : "Rebuild Index"}</span>
              </Button>
            </div>
            {ftsStatus ? (
              <div className="space-y-2.5">
                <div className="flex flex-wrap gap-2">
                  <Badge tone="success">Active slot: {ftsStatus.activeSlot.toUpperCase()}</Badge>
                  <Badge tone="neutral">Indexed docs: {ftsStatus.indexedCount}</Badge>
                  {ftsStatus.rebuildingSlot ? (
                    <Badge tone="warning">
                      Rebuilding: {ftsStatus.rebuildingSlot.toUpperCase()}
                    </Badge>
                  ) : null}
                  <Badge tone="neutral">
                    Last rebuilt: {shortTimestamp(ftsStatus.lastRebuiltAt)}
                  </Badge>
                </div>
                {ftsStatus.recentJobs.length > 0 ? (
                  <div className="space-y-1.5">
                    {ftsStatus.recentJobs.slice(0, 5).map((job) => (
                      <div
                        key={job.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-background px-2.5 py-2"
                      >
                        <span className="font-mono">
                          Slot {job.targetSlot.toUpperCase()} · {job.processedCount}/
                          {job.totalCount}
                        </span>
                        <Badge tone={job.status === "completed" ? "success" : "warning"}>
                          {job.status}
                        </Badge>
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : (
              <p className="text-muted-foreground">Search index status unavailable.</p>
            )}
          </div>
        </Disclosure>

        <Disclosure
          label="Workspace branding, logo & quota defaults"
          summary={brandAppName || "Default Tower branding"}
        >
          <div className="space-y-4">
            <p className="text-xs text-muted-foreground">
              Update workspace display name, primary domain, custom raster logo (PNG, JPEG, WebP, or
              GIF), and default outbound sending &amp; mailbox storage quotas.
            </p>
            <div className="flex flex-wrap items-center gap-4 rounded-lg border border-border bg-background p-3">
              <div className="flex size-12 items-center justify-center overflow-hidden rounded-lg border border-border bg-muted/30">
                {settings?.logoR2Key ? (
                  <img
                    src={`/api/v1/branding/logo?v=${logoVersion}`}
                    alt="Workspace branding logo"
                    className="size-full object-contain"
                  />
                ) : (
                  <Palette className="size-5 text-muted-foreground" aria-hidden="true" />
                )}
              </div>
              <div className="min-w-0 flex-1 text-xs">
                <p className="font-semibold text-foreground">
                  {settings?.logoR2Key ? "Custom logo active" : "Default Tower branding"}
                </p>
                <p className="text-muted-foreground">
                  PNG, JPEG, WebP, or GIF up to 2 MB (SVG is not allowed for security).
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <label className="inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border border-input bg-background px-3.5 text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent">
                  <Upload className="size-4" aria-hidden="true" />
                  <span>Upload Logo</span>
                  <input
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/gif"
                    className="sr-only"
                    onChange={(e) => void handleLogoUpload(e)}
                  />
                </label>
                {settings?.logoR2Key ? (
                  <Button
                    variant="destructive"
                    size="touch"
                    onClick={() =>
                      setConfirmRequest({
                        title: "Remove custom workspace logo?",
                        description:
                          "The workspace header and sign-in pages will revert to the default Cockpit Tower logo.",
                        confirmLabel: "Remove Logo",
                        confirmVariant: "destructive",
                        onConfirm: () => handleDeleteLogo(),
                      })
                    }
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                    <span>Remove Logo</span>
                  </Button>
                ) : null}
              </div>
            </div>

            <form onSubmit={handleSaveBrandingAndQuotas} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <Input
                  label="Workspace application name"
                  required
                  value={brandAppName}
                  onChange={(e) => setBrandAppName(e.target.value)}
                />
                <Input
                  label="Primary domain"
                  placeholder="mail.flycockpit.app"
                  value={brandDomain}
                  onChange={(e) => setBrandDomain(e.target.value)}
                />
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Input
                  label="Send limit / minute"
                  type="number"
                  min={1}
                  value={limitMin}
                  onChange={(e) => setLimitMin(e.target.value)}
                />
                <Input
                  label="Send limit / hour"
                  type="number"
                  min={1}
                  value={limitHour}
                  onChange={(e) => setLimitHour(e.target.value)}
                />
                <Input
                  label="Send limit / day"
                  type="number"
                  min={1}
                  value={limitDay}
                  onChange={(e) => setLimitDay(e.target.value)}
                />
                <Input
                  label="Default storage quota (MB)"
                  type="number"
                  min={10}
                  value={quotaMb}
                  onChange={(e) => setQuotaMb(e.target.value)}
                />
              </div>
              <Button type="submit" variant="primary" size="touch" disabled={savingSettings}>
                <Check className="size-4" aria-hidden="true" />
                <span>{savingSettings ? "Saving…" : "Save Branding & Quotas"}</span>
              </Button>
            </form>
          </div>
        </Disclosure>
      </div>

      <StepUpVerificationModal
        open={backupStepUpOpen}
        action="backups.download"
        title="Step-Up Verification for Backup Download"
        description={
          backupDownloadTarget
            ? `Verify your identity to issue a short-lived download ticket for encrypted backup ${backupDownloadTarget.id}.`
            : "Verify your identity to download this encrypted backup."
        }
        onClose={() => {
          setBackupStepUpOpen(false);
          setBackupDownloadTarget(null);
        }}
        onVerified={(proofId) => {
          setBackupStepUpOpen(false);
          if (backupDownloadTarget) {
            void requestBackupDownloadTicket(backupDownloadTarget, proofId);
          }
        }}
        onNotify={onNotify}
      />

      <ConfirmActionModal request={confirmRequest} onClose={() => setConfirmRequest(null)} />
    </div>
  );
}

// ==================== MAIN EXPORTED COMPONENT ====================

export function AppsAdminView({
  mode,
  activeTab: activeTabProp,
  onSelectTab,
  currentUserId = "usr_chris",
  idpApps,
  mfaMethods,
  adminChecks,
  auditChain,
  push,
  optionalGateways,
  auditLog,
  onRefresh,
  onNotify,
}: AppsAdminViewProps) {
  const [registeredApps, setRegisteredApps] = useState<IdpAppView[]>(idpApps);
  const [workspaceGroups, setWorkspaceGroups] = useState<WorkspaceGroup[]>([]);
  const [workspaceUsers, setWorkspaceUsers] = useState<AdminUserItem[]>([]);
  const [internalAdminTab, setInternalAdminTab] = useState<AdminTab>(activeTabProp ?? "overview");
  const adminTab = activeTabProp ?? internalAdminTab;
  const selectAdminTab = (nextTab: AdminTab) => {
    setInternalAdminTab(nextTab);
    onSelectTab?.(nextTab);
  };
  const [pendingDlpBadge, setPendingDlpBadge] = useState<number>(0);

  useEffect(() => {
    setRegisteredApps(idpApps);
  }, [idpApps]);

  const loadWorkspaceGroups = useCallback(async () => {
    try {
      const data = await towerRpc.groups.list();
      setWorkspaceGroups(Array.isArray(data.groups) ? data.groups : []);
    } catch {
      // Non-fatal if session lacks contacts:read or network hiccups
    }
  }, []);

  const loadWorkspaceUsers = useCallback(async () => {
    const res = await apiJson<{ users?: AdminUserItem[] }>("/api/v1/admin/users");
    if (res.ok && Array.isArray(res.data?.users)) {
      setWorkspaceUsers(res.data.users);
    }
  }, []);

  const refreshDirectory = useCallback(async () => {
    await Promise.all([loadWorkspaceGroups(), loadWorkspaceUsers()]);
  }, [loadWorkspaceGroups, loadWorkspaceUsers]);

  useEffect(() => {
    if (
      mode === "apps" ||
      adminTab === "overview" ||
      adminTab === "users" ||
      adminTab === "mailboxes" ||
      adminTab === "security"
    ) {
      void refreshDirectory();
    }
  }, [mode, adminTab, refreshDirectory]);

  if (mode === "apps") {
    const hasPasskey = mfaMethods.includes("passkey");
    const hasAnyMfa = mfaMethods.length > 0;
    const mfaBadge = hasPasskey
      ? { tone: "success" as const, label: "Passkey Ready" }
      : hasAnyMfa
        ? { tone: "info" as const, label: "MFA Active · Add Passkey" }
        : { tone: "warning" as const, label: "MFA Recommended" };

    return (
      <div className="min-w-0 space-y-5 pb-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-3">
            <img
              src="/logos/auth.webp"
              alt=""
              width={44}
              height={44}
              className="size-11 shrink-0 object-contain"
            />
            <div className="min-w-0">
              <h2 className="text-lg font-semibold tracking-tight text-foreground">
                Single Sign-On &amp; App Launcher
              </h2>
              <p className="text-sm text-muted-foreground">
                Launch connected workspace apps and manage OIDC and SAML 2.0 single sign-on across
                your organization.
              </p>
            </div>
          </div>
        </div>

        {/* Enrolled 2FA & Passwordless Factors */}
        <Card className="p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <ShieldCheck className="size-4 text-primary" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-foreground">
                Enrolled 2FA &amp; Passwordless Factors
              </h3>
              <Badge tone={mfaBadge.tone}>{mfaBadge.label}</Badge>
            </div>
            <a
              href={buildWorkspacePath({ section: "settings", settingsTab: "security" })}
              className="inline-flex min-h-11 items-center gap-1.5 rounded-lg border border-input bg-background px-3.5 text-xs font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
            >
              <Shield className="size-3.5 text-primary" aria-hidden="true" />
              <span>Manage in Security Settings</span>
            </a>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="flex items-center gap-3 rounded-lg border border-border bg-muted/40 p-3">
              <Fingerprint className="size-5 shrink-0 text-primary" aria-hidden="true" />
              <div>
                <p className="text-sm font-medium text-foreground">Passkeys (WebAuthn)</p>
                <p className="text-xs text-muted-foreground">
                  {hasPasskey ? "Enrolled · Touch ID / FIDO2" : "Not enrolled"}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-3 rounded-lg border border-border bg-muted/40 p-3">
              <Smartphone className="size-5 shrink-0 text-primary" aria-hidden="true" />
              <div>
                <p className="text-sm font-medium text-foreground">Authenticator App (TOTP)</p>
                <p className="text-xs text-muted-foreground">
                  {mfaMethods.includes("totp") ? "Enrolled · 8 recovery codes" : "Not enrolled"}
                </p>
              </div>
            </div>
            <div className="flex items-center gap-3 rounded-lg border border-border bg-muted/40 p-3">
              <MailCheck className="size-5 shrink-0 text-primary" aria-hidden="true" />
              <div>
                <p className="text-sm font-medium text-foreground">Email OTP 2FA</p>
                <p className="text-xs text-muted-foreground">
                  {mfaMethods.includes("email_otp") ? "Verified recovery email" : "Not enrolled"}
                </p>
              </div>
            </div>
          </div>
        </Card>

        {/* Live Application Launcher with Register / Disable / Delete */}
        <IdpAppsManager
          apps={registeredApps}
          workspaceGroups={workspaceGroups}
          workspaceUsers={workspaceUsers}
          onAppsChange={setRegisteredApps}
          onRefresh={onRefresh}
          onRefreshDirectory={refreshDirectory}
          onNotify={onNotify}
        />

        {/* Live Federation & Developer Endpoints (Layer 2 Disclosure) */}
        <Disclosure
          label="Identity provider metadata & endpoints"
          summary="OIDC · SAML 2.0 · OpenAPI 3.1"
        >
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {[
              {
                label: "OIDC Discovery",
                path: "/.well-known/openid-configuration",
                icon: KeyRound,
              },
              { label: "OIDC JWKS", path: "/.well-known/jwks.json", icon: KeyRound },
              { label: "SAML 2.0 IdP Metadata", path: "/saml/metadata", icon: ShieldCheck },
              { label: "OpenAPI 3.1 Spec", path: "/api/openapi.json", icon: FileCode2 },
            ].map((ep) => {
              const EpIcon = ep.icon;
              return (
                <div
                  key={ep.path}
                  className="flex min-h-11 items-center gap-1 rounded-lg border border-border bg-background pe-1"
                >
                  <a
                    href={ep.path}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex min-h-11 min-w-0 flex-1 items-center justify-between gap-2 rounded-lg px-3 text-xs font-medium text-foreground no-underline transition-colors duration-150 hover:bg-accent"
                  >
                    <span className="flex min-w-0 items-center gap-2 truncate">
                      <EpIcon className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
                      <span className="truncate">{ep.label}</span>
                    </span>
                    <ExternalLink
                      className="size-3.5 shrink-0 text-muted-foreground"
                      aria-hidden="true"
                    />
                  </a>
                  <Button
                    variant="ghost"
                    size="icon-touch"
                    aria-label={`Copy ${ep.label} URL`}
                    onClick={() => {
                      const fullUrl =
                        typeof window !== "undefined"
                          ? `${window.location.origin}${ep.path}`
                          : ep.path;
                      void copyToClipboard(fullUrl, `${ep.label} URL`, onNotify);
                    }}
                  >
                    <Copy className="size-3.5" aria-hidden="true" />
                  </Button>
                </div>
              );
            })}
          </div>
        </Disclosure>
      </div>
    );
  }

  return (
    <div className="min-w-0 space-y-5 pb-4">
      <SectionHeader
        title="Admin, Deliverability & Compliance Console"
        description="Manage workspace health, users, mailboxes, mail delivery, security, and compliance."
      />

      <Tabs label="Admin console sections" className="flex-wrap">
        <a
          role="tab"
          aria-selected={adminTab === "overview"}
          href={buildWorkspacePath({ section: "admin", adminTab: "overview" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectAdminTab("overview");
          }}
          className={cn(
            ADMIN_TAB_LINK_BASE_CLASS,
            adminTab === "overview" ? ADMIN_TAB_LINK_ACTIVE_CLASS : ADMIN_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <Server className="size-4" aria-hidden="true" />
          <span>Overview</span>
        </a>
        <a
          role="tab"
          aria-selected={adminTab === "users"}
          href={buildWorkspacePath({ section: "admin", adminTab: "users" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectAdminTab("users");
          }}
          className={cn(
            ADMIN_TAB_LINK_BASE_CLASS,
            adminTab === "users" ? ADMIN_TAB_LINK_ACTIVE_CLASS : ADMIN_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <Users className="size-4" aria-hidden="true" />
          <span>Users &amp; Groups</span>
        </a>
        <a
          role="tab"
          aria-selected={adminTab === "mailboxes"}
          href={buildWorkspacePath({ section: "admin", adminTab: "mailboxes" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectAdminTab("mailboxes");
          }}
          className={cn(
            ADMIN_TAB_LINK_BASE_CLASS,
            adminTab === "mailboxes" ? ADMIN_TAB_LINK_ACTIVE_CLASS : ADMIN_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <Mail className="size-4" aria-hidden="true" />
          <span>Mailboxes</span>
        </a>
        <a
          role="tab"
          aria-selected={adminTab === "domains"}
          href={buildWorkspacePath({ section: "admin", adminTab: "domains" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectAdminTab("domains");
          }}
          className={cn(
            ADMIN_TAB_LINK_BASE_CLASS,
            adminTab === "domains" ? ADMIN_TAB_LINK_ACTIVE_CLASS : ADMIN_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <Globe className="size-4" aria-hidden="true" />
          <span>Domains &amp; Mail</span>
        </a>
        <a
          role="tab"
          aria-selected={adminTab === "security"}
          href={buildWorkspacePath({ section: "admin", adminTab: "security" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectAdminTab("security");
          }}
          className={cn(
            ADMIN_TAB_LINK_BASE_CLASS,
            adminTab === "security" ? ADMIN_TAB_LINK_ACTIVE_CLASS : ADMIN_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <Shield className="size-4" aria-hidden="true" />
          <span>Security</span>
        </a>
        <a
          role="tab"
          aria-selected={adminTab === "compliance"}
          href={buildWorkspacePath({ section: "admin", adminTab: "compliance" })}
          onClick={(e) => {
            if (isModifiedLinkClick(e)) return;
            e.preventDefault();
            selectAdminTab("compliance");
          }}
          className={cn(
            ADMIN_TAB_LINK_BASE_CLASS,
            adminTab === "compliance" ? ADMIN_TAB_LINK_ACTIVE_CLASS : ADMIN_TAB_LINK_INACTIVE_CLASS,
          )}
        >
          <ShieldAlert className="size-4" aria-hidden="true" />
          <span>Compliance &amp; DLP</span>
          {pendingDlpBadge > 0 ? (
            <Badge tone="warning" className="ms-1">
              {pendingDlpBadge}
            </Badge>
          ) : null}
        </a>
      </Tabs>

      {adminTab === "overview" ? (
        <OverviewAdminTab
          initialChecks={adminChecks}
          apps={registeredApps}
          workspaceGroups={workspaceGroups}
          workspaceUsers={workspaceUsers}
          onAppsChange={setRegisteredApps}
          push={push}
          optionalGateways={optionalGateways}
          onRefresh={onRefresh}
          onRefreshDirectory={refreshDirectory}
          onNotify={onNotify}
        />
      ) : adminTab === "users" ? (
        <UsersMailboxesAdminTab
          currentUserId={currentUserId}
          workspaceGroups={workspaceGroups}
          onWorkspaceGroupsChange={setWorkspaceGroups}
          onRefreshGroups={loadWorkspaceGroups}
          onUsersSynced={setWorkspaceUsers}
          onNotify={onNotify}
        />
      ) : adminTab === "mailboxes" ? (
        <AdminMailboxesTab
          workspaceGroups={workspaceGroups}
          onWorkspaceGroupsChange={setWorkspaceGroups}
          onUsersSynced={setWorkspaceUsers}
          onNotify={onNotify}
        />
      ) : adminTab === "domains" ? (
        <DomainsDeliverabilityAdminTab onNotify={onNotify} onRefreshAdmin={onRefresh} />
      ) : adminTab === "security" ? (
        <IdentitySecurityAdminTab workspaceGroups={workspaceGroups} onNotify={onNotify} />
      ) : (
        <ComplianceOpsAdminTab
          currentUserId={currentUserId}
          hasMfaEnrolled={mfaMethods.includes("totp") || mfaMethods.includes("passkey")}
          auditChain={auditChain}
          auditLog={auditLog}
          onRefresh={onRefresh}
          onNotify={onNotify}
          onPendingDlpChange={setPendingDlpBadge}
        />
      )}
    </div>
  );
}
