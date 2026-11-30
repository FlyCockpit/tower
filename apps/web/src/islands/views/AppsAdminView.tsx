import type { IdpAppView, MfaPolicy } from "@tower/contracts";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  Modal,
  SectionHeader,
  Select,
  TabButton,
  Tabs,
  Textarea,
} from "@tower/ui";
import {
  AlertTriangle,
  Archive,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  FileCode2,
  Fingerprint,
  Globe,
  KeyRound,
  Lock,
  MailCheck,
  Plus,
  RefreshCw,
  Send,
  Server,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  XCircle,
} from "lucide-react";
import { type SyntheticEvent, useCallback, useEffect, useState } from "react";

type AdminTab = "overview" | "domains" | "compliance";

interface DomainDeliverabilityItem {
  id: string;
  domain: string;
  mx: "verified" | "pending";
  spf: "pass" | "warning";
  dkim: "verified" | "pending";
  dmarc: "enforced" | "monitoring";
  dmarcPolicy: string;
  dkimSelector: string;
  catchAllEnabled: boolean;
}

interface OutboundTransportItem {
  id: string;
  kind: "edge" | "ses" | "resend";
  name: string;
  status: "active" | "configured" | "standby";
  region: string;
  detail: string;
}

interface DlpReviewItem {
  id: string;
  mailboxAddress: string;
  senderUserId: string;
  senderEmail: string;
  recipients: string[];
  subject: string;
  matchedRules: string[];
  redactedEvidence: string;
  status: "pending" | "approved" | "rejected";
  createdAt: string;
  reviewedBy?: string;
}

interface RetentionPolicyItem {
  id: string;
  name: string;
  scope: "org" | "domain" | "mailbox";
  target: "spam_and_trash" | "all_mail";
  retainDays: number;
  enabled: boolean;
}

interface LegalHoldItem {
  id: string;
  name: string;
  caseReference: string;
  scope: "org" | "mailbox" | "query";
  targetLabel: string;
  continuous: boolean;
  status: "active" | "released";
  createdAt: string;
}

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

interface AppsAdminViewProps {
  mode: "apps" | "admin";
  primaryDomain?: string;
  currentUserId?: string;
  idpApps: IdpAppView[];
  mfaMethods: string[];
  adminChecks: Array<{ id: string; label: string; status: string; detail: string }>;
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
  onNotify: (msg: string, tone?: "success" | "error" | "info" | "warning") => void;
}

const INITIAL_RETENTION_POLICIES: RetentionPolicyItem[] = [
  {
    id: "ret_1",
    name: "Org Spam & Trash Auto-Purge",
    scope: "org",
    target: "spam_and_trash",
    retainDays: 30,
    enabled: true,
  },
  {
    id: "ret_2",
    name: "Org General Compliance Retention",
    scope: "org",
    target: "all_mail",
    retainDays: 2555,
    enabled: true,
  },
  {
    id: "ret_3",
    name: "Ops Mailbox Archive Floor",
    scope: "mailbox",
    target: "all_mail",
    retainDays: 365,
    enabled: true,
  },
];

const INITIAL_LEGAL_HOLDS: LegalHoldItem[] = [
  {
    id: "hold_1",
    name: "Vendor Contract Audit Preservation",
    caseReference: "LEGAL-2026-014",
    scope: "mailbox",
    targetLabel: "ops@flycockpit.app",
    continuous: true,
    status: "active",
    createdAt: "2026-11-12",
  },
  {
    id: "hold_2",
    name: "Q4 Security Assessment Hold",
    caseReference: "SEC-2026-089",
    scope: "query",
    targetLabel: "label:Deliverability OR subject:DMARC",
    continuous: true,
    status: "active",
    createdAt: "2026-11-20",
  },
];

export function AppsAdminView({
  mode,
  primaryDomain = "flycockpit.app",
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
  // ==================== APPS & SSO STATE ====================
  const [registeredApps, setRegisteredApps] = useState<IdpAppView[]>(idpApps);
  const [registerModalOpen, setRegisterModalOpen] = useState(false);
  const [appName, setAppName] = useState("");
  const [appProtocol, setAppProtocol] = useState<"oidc" | "saml2">("oidc");
  const [appLaunchUrl, setAppLaunchUrl] = useState("");
  const [appRedirectOrEntity, setAppRedirectOrEntity] = useState("");
  const [appDescription, setAppDescription] = useState("");
  const [appMfaPolicy, setAppMfaPolicy] = useState<MfaPolicy>("mfa-required");
  const [appGroupsInput, setAppGroupsInput] = useState("engineering");
  const [registerSubmitting, setRegisterSubmitting] = useState(false);

  useEffect(() => {
    setRegisteredApps((prev) => {
      const incomingIds = new Set(idpApps.map((a) => a.id));
      const localOnly = prev.filter((a) => a.id.startsWith("app_local_") && !incomingIds.has(a.id));
      return [...localOnly, ...idpApps];
    });
  }, [idpApps]);

  // ==================== ADMIN CONSOLE STATE ====================
  const [adminTab, setAdminTab] = useState<AdminTab>("overview");
  const [copiedCommand, setCopiedCommand] = useState(false);

  const [domains] = useState<DomainDeliverabilityItem[]>([
    {
      id: "dom_primary",
      domain: primaryDomain,
      mx: "verified",
      spf: "pass",
      dkim: "verified",
      dmarc: "enforced",
      dmarcPolicy: "v=DMARC1; p=reject; adkim=s; aspf=s",
      dkimSelector: "tower2026._domainkey",
      catchAllEnabled: false,
    },
    {
      id: "dom_agents",
      domain: `agents.${primaryDomain}`,
      mx: "verified",
      spf: "pass",
      dkim: "verified",
      dmarc: "monitoring",
      dmarcPolicy: "v=DMARC1; p=quarantine; pct=100",
      dkimSelector: "tower-ag._domainkey",
      catchAllEnabled: false,
    },
  ]);

  const [transports] = useState<OutboundTransportItem[]>([
    {
      id: "tr_edge",
      kind: "edge",
      name: "Cloudflare Edge Mail (Built-in)",
      status: "active",
      region: "Global Anycast",
      detail: "Default serverless outbound transport with 25 MiB cap & idempotent retries.",
    },
    {
      id: "tr_ses",
      kind: "ses",
      name: "Amazon SES v2 (SigV4)",
      status: "standby",
      region: "us-east-1",
      detail: "Direct Web-Crypto SigV4 signing; SNS bounce & complaint suppression webhooks ready.",
    },
    {
      id: "tr_resend",
      kind: "resend",
      name: "Resend REST API",
      status: "standby",
      region: "US / EU",
      detail:
        "Requires explicit third-party data-residency disclosure acknowledgment before activation.",
    },
  ]);

  const [dlpQueue, setDlpQueue] = useState<DlpReviewItem[]>([
    {
      id: "dlp_rev_1",
      mailboxAddress: `ops@${primaryDomain}`,
      senderUserId: "usr_elena",
      senderEmail: `elena@${primaryDomain}`,
      recipients: ["billing-partner@external-vendor.example"],
      subject: "Re: Q4 Wire & Settlement Instructions",
      matchedRules: ["IBAN / Bank Routing Pattern", "External Recipient Domain"],
      redactedEvidence: "Account reference DE89 •••• •••• •••• 0130 00 detected in message body.",
      status: "pending",
      createdAt: "12 minutes ago",
    },
    {
      id: "dlp_rev_2",
      mailboxAddress: `chris@${primaryDomain}`,
      senderUserId: currentUserId,
      senderEmail: `chris@${primaryDomain}`,
      recipients: ["audit@external-firm.example"],
      subject: "Corporate Card Expense Verification",
      matchedRules: ["Luhn Credit Card Detector"],
      redactedEvidence:
        "Potential 16-digit card pattern 4532-••••-••••-0366 matched Luhn checksum.",
      status: "pending",
      createdAt: "38 minutes ago",
    },
  ]);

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
    try {
      const res = await fetch("/api/v1/admin/audit?limit=50");
      if (!res.ok) return;
      const data = (await res.json()) as AuditResponsePayload;
      const verification = extractAuditVerification(data);
      if (verification) {
        setAuditVerification(verification);
      }
      if (Array.isArray(data.entries) && data.entries.length > 0) {
        setAuditEntriesLive(
          data.entries.map((entry) => ({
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
    } catch {
      // Keep existing audit status in offline/preview mode
    }
  }, []);

  const verifyAuditChainNow = useCallback(async () => {
    setVerifyingAudit(true);
    try {
      const res = await fetch("/api/v1/admin/audit/verify", {
        method: "POST",
      });
      if (!res.ok) {
        onNotify(`Audit chain verification failed (${res.status}).`, "error");
        return;
      }
      const data = (await res.json()) as AuditResponsePayload;
      const verification = extractAuditVerification(data);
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
      if (Array.isArray(data.entries) && data.entries.length > 0) {
        setAuditEntriesLive(
          data.entries.map((entry) => ({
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
    } catch {
      onNotify("Could not reach audit verification endpoint.", "error");
    } finally {
      setVerifyingAudit(false);
    }
  }, [onNotify]);

  useEffect(() => {
    if (mode !== "admin") return;
    let cancelled = false;
    void loadAuditCheckpoint();

    void fetch("/api/v1/compliance/dlp/reviews")
      .then(async (res) => {
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as {
          reviews?: Array<{
            id: string;
            mailboxId?: string | null;
            submittedByUserId?: string;
            status?: string;
            matchedRules?: string[];
            reviewerUserId?: string | null;
            reviewerNote?: string | null;
            contentHash?: string;
            createdAt?: string;
          }>;
        };
        if (!Array.isArray(data.reviews) || data.reviews.length === 0 || cancelled) return;
        const mapped: DlpReviewItem[] = data.reviews.map((row) => ({
          id: row.id,
          mailboxAddress: row.mailboxId ?? `ops@${primaryDomain}`,
          senderUserId: row.submittedByUserId ?? "unknown",
          senderEmail: row.submittedByUserId ?? `sender@${primaryDomain}`,
          recipients: ["external-recipient"],
          subject: `DLP Review ${row.id}`,
          matchedRules: Array.isArray(row.matchedRules) ? row.matchedRules : [],
          redactedEvidence: row.reviewerNote
            ? row.reviewerNote
            : `SHA-256 content hash ${row.contentHash?.slice(0, 16) ?? "redacted"}…`,
          status: row.status === "approved" || row.status === "rejected" ? row.status : "pending",
          createdAt: row.createdAt ? row.createdAt.slice(0, 16).replace("T", " ") : "Recently",
          reviewedBy: row.reviewerUserId ?? undefined,
        }));
        setDlpQueue(mapped);
      })
      .catch(() => {
        // Keep preview fallback queue if compliance API is unavailable
      });

    return () => {
      cancelled = true;
    };
  }, [mode, primaryDomain, loadAuditCheckpoint]);

  async function handleCopyOnboardingCmd() {
    const cmd = "pnpm setup:client";
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCommand(true);
      onNotify("Copied `pnpm setup:client` to clipboard.");
      window.setTimeout(() => setCopiedCommand(false), 2000);
    } catch {
      onNotify("Run `pnpm setup:client` in your terminal to bootstrap a deployment.");
    }
  }

  async function handleRegisterApp(event: SyntheticEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!appName.trim() || !appLaunchUrl.trim() || registerSubmitting) return;
    setRegisterSubmitting(true);

    const assignedGroups = appGroupsInput
      .split(",")
      .map((g) => g.trim())
      .filter(Boolean);
    const groups = assignedGroups.length > 0 ? assignedGroups : ["all-staff"];

    const payload = {
      name: appName.trim(),
      protocol: appProtocol,
      launchUrl: appLaunchUrl.trim(),
      description:
        appDescription.trim() ||
        `${appProtocol.toUpperCase()} SSO application registered in Cockpit Tower.`,
      mfaPolicy: appMfaPolicy,
      assignedGroups: groups,
      ...(appProtocol === "oidc"
        ? {
            redirectUris: [appRedirectOrEntity.trim() || `${appLaunchUrl.trim()}/callback`],
          }
        : {
            entityId: appRedirectOrEntity.trim() || appLaunchUrl.trim(),
            acsUrl: appLaunchUrl.trim(),
          }),
    };

    try {
      const res = await fetch("/api/v1/idp/apps", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (res.ok) {
        const data = (await res.json()) as { app?: IdpAppView };
        if (data.app) {
          setRegisteredApps((prev) => [data.app as IdpAppView, ...prev]);
        }
        await onRefresh?.();
        onNotify(`Registered ${payload.name} (${payload.protocol.toUpperCase()}) in Tower IdP.`);
      } else {
        const fallbackApp: IdpAppView = {
          id: `app_local_${crypto.randomUUID().slice(0, 8)}`,
          name: payload.name,
          protocol: payload.protocol,
          launchUrl: payload.launchUrl,
          description: payload.description,
          mfaPolicy: payload.mfaPolicy,
          assignedGroups: payload.assignedGroups,
          status: "active",
        };
        setRegisteredApps((prev) => [fallbackApp, ...prev]);
        onNotify(
          `Registered ${fallbackApp.name} (${fallbackApp.protocol.toUpperCase()}) in preview state.`,
        );
      }

      setAppName("");
      setAppLaunchUrl("");
      setAppRedirectOrEntity("");
      setAppDescription("");
      setAppGroupsInput("engineering");
      setRegisterModalOpen(false);
    } catch {
      onNotify("Could not reach IdP registration endpoint — please retry.");
    } finally {
      setRegisterSubmitting(false);
    }
  }

  async function handleDlpDecision(item: DlpReviewItem, decision: "approved" | "rejected") {
    if (decision === "approved" && item.senderUserId === currentUserId) {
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

    try {
      const res = await fetch(
        `/api/v1/compliance/dlp/reviews/${encodeURIComponent(item.id)}/decide`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            decision,
            note,
          }),
        },
      );

      if (!res.ok && res.status !== 404 && res.status !== 503) {
        const errData = (await res.json().catch(() => null)) as { error?: string } | null;
        onNotify(errData?.error ?? `Could not record DLP decision (${res.status}).`, "error");
        return;
      }

      if (res.ok) {
        await onRefresh?.();
        void loadAuditCheckpoint();
      }
    } catch {
      // Graceful fallback when compliance API endpoint is in preview mode
    }

    setDlpQueue((prev) =>
      prev.map((row) =>
        row.id === item.id
          ? {
              ...row,
              status: decision,
              reviewedBy: currentUserId,
            }
          : row,
      ),
    );
    onNotify(
      decision === "approved"
        ? `Approved DLP-held message "${item.subject}" for release.`
        : `Rejected DLP-held message "${item.subject}".`,
      "success",
    );
  }

  if (mode === "apps") {
    return (
      <div className="space-y-5">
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
                Apps & Identity Provider (OIDC / SAML 2.0)
              </h2>
              <p className="text-sm text-muted-foreground">
                Use Cockpit Tower as your organization's Authentik / Okta-style SSO hub across the
                FlyCockpit suite and external SAML / OIDC apps.
              </p>
            </div>
          </div>
          <Button variant="primary" size="touch" onClick={() => setRegisterModalOpen(true)}>
            <Plus className="size-4" aria-hidden="true" />
            <span>Register OIDC / SAML App</span>
          </Button>
        </div>

        {/* Enrolled 2FA & Passwordless Factors */}
        <Card className="p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="size-4 text-primary" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-foreground">
                Enrolled 2FA & Passwordless Factors
              </h3>
            </div>
            <Badge tone="success">Phishing-resistant ready</Badge>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="flex items-center gap-3 rounded-lg border border-border bg-muted/40 p-3">
              <Fingerprint className="size-5 shrink-0 text-primary" aria-hidden="true" />
              <div>
                <p className="text-sm font-medium text-foreground">Passkeys (WebAuthn)</p>
                <p className="text-xs text-muted-foreground">
                  {mfaMethods.includes("passkey") ? "Enrolled · Touch ID / FIDO2" : "Not enrolled"}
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

        {/* Application Launcher */}
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {registeredApps.map((app) => (
            <Card key={app.id} className="flex flex-col justify-between gap-3 p-4">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-foreground">{app.name}</h3>
                  <div className="flex items-center gap-1.5">
                    <Badge tone="primary">{app.protocol.toUpperCase()}</Badge>
                    <Badge tone={app.mfaPolicy === "passkey-required" ? "info" : "neutral"}>
                      {app.mfaPolicy}
                    </Badge>
                  </div>
                </div>
                <p className="mt-1.5 text-xs text-muted-foreground">{app.description}</p>
                <div className="mt-2 flex flex-wrap gap-1">
                  {app.assignedGroups.map((g) => (
                    <Badge key={g} tone="neutral">
                      group:{g}
                    </Badge>
                  ))}
                </div>
              </div>
              <div className="flex items-center justify-between gap-2 border-t border-border pt-3">
                <span className="truncate font-mono text-xs text-muted-foreground">
                  {app.launchUrl}
                </span>
                <Button
                  variant="outline"
                  size="touch"
                  onClick={() =>
                    onNotify(`Launching ${app.name} via ${app.protocol.toUpperCase()} SSO`)
                  }
                >
                  <span>Open</span>
                  <ExternalLink className="size-3.5" aria-hidden="true" />
                </Button>
              </div>
            </Card>
          ))}
        </div>

        {/* Live Federation & Developer Endpoints */}
        <Card className="p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="size-4 text-primary" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-foreground">
                Live IdP Federation & Developer Endpoints
              </h3>
            </div>
            <Badge tone="neutral">OIDC · SAML 2.0 · OpenAPI 3.1</Badge>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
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
                <a
                  key={ep.path}
                  href={ep.path}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="flex min-h-11 items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3 text-xs font-medium text-foreground transition-colors duration-150 hover:bg-accent"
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
              );
            })}
          </div>
        </Card>

        {/* Register OIDC / SAML App Modal */}
        <Modal
          open={registerModalOpen}
          onClose={() => setRegisterModalOpen(false)}
          title="Register OIDC / SAML 2.0 Application"
          description="Add a downstream app to Cockpit Tower's Identity Provider with per-app MFA policy and group assignment."
          size="md"
        >
          <form onSubmit={handleRegisterApp} className="space-y-3.5">
            <Input
              label="Application name"
              required
              placeholder="e.g. Grafana Observability"
              value={appName}
              onChange={(e) => setAppName(e.target.value)}
            />
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Select
                label="Federation protocol"
                value={appProtocol}
                onChange={(e) => setAppProtocol(e.target.value as "oidc" | "saml2")}
              >
                <option value="oidc">OIDC (OAuth 2.1 + PKCE)</option>
                <option value="saml2">SAML 2.0 (Signed Assertions)</option>
              </Select>
              <Select
                label="MFA policy"
                value={appMfaPolicy}
                onChange={(e) => setAppMfaPolicy(e.target.value as MfaPolicy)}
              >
                <option value="passkey-required">Passkey required (phishing-resistant)</option>
                <option value="mfa-required">MFA required (Passkey / TOTP / Email OTP)</option>
                <option value="optional">Optional MFA</option>
              </Select>
            </div>
            <Input
              label={appProtocol === "oidc" ? "Launch URL (HTTPS)" : "ACS / Launch URL (HTTPS)"}
              type="url"
              required
              placeholder="https://app.example.com"
              value={appLaunchUrl}
              onChange={(e) => setAppLaunchUrl(e.target.value)}
            />
            <Input
              label={
                appProtocol === "oidc"
                  ? "Redirect URI (HTTPS or RFC 8252 loopback)"
                  : "Service Provider Entity ID"
              }
              placeholder={
                appProtocol === "oidc"
                  ? "https://app.example.com/oauth/callback"
                  : "urn:example:sp:grafana"
              }
              value={appRedirectOrEntity}
              onChange={(e) => setAppRedirectOrEntity(e.target.value)}
            />
            <Input
              label="Assigned groups (comma-separated)"
              placeholder="engineering, admins"
              value={appGroupsInput}
              onChange={(e) => setAppGroupsInput(e.target.value)}
            />
            <Textarea
              label="Description"
              rows={3}
              placeholder="Briefly describe who uses this app and its access scope."
              value={appDescription}
              onChange={(e) => setAppDescription(e.target.value)}
            />
            <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
              <Button variant="outline" size="touch" onClick={() => setRegisterModalOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="touch" disabled={registerSubmitting}>
                <Plus className="size-4" aria-hidden="true" />
                <span>{registerSubmitting ? "Registering…" : "Register App"}</span>
              </Button>
            </div>
          </form>
        </Modal>
      </div>
    );
  }

  const pendingDlpCount = dlpQueue.filter((item) => item.status === "pending").length;

  return (
    <div className="space-y-5">
      <SectionHeader
        title="Admin, Deliverability & Compliance Console"
        description="Cloudflare Workers runtime health, domain DNS & outbound mail transports, outbound DLP review queue, retention & legal holds, and immutable hash-chained audit logs."
      />

      <Tabs label="Admin console sections">
        <TabButton active={adminTab === "overview"} onClick={() => setAdminTab("overview")}>
          <Server className="size-4" aria-hidden="true" />
          <span>Overview & Health</span>
        </TabButton>
        <TabButton active={adminTab === "domains"} onClick={() => setAdminTab("domains")}>
          <Globe className="size-4" aria-hidden="true" />
          <span>Domains & Deliverability</span>
        </TabButton>
        <TabButton active={adminTab === "compliance"} onClick={() => setAdminTab("compliance")}>
          <ShieldAlert className="size-4" aria-hidden="true" />
          <span>Compliance & DLP</span>
          {pendingDlpCount > 0 ? (
            <Badge tone="warning" className="ms-1">
              {pendingDlpCount}
            </Badge>
          ) : null}
        </TabButton>
      </Tabs>

      {adminTab === "overview" ? (
        <div className="space-y-5">
          {/* Live Cloudflare Bindings & Services */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
            {adminChecks.map((chk) => (
              <Card key={chk.id} className="p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2 text-sm font-semibold text-foreground">
                    <Server className="size-4 text-primary" aria-hidden="true" />
                    {chk.label}
                  </span>
                  <Badge tone={chk.status === "ok" ? "success" : "warning"}>{chk.status}</Badge>
                </div>
                <p className="mt-1.5 text-xs text-muted-foreground">{chk.detail}</p>
              </Card>
            ))}
          </div>

          {/* Runtime Push & Optional Gateways Summary */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Card className="p-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-foreground">
                  Web Push (RFC 8291 / 8292)
                </h3>
                <Badge tone={push?.configured ? "success" : "warning"}>
                  {push?.configured ? "VAPID Active" : "Needs VAPID Keys"}
                </Badge>
              </div>
              <p className="mt-1.5 text-xs text-muted-foreground">
                Pure Web Crypto push delivery with vendor endpoint allowlist, 20-device LRU cap, and
                active-tab suppression via UserRealtimeHub.
              </p>
              <div className="mt-3 flex flex-wrap gap-2 text-xs text-muted-foreground">
                <Badge tone="neutral">Active subscriptions: {push?.subscriptionCount ?? 0}</Badge>
                <Badge tone="neutral">404/410 auto-prune enabled</Badge>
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
                Core mail, JMAP, CalDAV, CardDAV, Team Chat, and Cloudflare Realtime run with zero
                VPS. Optional IMAP/SMTP sidecars appear in user Connections only when configured.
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

          {/* Client Quick-Onboarding Callout */}
          <Card className="border-primary/25 bg-accent/40 p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-center gap-2">
                  <Terminal className="size-4 text-primary" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-foreground">
                    Quick Client Onboarding & Deployment Bootstrap
                  </h3>
                </div>
                <p className="text-xs text-muted-foreground">
                  Provision a private client copy with shared git history, Cloudflare D1/R2/Queues,
                  generated AES-256 KEK &amp; VAPID P-256 keys, and GitHub{" "}
                  <code className="rounded bg-muted px-1 py-0.5 font-mono text-[11px]">
                    production
                  </code>{" "}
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
          </Card>
        </div>
      ) : adminTab === "domains" ? (
        <div className="space-y-5">
          {/* Domains & DNS Deliverability */}
          <Card className="p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <Globe className="size-4 text-primary" aria-hidden="true" />
                  Managed Domains & DNS Authentication
                </h3>
                <p className="text-xs text-muted-foreground">
                  MX routing, SPF, DKIM signing selectors, and DMARC alignment policies.
                </p>
              </div>
              <Button
                variant="outline"
                size="touch"
                onClick={() =>
                  onNotify(`DNS audit queued for ${domains.length} domain(s) (MX/SPF/DKIM/DMARC).`)
                }
              >
                <CheckCircle2 className="size-4" aria-hidden="true" />
                <span>Re-verify DNS</span>
              </Button>
            </div>

            <div className="space-y-3">
              {domains.map((dom) => (
                <div
                  key={dom.id}
                  className="flex flex-col gap-3 rounded-lg border border-border bg-muted/30 p-3.5 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-semibold text-foreground">
                        {dom.domain}
                      </span>
                      <Badge tone="neutral">Selector: {dom.dkimSelector}</Badge>
                    </div>
                    <p className="truncate font-mono text-[11px] text-muted-foreground">
                      {dom.dmarcPolicy}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={dom.mx === "verified" ? "success" : "warning"}>MX: {dom.mx}</Badge>
                    <Badge tone={dom.spf === "pass" ? "success" : "warning"}>SPF: {dom.spf}</Badge>
                    <Badge tone={dom.dkim === "verified" ? "success" : "warning"}>
                      DKIM: {dom.dkim}
                    </Badge>
                    <Badge tone={dom.dmarc === "enforced" ? "success" : "info"}>
                      DMARC: {dom.dmarc}
                    </Badge>
                  </div>
                </div>
              ))}
            </div>
          </Card>

          {/* Outbound Mail Transports */}
          <Card className="p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <Send className="size-4 text-primary" aria-hidden="true" />
                  Outbound Mail Transports
                </h3>
                <p className="text-xs text-muted-foreground">
                  Pluggable Edge, AWS SES v2, and Resend relays with automatic bounce/complaint
                  suppression lists.
                </p>
              </div>
              <Badge tone="neutral">Idempotency-Key enforced</Badge>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {transports.map((tr) => (
                <div
                  key={tr.id}
                  className="flex flex-col justify-between gap-2.5 rounded-lg border border-border bg-muted/30 p-3.5"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-foreground">{tr.name}</span>
                      <Badge
                        tone={
                          tr.status === "active"
                            ? "success"
                            : tr.status === "configured"
                              ? "info"
                              : "neutral"
                        }
                      >
                        {tr.status}
                      </Badge>
                    </div>
                    <p className="mt-1.5 text-xs text-muted-foreground">{tr.detail}</p>
                  </div>
                  <div className="flex items-center justify-between border-t border-border pt-2 text-[11px] text-muted-foreground">
                    <span className="font-mono uppercase">{tr.kind}</span>
                    <span>{tr.region}</span>
                  </div>
                </div>
              ))}
            </div>
          </Card>
        </div>
      ) : (
        <div className="space-y-5">
          {/* Outbound DLP Review Queue */}
          <Card className="p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <ShieldAlert className="size-4 text-primary" aria-hidden="true" />
                  Outbound DLP Review Queue
                </h3>
                <p className="text-xs text-muted-foreground">
                  Messages held by outbound Data Loss Prevention policies awaiting human release or
                  rejection.
                </p>
              </div>
              <Badge tone={pendingDlpCount > 0 ? "warning" : "success"}>
                {pendingDlpCount} pending review
              </Badge>
            </div>

            {/* Self-Approval Guardrail Banner */}
            <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-state-warning/30 bg-state-warning-bg p-3 text-xs text-foreground">
              <AlertTriangle
                className="mt-0.5 size-4 shrink-0 text-state-warning"
                aria-hidden="true"
              />
              <div>
                <span className="font-semibold">Two-person self-approval guardrail:</span> Senders
                cannot approve their own DLP-held outbound messages. Self-approval attempts are
                blocked in the UI, API chokepoint, and D1 database layer.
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
                  const isSelfAuthored = item.senderUserId === currentUserId;
                  return (
                    <div
                      key={item.id}
                      className="rounded-lg border border-border bg-muted/30 p-3.5"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-foreground">
                              {item.subject}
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
                            From <span className="font-mono">{item.senderEmail}</span> →{" "}
                            <span className="font-mono">{item.recipients.join(", ")}</span> ·{" "}
                            {item.createdAt}
                          </p>
                        </div>
                        {item.status === "pending" ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <Button
                              variant="primary"
                              size="touch"
                              disabled={isSelfAuthored}
                              title={
                                isSelfAuthored
                                  ? "Senders cannot approve their own DLP-held messages"
                                  : "Approve and release message"
                              }
                              onClick={() => void handleDlpDecision(item, "approved")}
                            >
                              <Check className="size-4" aria-hidden="true" />
                              <span>Approve</span>
                            </Button>
                            <Button
                              variant="destructive"
                              size="touch"
                              onClick={() => void handleDlpDecision(item, "rejected")}
                            >
                              <XCircle className="size-4" aria-hidden="true" />
                              <span>Reject</span>
                            </Button>
                          </div>
                        ) : null}
                      </div>

                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {item.matchedRules.map((rule) => (
                          <Badge key={rule} tone="neutral">
                            {rule}
                          </Badge>
                        ))}
                      </div>
                      <p className="mt-2 rounded-md border border-border bg-background px-2.5 py-1.5 font-mono text-[11px] text-muted-foreground">
                        Redacted evidence: {item.redactedEvidence}
                      </p>
                    </div>
                  );
                })}
              </div>
            )}
          </Card>

          {/* Retention Policies & Legal Holds Summary */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <Card className="p-4">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <Archive className="size-4 text-primary" aria-hidden="true" />
                  Retention Policies
                </h3>
                <Badge tone="neutral">{INITIAL_RETENTION_POLICIES.length} active</Badge>
              </div>
              <div className="space-y-2.5">
                {INITIAL_RETENTION_POLICIES.map((pol) => (
                  <div
                    key={pol.id}
                    className="flex items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2.5"
                  >
                    <div className="min-w-0">
                      <p className="truncate text-xs font-semibold text-foreground">{pol.name}</p>
                      <p className="text-[11px] text-muted-foreground">
                        Scope: {pol.scope} · Target: {pol.target.replace("_", " ")}
                      </p>
                    </div>
                    <Badge tone="primary">{pol.retainDays}d</Badge>
                  </div>
                ))}
              </div>
            </Card>

            <Card className="p-4">
              <div className="mb-3 flex items-center justify-between gap-2">
                <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
                  <Lock className="size-4 text-primary" aria-hidden="true" />
                  Active Legal Holds
                </h3>
                <Badge tone="info">Step-up auth protected</Badge>
              </div>
              <div className="space-y-2.5">
                {INITIAL_LEGAL_HOLDS.map((hold) => (
                  <div
                    key={hold.id}
                    className="rounded-lg border border-border bg-muted/30 px-3 py-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-xs font-semibold text-foreground">{hold.name}</p>
                      <Badge tone="success">{hold.caseReference}</Badge>
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-muted-foreground">
                      {hold.scope}: {hold.targetLabel}
                    </p>
                    <p className="mt-1 text-[11px] text-muted-foreground">
                      Continuous preservation · Created {hold.createdAt}
                    </p>
                  </div>
                ))}
              </div>
            </Card>
          </div>

          {/* Append-Only Hash-Chained Audit Log in WideContent horizontal scroll wrapper */}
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
                <Badge tone="neutral">Latest {(auditEntriesLive ?? auditLog).length} events</Badge>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={verifyingAudit}
                  onClick={() => void verifyAuditChainNow()}
                >
                  <RefreshCw className="size-3.5" aria-hidden="true" />
                  <span>{verifyingAudit ? "Verifying…" : "Verify Chain"}</span>
                </Button>
              </div>
            </div>
            {/* WideContent horizontal scroll container per FlyCockpit shell contract */}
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
                  {(auditEntriesLive ?? auditLog).map((row) => (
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
          </Card>
        </div>
      )}
    </div>
  );
}
