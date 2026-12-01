import { z } from "zod";
import {
  idSchema,
  isoDateTimeSchema,
  isSafeWebhookUrl,
  MAIL_LIMITS,
  TOWER_SCOPES,
  type TowerScope,
} from "./common.ts";

// Outbound Transports (Edge / AWS SES v2 / Resend with explicit data-residency disclosure ack)

export const outboundTransportKindSchema = z.enum(["edge", "ses", "resend"]);
export type OutboundTransportKind = z.infer<typeof outboundTransportKindSchema>;

export const edgeTransportConfigSchema = z.object({
  kind: z.literal("edge"),
  name: z.string().trim().min(1).max(120),
  maxMessageBytes: z
    .number()
    .int()
    .min(1024)
    .max(MAIL_LIMITS.maxRawMessageBytes)
    .default(MAIL_LIMITS.maxRawMessageBytes),
});

export const sesTransportConfigSchema = z.object({
  kind: z.literal("ses"),
  name: z.string().trim().min(1).max(120),
  region: z
    .string()
    .trim()
    .regex(/^[a-z]{2}-[a-z-]+-\d$/, "Must be a valid AWS region (e.g. us-east-1)"),
  accessKeySecretRef: z.string().trim().min(1).max(128),
  secretKeySecretRef: z.string().trim().min(1).max(128),
  configurationSet: z.string().trim().max(128).optional(),
});

export const resendTransportConfigSchema = z.object({
  kind: z.literal("resend"),
  name: z.string().trim().min(1).max(120),
  apiKeySecretRef: z.string().trim().min(1).max(128),
  dataResidencyDisclosureAccepted: z.literal(true),
});

export const outboundTransportConfigSchema = z.discriminatedUnion("kind", [
  edgeTransportConfigSchema,
  sesTransportConfigSchema,
  resendTransportConfigSchema,
]);

export type OutboundTransportConfigInput = z.infer<typeof outboundTransportConfigSchema>;

export interface OutboundTransportView {
  id: string;
  kind: OutboundTransportKind;
  name: string;
  region: string | null;
  status: "active" | "disabled";
  lastTestedAt: string | null;
  createdAt: string;
}

// Transactional Sending Accounts

export const createTransactionalAccountSchema = z.object({
  name: z.string().trim().min(1).max(120),
  ownerUserId: idSchema,
  managerUserIds: z.array(idSchema).max(20).default([]),
  approvedFromAddresses: z.array(z.string().email().max(254)).min(1).max(50),
  transportOverrideId: idSchema.nullable().optional(),
  perMinuteRecipientQuota: z.number().int().min(1).max(100_000).default(100),
  dailyRecipientQuota: z.number().int().min(1).max(10_000_000).default(10_000),
});

export type CreateTransactionalAccountInput = z.infer<typeof createTransactionalAccountSchema>;

export const updateTransactionalAccountSchema = createTransactionalAccountSchema
  .omit({ ownerUserId: true })
  .partial()
  .extend({
    status: z.enum(["active", "suspended"]).optional(),
  });

export type UpdateTransactionalAccountInput = z.infer<typeof updateTransactionalAccountSchema>;

export const createTransactionalTokenSchema = z.object({
  accountId: idSchema,
  label: z.string().trim().min(1).max(120),
  kind: z.enum(["http", "smtp"]),
  allowSendLogs: z.boolean().default(false),
  expiresInDays: z.number().int().min(1).max(MAIL_LIMITS.maxTransactionalTokenDays).default(90),
});

export type CreateTransactionalTokenInput = z.infer<typeof createTransactionalTokenSchema>;

export interface TransactionalAccountView {
  id: string;
  name: string;
  ownerUserId: string;
  managerUserIds: string[];
  approvedFromAddresses: string[];
  transportOverrideId: string | null;
  perMinuteRecipientQuota: number;
  dailyRecipientQuota: number;
  status: "active" | "suspended";
  createdAt: string;
}

export interface TransactionalSendLogView {
  id: string;
  accountId: string;
  fromAddress: string;
  toCount: number;
  status: "queued" | "sent" | "failed" | "suppressed" | "unknown";
  transportKind: OutboundTransportKind;
  createdAt: string;
}

// Bounce / Complaint Suppressions

export const suppressionReasonSchema = z.enum([
  "hard_bounce",
  "complaint",
  "soft_bounce_threshold",
  "manual_admin",
]);

export type SuppressionReason = z.infer<typeof suppressionReasonSchema>;

export const addSuppressionSchema = z.object({
  email: z.string().email().max(254),
  reason: suppressionReasonSchema.default("manual_admin"),
  notes: z.string().max(500).optional(),
  expiresAt: isoDateTimeSchema.optional(),
  scopeType: z.enum(["org", "transactional_account"]).optional(),
  scopeId: z.string().max(64).optional(),
});

export type AddSuppressionInput = z.infer<typeof addSuppressionSchema>;

export const releaseSuppressionSchema = z.object({
  suppressionId: idSchema,
  justification: z.string().trim().min(5).max(500),
  optInConfirmed: z.literal(true),
});

export type ReleaseSuppressionInput = z.infer<typeof releaseSuppressionSchema>;

export interface SuppressionView {
  id: string;
  email: string;
  reason: SuppressionReason;
  notes: string | null;
  expiresAt: string | null;
  createdAt: string;
}

// Outbound Webhooks (strict HTTPS port 443 + SSRF validation)

export const webhookEventTypeSchema = z.enum([
  "message.inbound",
  "message.outbound",
  "message.failed",
  "message.suppressed",
  "webhook.test",
  "chat.mention",
  "chat.dm",
  "chat.message",
  "chat.member_added",
]);

export type WebhookEventType = z.infer<typeof webhookEventTypeSchema>;

export const createWebhookSubscriptionSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    url: z
      .string()
      .url()
      .max(2048)
      .refine(
        isSafeWebhookUrl,
        "Webhook URL must be a publicly routable HTTPS URL on port 443 with no private/loopback targets",
      ),
    events: z.array(webhookEventTypeSchema).min(1).max(16),
    includeEncryptedBody: z.boolean().default(false),
    mailboxId: idSchema.optional(),
    enabled: z.boolean().default(true),
  })
  .superRefine((data, ctx) => {
    if (data.includeEncryptedBody && !data.mailboxId) {
      ctx.addIssue({
        code: "custom",
        message: "mailboxId scope is required when includeEncryptedBody is enabled",
        path: ["mailboxId"],
      });
    }
  });

export type CreateWebhookSubscriptionInput = z.infer<typeof createWebhookSubscriptionSchema>;

export const updateWebhookSubscriptionSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  url: z
    .string()
    .url()
    .max(2048)
    .refine(
      isSafeWebhookUrl,
      "Webhook URL must be a publicly routable HTTPS URL on port 443 with no private/loopback targets",
    )
    .optional(),
  events: z.array(webhookEventTypeSchema).min(1).max(16).optional(),
  enabled: z.boolean().optional(),
});

export type UpdateWebhookSubscriptionInput = z.infer<typeof updateWebhookSubscriptionSchema>;

export interface WebhookSubscriptionView {
  id: string;
  name: string;
  url: string;
  events: WebhookEventType[];
  includeEncryptedBody: boolean;
  mailboxId: string | null;
  enabled: boolean;
  consecutiveFailures: number;
  lastDeliveredAt: string | null;
  createdAt: string;
}

// Enterprise Compliance: DLP, Retention, Legal Holds, Backups

export const dlpScopeSchema = z.enum(["org", "domain", "mailbox"]);
export const dlpVerdictSchema = z.enum(["block", "require-approval", "warn", "allow"]);
export const dlpRuleMatcherSchema = z.enum([
  "luhn_credit_card",
  "iban",
  "literal",
  "extension",
  "mime_type",
  "recipient_domain",
  "bounded_regex",
  "opaque_attachment",
]);

export const dlpRuleSchema = z.object({
  id: idSchema.optional(),
  name: z.string().trim().min(1).max(120),
  matcher: dlpRuleMatcherSchema,
  pattern: z.string().max(512).optional(),
  verdict: dlpVerdictSchema,
  enabled: z.boolean().default(true),
});

export const createDlpPolicySchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    scope: dlpScopeSchema,
    scopeTargetId: idSchema.optional(),
    rules: z.array(dlpRuleSchema).min(1).max(MAIL_LIMITS.maxDlpRulesPerPolicy),
    enabled: z.boolean().default(true),
    evidenceRetentionDays: z.number().int().min(1).max(3650).default(90),
  })
  .superRefine((data, ctx) => {
    if (data.scope !== "org" && !data.scopeTargetId) {
      ctx.addIssue({
        code: "custom",
        message: "scopeTargetId is required for domain and mailbox DLP policies",
        path: ["scopeTargetId"],
      });
    }
  });

export type CreateDlpPolicyInput = z.infer<typeof createDlpPolicySchema>;

export const dlpReviewDecisionSchema = z.object({
  queueItemId: idSchema,
  decision: z.enum(["approve", "reject", "revoke"]),
  reason: z.string().trim().min(3).max(500),
  stepUpProofId: idSchema.optional(),
});

export type DlpReviewDecisionInput = z.infer<typeof dlpReviewDecisionSchema>;

export interface DlpPolicyView {
  id: string;
  name: string;
  scope: z.infer<typeof dlpScopeSchema>;
  scopeTargetId: string | null;
  rules: Array<z.infer<typeof dlpRuleSchema>>;
  enabled: boolean;
  evidenceRetentionDays: number;
  updatedAt: string;
}

export interface DlpReviewItemView {
  id: string;
  mailboxId: string;
  senderUserId: string;
  policyId: string;
  matchedRuleNames: string[];
  redactedEvidence: string;
  status: "pending" | "approved" | "rejected" | "revoked";
  reviewedByUserId: string | null;
  createdAt: string;
  reviewedAt: string | null;
}

export const retentionScopeSchema = z.enum(["org", "domain", "mailbox"]);
export const retentionTargetSchema = z.enum(["spam_and_trash", "all_mail"]);

export const createRetentionRuleSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    scope: retentionScopeSchema,
    scopeTargetId: idSchema.optional(),
    target: retentionTargetSchema,
    retainDays: z.number().int().min(1).max(36_500),
    enabled: z.boolean().default(true),
    dryRun: z.boolean().default(false),
  })
  .superRefine((data, ctx) => {
    if (data.scope !== "org" && !data.scopeTargetId) {
      ctx.addIssue({
        code: "custom",
        message: "scopeTargetId is required for domain and mailbox retention rules",
        path: ["scopeTargetId"],
      });
    }
    if (data.target === "all_mail" && data.retainDays < 30) {
      ctx.addIssue({
        code: "custom",
        message: "General mail retention rules must retain messages for at least 30 days",
        path: ["retainDays"],
      });
    }
  });

export type CreateRetentionRuleInput = z.infer<typeof createRetentionRuleSchema>;

export interface RetentionRuleView {
  id: string;
  name: string;
  scope: z.infer<typeof retentionScopeSchema>;
  scopeTargetId: string | null;
  target: z.infer<typeof retentionTargetSchema>;
  retainDays: number;
  enabled: boolean;
  updatedAt: string;
}

export const legalHoldScopeSchema = z.enum(["org", "mailbox", "query", "message"]);

export const createLegalHoldSchema = z
  .object({
    name: z.string().trim().min(1).max(160),
    caseReference: z.string().trim().min(1).max(120),
    scope: legalHoldScopeSchema,
    targetId: idSchema.optional(),
    query: z.string().max(MAIL_LIMITS.maxSearchQueryBytes).optional(),
    continuous: z.boolean().default(true),
    reason: z.string().trim().min(5).max(1000),
    stepUpProofId: idSchema,
  })
  .superRefine((data, ctx) => {
    if ((data.scope === "mailbox" || data.scope === "message") && !data.targetId) {
      ctx.addIssue({
        code: "custom",
        message: `targetId is required for '${data.scope}' legal holds`,
        path: ["targetId"],
      });
    }
    if (data.scope === "query" && (!data.query || data.query.trim().length === 0)) {
      ctx.addIssue({
        code: "custom",
        message: "query is required for query-scoped legal holds",
        path: ["query"],
      });
    }
  });

export type CreateLegalHoldInput = z.infer<typeof createLegalHoldSchema>;

export const releaseLegalHoldSchema = z.object({
  holdId: idSchema,
  disposition: z.enum(["apply_retention", "retain_indefinitely", "purge_eligible"]),
  reason: z.string().trim().min(5).max(1000),
  stepUpProofId: idSchema,
});

export type ReleaseLegalHoldInput = z.infer<typeof releaseLegalHoldSchema>;

export interface LegalHoldView {
  id: string;
  name: string;
  caseReference: string;
  scope: z.infer<typeof legalHoldScopeSchema>;
  targetId: string | null;
  query: string | null;
  continuous: boolean;
  status: "active" | "released";
  createdByUserId: string;
  createdAt: string;
  releasedAt: string | null;
}

export interface BackupStatusView {
  id: string;
  state: "running" | "verifying" | "verified" | "failed";
  mode: "scheduled" | "manual";
  startedAt: string;
  completedAt: string | null;
  freezeDurationMs: number | null;
  sizeBytes: number | null;
  sha256Manifest: string | null;
  verifiedAt: string | null;
  includesAgentCollectionGrants: false;
  errorMessage: string | null;
}

export const updateWorkspaceSettingsSchema = z.object({
  appName: z.string().trim().min(1).max(120).optional(),
  primaryDomain: z.string().trim().max(253).optional(),
  wormJournalingEnabled: z.boolean().optional(),
  sendingLimitPerMinute: z.number().int().min(1).max(10_000).optional(),
  sendingLimitPerHour: z.number().int().min(1).max(100_000).optional(),
  sendingLimitPerDay: z.number().int().min(1).max(1_000_000).optional(),
  defaultStorageQuotaBytes: z
    .number()
    .int()
    .min(MAIL_LIMITS.minQuotaBytes)
    .max(MAIL_LIMITS.maxQuotaBytes)
    .optional(),
  gdprDsarEnabled: z.boolean().optional(),
});

export type UpdateWorkspaceSettingsInput = z.infer<typeof updateWorkspaceSettingsSchema>;

export const resolveUnknownSendSchema = z.object({
  resolution: z.enum(["sent", "failed"]),
  evidenceNote: z.string().trim().min(3).max(500),
});

export type ResolveUnknownSendInput = z.infer<typeof resolveUnknownSendSchema>;

export const createEdiscoveryCaseSchema = z.object({
  name: z.string().trim().min(1).max(160),
  description: z.string().max(1000).default(""),
  custodianMailboxIds: z.array(idSchema).min(1).max(20),
  investigatorUserIds: z.array(idSchema).max(20).default([]),
});

export const createEdiscoverySnapshotSchema = z.object({
  queryText: z.string().max(1000).default(""),
  createHold: z.boolean().default(true),
});

export const createEdiscoveryExportSchema = z.object({
  snapshotId: idSchema,
  format: z.enum(["ndjson", "mbox", "eml"]).default("ndjson"),
  omitContent: z.boolean().default(false),
});

export const createDsarRequestSchema = z.object({
  kind: z.enum(["access", "erasure"]),
  subjectEmail: z.string().email().max(254),
});

export const createSiemDestinationSchema = z.object({
  name: z.string().trim().min(1).max(120),
  url: z
    .string()
    .url()
    .max(2048)
    .refine(isSafeWebhookUrl, "SIEM URL must be a publicly routable HTTPS port 443 endpoint"),
  enabled: z.boolean().default(true),
});

export const createAnomalyRuleSchema = z.object({
  name: z.string().trim().min(1).max(120),
  metric: z.enum([
    "failed_logins_ip",
    "failed_logins_global",
    "send_volume_spike",
    "off_hours_api_key",
    "bulk_export",
  ]),
  threshold: z.number().int().min(1).max(100_000),
  windowMinutes: z.number().int().min(1).max(1440).default(15),
  severity: z.enum(["low", "medium", "high", "critical"]).default("high"),
  enabled: z.boolean().default(true),
  notifyWebhookId: idSchema.optional(),
});

export const updateBackupScheduleSchema = z.object({
  enabled: z.boolean(),
  cadence: z.enum(["daily", "weekly", "monthly"]).default("daily"),
  hourUtc: z.number().int().min(0).max(23).default(3),
  retentionCount: z.number().int().min(1).max(365).default(14),
});

export const updateOutboundTransportSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  enabled: z.boolean().optional(),
  isDefault: z.boolean().optional(),
  weight: z.number().int().min(1).max(10_000).optional(),
  priority: z.number().int().min(0).max(10_000).optional(),
  config: z.record(z.string(), z.unknown()).optional(),
  secretRef: z.string().max(128).nullable().optional(),
  dataResidencyAccepted: z.boolean().optional(),
});

export type UpdateOutboundTransportInput = z.infer<typeof updateOutboundTransportSchema>;

export const createTransactionalCredentialSchema = z.object({
  label: z.string().trim().min(1).max(120),
  kind: z.enum(["http", "smtp"]).default("http"),
  allowSendLogs: z.boolean().default(false),
  expiresInDays: z.number().int().min(1).max(MAIL_LIMITS.maxTransactionalTokenDays).default(90),
});

export type CreateTransactionalCredentialInput = z.infer<
  typeof createTransactionalCredentialSchema
>;

export const transactionalSendSchema = z
  .object({
    accountId: idSchema.optional(),
    from: z.string().email().max(254),
    fromName: z.string().trim().max(120).optional(),
    to: z.union([z.string().email().max(254), z.array(z.string().email().max(254)).min(1).max(50)]),
    cc: z.array(z.string().email().max(254)).max(50).optional(),
    bcc: z.array(z.string().email().max(254)).max(50).optional(),
    replyTo: z.string().email().max(254).optional(),
    subject: z.string().trim().min(1).max(998),
    text: z.string().max(500_000).optional(),
    html: z.string().max(500_000).optional(),
    idempotencyKey: z.string().trim().min(1).max(128).optional(),
  })
  .refine(
    (data) =>
      (typeof data.text === "string" && data.text.length > 0) ||
      (typeof data.html === "string" && data.html.length > 0),
    { message: "Either text or html body must be provided" },
  );

export type TransactionalSendInput = z.infer<typeof transactionalSendSchema>;

export const resolveFeedbackQuarantineSchema = z.object({
  action: z.enum(["approve_suppress", "dismiss"]),
  reason: z.string().trim().max(500).optional(),
});

export type ResolveFeedbackQuarantineInput = z.infer<typeof resolveFeedbackQuarantineSchema>;

export const createBackupDownloadTicketSchema = z.object({
  stepUpProofId: idSchema.optional(),
  stepUpChallengeId: idSchema.optional(),
});

export type CreateBackupDownloadTicketInput = z.infer<typeof createBackupDownloadTicketSchema>;

export const pruneCalendarRevisionsSchema = z.object({
  keepLast: z.number().int().min(0).max(500).optional(),
  olderThanDays: z.number().int().min(0).max(3650).optional(),
});

export type PruneCalendarRevisionsInput = z.infer<typeof pruneCalendarRevisionsSchema>;

// OpenAPI 3.1 Document Builder

export type OpenApiHttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD";

export type OpenApiRouteAuth =
  | "public"
  | "session"
  | "bearer_or_session"
  | "mcp_bearer"
  | "basic_or_bearer"
  | "scim_bearer"
  | "webhook_signature"
  | "transactional_bearer";

export interface OpenApiRouteDefinition {
  method: OpenApiHttpMethod;
  path: string;
  auth: OpenApiRouteAuth;
  action: string;
  scopes: readonly TowerScope[];
  summary?: string;
  description?: string;
  tags?: readonly string[];
  deprecated?: boolean;
  requestBody?: Record<string, unknown>;
  responses?: Record<string, { description: string; content?: Record<string, unknown> }>;
}

export interface OpenApiBuildOptions {
  title?: string;
  version?: string;
  description?: string;
  servers?: Array<{ url: string; description?: string }>;
}

export interface OpenApiParameter {
  name: string;
  in: "path" | "query" | "header";
  required: boolean;
  schema: { type: "string" };
}

export interface OpenApiOperation {
  operationId: string;
  summary: string;
  description?: string;
  tags: string[];
  deprecated?: boolean;
  parameters?: OpenApiParameter[];
  security: Array<Record<string, string[]>>;
  requestBody?: Record<string, unknown>;
  responses: Record<string, { description: string; content?: Record<string, unknown> }>;
  "x-tower-auth": OpenApiRouteAuth;
  "x-tower-action": string;
  "x-tower-scopes": TowerScope[];
}

export interface OpenApiDocument {
  openapi: "3.1.0";
  info: {
    title: string;
    version: string;
    description: string;
    license: { name: "MIT" };
  };
  servers: Array<{ url: string; description?: string }>;
  paths: Record<string, Partial<Record<Lowercase<OpenApiHttpMethod>, OpenApiOperation>>>;
  components: {
    securitySchemes: Record<string, Record<string, unknown>>;
  };
  "x-tower-route-count": number;
}

const VALID_SCOPE_SET = new Set<string>(TOWER_SCOPES);

function normalizeOpenApiPath(path: string): { openApiPath: string; pathParams: string[] } {
  const pathParams: string[] = [];
  const openApiPath = path.replace(/:([A-Za-z0-9_]+)/g, (_match, name: string) => {
    pathParams.push(name);
    return `{${name}}`;
  });
  return { openApiPath, pathParams };
}

function buildSecurityRequirements(
  auth: OpenApiRouteAuth,
  scopes: readonly TowerScope[],
): Array<Record<string, string[]>> {
  const scopeList = [...scopes];
  switch (auth) {
    case "public":
      return [];
    case "session":
      return [{ sessionCookie: [] }];
    case "bearer_or_session":
      return [{ bearerAuth: scopeList }, { sessionCookie: [] }];
    case "mcp_bearer":
      return [{ mcpBearer: scopeList }];
    case "basic_or_bearer":
      return [{ basicAuth: [] }, { bearerAuth: scopeList }];
    case "scim_bearer":
      return [{ scimBearer: scopeList }];
    case "webhook_signature":
      return [{ webhookSignature: [] }];
    case "transactional_bearer":
      return [{ transactionalBearer: scopeList }];
  }
}

function defaultTagForAction(action: string): string {
  const dot = action.indexOf(".");
  return dot > 0 ? action.slice(0, dot) : "general";
}

/**
 * Builds an OpenAPI 3.1.0 document from declarative route policies while
 * enforcing zero wildcard scopes, finite scope membership, and no duplicate routes.
 */
export function buildOpenApiSpec(
  routes: readonly OpenApiRouteDefinition[],
  options: OpenApiBuildOptions = {},
): OpenApiDocument {
  const paths: OpenApiDocument["paths"] = {};
  const seenKeys = new Set<string>();

  for (const route of routes) {
    if (!route.path.startsWith("/")) {
      throw new Error(`OpenAPI route path must start with '/': ${route.path}`);
    }
    if (!route.action || route.action.trim().length === 0) {
      throw new Error(`OpenAPI route ${route.method} ${route.path} is missing an action`);
    }
    for (const scope of route.scopes) {
      if (scope.includes("*") || !VALID_SCOPE_SET.has(scope)) {
        throw new Error(
          `OpenAPI route ${route.method} ${route.path} declares invalid or wildcard scope: ${String(scope)}`,
        );
      }
    }

    const { openApiPath, pathParams } = normalizeOpenApiPath(route.path);
    const methodLower = route.method.toLowerCase() as Lowercase<OpenApiHttpMethod>;
    const dedupeKey = `${methodLower} ${openApiPath}`;
    if (seenKeys.has(dedupeKey)) {
      throw new Error(`Duplicate OpenAPI route registered: ${route.method} ${openApiPath}`);
    }
    seenKeys.add(dedupeKey);

    const parameters: OpenApiParameter[] = pathParams.map((name) => ({
      name,
      in: "path",
      required: true,
      schema: { type: "string" },
    }));

    const operation: OpenApiOperation = {
      operationId: route.action.replace(/[^A-Za-z0-9_]/g, "_"),
      summary: route.summary ?? `${route.method} ${openApiPath}`,
      tags:
        route.tags && route.tags.length > 0 ? [...route.tags] : [defaultTagForAction(route.action)],
      security: buildSecurityRequirements(route.auth, route.scopes),
      responses: route.responses ?? {
        "200": { description: "Successful response" },
        "400": { description: "Validation error" },
        ...(route.auth === "public" ? {} : { "401": { description: "Unauthorized" } }),
        ...(route.scopes.length > 0
          ? { "403": { description: "Forbidden (insufficient scope)" } }
          : {}),
      },
      "x-tower-auth": route.auth,
      "x-tower-action": route.action,
      "x-tower-scopes": [...route.scopes],
    };

    if (route.description) {
      operation.description = route.description;
    }
    if (route.deprecated) {
      operation.deprecated = true;
    }
    if (parameters.length > 0) {
      operation.parameters = parameters;
    }
    if (route.requestBody) {
      operation.requestBody = route.requestBody;
    }

    const pathItem = paths[openApiPath] ?? {};
    pathItem[methodLower] = operation;
    paths[openApiPath] = pathItem;
  }

  return {
    openapi: "3.1.0",
    info: {
      title: options.title ?? "Cockpit Tower API",
      version: options.version ?? "0.1.0",
      description:
        options.description ??
        "Clean-room MIT Cloudflare workspace API for humans and first-class AI agents.",
      license: { name: "MIT" },
    },
    servers: options.servers ?? [{ url: "/", description: "Current deployment" }],
    paths,
    components: {
      securitySchemes: {
        sessionCookie: {
          type: "apiKey",
          in: "cookie",
          name: "tower_session",
          description: "Signed HttpOnly browser session cookie",
        },
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "opaque",
          description: "Scoped Agent API Key or OAuth 2.1 access token",
        },
        mcpBearer: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "opaque",
          description: "MCP-audience scoped Agent API Key or OAuth 2.1 access token",
        },
        basicAuth: {
          type: "http",
          scheme: "basic",
          description: "Protocol Device Password for JMAP / CalDAV / CardDAV",
        },
        scimBearer: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "opaque",
          description: "SCIM 2.0 provisioning bearer token",
        },
        webhookSignature: {
          type: "apiKey",
          in: "header",
          name: "x-tower-signature",
          description: "HMAC-SHA256 / provider webhook signature",
        },
        transactionalBearer: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "opaque",
          description: "Send-only transactional account token",
        },
      },
    },
    "x-tower-route-count": routes.length,
  };
}
