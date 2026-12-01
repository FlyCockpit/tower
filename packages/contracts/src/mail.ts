import { z } from "zod";
import {
  domainNameSchema,
  hexColorSchema,
  idSchema,
  isoDateTimeSchema,
  localPartSchema,
  MAIL_LIMITS,
} from "./common.ts";

export const sendMailSchema = z
  .object({
    mailboxId: z.string().min(1).max(64),
    fromAddress: z.string().email().max(254).optional(),
    to: z.array(z.string().email()).min(1).max(MAIL_LIMITS.maxRecipients),
    cc: z.array(z.string().email()).max(MAIL_LIMITS.maxRecipients).default([]),
    bcc: z.array(z.string().email()).max(MAIL_LIMITS.maxRecipients).default([]),
    subject: z.string().max(MAIL_LIMITS.maxSubjectLength),
    text: z.string().max(MAIL_LIMITS.maxBodyLength),
    html: z.string().max(MAIL_LIMITS.maxBodyLength).optional(),
    inReplyTo: z.string().max(512).optional(),
    references: z.array(z.string().max(512)).max(MAIL_LIMITS.maxReferencesChain).default([]),
    attachmentIds: z.array(idSchema).max(MAIL_LIMITS.maxAttachments).default([]),
    draftId: idSchema.optional(),
    scheduledAt: isoDateTimeSchema.optional(),
    trackOpens: z.boolean().default(false),
    trackLinks: z.boolean().default(false),
  })
  .superRefine((data, ctx) => {
    const totalRecipients = data.to.length + data.cc.length + data.bcc.length;
    if (totalRecipients > MAIL_LIMITS.maxRecipients) {
      ctx.addIssue({
        code: "custom",
        message: `Combined To, Cc, and Bcc recipients cannot exceed ${MAIL_LIMITS.maxRecipients}`,
        path: ["to"],
      });
    }
  });

export type SendMailInput = z.infer<typeof sendMailSchema>;

export const updateMailMessageSchema = z.object({
  read: z.boolean().optional(),
  starred: z.boolean().optional(),
  status: z.enum(["received", "archived", "spam", "trashed"]).optional(),
  folderId: z.string().nullable().optional(),
  snoozedUntil: isoDateTimeSchema.nullable().optional(),
  labels: z.array(z.string().min(1).max(64)).max(50).optional(),
});

export type UpdateMailMessageInput = z.infer<typeof updateMailMessageSchema>;

export interface MailFolderSummary {
  id: string;
  name: string;
  kind: "system" | "custom";
  color?: string;
  unreadCount: number;
  totalCount: number;
}

export interface MailMessageView {
  id: string;
  mailboxId: string;
  threadId: string;
  direction: "inbound" | "outbound";
  status: "received" | "archived" | "sent" | "draft" | "queued" | "spam" | "trashed";
  folderId: string | null;
  fromName: string;
  fromAddress: string;
  to: string[];
  cc: string[];
  subject: string;
  snippet: string;
  textBody: string;
  htmlBody?: string;
  hasRemoteImages: boolean;
  read: boolean;
  starred: boolean;
  answered: boolean;
  forwarded: boolean;
  labels: string[];
  spamScore: number;
  spamVerdict: "inbox" | "suspicious" | "spam";
  spamReasons?: string[];
  listUnsubscribe?: string | null;
  snoozedUntil?: string | null;
  scheduledAt?: string | null;
  imapUid?: number | null;
  rfcMessageId?: string | null;
  inReplyTo?: string | null;
  references?: string[];
  authSummary: {
    spf: "pass" | "fail" | "none";
    dkim: "pass" | "fail" | "none";
    dmarc: "pass" | "fail" | "none";
  };
  attachments: Array<{
    id: string;
    filename: string;
    mimeType: string;
    sizeBytes: number;
    r2Key?: string;
    contentId?: string | null;
    isInline?: boolean;
  }>;
  receivedAt: string;
}

// Domains & DNS

export const domainStatusSchema = z.enum(["pending", "active", "disabled", "deleting"]);
export type DomainStatus = z.infer<typeof domainStatusSchema>;

export const createDomainSchema = z.object({
  domain: domainNameSchema,
  inboundEnabled: z.boolean().default(true),
  outboundEnabled: z.boolean().default(false),
  defaultTransportId: idSchema.optional(),
});

export type CreateDomainInput = z.infer<typeof createDomainSchema>;

export const toggleDomainSchema = z.object({
  inboundEnabled: z.boolean().optional(),
  outboundEnabled: z.boolean().optional(),
  status: z.enum(["active", "disabled"]).optional(),
  defaultTransportId: idSchema.nullable().optional(),
});

export type ToggleDomainInput = z.infer<typeof toggleDomainSchema>;

export const deleteDomainSchema = z.object({
  domainId: idSchema,
  confirmDomainName: domainNameSchema,
  stepUpProofId: idSchema.optional(),
});

export type DeleteDomainInput = z.infer<typeof deleteDomainSchema>;

export type DnsCheckState = "verified" | "missing" | "mismatch" | "pending";

export interface DnsRecordStatusView {
  type: "MX" | "TXT" | "CNAME";
  name: string;
  expectedValue: string;
  observedValues: string[];
  state: DnsCheckState;
}

export interface DomainDnsStatusView {
  domainId: string;
  domain: string;
  status: DomainStatus;
  inboundEnabled: boolean;
  outboundEnabled: boolean;
  mx: DnsCheckState;
  spf: DnsCheckState;
  dkim: DnsCheckState;
  dmarc: DnsCheckState;
  records: DnsRecordStatusView[];
  lastCheckedAt: string | null;
}

export interface DomainView {
  id: string;
  domain: string;
  status: DomainStatus;
  inboundEnabled: boolean;
  outboundEnabled: boolean;
  defaultTransportId: string | null;
  mailboxCount: number;
  createdAt: string;
  updatedAt: string;
}

// Mailboxes, Aliases & Delegation

export const mailboxKindSchema = z.enum(["personal", "shared"]);
export type MailboxKind = z.infer<typeof mailboxKindSchema>;

export const createMailboxSchema = z.object({
  domainId: idSchema,
  localPart: localPartSchema,
  displayName: z.string().trim().min(1).max(120),
  kind: mailboxKindSchema.default("personal"),
  ownerUserId: idSchema.optional(),
  mirrorAllActiveDomains: z.boolean().default(false),
  quotaBytes: z
    .number()
    .int()
    .min(MAIL_LIMITS.minQuotaBytes)
    .max(MAIL_LIMITS.maxQuotaBytes)
    .nullable()
    .optional(),
});

export type CreateMailboxInput = z.infer<typeof createMailboxSchema>;

export const createMailboxAliasSchema = z.object({
  mailboxId: idSchema,
  domainId: idSchema,
  localPart: localPartSchema,
});

export type CreateMailboxAliasInput = z.infer<typeof createMailboxAliasSchema>;

export const mailboxDelegationPermissionSchema = z.enum([
  "read",
  "write",
  "send_as",
  "send_on_behalf",
  "full_access",
  "manage",
]);

export type MailboxDelegationPermission = z.infer<typeof mailboxDelegationPermissionSchema>;

export const grantMailboxDelegationSchema = z.object({
  mailboxId: idSchema,
  granteeType: z.enum(["user", "group"]),
  granteeId: idSchema,
  permissions: z.array(mailboxDelegationPermissionSchema).min(1).max(6),
});

export type GrantMailboxDelegationInput = z.infer<typeof grantMailboxDelegationSchema>;

export interface MailboxView {
  id: string;
  kind: MailboxKind;
  ownerUserId: string;
  primaryAddress: string;
  displayName: string;
  mirrorAllActiveDomains: boolean;
  disabled: boolean;
  quotaBytes: number | null;
  usedBytes: number;
  createdAt: string;
}

export interface MailboxAliasView {
  id: string;
  mailboxId: string;
  address: string;
  mirrored: boolean;
  createdAt: string;
}

export interface MailboxDelegationView {
  id: string;
  mailboxId: string;
  granteeType: "user" | "group";
  granteeId: string;
  granteeLabel: string;
  permissions: MailboxDelegationPermission[];
  createdAt: string;
}

// Folders & Labels

export const createFolderSchema = z.object({
  mailboxId: idSchema,
  name: z.string().trim().min(1).max(80),
  color: hexColorSchema.optional(),
  sortOrder: z.number().int().min(0).max(10_000).optional(),
});

export type CreateFolderInput = z.infer<typeof createFolderSchema>;

export const updateFolderSchema = z.object({
  name: z.string().trim().min(1).max(80).optional(),
  color: hexColorSchema.nullable().optional(),
  sortOrder: z.number().int().min(0).max(10_000).optional(),
});

export type UpdateFolderInput = z.infer<typeof updateFolderSchema>;

export const reorderFoldersSchema = z.object({
  mailboxId: idSchema,
  orderedFolderIds: z.array(idSchema).min(1).max(200),
});

export type ReorderFoldersInput = z.infer<typeof reorderFoldersSchema>;

export const createLabelSchema = z.object({
  mailboxId: idSchema,
  name: z.string().trim().min(1).max(64),
  color: hexColorSchema.optional(),
});

export type CreateLabelInput = z.infer<typeof createLabelSchema>;

export const updateLabelSchema = z.object({
  name: z.string().trim().min(1).max(64).optional(),
  color: hexColorSchema.nullable().optional(),
});

export type UpdateLabelInput = z.infer<typeof updateLabelSchema>;

export const batchLabelActionSchema = z.object({
  mailboxId: idSchema,
  messageIds: z.array(idSchema).min(1).max(MAIL_LIMITS.maxBulkActionItems),
  addLabelIds: z.array(idSchema).max(50).default([]),
  removeLabelIds: z.array(idSchema).max(50).default([]),
});

export type BatchLabelActionInput = z.infer<typeof batchLabelActionSchema>;

export interface MailLabelView {
  id: string;
  mailboxId: string;
  name: string;
  color: string | null;
  messageCount: number;
}

// Drafts with optimistic revision concurrency

export const saveDraftSchema = z
  .object({
    mailboxId: idSchema,
    draftId: idSchema.optional(),
    expectedRevision: z.number().int().min(0),
    to: z.array(z.string().email()).max(MAIL_LIMITS.maxRecipients).default([]),
    cc: z.array(z.string().email()).max(MAIL_LIMITS.maxRecipients).default([]),
    bcc: z.array(z.string().email()).max(MAIL_LIMITS.maxRecipients).default([]),
    subject: z.string().max(MAIL_LIMITS.maxSubjectLength).default(""),
    text: z.string().max(MAIL_LIMITS.maxBodyLength).default(""),
    html: z.string().max(MAIL_LIMITS.maxBodyLength).optional(),
    inReplyTo: z.string().max(512).optional(),
    references: z.array(z.string().max(512)).max(MAIL_LIMITS.maxReferencesChain).default([]),
    attachmentIds: z.array(idSchema).max(MAIL_LIMITS.maxAttachments).default([]),
    trackOpens: z.boolean().default(false),
    trackLinks: z.boolean().default(false),
  })
  .superRefine((data, ctx) => {
    const totalRecipients = data.to.length + data.cc.length + data.bcc.length;
    if (totalRecipients > MAIL_LIMITS.maxRecipients) {
      ctx.addIssue({
        code: "custom",
        message: `Combined draft recipients cannot exceed ${MAIL_LIMITS.maxRecipients}`,
        path: ["to"],
      });
    }
  });

export type SaveDraftInput = z.infer<typeof saveDraftSchema>;

export interface DraftView {
  id: string;
  mailboxId: string;
  revision: number;
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string;
  text: string;
  html?: string;
  attachmentIds: string[];
  locked: boolean;
  updatedAt: string;
}

// Bulk mail actions (hard cap 100)

export const bulkMailActionTypeSchema = z.enum([
  "archive",
  "trash",
  "spam",
  "read",
  "unread",
  "inbox",
  "folder",
  "restore",
  "purge",
]);

export type BulkMailActionType = z.infer<typeof bulkMailActionTypeSchema>;

export const bulkMailActionSchema = z
  .object({
    mailboxId: idSchema,
    action: bulkMailActionTypeSchema,
    messageIds: z.array(idSchema).min(1).max(MAIL_LIMITS.maxBulkActionItems),
    targetFolderId: idSchema.optional(),
    expandThread: z.boolean().default(false),
    expectedVersions: z.record(idSchema, z.number().int().min(0)).optional(),
  })
  .superRefine((data, ctx) => {
    if (data.action === "folder" && !data.targetFolderId) {
      ctx.addIssue({
        code: "custom",
        message: "targetFolderId is required when action is 'folder'",
        path: ["targetFolderId"],
      });
    }
  });

export type BulkMailActionInput = z.infer<typeof bulkMailActionSchema>;

export interface BulkMailActionResultView {
  processedIds: string[];
  conflictedIds: string[];
  skippedIds: string[];
}

// Domain & Mailbox Automation Rules

export const ruleOperatorSchema = z.enum([
  "contains",
  "exact",
  "starts_with",
  "ends_with",
  "wildcard",
  "regex",
]);

export type RuleOperator = z.infer<typeof ruleOperatorSchema>;

export const createDomainRuleSchema = z
  .object({
    domainId: idSchema,
    name: z.string().trim().min(1).max(120),
    field: z.enum(["sender", "recipient"]),
    operator: ruleOperatorSchema,
    pattern: z.string().min(1).max(512),
    action: z.enum(["reject", "forward", "store"]),
    rejectReason: z.string().max(200).optional(),
    forwardTo: z.string().email().max(254).optional(),
    keepCopy: z.boolean().default(false),
    targetMailboxId: idSchema.optional(),
    priority: z.number().int().min(0).max(1000).default(100),
    enabled: z.boolean().default(true),
  })
  .superRefine((data, ctx) => {
    if (data.action === "forward" && !data.forwardTo) {
      ctx.addIssue({
        code: "custom",
        message: "forwardTo email is required for forward rules",
        path: ["forwardTo"],
      });
    }
    if (data.action === "store" && !data.targetMailboxId) {
      ctx.addIssue({
        code: "custom",
        message: "targetMailboxId is required for catch-all store rules",
        path: ["targetMailboxId"],
      });
    }
  });

export type CreateDomainRuleInput = z.infer<typeof createDomainRuleSchema>;

export const createMailboxRuleSchema = z
  .object({
    mailboxId: idSchema,
    name: z.string().trim().min(1).max(120),
    field: z.enum(["email", "sender", "recipient", "title", "content"]),
    operator: ruleOperatorSchema,
    pattern: z.string().min(1).max(512),
    action: z.enum(["move_folder", "spam", "trash"]),
    targetFolderId: idSchema.optional(),
    priority: z.number().int().min(0).max(1000).default(100),
    enabled: z.boolean().default(true),
  })
  .superRefine((data, ctx) => {
    if (data.action === "move_folder" && !data.targetFolderId) {
      ctx.addIssue({
        code: "custom",
        message: "targetFolderId is required when action is 'move_folder'",
        path: ["targetFolderId"],
      });
    }
  });

export type CreateMailboxRuleInput = z.infer<typeof createMailboxRuleSchema>;

export const updateMailboxRuleSchema = z.object({
  mailboxId: idSchema.optional(),
  name: z.string().trim().min(1).max(120).optional(),
  field: z.enum(["email", "sender", "recipient", "title", "content"]).optional(),
  matchField: z.enum(["email", "sender", "recipient", "title", "content"]).optional(),
  operator: z
    .enum(["contains", "exact", "starts_with", "ends_with", "*", "wildcard", "regex"])
    .optional(),
  matchOperator: z
    .enum(["contains", "exact", "starts_with", "ends_with", "*", "wildcard", "regex"])
    .optional(),
  pattern: z.string().min(1).max(512).optional(),
  matchValue: z.string().min(1).max(512).optional(),
  action: z.enum(["folder", "move_folder", "spam", "trash", "label", "archive"]).optional(),
  targetFolderId: z.string().max(128).nullable().optional(),
  actionTarget: z.string().max(128).nullable().optional(),
  priority: z.number().int().min(0).max(1000).optional(),
  enabled: z.boolean().optional(),
});

export type UpdateMailboxRuleInput = z.infer<typeof updateMailboxRuleSchema>;

export const updateDomainRuleSchema = z.object({
  field: z.enum(["sender", "recipient"]).optional(),
  matchField: z.enum(["sender", "recipient"]).optional(),
  operator: z
    .enum(["contains", "exact", "starts_with", "ends_with", "*", "wildcard", "regex"])
    .optional(),
  matchOperator: z
    .enum(["contains", "exact", "starts_with", "ends_with", "*", "wildcard", "regex"])
    .optional(),
  pattern: z.string().min(1).max(512).optional(),
  matchValue: z.string().min(1).max(512).optional(),
  action: z.enum(["reject", "forward", "store"]).optional(),
  rejectReason: z.string().max(200).nullable().optional(),
  forwardTo: z.string().email().max(254).nullable().optional(),
  actionTarget: z.string().max(254).nullable().optional(),
  keepCopy: z.boolean().optional(),
  targetMailboxId: idSchema.nullable().optional(),
  priority: z.number().int().min(0).max(1000).optional(),
  enabled: z.boolean().optional(),
});

export type UpdateDomainRuleInput = z.infer<typeof updateDomainRuleSchema>;

export const createMailboxForwardingSchema = z.object({
  forwardToEmail: z.string().email().max(254),
  keepCopy: z.boolean().default(true),
});

export type CreateMailboxForwardingInput = z.infer<typeof createMailboxForwardingSchema>;

export const verifyMailboxForwardingSchema = z.object({
  token: z.string().trim().min(8).max(256),
});

export type VerifyMailboxForwardingInput = z.infer<typeof verifyMailboxForwardingSchema>;

export const mailRsvpSchema = z.object({
  status: z.enum(["accepted", "tentative", "declined"]),
  comment: z.string().max(1000).optional(),
});

export type MailRsvpInput = z.infer<typeof mailRsvpSchema>;

export interface DomainRuleView {
  id: string;
  domainId: string;
  name: string;
  field: "sender" | "recipient";
  operator: RuleOperator;
  pattern: string;
  action: "reject" | "forward" | "store";
  rejectReason: string | null;
  forwardTo: string | null;
  keepCopy: boolean;
  targetMailboxId: string | null;
  priority: number;
  enabled: boolean;
  hitCount: number;
  lastMatchedAt: string | null;
}

export interface MailboxRuleView {
  id: string;
  mailboxId: string;
  name: string;
  field: "email" | "sender" | "recipient" | "title" | "content";
  operator: RuleOperator;
  pattern: string;
  action: "move_folder" | "spam" | "trash";
  targetFolderId: string | null;
  priority: number;
  enabled: boolean;
  hitCount: number;
  lastMatchedAt: string | null;
}

// Email Templates, OOO Auto-Reply & Signatures

export const createEmailTemplateSchema = z.object({
  mailboxId: idSchema.optional(),
  name: z.string().trim().min(1).max(120),
  subject: z.string().max(MAIL_LIMITS.maxSubjectLength).default(""),
  textBody: z.string().max(MAIL_LIMITS.maxBodyLength),
  htmlBody: z.string().max(MAIL_LIMITS.maxBodyLength).optional(),
});

export type CreateEmailTemplateInput = z.infer<typeof createEmailTemplateSchema>;

export const updateEmailTemplateSchema = createEmailTemplateSchema
  .omit({ mailboxId: true })
  .partial();

export type UpdateEmailTemplateInput = z.infer<typeof updateEmailTemplateSchema>;

export interface EmailTemplateView {
  id: string;
  mailboxId: string | null;
  name: string;
  subject: string;
  textBody: string;
  htmlBody?: string;
  updatedAt: string;
}

export const oooSettingsSchema = z
  .object({
    mailboxId: idSchema,
    enabled: z.boolean(),
    subject: z.string().max(MAIL_LIMITS.maxSubjectLength),
    textBody: z.string().max(50_000),
    htmlBody: z.string().max(50_000).optional(),
    startsAt: isoDateTimeSchema.optional(),
    endsAt: isoDateTimeSchema.optional(),
    externalRepliesEnabled: z.boolean().default(true),
  })
  .superRefine((data, ctx) => {
    if (data.startsAt && data.endsAt && Date.parse(data.endsAt) <= Date.parse(data.startsAt)) {
      ctx.addIssue({
        code: "custom",
        message: "endsAt must be after startsAt",
        path: ["endsAt"],
      });
    }
  });

export type OooSettingsInput = z.infer<typeof oooSettingsSchema>;

export interface OooSettingsView {
  mailboxId: string;
  enabled: boolean;
  subject: string;
  textBody: string;
  htmlBody?: string;
  startsAt: string | null;
  endsAt: string | null;
  externalRepliesEnabled: boolean;
  updatedAt: string;
}

export const signatureSettingsSchema = z.object({
  mailboxId: idSchema,
  enabled: z.boolean().default(true),
  textBody: z.string().max(MAIL_LIMITS.maxSignatureLength),
  htmlBody: z.string().max(MAIL_LIMITS.maxSignatureLength).optional(),
  appendOnReplies: z.boolean().default(true),
});

export type SignatureSettingsInput = z.infer<typeof signatureSettingsSchema>;

export interface SignatureSettingsView {
  mailboxId: string;
  enabled: boolean;
  textBody: string;
  htmlBody?: string;
  appendOnReplies: boolean;
  updatedAt: string;
}

// Personal Contacts, Sender Blocklist & Distribution Lists

export const upsertPersonalContactSchema = z.object({
  email: z.string().email().max(254),
  displayName: z.string().trim().max(120).default(""),
  notes: z.string().max(1000).optional(),
  allowGravatar: z.boolean().default(false),
});

export type UpsertPersonalContactInput = z.infer<typeof upsertPersonalContactSchema>;

export interface PersonalContactView {
  id: string;
  email: string;
  displayName: string;
  notes: string | null;
  allowGravatar: boolean;
  autoCollected: boolean;
  updatedAt: string;
}

export const blockSenderSchema = z.object({
  mailboxId: idSchema.optional(),
  addressOrDomain: z.union([z.string().email().max(254), domainNameSchema]),
  reason: z.string().max(200).optional(),
});

export type BlockSenderInput = z.infer<typeof blockSenderSchema>;

export interface BlockedSenderView {
  id: string;
  addressOrDomain: string;
  reason: string | null;
  createdAt: string;
}

export const distributionListVisibilitySchema = z.enum(["owner", "members", "organization"]);
export const distributionListSendPolicySchema = z.enum(["senders", "organization", "public"]);

export const createDistributionListSchema = z.object({
  domainId: idSchema,
  localPart: localPartSchema,
  displayName: z.string().trim().min(1).max(120),
  description: z.string().max(300).default(""),
  visibility: distributionListVisibilitySchema.default("members"),
  sendPolicy: distributionListSendPolicySchema.default("organization"),
  memberAddresses: z
    .array(z.string().email().max(254))
    .max(MAIL_LIMITS.maxDistributionListMembers)
    .default([]),
  allowedSenders: z
    .array(z.string().email().max(254))
    .max(MAIL_LIMITS.maxDistributionListMembers)
    .default([]),
});

export type CreateDistributionListInput = z.infer<typeof createDistributionListSchema>;

export const updateDistributionListSchema = createDistributionListSchema
  .omit({ domainId: true, localPart: true })
  .partial();

export type UpdateDistributionListInput = z.infer<typeof updateDistributionListSchema>;

export interface DistributionListView {
  id: string;
  address: string;
  displayName: string;
  description: string;
  visibility: z.infer<typeof distributionListVisibilitySchema>;
  sendPolicy: z.infer<typeof distributionListSendPolicySchema>;
  memberCount: number;
  createdAt: string;
  updatedAt: string;
}
