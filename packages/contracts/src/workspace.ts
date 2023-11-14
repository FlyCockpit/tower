import { z } from "zod";
import {
  etagSchema,
  hexColorSchema,
  idSchema,
  isoDateTimeSchema,
  isSafeWebhookUrl,
  MAIL_LIMITS,
  type TowerScope,
  towerScopeSchema,
} from "./common.ts";

// Chat Channels & Messages

export const CHAT_MEDIA_LIMITS = {
  maxAttachmentBytes: 25 * 1024 * 1024,
  maxAttachmentsPerMessage: 10,
  stagedOrphanTtlMs: 24 * 60 * 60 * 1000,
} as const;

export const FILE_SHARE_LIMITS = {
  maxShareBytes: 100 * 1024 * 1024,
  mailDropSingleThresholdBytes: 10 * 1024 * 1024,
  mailDropTotalThresholdBytes: 18 * 1024 * 1024,
  maxPasscodeLength: 128,
} as const;

export const chatAttachmentKindSchema = z.enum(["image", "video", "audio", "file"]);
export type ChatAttachmentKind = z.infer<typeof chatAttachmentKindSchema>;

export interface ChatAttachmentView {
  id: string;
  channelId: string;
  filename: string;
  mimeType: string;
  kind: ChatAttachmentKind;
  sizeBytes: number;
  width: number | null;
  height: number | null;
  url: string;
}

export const chatChannelKindSchema = z.enum(["public", "private", "dm"]);
export type ChatChannelKind = z.infer<typeof chatChannelKindSchema>;

export const createChatChannelSchema = z.object({
  name: z.string().trim().min(1).max(80),
  slug: z
    .string()
    .trim()
    .min(2)
    .max(64)
    .regex(/^[a-z0-9][a-z0-9-]*$/, "Channel slug must be lowercase alphanumeric and hyphens"),
  kind: chatChannelKindSchema.default("public"),
  topic: z.string().max(250).default(""),
  description: z.string().max(1000).default(""),
  memberUserIds: z.array(idSchema).max(100).default([]),
  announcementOnly: z.boolean().default(false),
});

export type CreateChatChannelInput = z.infer<typeof createChatChannelSchema>;

export const archiveChatChannelSchema = z.object({
  channelId: idSchema,
  archived: z.boolean(),
});

export type ArchiveChatChannelInput = z.infer<typeof archiveChatChannelSchema>;

export const postChatMessageSchema = z
  .object({
    body: z.string().max(16_000).default(""),
    threadRootId: z.string().min(1).max(64).optional(),
    alsoSendToChannel: z.boolean().default(false),
    attachmentIds: z.array(z.string().min(1).max(64)).max(10).default([]),
  })
  .refine((data) => data.body.trim().length > 0 || data.attachmentIds.length > 0, {
    message: "Message body or at least one attachment is required",
    path: ["body"],
  });

export type PostChatMessageInput = z.infer<typeof postChatMessageSchema>;

export const editChatMessageSchema = z.object({
  body: z.string().min(1).max(16_000),
});

export type EditChatMessageInput = z.infer<typeof editChatMessageSchema>;

export const deleteChatMessageSchema = z.object({
  messageId: idSchema,
  reason: z.string().max(200).optional(),
});

export type DeleteChatMessageInput = z.infer<typeof deleteChatMessageSchema>;

export const chatReactionSchema = z.object({
  emoji: z.string().trim().min(1).max(64),
  action: z.enum(["add", "remove"]).default("add"),
});

export type ChatReactionInput = z.infer<typeof chatReactionSchema>;

// First-Class Agent Identities

export const agentVisibilitySchema = z.enum(["mention-only", "all-messages"]);
export type AgentVisibilityMode = z.infer<typeof agentVisibilitySchema>;

export const agentCapabilitySchema = z.enum([
  "read-only",
  "post-replies",
  "upload-files",
  "react",
  "start-calls",
  "send-external-email",
]);

export type AgentCapability = z.infer<typeof agentCapabilitySchema>;

export const createAgentIdentitySchema = z.object({
  displayName: z.string().min(2).max(80),
  handle: z
    .string()
    .min(2)
    .max(32)
    .regex(/^[a-z0-9][a-z0-9_-]*$/, "Handle must be lowercase alphanumeric, hyphen, or underscore"),
  description: z.string().max(300).default(""),
  mailboxAddress: z.string().email().optional(),
  maxConsecutiveTurns: z.number().int().min(1).max(20).default(5),
  requireApprovalForExternalMail: z.boolean().default(true),
});

export type CreateAgentIdentityInput = z.infer<typeof createAgentIdentitySchema>;

export const updateAgentIdentitySchema = z.object({
  displayName: z.string().min(2).max(80).optional(),
  description: z.string().max(300).optional(),
  sponsorUserId: idSchema.optional(),
  mailboxAddress: z.string().email().nullable().optional(),
  paused: z.boolean().optional(),
  maxConsecutiveTurns: z.number().int().min(1).max(20).optional(),
  requireApprovalForExternalMail: z.boolean().optional(),
  transportMode: z.enum(["mcp+stream", "webhook"]).optional(),
  webhookUrl: z
    .string()
    .url()
    .max(2048)
    .refine(isSafeWebhookUrl, "Agent webhook URL must be a safe HTTPS port 443 endpoint")
    .nullable()
    .optional(),
});

export type UpdateAgentIdentityInput = z.infer<typeof updateAgentIdentitySchema>;

export const createAgentIdentityCredentialSchema = z.object({
  agentId: idSchema,
  name: z.string().trim().min(1).max(120),
  kind: z.enum(["api_key", "oauth_client_credentials"]).default("api_key"),
  scopes: z.array(towerScopeSchema).min(1).max(32),
  expiresInDays: z.number().int().min(1).max(MAIL_LIMITS.maxAgentApiKeyLifetimeDays).default(90),
  collectionGrants: z.record(z.string(), z.enum(["read", "write"])).optional(),
});

export type CreateAgentIdentityCredentialInput = z.infer<
  typeof createAgentIdentityCredentialSchema
>;

export const rotateAgentIdentityCredentialSchema = z.object({
  agentId: idSchema,
  credentialId: idSchema,
  overlapHours: z.number().int().min(0).max(MAIL_LIMITS.maxRotationOverlapHours).default(24),
});

export type RotateAgentIdentityCredentialInput = z.infer<
  typeof rotateAgentIdentityCredentialSchema
>;

export interface AgentIdentityCredentialView {
  id: string;
  agentId: string;
  name: string;
  kind: "api_key" | "oauth_client_credentials";
  prefix: string;
  scopes: TowerScope[];
  expiresAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export const inviteAgentToChannelSchema = z.object({
  agentId: z.string().min(1).max(64),
  visibility: agentVisibilitySchema.default("mention-only"),
  canPost: z.boolean().default(true),
  canUploadFiles: z.boolean().default(false),
});

export type InviteAgentToChannelInput = z.infer<typeof inviteAgentToChannelSchema>;

// Calendar & Events (with ETag concurrency)

export const calendarPrivacySchema = z.enum(["default", "public", "private", "busy-only"]);
export type CalendarPrivacy = z.infer<typeof calendarPrivacySchema>;

export const createCalendarSchema = z.object({
  mailboxId: idSchema,
  name: z.string().trim().min(1).max(120),
  color: hexColorSchema.default("#4f46e5"),
  timezone: z.string().trim().min(1).max(64).default("UTC"),
  defaultPrivacy: calendarPrivacySchema.default("default"),
});

export type CreateCalendarInput = z.infer<typeof createCalendarSchema>;

export const updateCalendarSchema = createCalendarSchema.omit({ mailboxId: true }).partial();
export type UpdateCalendarInput = z.infer<typeof updateCalendarSchema>;

export interface CalendarView {
  id: string;
  mailboxId: string;
  name: string;
  color: string;
  timezone: string;
  defaultPrivacy: CalendarPrivacy;
  ctag: string;
  createdAt: string;
  updatedAt: string;
}

export const createCalendarEventSchema = z.object({
  title: z.string().min(1).max(160),
  startsAt: isoDateTimeSchema,
  endsAt: isoDateTimeSchema,
  location: z.string().max(240).default(""),
  description: z.string().max(4000).default(""),
  attendees: z.array(z.string().email()).max(50).default([]),
  attachVideoMeeting: z.boolean().default(true),
});

export type CreateCalendarEventInput = z.infer<typeof createCalendarEventSchema>;

export const updateCalendarEventSchema = z
  .object({
    etag: etagSchema,
    title: z.string().min(1).max(160).optional(),
    startsAt: isoDateTimeSchema.optional(),
    endsAt: isoDateTimeSchema.optional(),
    location: z.string().max(240).optional(),
    description: z.string().max(4000).optional(),
    attendees: z.array(z.string().email()).max(50).optional(),
    recurrenceRule: z.string().max(512).nullable().optional(),
    privacy: calendarPrivacySchema.optional(),
    hideGuestList: z.boolean().optional(),
    attachVideoMeeting: z.boolean().optional(),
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

export type UpdateCalendarEventInput = z.infer<typeof updateCalendarEventSchema>;

export const rsvpResponseSchema = z.object({
  status: z.enum(["accepted", "tentative", "declined"]),
  comment: z.string().max(500).optional(),
});

export type RsvpResponseInput = z.infer<typeof rsvpResponseSchema>;

export const freeBusyQuerySchema = z
  .object({
    calendarIds: z.array(idSchema).min(1).max(20),
    startsAt: isoDateTimeSchema,
    endsAt: isoDateTimeSchema,
  })
  .superRefine((data, ctx) => {
    if (Date.parse(data.endsAt) <= Date.parse(data.startsAt)) {
      ctx.addIssue({
        code: "custom",
        message: "endsAt must be after startsAt",
        path: ["endsAt"],
      });
    }
  });

export type FreeBusyQueryInput = z.infer<typeof freeBusyQuerySchema>;

// Address Books & vCards

export const createAddressBookSchema = z.object({
  mailboxId: idSchema,
  name: z.string().trim().min(1).max(120),
  description: z.string().max(300).default(""),
});

export type CreateAddressBookInput = z.infer<typeof createAddressBookSchema>;

export const updateAddressBookSchema = createAddressBookSchema.omit({ mailboxId: true }).partial();
export type UpdateAddressBookInput = z.infer<typeof updateAddressBookSchema>;

export interface AddressBookView {
  id: string;
  mailboxId: string;
  name: string;
  description: string;
  cardCount: number;
  ctag: string;
  createdAt: string;
  updatedAt: string;
}

export const upsertVCardSchema = z.object({
  addressBookId: idSchema,
  uid: z.string().trim().min(1).max(128).optional(),
  etag: etagSchema.optional(),
  fullName: z.string().trim().min(1).max(160),
  emails: z.array(z.string().email().max(254)).max(20).default([]),
  phones: z.array(z.string().trim().min(1).max(40)).max(20).default([]),
  organization: z.string().max(160).optional(),
  title: z.string().max(160).optional(),
  rawVCard: z.string().max(256_000).optional(),
});

export type UpsertVCardInput = z.infer<typeof upsertVCardSchema>;

export interface VCardView {
  id: string;
  addressBookId: string;
  uid: string;
  etag: string;
  fullName: string;
  emails: string[];
  phones: string[];
  organization: string | null;
  title: string | null;
  rawVCard?: string;
  updatedAt: string;
}

// Meetings (Cloudflare Realtime)

export const createMeetingSchema = z.object({
  title: z.string().min(1).max(160),
  channelId: z.string().min(1).max(64).optional(),
  calendarEventId: z.string().min(1).max(64).optional(),
  waitingRoomEnabled: z.boolean().default(true),
  allowGuests: z.boolean().default(true),
  recordingEnabled: z.boolean().default(false),
  passcode: z.string().trim().min(4).max(64).optional(),
});

export type CreateMeetingInput = z.infer<typeof createMeetingSchema>;

export const meetingModerationActionSchema = z.enum([
  "mute_participant",
  "admit_waiting",
  "deny_waiting",
  "lock_room",
  "unlock_room",
  "promote_cohost",
  "remove_participant",
  "end_meeting",
  "start_recording",
  "stop_recording",
]);

export type MeetingModerationAction = z.infer<typeof meetingModerationActionSchema>;

const PARTICIPANT_TARGETED_ACTIONS = new Set<MeetingModerationAction>([
  "mute_participant",
  "admit_waiting",
  "deny_waiting",
  "promote_cohost",
  "remove_participant",
]);

export const moderateMeetingSchema = z
  .object({
    action: meetingModerationActionSchema,
    targetParticipantId: idSchema.optional(),
    reason: z.string().max(200).optional(),
  })
  .superRefine((data, ctx) => {
    if (PARTICIPANT_TARGETED_ACTIONS.has(data.action) && !data.targetParticipantId) {
      ctx.addIssue({
        code: "custom",
        message: `targetParticipantId is required for moderation action '${data.action}'`,
        path: ["targetParticipantId"],
      });
    }
  });

export type ModerateMeetingInput = z.infer<typeof moderateMeetingSchema>;

export const meetingTokenResponseSchema = z.object({
  meetingId: idSchema,
  roomId: idSchema,
  participantId: idSchema,
  role: z.enum(["host", "cohost", "participant", "guest"]),
  provider: z.enum(["cloudflare-realtimekit", "cloudflare-sfu-turn"]),
  authToken: z.string().min(16).max(4096),
  expiresAt: isoDateTimeSchema,
  iceServers: z
    .array(
      z.object({
        urls: z.array(z.string().min(1).max(512)).min(1),
        username: z.string().max(256).optional(),
        credential: z.string().max(512).optional(),
      }),
    )
    .default([]),
  recordingActive: z.boolean().default(false),
});

export type MeetingTokenResponse = z.infer<typeof meetingTokenResponseSchema>;

// Existing Workspace View Interfaces (100% backwards-compatible)

export interface ChatChannelView {
  id: string;
  slug: string;
  name: string;
  kind: "public" | "private" | "dm";
  topic: string;
  unreadCount: number;
  activeHuddleId: string | null;
  agents: Array<{
    agentId: string;
    handle: string;
    displayName: string;
    visibility: AgentVisibilityMode;
    paused: boolean;
  }>;
}

export interface ChatMessageView {
  id: string;
  channelId: string;
  threadRootId: string | null;
  authorId: string;
  authorName: string;
  authorHandle: string;
  authorType: "human" | "agent" | "guest";
  body: string;
  attachments?: ChatAttachmentView[];
  alsoSendToChannel?: boolean;
  reactions: Array<{ emoji: string; count: number; reactedByMe: boolean }>;
  replyCount: number;
  editedAt?: string | null;
  createdAt: string;
}

// Mail Drop Expiring File Shares

export const fileShareExpiryOptionSchema = z.enum(["24h", "7d", "30d", "90d", "never"]);
export type FileShareExpiryOption = z.infer<typeof fileShareExpiryOptionSchema>;

export const fileShareStatusSchema = z.enum(["active", "expired", "revoked"]);
export type FileShareStatus = z.infer<typeof fileShareStatusSchema>;

export interface FileShareView {
  id: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  hasPasscode: boolean;
  expiresAt: string | null;
  revokedAt: string | null;
  r2DeletedAt: string | null;
  downloadCount: number;
  lastDownloadedAt: string | null;
  createdAt: string;
  status: FileShareStatus;
}

export interface FileSharePublicMetadataView {
  filename: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  hasPasscode: boolean;
  expiresAt: string | null;
  status: FileShareStatus;
}

export interface AgentIdentityView {
  id: string;
  displayName: string;
  handle: string;
  description: string;
  sponsorName: string;
  mailboxAddress: string | null;
  paused: boolean;
  maxConsecutiveTurns: number;
  requireApprovalForExternalMail: boolean;
  joinedChannels: Array<{
    channelId: string;
    channelName: string;
    visibility: AgentVisibilityMode;
  }>;
  transportMode: "mcp+stream" | "webhook";
  webhookUrl?: string | null;
  lastActiveAt: string | null;
}

export interface CalendarEventView {
  id: string;
  calendarId?: string;
  etag?: string;
  title: string;
  startsAt: string;
  endsAt: string;
  allDay?: boolean;
  timezone?: string;
  rrule?: string | null;
  exdates?: string[];
  privacy?: CalendarPrivacy;
  hideGuestList?: boolean;
  location: string;
  description: string;
  attendees: Array<{ email: string; status: "accepted" | "tentative" | "declined" | "pending" }>;
  meetingId: string | null;
  meetingUrl: string | null;
}

export interface MeetingRoomView {
  id: string;
  title: string;
  provider: "cloudflare-realtimekit" | "cloudflare-sfu-turn";
  status: "idle" | "live" | "ended";
  waitingRoomEnabled: boolean;
  allowGuests: boolean;
  recordingEnabled: boolean;
  /**
   * Whether AI transcription is enabled for the room. Carried on the view so a
   * joiner can seed the "AI transcription is active" consent notice before any
   * live `meeting.moderated` event arrives.
   */
  transcriptionEnabled?: boolean;
  locked?: boolean;
  hasPasscode?: boolean;
  joinUrl: string;
  participants: Array<{
    id: string;
    name: string;
    role: "host" | "participant" | "guest";
    audioMuted: boolean;
    videoMuted: boolean;
    screenSharing: boolean;
  }>;
  createdAt: string;
}
