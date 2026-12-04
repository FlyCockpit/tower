import { type ContractRouterClient, oc } from "@orpc/contract";
import { z } from "zod";

const baseContract = oc.errors({
  UNAUTHORIZED: { status: 401 },
  FORBIDDEN: { status: 403 },
  NOT_FOUND: { status: 404 },
  CONFLICT: { status: 409 },
  BAD_REQUEST: { status: 400 },
  SERVICE_UNAVAILABLE: { status: 503 },
});

const systemHealthOutputSchema = z.object({
  status: z.string(),
  service: z.string(),
  runtime: z.string(),
  d1Bound: z.boolean(),
  r2MailBound: z.boolean(),
  realtimeConfigured: z.boolean(),
  realtimeWs: z.boolean(),
  timestamp: z.string(),
});

const workspaceUserSchema = z.object({
  id: z.string(),
  displayName: z.string(),
  email: z.string(),
  role: z.string(),
  mfaMethods: z.array(z.string()),
});

const mailFolderSummarySchema = z
  .object({
    id: z.string(),
    name: z.string(),
    role: z.string().nullable().optional(),
    kind: z.string().optional(),
    unreadCount: z.number().optional(),
    totalCount: z.number().optional(),
  })
  .passthrough();

const mailDomainSummarySchema = z
  .object({
    id: z.string(),
    hostname: z.string(),
    status: z.string(),
    dkimSelector: z.string(),
    inboundEnabled: z.boolean(),
    outboundEnabled: z.boolean(),
    lastDnsCheckAt: z.string().nullable().optional(),
  })
  .passthrough();

const workspaceOverviewOutputSchema = z
  .object({
    appName: z.string(),
    primaryDomain: z.string(),
    user: workspaceUserSchema,
    folders: z.array(mailFolderSummarySchema),
    domains: z.array(mailDomainSummarySchema),
    unreadCount: z.number(),
    mailSetupIncomplete: z.boolean(),
    capabilities: z
      .object({
        realtimeWs: z.boolean(),
      })
      .passthrough(),
  })
  .passthrough();

const addressBookSummarySchema = z
  .object({
    id: z.string(),
    name: z.string(),
    description: z.string().nullable().optional(),
    ctag: z.string().optional(),
    access: z.string().optional(),
  })
  .passthrough();

const calendarTaskStatusSchema = z.enum(["NEEDS-ACTION", "IN-PROCESS", "COMPLETED", "CANCELLED"]);

const calendarPrivacySchema = z.enum(["default", "public", "private"]);

const mailBulkActionSchema = z.enum([
  "mark_read",
  "mark_unread",
  "star",
  "unstar",
  "move",
  "trash",
  "delete",
]);

const meetingModerationActionSchema = z.enum([
  "mute_participant",
  "remove_participant",
  "lock_room",
  "unlock_room",
  "start_recording",
  "stop_recording",
  "enable_transcription",
  "disable_transcription",
  "end_meeting",
]);

const meetingsCapabilitiesOutputSchema = z.object({
  realtimeConfigured: z.boolean(),
  recordingSupported: z.boolean(),
  transcriptionGloballyEnabled: z.boolean(),
  transcriptionModel: z.string(),
  aiBound: z.boolean(),
  idleTimeoutMinutes: z.number(),
});

export const workspaceGroupSchema = z.object({
  id: z.string(),
  displayName: z.string(),
  description: z.string(),
  externalId: z.string().nullable(),
  memberUserIds: z.array(z.string()),
  memberCount: z.number().int().nonnegative(),
  linkedDistributionListId: z.string().nullable(),
  linkedChatChannelId: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
});

export type WorkspaceGroup = z.infer<typeof workspaceGroupSchema>;

export const towerContract = {
  system: {
    health: baseContract
      .route({
        method: "GET",
        path: "/system/health",
        summary: "Unauthenticated service health and Cloudflare runtime binding probe",
        tags: ["system"],
      })
      .output(systemHealthOutputSchema),
  },

  workspace: {
    overview: baseContract
      .route({
        method: "GET",
        path: "/workspace/overview",
        summary: "Authenticated interactive workspace overview snapshot",
        tags: ["workspace"],
      })
      .output(workspaceOverviewOutputSchema),
  },

  mail: {
    domains: {
      list: baseContract
        .route({
          method: "GET",
          path: "/mail/domains",
          summary: "List configured mail domains",
          tags: ["mail"],
        })
        .output(
          z.object({
            domains: z.array(mailDomainSummarySchema),
          }),
        ),

      verifyDns: baseContract
        .route({
          method: "POST",
          path: "/mail/domains/{id}/verify-dns",
          summary: "Verify MX, SPF, DKIM, and DMARC DNS records for a mail domain",
          tags: ["mail"],
        })
        .input(
          z.object({
            id: z.string().min(1),
          }),
        )
        .output(
          z.object({
            domain: z.record(z.string(), z.unknown()),
            dns: z.record(z.string(), z.unknown()),
          }),
        ),
    },

    folders: {
      list: baseContract
        .route({
          method: "GET",
          path: "/mail/folders",
          summary: "List mailbox folders and message counts",
          tags: ["mail"],
        })
        .output(
          z.object({
            folders: z.array(mailFolderSummarySchema),
          }),
        ),
    },

    messages: {
      list: baseContract
        .route({
          method: "GET",
          path: "/mail/messages",
          summary: "List or search mailbox messages",
          tags: ["mail"],
        })
        .input(
          z.object({
            folderId: z.string().optional(),
            query: z.string().optional(),
            limit: z.coerce.number().int().min(1).max(100).default(50),
          }),
        )
        .output(
          z.object({
            messages: z.array(z.record(z.string(), z.unknown())),
            nextCursor: z.string().nullable().optional(),
          }),
        ),

      get: baseContract
        .route({
          method: "GET",
          path: "/mail/messages/{id}",
          summary: "Get a single mailbox message including full body and attachments",
          tags: ["mail"],
        })
        .input(
          z.object({
            id: z.string().min(1),
          }),
        )
        .output(
          z.object({
            mailboxId: z.string(),
            message: z.record(z.string(), z.unknown()),
          }),
        ),

      update: baseContract
        .route({
          method: "PATCH",
          path: "/mail/messages/{id}",
          summary: "Update mailbox message read, starred, folder, or snooze state",
          tags: ["mail"],
        })
        .input(
          z.object({
            id: z.string().min(1),
            read: z.boolean().optional(),
            starred: z.boolean().optional(),
            folderId: z.string().nullable().optional(),
            snoozedUntil: z.string().nullable().optional(),
          }),
        )
        .output(
          z.object({
            message: z.record(z.string(), z.unknown()),
            folders: z.array(mailFolderSummarySchema),
          }),
        ),

      bulk: baseContract
        .route({
          method: "POST",
          path: "/mail/messages/bulk",
          summary: "Apply a bulk flag, folder, trash, or delete mutation to mailbox messages",
          tags: ["mail"],
        })
        .input(
          z.object({
            messageIds: z.array(z.string().min(1)).min(1).max(100),
            action: mailBulkActionSchema,
            folderId: z.string().nullable().optional(),
          }),
        )
        .output(
          z.object({
            processedIds: z.array(z.string()),
            skippedIds: z.array(z.string()),
            folders: z.array(mailFolderSummarySchema),
          }),
        ),
    },

    drafts: {
      list: baseContract
        .route({
          method: "GET",
          path: "/mail/drafts",
          summary: "List mailbox drafts",
          tags: ["mail"],
        })
        .output(
          z.object({
            mailboxId: z.string(),
            drafts: z.array(z.record(z.string(), z.unknown())),
          }),
        ),

      save: baseContract
        .route({
          method: "POST",
          path: "/mail/drafts",
          summary: "Create or update a mailbox draft",
          tags: ["mail"],
        })
        .input(
          z.object({
            id: z.string().min(1).optional(),
            to: z.array(z.string()).optional(),
            cc: z.array(z.string()).optional(),
            bcc: z.array(z.string()).optional(),
            subject: z.string().max(998).optional(),
            bodyText: z.string().optional(),
            bodyHtml: z.string().nullable().optional(),
            inReplyTo: z.string().nullable().optional(),
          }),
        )
        .output(
          z.object({
            draft: z.record(z.string(), z.unknown()),
          }),
        ),

      delete: baseContract
        .route({
          method: "DELETE",
          path: "/mail/drafts/{id}",
          summary: "Delete a mailbox draft",
          tags: ["mail"],
        })
        .input(
          z.object({
            id: z.string().min(1),
          }),
        )
        .output(
          z.object({
            deleted: z.boolean(),
            id: z.string(),
          }),
        ),
    },
  },

  contacts: {
    addressBooks: {
      list: baseContract
        .route({
          method: "GET",
          path: "/contacts/address-books",
          summary: "List accessible CardDAV address books",
          tags: ["contacts"],
        })
        .output(
          z.object({
            addressBooks: z.array(addressBookSummarySchema),
          }),
        ),

      create: baseContract
        .route({
          method: "POST",
          path: "/contacts/address-books",
          summary: "Create a new CardDAV address book",
          tags: ["contacts"],
        })
        .input(
          z.object({
            name: z.string().trim().min(1).max(120),
            description: z.string().max(500).optional(),
          }),
        )
        .output(
          z.object({
            addressBook: z.record(z.string(), z.unknown()),
          }),
        ),

      update: baseContract
        .route({
          method: "PATCH",
          path: "/contacts/address-books/{id}",
          summary: "Update a CardDAV address book",
          tags: ["contacts"],
        })
        .input(
          z.object({
            id: z.string().min(1),
            name: z.string().trim().min(1).max(120).optional(),
            description: z.string().max(500).optional(),
          }),
        )
        .output(
          z.object({
            addressBook: z.record(z.string(), z.unknown()),
          }),
        ),

      delete: baseContract
        .route({
          method: "DELETE",
          path: "/contacts/address-books/{id}",
          summary: "Delete a CardDAV address book",
          tags: ["contacts"],
        })
        .input(
          z.object({
            id: z.string().min(1),
          }),
        )
        .output(
          z.object({
            deleted: z.boolean(),
            id: z.string(),
          }),
        ),
    },

    cards: {
      list: baseContract
        .route({
          method: "GET",
          path: "/contacts/address-books/{bookId}/cards",
          summary: "List contact cards in an address book",
          tags: ["contacts"],
        })
        .input(
          z.object({
            bookId: z.string().min(1),
            q: z.string().optional(),
          }),
        )
        .output(
          z.object({
            cards: z.array(z.record(z.string(), z.unknown())),
          }),
        ),

      create: baseContract
        .route({
          method: "POST",
          path: "/contacts/address-books/{bookId}/cards",
          summary: "Create a contact card in an address book",
          tags: ["contacts"],
        })
        .input(
          z.object({
            bookId: z.string().min(1),
            fullName: z.string().trim().min(1).max(200),
            email: z.string().max(320).optional(),
            phone: z.string().max(64).optional(),
            organization: z.string().max(200).optional(),
            title: z.string().max(200).optional(),
            notes: z.string().max(2000).optional(),
          }),
        )
        .output(
          z.object({
            card: z.record(z.string(), z.unknown()),
          }),
        ),

      update: baseContract
        .route({
          method: "PATCH",
          path: "/contacts/address-books/{bookId}/cards/{cardId}",
          summary: "Update a contact card in an address book",
          tags: ["contacts"],
        })
        .input(
          z.object({
            bookId: z.string().min(1),
            cardId: z.string().min(1),
            fullName: z.string().trim().min(1).max(200).optional(),
            email: z.string().max(320).optional(),
            phone: z.string().max(64).optional(),
            organization: z.string().max(200).optional(),
            title: z.string().max(200).optional(),
            notes: z.string().max(2000).optional(),
          }),
        )
        .output(
          z.object({
            card: z.record(z.string(), z.unknown()),
          }),
        ),

      delete: baseContract
        .route({
          method: "DELETE",
          path: "/contacts/address-books/{bookId}/cards/{cardId}",
          summary: "Delete a contact card from an address book",
          tags: ["contacts"],
        })
        .input(
          z.object({
            bookId: z.string().min(1),
            cardId: z.string().min(1),
          }),
        )
        .output(
          z.object({
            deleted: z.boolean(),
            cardId: z.string(),
          }),
        ),
    },

    personal: {
      list: baseContract
        .route({
          method: "GET",
          path: "/contacts/personal",
          summary: "List personal contacts for the authenticated user",
          tags: ["contacts"],
        })
        .input(
          z.object({
            q: z.string().optional(),
          }),
        )
        .output(
          z.object({
            contacts: z.array(z.record(z.string(), z.unknown())),
          }),
        ),
    },
  },

  calendar: {
    calendars: {
      list: baseContract
        .route({
          method: "GET",
          path: "/calendar/calendars",
          summary: "List accessible calendars",
          tags: ["calendar"],
        })
        .output(
          z.object({
            calendars: z.array(z.record(z.string(), z.unknown())),
          }),
        ),

      create: baseContract
        .route({
          method: "POST",
          path: "/calendar/calendars",
          summary: "Create a new calendar",
          tags: ["calendar"],
        })
        .input(
          z.object({
            name: z.string().trim().min(1).max(120),
            color: z.string().max(32).optional(),
            description: z.string().max(500).optional(),
            timezone: z.string().max(100).optional(),
          }),
        )
        .output(
          z.object({
            calendar: z.record(z.string(), z.unknown()),
          }),
        ),

      update: baseContract
        .route({
          method: "PATCH",
          path: "/calendar/calendars/{id}",
          summary: "Update calendar metadata",
          tags: ["calendar"],
        })
        .input(
          z.object({
            id: z.string().min(1),
            name: z.string().trim().min(1).max(120).optional(),
            color: z.string().max(32).optional(),
            description: z.string().max(500).optional(),
            timezone: z.string().max(100).optional(),
          }),
        )
        .output(
          z.object({
            calendar: z.record(z.string(), z.unknown()),
          }),
        ),

      delete: baseContract
        .route({
          method: "DELETE",
          path: "/calendar/calendars/{id}",
          summary: "Delete a calendar",
          tags: ["calendar"],
        })
        .input(
          z.object({
            id: z.string().min(1),
          }),
        )
        .output(
          z.object({
            deleted: z.boolean(),
            id: z.string(),
          }),
        ),
    },

    events: {
      list: baseContract
        .route({
          method: "GET",
          path: "/calendar/events",
          summary: "List calendar events across accessible calendars",
          tags: ["calendar"],
        })
        .input(
          z.object({
            calendarId: z.string().optional(),
            start: z.string().optional(),
            end: z.string().optional(),
          }),
        )
        .output(
          z.object({
            events: z.array(z.record(z.string(), z.unknown())),
          }),
        ),

      create: baseContract
        .route({
          method: "POST",
          path: "/calendar/events",
          summary: "Create a calendar event",
          tags: ["calendar"],
        })
        .input(
          z.object({
            calendarId: z.string().min(1).optional(),
            title: z.string().trim().min(1).max(200),
            description: z.string().max(4000).optional(),
            location: z.string().max(300).optional(),
            startsAt: z.string().min(1),
            endsAt: z.string().min(1),
            allDay: z.boolean().optional(),
            timezone: z.string().max(100).optional(),
            rrule: z.string().max(500).nullable().optional(),
            privacy: calendarPrivacySchema.optional(),
          }),
        )
        .output(
          z.object({
            event: z.record(z.string(), z.unknown()),
          }),
        ),

      update: baseContract
        .route({
          method: "PATCH",
          path: "/calendar/events/{id}",
          summary: "Update a calendar event",
          tags: ["calendar"],
        })
        .input(
          z.object({
            id: z.string().min(1),
            title: z.string().trim().min(1).max(200).optional(),
            description: z.string().max(4000).optional(),
            location: z.string().max(300).optional(),
            startsAt: z.string().min(1).optional(),
            endsAt: z.string().min(1).optional(),
            allDay: z.boolean().optional(),
            timezone: z.string().max(100).optional(),
            rrule: z.string().max(500).nullable().optional(),
            privacy: calendarPrivacySchema.optional(),
          }),
        )
        .output(
          z.object({
            event: z.record(z.string(), z.unknown()),
          }),
        ),

      delete: baseContract
        .route({
          method: "DELETE",
          path: "/calendar/events/{id}",
          summary: "Delete a calendar event",
          tags: ["calendar"],
        })
        .input(
          z.object({
            id: z.string().min(1),
          }),
        )
        .output(
          z.object({
            deleted: z.boolean(),
            id: z.string(),
          }),
        ),
    },

    tasks: {
      list: baseContract
        .route({
          method: "GET",
          path: "/calendar/tasks",
          summary: "List CalDAV VTODO tasks across accessible calendars",
          tags: ["calendar"],
        })
        .input(
          z.object({
            calendarId: z.string().optional(),
            status: calendarTaskStatusSchema.optional(),
          }),
        )
        .output(
          z.object({
            tasks: z.array(z.record(z.string(), z.unknown())),
          }),
        ),

      create: baseContract
        .route({
          method: "POST",
          path: "/calendar/tasks",
          summary: "Create a CalDAV VTODO task",
          tags: ["calendar"],
        })
        .input(
          z.object({
            calendarId: z.string().min(1).optional(),
            summary: z.string().trim().min(1).max(300),
            description: z.string().max(4000).optional(),
            status: calendarTaskStatusSchema.optional(),
            priority: z.number().int().min(0).max(9).optional(),
            dueAt: z.string().nullable().optional(),
            percentComplete: z.number().int().min(0).max(100).optional(),
            timezone: z.string().max(100).optional(),
            rrule: z.string().max(500).nullable().optional(),
          }),
        )
        .output(
          z.object({
            task: z.record(z.string(), z.unknown()),
          }),
        ),

      update: baseContract
        .route({
          method: "PATCH",
          path: "/calendar/tasks/{id}",
          summary: "Update a CalDAV VTODO task",
          tags: ["calendar"],
        })
        .input(
          z.object({
            id: z.string().min(1),
            summary: z.string().trim().min(1).max(300).optional(),
            description: z.string().max(4000).optional(),
            status: calendarTaskStatusSchema.optional(),
            priority: z.number().int().min(0).max(9).optional(),
            dueAt: z.string().nullable().optional(),
            completedAt: z.string().nullable().optional(),
            percentComplete: z.number().int().min(0).max(100).optional(),
            timezone: z.string().max(100).optional(),
            rrule: z.string().max(500).nullable().optional(),
          }),
        )
        .output(
          z.object({
            task: z.record(z.string(), z.unknown()),
          }),
        ),

      delete: baseContract
        .route({
          method: "DELETE",
          path: "/calendar/tasks/{id}",
          summary: "Delete a CalDAV VTODO task",
          tags: ["calendar"],
        })
        .input(
          z.object({
            id: z.string().min(1),
          }),
        )
        .output(
          z.object({
            deleted: z.boolean(),
            id: z.string(),
          }),
        ),
    },
  },

  meetings: {
    capabilities: baseContract
      .route({
        method: "GET",
        path: "/meetings/capabilities",
        summary: "Inspect Cloudflare RealtimeKit, recording, and opt-in transcription capabilities",
        tags: ["meetings"],
      })
      .output(meetingsCapabilitiesOutputSchema),

    rooms: {
      list: baseContract
        .route({
          method: "GET",
          path: "/meetings/rooms",
          summary: "List visible Cloudflare Realtime meeting rooms",
          tags: ["meetings"],
        })
        .output(
          z.object({
            rooms: z.array(z.record(z.string(), z.unknown())),
          }),
        ),

      create: baseContract
        .route({
          method: "POST",
          path: "/meetings/rooms",
          summary: "Create a Cloudflare Realtime meeting room",
          tags: ["meetings"],
        })
        .input(
          z.object({
            title: z.string().trim().min(1).max(160),
            lobbyEnabled: z.boolean().optional(),
            allowGuests: z.boolean().optional(),
            recordingEnabled: z.boolean().optional(),
            transcriptionEnabled: z.boolean().optional(),
            scheduledEndAt: z.string().nullable().optional(),
          }),
        )
        .output(
          z.object({
            room: z.record(z.string(), z.unknown()),
          }),
        ),

      leave: baseContract
        .route({
          method: "POST",
          path: "/meetings/rooms/{id}/leave",
          summary: "Leave an active meeting room and broadcast participant departure",
          tags: ["meetings"],
        })
        .input(
          z.object({
            id: z.string().min(1),
          }),
        )
        .output(
          z.object({
            ok: z.boolean(),
            meetingId: z.string(),
          }),
        ),

      participants: baseContract
        .route({
          method: "GET",
          path: "/meetings/rooms/{id}/participants",
          summary: "List meeting room participants (host, cohost, or admin)",
          tags: ["meetings"],
        })
        .input(
          z.object({
            id: z.string().min(1),
          }),
        )
        .output(
          z.object({
            meetingId: z.string(),
            participants: z.array(z.record(z.string(), z.unknown())),
          }),
        ),

      moderate: baseContract
        .route({
          method: "POST",
          path: "/meetings/rooms/{id}/moderate",
          summary: "Moderate a meeting room (lock, recording, transcription, participants, end)",
          tags: ["meetings"],
        })
        .input(
          z.object({
            id: z.string().min(1),
            action: meetingModerationActionSchema,
            targetParticipantId: z.string().min(1).optional(),
            reason: z.string().max(300).optional(),
          }),
        )
        .output(
          z.object({
            ok: z.boolean(),
            action: z.string(),
            meetingId: z.string(),
            targetParticipantId: z.string().optional(),
            recordingId: z.string().optional(),
            providerRevoked: z.boolean().optional(),
            locked: z.boolean(),
            recordingEnabled: z.boolean(),
            transcriptionEnabled: z.boolean(),
            status: z.string(),
            room: z.record(z.string(), z.unknown()).nullable(),
          }),
        ),

      recordings: {
        list: baseContract
          .route({
            method: "GET",
            path: "/meetings/rooms/{id}/recordings",
            summary: "List recordings for a meeting room",
            tags: ["meetings"],
          })
          .input(
            z.object({
              id: z.string().min(1),
            }),
          )
          .output(
            z.object({
              meetingId: z.string(),
              recordings: z.array(z.record(z.string(), z.unknown())),
            }),
          ),

        transcript: baseContract
          .route({
            method: "GET",
            path: "/meetings/rooms/{id}/recordings/{recordingId}/transcript",
            summary: "Read or decrypt a meeting recording transcript",
            tags: ["meetings"],
          })
          .input(
            z.object({
              id: z.string().min(1),
              recordingId: z.string().min(1),
            }),
          )
          .output(
            z.object({
              recordingId: z.string(),
              meetingId: z.string(),
              status: z.string(),
              language: z.string().nullable(),
              text: z.string().nullable(),
              summary: z.string().nullable(),
              error: z.string().nullable().optional(),
            }),
          ),

        transcribe: baseContract
          .route({
            method: "POST",
            path: "/meetings/rooms/{id}/recordings/{recordingId}/transcribe",
            summary: "Transcribe a meeting recording with Workers AI Whisper (opt-in gated)",
            tags: ["meetings"],
          })
          .input(
            z.object({
              id: z.string().min(1),
              recordingId: z.string().min(1),
              language: z.string().trim().min(2).max(16).optional(),
            }),
          )
          .output(
            z.object({
              ok: z.boolean(),
              recordingId: z.string(),
              meetingId: z.string(),
              status: z.string(),
              model: z.string(),
              language: z.string().nullable(),
              wordCount: z.number(),
              text: z.string(),
            }),
          ),
      },
    },
  },

  chat: {
    channels: {
      list: baseContract
        .route({
          method: "GET",
          path: "/chat/channels",
          summary: "List accessible chat channels and direct messages",
          tags: ["chat"],
        })
        .output(
          z.object({
            channels: z.array(z.record(z.string(), z.unknown())),
          }),
        ),

      create: baseContract
        .route({
          method: "POST",
          path: "/chat/channels",
          summary: "Create a public or private chat channel",
          tags: ["chat"],
        })
        .input(
          z.object({
            name: z.string().trim().min(1).max(80),
            slug: z.string().trim().min(1).max(80).optional(),
            description: z.string().max(1000).optional(),
            isPrivate: z.boolean().optional(),
          }),
        )
        .output(
          z.object({
            channel: z.record(z.string(), z.unknown()),
          }),
        ),
    },

    messages: {
      list: baseContract
        .route({
          method: "GET",
          path: "/chat/channels/{channelId}/messages",
          summary: "List messages in a chat channel",
          tags: ["chat"],
        })
        .input(
          z.object({
            channelId: z.string().min(1),
            threadRootId: z.string().min(1).optional(),
            limit: z.coerce.number().int().min(1).max(200).default(50),
          }),
        )
        .output(
          z.object({
            channel: z.record(z.string(), z.unknown()),
            messages: z.array(z.record(z.string(), z.unknown())),
          }),
        ),

      send: baseContract
        .route({
          method: "POST",
          path: "/chat/channels/{channelId}/messages",
          summary: "Send a message to a chat channel or thread",
          tags: ["chat"],
        })
        .input(
          z
            .object({
              channelId: z.string().min(1),
              body: z.string().max(16_000).default(""),
              parentMessageId: z.string().min(1).optional(),
              threadRootId: z.string().min(1).optional(),
              alsoSendToChannel: z.boolean().optional(),
              attachmentIds: z.array(z.string().min(1).max(64)).max(10).optional(),
            })
            .refine(
              (data) => data.body.trim().length > 0 || (data.attachmentIds?.length ?? 0) > 0,
              {
                message: "Message body or at least one attachment is required",
                path: ["body"],
              },
            ),
        )
        .output(
          z.object({
            message: z.record(z.string(), z.unknown()),
            mentionedAgentIds: z.array(z.string()),
          }),
        ),
    },
  },

  agents: {
    list: baseContract
      .route({
        method: "GET",
        path: "/agents",
        summary: "List first-class AI agent identities",
        tags: ["agents"],
      })
      .output(
        z.object({
          agents: z.array(z.record(z.string(), z.unknown())),
        }),
      ),

    create: baseContract
      .route({
        method: "POST",
        path: "/agents",
        summary: "Create a first-class AI agent identity",
        tags: ["agents"],
      })
      .input(
        z.object({
          name: z.string().trim().min(1).max(80),
          description: z.string().max(500).optional(),
          scopes: z.array(z.string().min(1)).max(32).optional(),
          webhookUrl: z.string().url().max(512).optional(),
        }),
      )
      .output(
        z.object({
          agent: z.record(z.string(), z.unknown()),
          credentialSecret: z.string().optional(),
        }),
      ),

    keys: {
      list: baseContract
        .route({
          method: "GET",
          path: "/agents/{agentId}/keys",
          summary: "List credentials and API keys for an AI agent identity",
          tags: ["agents"],
        })
        .input(
          z.object({
            agentId: z.string().min(1),
          }),
        )
        .output(
          z.object({
            agentId: z.string(),
            keys: z.array(z.record(z.string(), z.unknown())),
          }),
        ),
    },
  },

  groups: {
    list: baseContract
      .route({
        method: "GET",
        path: "/groups",
        summary: "List workspace groups and teams",
        tags: ["Groups"],
      })
      .output(
        z.object({
          groups: z.array(workspaceGroupSchema),
        }),
      ),

    create: baseContract
      .route({
        method: "POST",
        path: "/groups",
        summary: "Create a workspace group or team",
        tags: ["Groups"],
      })
      .input(
        z.object({
          displayName: z.string().trim().min(1).max(120),
          description: z.string().max(400).optional(),
          memberUserIds: z.array(z.string().min(1)).max(500).optional(),
          linkedDistributionListId: z.string().nullable().optional(),
          linkedChatChannelId: z.string().nullable().optional(),
        }),
      )
      .output(
        z.object({
          group: workspaceGroupSchema,
        }),
      ),

    update: baseContract
      .route({
        method: "PATCH",
        path: "/groups/{id}",
        summary: "Update workspace group metadata and linked resources",
        tags: ["Groups"],
      })
      .input(
        z.object({
          id: z.string().min(1),
          displayName: z.string().trim().min(1).max(120).optional(),
          description: z.string().max(400).optional(),
          linkedDistributionListId: z.string().nullable().optional(),
          linkedChatChannelId: z.string().nullable().optional(),
        }),
      )
      .output(
        z.object({
          group: workspaceGroupSchema,
        }),
      ),

    members: {
      set: baseContract
        .route({
          method: "PUT",
          path: "/groups/{id}/members",
          summary: "Replace members of a workspace group or team",
          tags: ["Groups"],
        })
        .input(
          z.object({
            id: z.string().min(1),
            memberUserIds: z.array(z.string().min(1)).max(500),
          }),
        )
        .output(
          z.object({
            group: workspaceGroupSchema,
          }),
        ),
    },

    delete: baseContract
      .route({
        method: "DELETE",
        path: "/groups/{id}",
        summary: "Delete a workspace group or team",
        tags: ["Groups"],
      })
      .input(
        z.object({
          id: z.string().min(1),
        }),
      )
      .output(
        z.object({
          deleted: z.boolean(),
          id: z.string(),
        }),
      ),
  },
};

export type TowerContract = typeof towerContract;
export type TowerRouterClient = ContractRouterClient<typeof towerContract>;
