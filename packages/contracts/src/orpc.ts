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
    },
  },

  meetings: {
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
  },
};

export type TowerContract = typeof towerContract;
export type TowerRouterClient = ContractRouterClient<typeof towerContract>;
