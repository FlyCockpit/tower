import type { TowerEnvBindings } from "@tower/db";

/**
 * Lightweight preview snapshot used ONLY when running inside a Cloudflare `workerd`
 * preview without a bound `TOWER_DB` D1 database and without Node's `node:sqlite`.
 */
export function buildMemoryFallbackWorkspace(env: TowerEnvBindings) {
  const now = new Date().toISOString();
  return {
    appName: env.TOWER_APP_NAME || "Cockpit Tower",
    primaryDomain: env.TOWER_PRIMARY_DOMAIN || "tower.local",
    user: {
      id: "usr_demo_admin",
      displayName: "Tower Operator",
      email: "admin@tower.local",
      role: "super_admin",
      mfaMethods: ["passkey", "totp", "email_otp"],
    },
    mail: {
      folders: [
        { id: "inbox", name: "Inbox", kind: "system", unreadCount: 1, totalCount: 1 },
        { id: "sent", name: "Sent", kind: "system", unreadCount: 0, totalCount: 0 },
        { id: "drafts", name: "Drafts", kind: "system", unreadCount: 0, totalCount: 0 },
        { id: "archived", name: "Archive", kind: "system", unreadCount: 0, totalCount: 0 },
        { id: "spam", name: "Spam", kind: "system", unreadCount: 0, totalCount: 0 },
        { id: "trashed", name: "Trash", kind: "system", unreadCount: 0, totalCount: 0 },
      ],
      messages: [
        {
          id: "msg_preview_1",
          mailboxId: "mbx_demo_admin",
          threadId: "thr_preview_1",
          direction: "inbound",
          status: "received",
          folderId: null,
          fromName: "FlyCockpit Team",
          fromAddress: "welcome@flycockpit.dev",
          to: ["admin@tower.local"],
          cc: [],
          subject: "Welcome to Cockpit Tower (Preview Mode)",
          snippet: "Bind TOWER_DB D1 in wrangler.jsonc to activate full persistent storage.",
          textBody:
            "Bind TOWER_DB D1 in wrangler.jsonc to activate full persistent storage across mail, chat, agents, calendar, IdP, and compliance.",
          hasRemoteImages: false,
          read: false,
          starred: true,
          answered: false,
          forwarded: false,
          labels: ["important"],
          spamScore: 0,
          spamVerdict: "inbox",
          authSummary: { spf: "pass", dkim: "pass", dmarc: "pass" },
          attachments: [],
          receivedAt: now,
        },
      ],
    },
    chat: {
      channels: [
        {
          id: "chn_demo_general",
          slug: "general",
          name: "general",
          kind: "public",
          topic: "Workspace preview channel",
          unreadCount: 0,
          activeHuddleId: null,
          agents: [],
        },
      ],
      messagesByChannel: {
        chn_demo_general: [
          {
            id: "cmsg_preview_1",
            channelId: "chn_demo_general",
            threadRootId: null,
            authorId: "usr_demo_admin",
            authorName: "Tower Operator",
            authorHandle: "admin",
            authorType: "human",
            body: "Preview mode active (no TOWER_DB binding detected).",
            reactions: [],
            replyCount: 0,
            createdAt: now,
          },
        ],
      },
    },
    agents: [
      {
        id: "ag_preview_triage",
        displayName: "Triage Agent",
        handle: "triage-bot",
        description:
          "Summarizes inbox threads, drafts replies, and coordinates invites via Remote MCP.",
        sponsorName: "Tower Operator",
        mailboxAddress: "triage-bot@tower.local",
        paused: false,
        maxConsecutiveTurns: 5,
        requireApprovalForExternalMail: true,
        joinedChannels: [
          { channelId: "chn_demo_general", channelName: "#general", visibility: "mention-only" },
        ],
        transportMode: "mcp+stream",
        lastActiveAt: now,
      },
    ],
    calendarEvents: [],
    meetings: [
      {
        id: "mtg_preview_standup",
        title: "Engineering Standup & Huddle",
        provider: "cloudflare-realtimekit",
        status: "live",
        waitingRoomEnabled: true,
        allowGuests: true,
        recordingEnabled: false,
        joinUrl: "/#meetings/mtg_preview_standup",
        participants: [],
        createdAt: now,
      },
    ],
    idpApps: [
      {
        id: "app_preview_wmp",
        name: "WS Model Proxy",
        protocol: "oidc",
        launchUrl: "https://models.flycockpit.app",
        description:
          "Self-hosted LLM model relay — signs in via Cockpit Tower OIDC + Passkey/TOTP.",
        mfaPolicy: "mfa-required",
        assignedGroups: ["engineering", "admins"],
        status: "active",
      },
      {
        id: "app_preview_wssp",
        name: "WS Sandbox Proxy",
        protocol: "oidc",
        launchUrl: "https://sandbox.flycockpit.app",
        description: "Agent sandbox relay protected by Tower phishing-resistant Passkey policy.",
        mfaPolicy: "passkey-required",
        assignedGroups: ["engineering"],
        status: "active",
      },
      {
        id: "app_preview_aws",
        name: "AWS SSO / Console",
        protocol: "saml2",
        launchUrl: "https://signin.aws.amazon.com/saml",
        description: "SAML 2.0 federation with signed assertions and mandatory Passkey step-up.",
        mfaPolicy: "passkey-required",
        assignedGroups: ["admins"],
        status: "active",
      },
    ],
    push: {
      configured: Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY && env.VAPID_SUBJECT),
      vapidPublicKey: env.VAPID_PUBLIC_KEY ?? null,
      subscriptionCount: 0,
    },
    optionalGateways: {
      imapHost: env.IMAP_GATEWAY_HOST ?? null,
      smtpHost: env.SMTP_GATEWAY_HOST ?? null,
    },
    auditLog: [],
    sessions: [],
    apiKeys: [],
    domains: [],
    dlpReviews: [],
    templates: [],
    rules: [],
    labels: [],
    retentionPolicies: [],
    legalHolds: [],
  };
}
