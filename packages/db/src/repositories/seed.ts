import { AuthRepository } from "./auth-repo.ts";
import { CalendarMeetingRepository } from "./calendar-meeting-repo.ts";
import { ChatAgentRepository } from "./chat-agent-repo.ts";
import { IdpOpsRepository } from "./idp-ops-repo.ts";
import { MailRepository } from "./mail-repo.ts";

export interface DemoWorkspaceSeedResult {
  seeded: boolean;
  adminUserId: string;
  domainId: string;
  mailboxId: string;
  generalChannelId: string;
  opsChannelId: string;
  agentId: string;
}

/**
 * Idempotent seed helper for local preview/dev when D1 is empty.
 * Never mutates an already-populated database.
 */
export async function seedDemoWorkspace(db: D1Database): Promise<DemoWorkspaceSeedResult> {
  const auth = new AuthRepository(db);
  const mail = new MailRepository(db);
  const chat = new ChatAgentRepository(db);
  const cal = new CalendarMeetingRepository(db);
  const ops = new IdpOpsRepository(db);

  const existingCount = await auth.countUsers();
  if (existingCount > 0) {
    const users = await auth.listUsers();
    const admin = users[0];
    const domains = await mail.listDomains();
    const mailboxes = admin ? await mail.listMailboxesForUser(admin.id) : [];
    const general = await chat.getChannelBySlug("general");
    const opsChannel = await chat.getChannelBySlug("ops");
    const agent = await chat.getAgentByHandle("triage-agent");
    return {
      seeded: false,
      adminUserId: admin?.id ?? "",
      domainId: domains[0]?.id ?? "",
      mailboxId: mailboxes[0]?.id ?? "",
      generalChannelId: general?.id ?? "",
      opsChannelId: opsChannel?.id ?? "",
      agentId: agent?.id ?? "",
    };
  }

  const admin = await auth.bootstrapAdmin({
    id: "usr_demo_admin",
    email: "admin@tower.local",
    displayName: "Tower Operator",
    passwordHash: "demo:operator-bootstrap",
    recoveryEmail: "recovery@example.org",
  });

  const domain = await mail.createDomain({
    id: "dom_demo_primary",
    hostname: "tower.local",
    status: "active",
    inboundEnabled: true,
    outboundEnabled: true,
  });

  const mailbox = await mail.createMailbox({
    id: "mbx_demo_admin",
    ownerUserId: admin.id,
    domainId: domain.id,
    domainHostname: domain.hostname,
    localPart: "admin",
    displayName: "Tower Operator",
    kind: "personal",
  });

  const projectsFolder = await mail.createFolder({
    id: "fld_demo_projects",
    mailboxId: mailbox.id,
    name: "Projects",
    color: "#4f46e5",
    sortOrder: 1,
  });

  await mail.createLabel({ mailboxId: mailbox.id, name: "important", color: "#4f46e5" });
  await mail.createLabel({ mailboxId: mailbox.id, name: "triage", color: "#0ea5e9" });

  await mail.insertMessage({
    id: "msg_demo_welcome",
    mailboxId: mailbox.id,
    direction: "inbound",
    status: "received",
    fromName: "FlyCockpit Team",
    fromAddress: "welcome@flycockpit.dev",
    to: ["admin@tower.local"],
    subject: "Welcome to Cockpit Tower",
    textBody:
      "Your clean-room Cloudflare workspace is ready with Mail, Team Messaging, Agent Identities, Calendar, Video Calls, and OIDC/SAML IdP.",
    labels: ["important"],
    authSpf: "pass",
    authDkim: "pass",
    authDmarc: "pass",
    read: false,
    starred: true,
  });

  await mail.insertMessage({
    id: "msg_demo_ops",
    mailboxId: mailbox.id,
    direction: "inbound",
    status: "received",
    folderId: projectsFolder.id,
    fromName: "Release Bot",
    fromAddress: "releases@flycockpit.dev",
    to: ["admin@tower.local"],
    subject: "Weekly Deployment Checklist",
    textBody:
      "Verify D1 migrations, VAPID push subscriptions, and audit log integrity before cutover.",
    labels: ["triage"],
    authSpf: "pass",
    authDkim: "pass",
    authDmarc: "pass",
    read: false,
  });

  const general = await chat.createChannel({
    id: "chn_demo_general",
    slug: "general",
    name: "general",
    kind: "public",
    topic: "Workspace announcements and team updates",
    createdBy: admin.id,
  });

  const opsChannel = await chat.createChannel({
    id: "chn_demo_ops",
    slug: "ops",
    name: "ops",
    kind: "private",
    topic: "Operations triage & incident coordination",
    createdBy: admin.id,
  });

  const agent = await chat.createAgentIdentity({
    id: "agt_demo_triage",
    handle: "triage-agent",
    displayName: "Triage Agent",
    description: "Helps summarize ops threads and draft incident follow-ups when mentioned.",
    sponsorUserId: admin.id,
    maxConsecutiveTurns: 5,
    requireApprovalExternalMail: true,
    transportMode: "mcp+stream",
  });

  await chat.inviteAgentToChannel({
    agentId: agent.id,
    channelId: opsChannel.id,
    visibility: "mention-only",
    canPost: true,
    canUploadFiles: false,
    addedByUserId: admin.id,
  });

  await chat.postMessage({
    id: "cmsg_demo_1",
    channelId: general.id,
    authorId: admin.id,
    authorName: admin.displayName,
    authorHandle: "admin",
    authorType: "human",
    body: "Welcome to Cockpit Tower! Channels, mail, calendar, and agents share one unified workspace.",
  });

  await chat.postMessage({
    id: "cmsg_demo_2",
    channelId: opsChannel.id,
    authorId: admin.id,
    authorName: admin.displayName,
    authorHandle: "admin",
    authorType: "human",
    body: "@triage-agent please keep an eye on deployment checks in this room.",
  });

  const calendar = await cal.createCalendar({
    id: "cal_demo_primary",
    mailboxId: mailbox.id,
    ownerUserId: admin.id,
    name: "Primary",
    timezone: "UTC",
  });

  const start = new Date(Date.now() + 2 * 60 * 60 * 1000);
  const end = new Date(start.getTime() + 30 * 60 * 1000);
  const meeting = await cal.createMeetingRoom({
    id: "mtg_demo_standup",
    title: "Daily Operations Standup",
    hostUserId: admin.id,
    channelId: opsChannel.id,
    waitingRoomEnabled: false,
    allowGuests: true,
  });

  await cal.createEvent({
    id: "evt_demo_standup",
    calendarId: calendar.id,
    ownerUserId: admin.id,
    title: "Daily Operations Standup",
    startsAt: start.toISOString(),
    endsAt: end.toISOString(),
    location: `https://tower.local/meetings/${meeting.id}`,
    description: "Quick sync on deployments, mail deliverability, and open agent approvals.",
    meetingId: meeting.id,
  });

  await ops.createIdpApp({
    id: "app_demo_console",
    name: "FlyCockpit Console",
    slug: "flycockpit-console",
    description: "Downstream OIDC application authenticated via Cockpit Tower IdP.",
    protocol: "oidc",
    launchUrl: "https://console.tower.local",
    clientId: "tower-console-client",
    redirectUris: ["https://console.tower.local/callback"],
    mfaPolicy: "mfa-required",
    assignedGroups: ["admins"],
  });

  await ops.createOutboundTransport({
    id: "trn_demo_edge",
    name: "Cloudflare Edge Email",
    kind: "edge_email",
    isDefault: true,
  });

  await ops.appendAuditLog({
    actorPseudonym: "bootstrap:system",
    action: "workspace.seeded",
    target: domain.hostname,
    outcome: "success",
    metadata: { adminUserId: admin.id, mailboxId: mailbox.id },
  });

  return {
    seeded: true,
    adminUserId: admin.id,
    domainId: domain.id,
    mailboxId: mailbox.id,
    generalChannelId: general.id,
    opsChannelId: opsChannel.id,
    agentId: agent.id,
  };
}
