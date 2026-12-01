import { implement } from "@orpc/server";
import {
  type DomainDnsStatusView,
  type MailMessageView,
  type TowerScope,
  towerContract,
} from "@tower/contracts";
import {
  expandRruleOccurrences,
  type IcalRrule,
  parseIcalendar,
  parseVcard,
  verifyDomainDns,
} from "@tower/core";
import {
  type AddressBookRecord,
  type CalendarEventRecord,
  type ContactCardRecord,
  type DomainRecord,
  type MailMessageRecord,
  type MailMessageStatus,
  type MeetingRoomWithParticipants,
  nowIso,
  type TowerEnvBindings,
} from "@tower/db";
import type { Context } from "hono";
import {
  type ActorContext,
  hasScope,
  isAdminOrOwner,
  mapAgentToView,
  mapChannelToView,
  mapEventToView,
  mapMailMessageToView,
  mapMeetingToView,
  requireInteractiveSession,
  resolveAuthorizedMailbox,
  TowerHttpError,
  type TowerRepositories,
  type TowerRuntime,
} from "../context.ts";

export interface TowerOrpcContext {
  request: Request;
  honoContext: Context;
}

const WORKSPACE_DIRECTORY_LIMIT = 50;

type TowerOrpcErrorMap = {
  UNAUTHORIZED: (options?: { message?: string }) => Error;
  FORBIDDEN: (options?: { message?: string }) => Error;
  NOT_FOUND: (options?: { message?: string }) => Error;
  CONFLICT: (options?: { message?: string }) => Error;
  BAD_REQUEST: (options?: { message?: string }) => Error;
  SERVICE_UNAVAILABLE: (options?: { message?: string }) => Error;
};

function throwHttpErrorAsOrpc(err: unknown, errors: TowerOrpcErrorMap): never {
  if (err instanceof TowerHttpError) {
    switch (err.status) {
      case 400:
        throw errors.BAD_REQUEST({ message: err.message });
      case 401:
        throw errors.UNAUTHORIZED({ message: err.message });
      case 403:
        throw errors.FORBIDDEN({ message: err.message });
      case 404:
        throw errors.NOT_FOUND({ message: err.message });
      case 409:
        throw errors.CONFLICT({ message: err.message });
      default:
        throw errors.SERVICE_UNAVAILABLE({ message: err.message });
    }
  }
  throw err;
}

async function requireAuth(
  runtime: TowerRuntime,
  context: TowerOrpcContext,
  errors: TowerOrpcErrorMap,
  options: { requiredScope?: TowerScope } = {},
): Promise<{ repos: TowerRepositories; actor: ActorContext }> {
  let repos: TowerRepositories | null;
  try {
    repos = await runtime.getRepos();
  } catch (err) {
    throwHttpErrorAsOrpc(err, errors);
  }
  if (!repos) {
    throw errors.SERVICE_UNAVAILABLE({ message: "Database binding TOWER_DB is not configured" });
  }

  let actor: ActorContext | null;
  try {
    actor = await runtime.resolveActor(context.honoContext, repos, { allowDemoFallback: false });
  } catch (err) {
    throwHttpErrorAsOrpc(err, errors);
  }
  if (!actor) {
    throw errors.UNAUTHORIZED({ message: "Authentication required" });
  }

  if (options.requiredScope && !hasScope(actor, options.requiredScope)) {
    throw errors.FORBIDDEN({ message: `Missing ${options.requiredScope} scope` });
  }

  return { repos, actor };
}

function isMailAdmin(actor: ActorContext): boolean {
  return isAdminOrOwner(actor) || actor.user.role === "mail_admin";
}

function mapDomainSummary(domain: DomainRecord): Record<string, unknown> & {
  id: string;
  hostname: string;
  status: string;
  dkimSelector: string;
  inboundEnabled: boolean;
  outboundEnabled: boolean;
  lastDnsCheckAt: string | null;
} {
  let lastDnsCheckAt: string | null = null;
  if (domain.dnsAuditJson) {
    try {
      const parsed = JSON.parse(domain.dnsAuditJson) as { lastCheckedAt?: unknown };
      if (typeof parsed?.lastCheckedAt === "string") {
        lastDnsCheckAt = parsed.lastCheckedAt;
      }
    } catch {
      // Ignore malformed dnsAuditJson
    }
  }
  return {
    ...domain,
    lastDnsCheckAt,
  };
}

function formatMailMessageView(msg: MailMessageRecord): MailMessageView {
  const base = mapMailMessageToView(msg);
  return {
    ...base,
    spamReasons: msg.spamReasons,
    listUnsubscribe: msg.listUnsubscribe,
    snoozedUntil: msg.snoozedUntil,
    scheduledAt: msg.scheduledAt,
    imapUid: msg.imapUid,
    rfcMessageId: msg.rfcMessageId,
    inReplyTo: msg.inReplyTo,
    references: msg.references,
  };
}

async function authorizeAddressBookAccess(
  repos: TowerRepositories,
  actor: ActorContext,
  bookId: string,
  mode: "read" | "write",
): Promise<
  { ok: true; book: AddressBookRecord } | { ok: false; status: 403 | 404; error: string }
> {
  const book = await repos.cal.getAddressBookById(bookId);
  if (!book) {
    return { ok: false, status: 404, error: "Address book not found" };
  }

  if (actor.collectionGrants !== null) {
    const grant =
      actor.collectionGrants[`addressbook:${book.id}`] ?? actor.collectionGrants[book.id];
    const allowedByCollection =
      mode === "read" ? grant === "read" || grant === "write" : grant === "write";
    if (!allowedByCollection) {
      return { ok: false, status: 403, error: "Credential not authorized for this address book" };
    }
  }

  if (book.ownerUserId === actor.user.id) {
    return { ok: true, book };
  }

  const grantRow = await repos.db
    .prepare(
      `SELECT permission FROM address_book_grants
       WHERE address_book_id = ?
         AND (
           (grantee_type = 'user' AND grantee_id = ?)
           OR (
             grantee_type = 'group'
             AND grantee_id IN (SELECT group_id FROM scim_group_members WHERE user_id = ?)
           )
         )
       ORDER BY CASE permission WHEN 'write' THEN 1 ELSE 2 END ASC
       LIMIT 1`,
    )
    .bind(book.id, actor.user.id, actor.user.id)
    .first<{ permission: string }>();

  if (grantRow) {
    if (mode === "read" && (grantRow.permission === "read" || grantRow.permission === "write")) {
      return { ok: true, book };
    }
    if (mode === "write" && grantRow.permission === "write") {
      return { ok: true, book };
    }
  }

  return { ok: false, status: 403, error: "Address book access denied" };
}

function formatContactCardResponse(card: ContactCardRecord): Record<string, unknown> {
  let emails: string[] = card.email ? [card.email] : [];
  let phones: string[] = card.phone ? [card.phone] : [];
  let title = "";
  let organization = card.organization ?? "";
  let note = "";

  if (card.rawVcard) {
    try {
      const parsed = parseVcard(card.rawVcard);
      if (parsed.emails.length > 0) {
        emails = parsed.emails.map((e) => e.value).filter(Boolean);
      }
      if (parsed.tels.length > 0) {
        phones = parsed.tels.map((t) => t.value).filter(Boolean);
      }
      if (parsed.title !== undefined) title = parsed.title;
      if (parsed.org !== undefined && parsed.org.length > 0) organization = parsed.org;
      if (parsed.note !== undefined) note = parsed.note;
    } catch {
      // Fallback to flat DB columns if rawVcard is malformed
    }
  }

  return {
    ...card,
    email: emails[0] ?? card.email,
    phone: phones[0] ?? card.phone,
    emails,
    phones,
    organization,
    title,
    note,
  };
}

type CalendarEffectiveAccess = "owner" | "write" | "read" | "freebusy" | "none";

function rankCalendarAccess(perm: string): number {
  if (perm === "owner") return 4;
  if (perm === "write") return 3;
  if (perm === "read") return 2;
  if (perm === "freebusy") return 1;
  return 0;
}

function hasCalendarCollectionGrant(
  actor: ActorContext,
  calendarId: string,
  required: "read" | "write",
): boolean {
  if (actor.collectionGrants === null) return true;
  const candidateKeys = [calendarId, `calendar:${calendarId}`];
  for (const key of candidateKeys) {
    const grant = actor.collectionGrants[key];
    if (required === "read" && (grant === "read" || grant === "write")) {
      return true;
    }
    if (required === "write" && grant === "write") {
      return true;
    }
  }
  return false;
}

function getCalendarCollectionGrantCap(
  actor: ActorContext,
  calendarId: string,
): CalendarEffectiveAccess | null {
  if (actor.collectionGrants === null) return null;
  const candidateKeys = [calendarId, `calendar:${calendarId}`];
  let best: CalendarEffectiveAccess = "none";
  for (const key of candidateKeys) {
    const grant = actor.collectionGrants[key];
    if (grant === "write") return "write";
    if (grant === "read") best = "read";
  }
  return best;
}

async function resolveCalendarAccessLevel(
  repos: TowerRepositories,
  actor: ActorContext,
  calendarId: string,
): Promise<CalendarEffectiveAccess> {
  const cal = await repos.cal.getCalendarById(calendarId);
  if (!cal) return "none";

  let dbLevel: CalendarEffectiveAccess = "none";
  if (cal.ownerUserId === actor.user.id) {
    dbLevel = "owner";
  } else {
    const grants = await repos.cal.listCalendarGrants(calendarId);
    let bestRank = 0;
    const pickBetter = (perm: string) => {
      if (perm === "write" || perm === "read" || perm === "freebusy") {
        const r = rankCalendarAccess(perm);
        if (r > bestRank) {
          bestRank = r;
          dbLevel = perm;
        }
      }
    };

    for (const grant of grants) {
      if (grant.granteeType === "user" && grant.granteeId === actor.user.id) {
        pickBetter(grant.permission);
      }
    }

    const groupGrants = grants.filter((g) => g.granteeType === "group");
    if (groupGrants.length > 0 && bestRank < rankCalendarAccess("write")) {
      const { results } = await repos.db
        .prepare("SELECT group_id FROM scim_group_members WHERE user_id = ?")
        .bind(actor.user.id)
        .all<{ group_id: string }>();
      const memberGroupIds = new Set(results.map((r) => r.group_id));
      for (const grant of groupGrants) {
        if (memberGroupIds.has(grant.granteeId)) {
          pickBetter(grant.permission);
        }
      }
    }
  }

  const grantCap = getCalendarCollectionGrantCap(actor, calendarId);
  if (grantCap !== null) {
    if (grantCap === "none" || dbLevel === "none") return "none";
    return rankCalendarAccess(dbLevel) <= rankCalendarAccess(grantCap) ? dbLevel : grantCap;
  }

  return dbLevel;
}

function parseRruleStringToIcal(rrule: string | null | undefined): IcalRrule | undefined {
  const trimmed = rrule?.trim().replace(/^RRULE:/i, "") ?? "";
  if (!trimmed) return undefined;
  try {
    const synthetic = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "BEGIN:VEVENT",
      "UID:parse-rrule@tower.local",
      "DTSTART:20260101T000000Z",
      "DTEND:20260101T010000Z",
      `RRULE:${trimmed}`,
      "END:VEVENT",
      "END:VCALENDAR",
    ].join("\r\n");
    return parseIcalendar(synthetic).events[0]?.rrule;
  } catch {
    return undefined;
  }
}

function projectCalendarEventForViewer(
  evt: CalendarEventRecord,
  actor: ActorContext,
  options: { isOwnerOrOrganizer: boolean; isReadOnlyGrantee: boolean },
) {
  const view = mapEventToView(evt);
  if (evt.privacy === "private" && options.isReadOnlyGrantee) {
    return {
      ...view,
      title: "Private event",
      location: "",
      description: "",
      attendees: [],
      meetingId: null,
      meetingUrl: null,
    };
  }
  if (evt.hideGuestList && !options.isOwnerOrOrganizer) {
    const viewerEmail = actor.user.email.trim().toLowerCase();
    return {
      ...view,
      attendees: view.attendees.filter((a) => a.email.trim().toLowerCase() === viewerEmail),
    };
  }
  return view;
}

async function listVisibleMeetingRooms(
  repos: TowerRepositories,
  actor: ActorContext,
  limit: number,
): Promise<MeetingRoomWithParticipants[]> {
  if (isAdminOrOwner(actor)) {
    return repos.cal.listMeetingRooms({ limit });
  }
  const safeLimit = Math.min(Math.max(limit, 1), 100);
  const { results } = await repos.db
    .prepare(
      `SELECT DISTINCT m.id
       FROM meeting_rooms m
       LEFT JOIN meeting_participants p
         ON p.meeting_id = m.id AND p.user_id = ? AND p.left_at IS NULL
       WHERE m.host_user_id = ? OR p.id IS NOT NULL
       ORDER BY m.created_at DESC
       LIMIT ?`,
    )
    .bind(actor.user.id, actor.user.id, safeLimit)
    .all<{ id: string }>();

  const rooms: MeetingRoomWithParticipants[] = [];
  for (const row of results) {
    const full = await repos.cal.getMeetingRoomById(row.id);
    if (full) rooms.push(full);
  }
  return rooms;
}

async function broadcastMeetingHubEvent(
  env: TowerEnvBindings,
  meetingId: string,
  payload: Record<string, unknown>,
): Promise<void> {
  const hub = (env as Record<string, unknown>).MEETING_ROOM_HUB as
    | DurableObjectNamespace
    | undefined;
  if (!hub || typeof hub.idFromName !== "function" || typeof hub.get !== "function") {
    return;
  }
  try {
    const stub = hub.get(hub.idFromName(meetingId));
    await stub.fetch("https://meeting-hub.internal/broadcast", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        meetingId,
        ...payload,
      }),
    });
  } catch {
    // Best-effort realtime broadcast; D1 state is already persisted
  }
}

async function getVisibleChannelIdSet(
  repos: TowerRepositories,
  actor: ActorContext,
): Promise<Set<string>> {
  const channels = await repos.chat.listChannelsForUser(actor.user.id);
  const visible =
    actor.kind === "agent" && actor.agentId
      ? channels.filter((ch) => ch.agents.some((a) => a.agentId === actor.agentId))
      : channels;
  return new Set(visible.map((ch) => ch.id));
}

async function buildMailboxAddressMap(
  repos: TowerRepositories,
  mailboxIds: Array<string | null | undefined>,
): Promise<Map<string, string>> {
  const unique = Array.from(
    new Set(mailboxIds.filter((id): id is string => typeof id === "string" && id.length > 0)),
  );
  const result = new Map<string, string>();
  if (unique.length === 0) return result;
  const placeholders = unique.map(() => "?").join(",");
  const { results } = await repos.db
    .prepare(
      `SELECT m.id, m.local_part, d.hostname
       FROM mailboxes m
       INNER JOIN domains d ON d.id = m.domain_id
       WHERE m.id IN (${placeholders})`,
    )
    .bind(...unique)
    .all<{ id: string; local_part: string; hostname: string }>();
  for (const row of results) {
    result.set(row.id, `${row.local_part}@${row.hostname}`.toLowerCase());
  }
  return result;
}

export function createTowerOrpcRouter(runtime: TowerRuntime) {
  const os = implement(towerContract).$context<TowerOrpcContext>();

  return os.router({
    system: {
      health: os.system.health.handler(async () => {
        const env = runtime.getEnv();
        const envRec = env as Record<string, unknown>;
        let repos: TowerRepositories | null = null;
        try {
          repos = await runtime.getRepos();
        } catch {
          repos = null;
        }
        return {
          status: repos ? "ok" : "degraded",
          service: "flycockpit-tower",
          runtime: "cloudflare-workers",
          d1Bound: Boolean(env.TOWER_DB || repos),
          r2MailBound: Boolean(env.MAIL_BUCKET),
          realtimeConfigured: Boolean(env.CF_REALTIME_APP_ID),
          realtimeWs: Boolean(envRec.USER_REALTIME_HUB),
          timestamp: nowIso(),
        };
      }),
    },

    workspace: {
      overview: os.workspace.overview.handler(async ({ context, errors }) => {
        const { repos, actor } = await requireAuth(runtime, context, errors);
        if (!requireInteractiveSession(actor)) {
          throw errors.FORBIDDEN({
            message: "Interactive browser session required for workspace overview",
          });
        }

        const env = runtime.getEnv();
        const envRec = env as Record<string, unknown>;
        const domains = (await repos.mail.listDomains()).slice(0, WORKSPACE_DIRECTORY_LIMIT);
        const mailboxes = await repos.mail.listReadableMailboxesForUser(actor.user.id);
        const primaryMailbox = mailboxes[0] ?? null;
        const folderSummaries = primaryMailbox
          ? await repos.mail.getFolderSummaries(primaryMailbox.id)
          : [];
        const unreadCount = folderSummaries.find((f) => f.id === "inbox")?.unreadCount ?? 0;
        const mailSetupIncomplete =
          domains.length === 0 || !domains.some((d) => d.status === "active");

        const totp = await repos.auth.getTotp(actor.user.id);
        const passkeys = await repos.auth.listPasskeys(actor.user.id);
        const mfaMethods: string[] = [];
        if (passkeys.length > 0) mfaMethods.push("passkey");
        if (totp?.enabled) mfaMethods.push("totp");
        if (actor.user.recoveryEmailVerified) mfaMethods.push("email_otp");

        return {
          appName: env.TOWER_APP_NAME || "Cockpit Tower",
          primaryDomain: env.TOWER_PRIMARY_DOMAIN || domains[0]?.hostname || "tower.local",
          user: {
            id: actor.user.id,
            displayName: actor.user.displayName,
            email: actor.user.email,
            role: actor.user.role,
            mfaMethods: mfaMethods.length > 0 ? mfaMethods : ["email_otp"],
          },
          folders: folderSummaries.map((f) => ({
            ...f,
            role: f.kind === "system" ? f.id : null,
          })),
          domains: domains.map(mapDomainSummary),
          unreadCount,
          mailSetupIncomplete,
          capabilities: {
            realtimeWs: Boolean(envRec.USER_REALTIME_HUB),
          },
        };
      }),
    },

    mail: {
      domains: {
        list: os.mail.domains.list.handler(async ({ context, errors }) => {
          const { repos } = await requireAuth(runtime, context, errors);
          const domains = await repos.mail.listDomains();
          return {
            domains: domains.map(mapDomainSummary),
          };
        }),

        verifyDns: os.mail.domains.verifyDns.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "domains:manage",
          });
          if (!isMailAdmin(actor)) {
            throw errors.FORBIDDEN({ message: "Admin role and domains:manage scope required" });
          }

          const domain = await repos.mail.getDomainById(input.id);
          if (!domain) {
            throw errors.NOT_FOUND({ message: "Domain not found" });
          }

          const dnsResult = await verifyDomainDns(domain.hostname, {
            domainId: domain.id,
            dkimSelector: domain.dkimSelector,
          });

          const coreVerified =
            dnsResult.mx === "verified" &&
            dnsResult.spf === "verified" &&
            dnsResult.dmarc === "verified";
          const nextStatus = coreVerified ? "active" : domain.status;
          const nextInbound = coreVerified ? true : domain.inboundEnabled;
          const nextOutbound =
            dnsResult.spf === "verified" &&
            dnsResult.dkim === "verified" &&
            dnsResult.dmarc === "verified"
              ? true
              : domain.outboundEnabled;

          const finalView: DomainDnsStatusView = {
            ...dnsResult,
            domainId: domain.id,
            status: nextStatus,
            inboundEnabled: nextInbound,
            outboundEnabled: nextOutbound,
          };

          const updated = await repos.mail.updateDomain(domain.id, {
            status: nextStatus,
            inboundEnabled: nextInbound,
            outboundEnabled: nextOutbound,
            dnsAuditJson: JSON.stringify(finalView),
          });

          await runtime.appendAudit(
            repos,
            actor,
            "mail.domains.verify_dns",
            `domain:${domain.hostname}`,
            "ok",
            {
              status: nextStatus,
              mx: finalView.mx,
              spf: finalView.spf,
              dkim: finalView.dkim,
              dmarc: finalView.dmarc,
            },
          );

          return {
            domain: mapDomainSummary(updated ?? domain),
            dns: finalView as unknown as Record<string, unknown>,
          };
        }),
      },

      folders: {
        list: os.mail.folders.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:read",
          });
          const authMbx = await resolveAuthorizedMailbox(repos, actor, null, "read");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }
          const folders = await repos.mail.getFolderSummaries(authMbx.mailbox.id);
          return {
            folders: folders.map((f) => ({
              ...f,
              role: f.kind === "system" ? f.id : null,
            })),
          };
        }),
      },

      messages: {
        list: os.mail.messages.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "mail:read",
          });
          const authMbx = await resolveAuthorizedMailbox(repos, actor, null, "read");
          if (!authMbx.mailbox) {
            if (authMbx.status === 404) {
              throw errors.NOT_FOUND({ message: authMbx.error });
            }
            throw errors.FORBIDDEN({ message: authMbx.error });
          }
          const mailbox = authMbx.mailbox;
          const rawFolder = input.folderId?.trim() ?? "";
          const query = input.query?.trim() ?? "";
          const limit = input.limit;

          let status: MailMessageStatus | undefined;
          let statuses: MailMessageStatus[] | undefined;
          let folderId: string | null | undefined;
          let starredOnly = false;
          let snoozedOnly = false;
          let excludeSnoozed = false;
          let excludeTrashed = false;

          if (rawFolder) {
            if (rawFolder === "inbox") {
              status = "received";
              folderId = null;
              excludeSnoozed = true;
            } else if (rawFolder === "starred") {
              starredOnly = true;
              excludeTrashed = true;
            } else if (rawFolder === "snoozed") {
              snoozedOnly = true;
              excludeTrashed = true;
            } else if (rawFolder === "sent") {
              statuses = ["sent", "queued"];
            } else if (rawFolder === "queued") {
              status = "queued";
            } else if (rawFolder === "drafts") {
              status = "draft";
            } else if (rawFolder === "archive" || rawFolder === "archived") {
              status = "archived";
            } else if (rawFolder === "spam") {
              status = "spam";
            } else if (rawFolder === "trash" || rawFolder === "trashed") {
              status = "trashed";
            } else if (rawFolder !== "all") {
              folderId = rawFolder;
            }
          }

          if (query.length > 0) {
            if (!status && !statuses && folderId === undefined && !starredOnly && !snoozedOnly) {
              const results = await repos.mail.searchMessages(mailbox.id, query, {
                limit,
                includeBody: false,
              });
              return {
                messages: results.map(
                  (m) => formatMailMessageView(m) as unknown as Record<string, unknown>,
                ),
                nextCursor: null,
              };
            }
            const page = await repos.mail.listMessages({
              mailboxId: mailbox.id,
              q: query,
              status,
              statuses,
              folderId,
              starredOnly,
              snoozedOnly,
              excludeSnoozed,
              excludeTrashed,
              limit,
              includeBody: false,
            });
            return {
              messages: page.items.map(
                (m) => formatMailMessageView(m) as unknown as Record<string, unknown>,
              ),
              nextCursor: page.nextCursor,
            };
          }

          if (!rawFolder) {
            status = "received";
            folderId = null;
            excludeSnoozed = true;
          }

          const page = await repos.mail.listMessages({
            mailboxId: mailbox.id,
            status,
            statuses,
            folderId,
            starredOnly,
            snoozedOnly,
            excludeSnoozed,
            excludeTrashed,
            limit,
            includeBody: false,
          });
          return {
            messages: page.items.map(
              (m) => formatMailMessageView(m) as unknown as Record<string, unknown>,
            ),
            nextCursor: page.nextCursor,
          };
        }),
      },
    },

    contacts: {
      addressBooks: {
        list: os.contacts.addressBooks.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:read",
          });
          const allBooks = await repos.cal.listAddressBooksForUser(actor.user.id);
          const books =
            actor.collectionGrants === null
              ? allBooks
              : allBooks.filter((b) => {
                  const grant =
                    actor.collectionGrants?.[`addressbook:${b.id}`] ??
                    actor.collectionGrants?.[b.id];
                  return grant === "read" || grant === "write";
                });
          return {
            addressBooks: books.map((b) => ({
              ...b,
              access: b.ownerUserId === actor.user.id ? "owner" : "shared",
            })),
          };
        }),

        create: os.contacts.addressBooks.create.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:write",
          });
          const defaultMbx = await resolveAuthorizedMailbox(repos, actor, null, "read");
          const mailboxId = defaultMbx.mailbox ? defaultMbx.mailbox.id : null;

          const book = await repos.cal.createAddressBook({
            mailboxId,
            ownerUserId: actor.user.id,
            name: input.name,
            description: input.description ?? "",
          });

          await runtime.appendAudit(
            repos,
            actor,
            "contacts.books.create",
            `address_book:${book.id}`,
          );
          return {
            addressBook: book as unknown as Record<string, unknown>,
          };
        }),
      },

      cards: {
        list: os.contacts.cards.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:read",
          });
          const authz = await authorizeAddressBookAccess(repos, actor, input.bookId, "read");
          if (!authz.ok) {
            if (authz.status === 404) {
              throw errors.NOT_FOUND({ message: authz.error });
            }
            throw errors.FORBIDDEN({ message: authz.error });
          }

          const cards = await repos.cal.listContactCards(authz.book.id, input.q || undefined);
          return {
            cards: cards.map(formatContactCardResponse),
          };
        }),

        delete: os.contacts.cards.delete.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "contacts:write",
          });
          const authz = await authorizeAddressBookAccess(repos, actor, input.bookId, "write");
          if (!authz.ok) {
            if (authz.status === 404) {
              throw errors.NOT_FOUND({ message: authz.error });
            }
            throw errors.FORBIDDEN({ message: authz.error });
          }

          const existingRow = await repos.db
            .prepare(
              "SELECT id, uid, raw_vcard FROM contact_cards WHERE address_book_id = ? AND (id = ? OR uid = ?)",
            )
            .bind(authz.book.id, input.cardId, input.cardId)
            .first<{ id: string; uid: string; raw_vcard: string }>();

          const deleted = await repos.cal.deleteContactCard(authz.book.id, input.cardId);
          if (!deleted) {
            throw errors.NOT_FOUND({ message: "Contact card not found" });
          }

          if (existingRow) {
            await repos.mail.recordContactCardRevision({
              cardId: existingRow.id,
              addressBookId: authz.book.id,
              uid: existingRow.uid,
              rawVcard: existingRow.raw_vcard,
            });
          }

          await runtime.appendAudit(
            repos,
            actor,
            "contacts.cards.delete",
            `contact_card:${input.cardId}`,
          );
          return {
            deleted: true,
            cardId: input.cardId,
          };
        }),
      },
    },

    calendar: {
      calendars: {
        list: os.calendar.calendars.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:read",
          });
          const calendars = (await repos.cal.listCalendarsForUser(actor.user.id)).filter((cal) =>
            hasCalendarCollectionGrant(actor, cal.id, "read"),
          );
          return {
            calendars: calendars as unknown as Array<Record<string, unknown>>,
          };
        }),
      },

      events: {
        list: os.calendar.events.list.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "calendar:read",
          });

          const fromParam = input.start?.trim() || undefined;
          const toParam = input.end?.trim() || undefined;
          const shouldExpandRrule = Boolean(fromParam && toParam);
          const windowStart = fromParam || "1970-01-01T00:00:00.000Z";
          const windowEnd = toParam || "9999-12-31T23:59:59.999Z";

          const expandAndProject = (
            events: CalendarEventRecord[],
            resolveFlags: (evt: CalendarEventRecord) => {
              isOwnerOrOrganizer: boolean;
              isReadOnlyGrantee: boolean;
            },
          ): Array<Record<string, unknown>> => {
            const projected: Array<
              ReturnType<typeof projectCalendarEventForViewer> & { recurrenceId?: string }
            > = [];
            for (const evt of events) {
              const flags = resolveFlags(evt);
              const base = projectCalendarEventForViewer(evt, actor, flags);
              if (shouldExpandRrule && evt.rrule) {
                const parsedRrule = parseRruleStringToIcal(evt.rrule);
                if (parsedRrule) {
                  const occurrences = expandRruleOccurrences(
                    {
                      uid: evt.uid,
                      summary: evt.title,
                      dtstart: evt.startsAt,
                      dtend: evt.endsAt,
                      allDay: evt.allDay,
                      rrule: parsedRrule,
                      exdates: evt.exdates,
                    },
                    windowStart,
                    windowEnd,
                    500,
                  );
                  for (const occ of occurrences) {
                    projected.push({
                      ...base,
                      startsAt: occ.start,
                      endsAt: occ.end,
                      recurrenceId: occ.recurrenceId,
                    });
                    if (projected.length >= 1000) break;
                  }
                  if (projected.length >= 1000) break;
                  continue;
                }
              }
              projected.push(base);
              if (projected.length >= 1000) break;
            }
            projected.sort((a, b) =>
              String(a.startsAt ?? "").localeCompare(String(b.startsAt ?? "")),
            );
            return projected as unknown as Array<Record<string, unknown>>;
          };

          const calendarId = input.calendarId?.trim() || undefined;
          if (calendarId) {
            const accessLevel = await resolveCalendarAccessLevel(repos, actor, calendarId);
            if (rankCalendarAccess(accessLevel) < rankCalendarAccess("read")) {
              throw errors.FORBIDDEN({ message: "Access denied to requested calendar" });
            }
            const calendar = await repos.cal.getCalendarById(calendarId);
            const events = await repos.cal.listEventsInRange([calendarId], windowStart, windowEnd);
            return {
              events: expandAndProject(events, (evt) => {
                const isOwnerOrOrganizer =
                  evt.ownerUserId === actor.user.id || calendar?.ownerUserId === actor.user.id;
                const isReadOnlyGrantee =
                  !isOwnerOrOrganizer && accessLevel !== "write" && accessLevel !== "owner";
                return { isOwnerOrOrganizer, isReadOnlyGrantee };
              }),
            };
          }

          const userCalendars = (await repos.cal.listCalendarsForUser(actor.user.id)).filter(
            (cal) =>
              rankCalendarAccess(cal.permission) >= rankCalendarAccess("read") &&
              hasCalendarCollectionGrant(actor, cal.id, "read"),
          );
          if (userCalendars.length === 0) {
            return { events: [] };
          }
          const calendarMap = new Map(userCalendars.map((cal) => [cal.id, cal]));
          const events = await repos.cal.listEventsInRange(
            userCalendars.map((cal) => cal.id),
            windowStart,
            windowEnd,
          );
          return {
            events: expandAndProject(events, (evt) => {
              const cal = calendarMap.get(evt.calendarId);
              const isOwnerOrOrganizer =
                evt.ownerUserId === actor.user.id || cal?.ownerUserId === actor.user.id;
              const isReadOnlyGrantee =
                !isOwnerOrOrganizer && cal?.permission !== "write" && cal?.permission !== "owner";
              return { isOwnerOrOrganizer, isReadOnlyGrantee };
            }),
          };
        }),
      },
    },

    meetings: {
      rooms: {
        list: os.meetings.rooms.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "meetings:read",
          });
          const meetings = await listVisibleMeetingRooms(repos, actor, WORKSPACE_DIRECTORY_LIMIT);
          return {
            rooms: meetings.map(
              (room) => mapMeetingToView(room) as unknown as Record<string, unknown>,
            ),
          };
        }),

        leave: os.meetings.rooms.leave.handler(async ({ context, input, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors);
          if (!hasScope(actor, "meetings:read") && !hasScope(actor, "meetings:write")) {
            throw errors.FORBIDDEN({ message: "Missing meetings:read scope" });
          }

          const room = await repos.cal.getMeetingRoomRowOnly(input.id.trim());
          if (!room) {
            throw errors.NOT_FOUND({ message: "Meeting room not found" });
          }

          const leftParticipant = await repos.cal.leaveMeetingParticipantByIdentity(room.id, {
            userId: actor.user.id,
            participantId: null,
            guestTokenHash: null,
          });
          if (!leftParticipant) {
            throw errors.NOT_FOUND({ message: "Active meeting participant not found" });
          }

          await broadcastMeetingHubEvent(runtime.getEnv(), room.id, {
            type: "meeting.participant.left",
            participantId: leftParticipant.id,
            userId: leftParticipant.userId ?? actor.user.id,
            displayName: leftParticipant.displayName,
            role: leftParticipant.role,
          });

          await runtime.appendAudit(repos, actor, "meetings.leave", `meeting:${room.id}`, "ok", {
            participantId: leftParticipant.id,
          });

          return {
            ok: true,
            meetingId: room.id,
          };
        }),
      },
    },

    chat: {
      channels: {
        list: os.chat.channels.list.handler(async ({ context, errors }) => {
          const { repos, actor } = await requireAuth(runtime, context, errors, {
            requiredScope: "chat:read",
          });
          const channels = await repos.chat.listChannelsForUser(actor.user.id);
          const visible =
            actor.kind === "agent" && actor.agentId
              ? channels.filter((ch) => ch.agents.some((a) => a.agentId === actor.agentId))
              : channels;
          return {
            channels: visible.map(
              (ch) => mapChannelToView(ch) as unknown as Record<string, unknown>,
            ),
          };
        }),
      },
    },

    agents: {
      list: os.agents.list.handler(async ({ context, errors }) => {
        const { repos, actor } = await requireAuth(runtime, context, errors);
        const visibleChannelIds = await getVisibleChannelIdSet(repos, actor);
        const boundedAgents = (await repos.chat.listAgentIdentities()).slice(
          0,
          WORKSPACE_DIRECTORY_LIMIT,
        );

        const sponsorIds = Array.from(new Set(boundedAgents.map((a) => a.sponsorUserId)));
        const userNameMap = new Map<string, string>();
        if (sponsorIds.length > 0) {
          const placeholders = sponsorIds.map(() => "?").join(",");
          const { results: sponsorRows } = await repos.db
            .prepare(`SELECT id, display_name FROM users WHERE id IN (${placeholders})`)
            .bind(...sponsorIds)
            .all<{ id: string; display_name: string }>();
          for (const row of sponsorRows) {
            userNameMap.set(row.id, row.display_name);
          }
        }

        const mailboxAddressMap = await buildMailboxAddressMap(
          repos,
          boundedAgents.map((a) => a.mailboxId),
        );

        return {
          agents: boundedAgents.map(
            (a) =>
              mapAgentToView(
                {
                  ...a,
                  joinedChannels: a.joinedChannels.filter((jc) =>
                    visibleChannelIds.has(jc.channelId),
                  ),
                },
                userNameMap.get(a.sponsorUserId) ?? actor.user.displayName,
                a.mailboxId ? (mailboxAddressMap.get(a.mailboxId) ?? null) : null,
              ) as unknown as Record<string, unknown>,
          ),
        };
      }),
    },
  });
}

export type TowerOrpcRouter = ReturnType<typeof createTowerOrpcRouter>;
