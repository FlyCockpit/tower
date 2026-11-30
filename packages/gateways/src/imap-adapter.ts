/**
 * Clean-room stateless IMAP4rev1 command parser, namespace mapper, and
 * JMAP (RFC 8620/8621) request envelope translator.
 *
 * Design guarantees:
 *  - Zero mail body storage and zero credential persistence.
 *  - Personal namespace: `INBOX`, `Sent`, `Drafts`, `Archive`, `Spam`, `Trash`, plus custom folders.
 *  - Delegated namespace: `Shared/<mailbox>/<folder>` mapped to the delegated account ID.
 */

export const IMAP_HIERARCHY_DELIMITER = "/";
export const IMAP_SHARED_PREFIX = "Shared";
export const MAX_IMAP_LINE_BYTES = 8192;

export const JMAP_CORE_CAPABILITY = "urn:ietf:params:jmap:core";
export const JMAP_MAIL_CAPABILITY = "urn:ietf:params:jmap:mail";

export type JmapMailboxRole = "inbox" | "sent" | "drafts" | "archive" | "junk" | "trash";

const SYSTEM_IMAP_TO_ROLE: Record<string, { role: JmapMailboxRole; canonical: string }> = {
  inbox: { role: "inbox", canonical: "INBOX" },
  sent: { role: "sent", canonical: "Sent" },
  drafts: { role: "drafts", canonical: "Drafts" },
  archive: { role: "archive", canonical: "Archive" },
  spam: { role: "junk", canonical: "Spam" },
  junk: { role: "junk", canonical: "Spam" },
  trash: { role: "trash", canonical: "Trash" },
};

const ROLE_TO_IMAP_NAME: Record<JmapMailboxRole, string> = {
  inbox: "INBOX",
  sent: "Sent",
  drafts: "Drafts",
  archive: "Archive",
  junk: "Spam",
  trash: "Trash",
};

const IMAP_FLAG_TO_JMAP_KEYWORD: Record<string, string> = {
  "\\seen": "$seen",
  "\\flagged": "$flagged",
  "\\answered": "$answered",
  "\\draft": "$draft",
  "\\deleted": "$deleted",
  $forwarded: "$forwarded",
};

export class ImapProtocolError extends Error {
  readonly code: "syntax" | "invalid_mailbox" | "unsupported" | "missing_context";

  constructor(
    code: "syntax" | "invalid_mailbox" | "unsupported" | "missing_context",
    message: string,
  ) {
    super(message);
    this.name = "ImapProtocolError";
    this.code = code;
  }
}

export interface ResolvedImapMailbox {
  scope: "personal" | "shared";
  /** Delegated mailbox identifier (e.g. `team@acme.com`) when `scope === "shared"`. */
  delegatedMailbox?: string;
  /** Standard JMAP role if the folder maps to a system mailbox; null for custom folders. */
  role: JmapMailboxRole | null;
  /** Folder path within the target mailbox (e.g. `INBOX`, `Sent`, `Projects/Q4`). */
  folderPath: string;
  /** Normalized IMAP wire name (e.g. `Shared/team@acme.com/Sent` or `INBOX`). */
  imapName: string;
}

function assertSafePathSegments(segments: string[], rawName: string): void {
  if (segments.length === 0) {
    throw new ImapProtocolError("invalid_mailbox", `Mailbox name "${rawName}" is empty.`);
  }
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      throw new ImapProtocolError(
        "invalid_mailbox",
        `Mailbox name "${rawName}" contains an invalid path segment.`,
      );
    }
    for (let i = 0; i < seg.length; i++) {
      const code = seg.charCodeAt(i);
      if (code <= 0x1f || code === 0x7f) {
        throw new ImapProtocolError(
          "invalid_mailbox",
          "Mailbox name contains forbidden control characters.",
        );
      }
    }
  }
}

function resolveFolderPath(segments: string[]): {
  role: JmapMailboxRole | null;
  folderPath: string;
} {
  if (segments.length === 1) {
    const first = segments[0] ?? "";
    const system = SYSTEM_IMAP_TO_ROLE[first.toLowerCase()];
    if (system) {
      return { role: system.role, folderPath: system.canonical };
    }
  }
  return { role: null, folderPath: segments.join(IMAP_HIERARCHY_DELIMITER) };
}

/**
 * Maps an IMAP mailbox name into either the personal namespace or `Shared/<mailbox>/...`.
 */
export function parseImapMailboxName(rawName: string): ResolvedImapMailbox {
  const trimmed = rawName.trim();
  if (!trimmed || trimmed.length > 512) {
    throw new ImapProtocolError("invalid_mailbox", "Mailbox name must be 1..512 characters.");
  }
  if (trimmed.startsWith("/") || trimmed.endsWith("/")) {
    throw new ImapProtocolError(
      "invalid_mailbox",
      `Mailbox name "${rawName}" must not start or end with "/".`,
    );
  }

  const segments = trimmed.split(IMAP_HIERARCHY_DELIMITER);
  assertSafePathSegments(segments, rawName);

  const head = segments[0] ?? "";
  if (head.toLowerCase() === IMAP_SHARED_PREFIX.toLowerCase()) {
    if (segments.length < 2) {
      throw new ImapProtocolError(
        "invalid_mailbox",
        'Shared mailbox path must include a delegated mailbox (e.g. "Shared/team@example.com/INBOX").',
      );
    }
    const delegatedMailbox = (segments[1] ?? "").toLowerCase();
    if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(delegatedMailbox)) {
      throw new ImapProtocolError(
        "invalid_mailbox",
        `Invalid delegated mailbox identifier "${segments[1] ?? ""}" under Shared/.`,
      );
    }
    const innerSegments = segments.length === 2 ? ["INBOX"] : segments.slice(2);
    const resolved = resolveFolderPath(innerSegments);
    return {
      scope: "shared",
      delegatedMailbox,
      role: resolved.role,
      folderPath: resolved.folderPath,
      imapName: `${IMAP_SHARED_PREFIX}/${delegatedMailbox}/${resolved.folderPath}`,
    };
  }

  const resolved = resolveFolderPath(segments);
  return {
    scope: "personal",
    role: resolved.role,
    folderPath: resolved.folderPath,
    imapName: resolved.folderPath,
  };
}

/**
 * Formats a JMAP mailbox target back into its canonical IMAP4rev1 name.
 */
export function formatImapMailboxName(target: {
  scope: "personal" | "shared";
  delegatedMailbox?: string;
  role?: JmapMailboxRole | null;
  folderPath?: string;
}): string {
  const baseName = target.role
    ? ROLE_TO_IMAP_NAME[target.role]
    : (target.folderPath ?? "INBOX").trim();

  if (!baseName) {
    throw new ImapProtocolError("invalid_mailbox", "Cannot format empty mailbox folder path.");
  }

  if (target.scope === "shared") {
    const delegated = target.delegatedMailbox?.trim().toLowerCase();
    if (!delegated) {
      throw new ImapProtocolError("invalid_mailbox", "Shared mailbox requires delegatedMailbox.");
    }
    return `${IMAP_SHARED_PREFIX}/${delegated}/${baseName}`;
  }
  return baseName;
}

export type ImapCommandName =
  | "CAPABILITY"
  | "NOOP"
  | "LOGOUT"
  | "NAMESPACE"
  | "LOGIN"
  | "LIST"
  | "LSUB"
  | "SELECT"
  | "EXAMINE"
  | "STATUS"
  | "FETCH"
  | "SEARCH"
  | "STORE"
  | "COPY"
  | "MOVE"
  | "EXPUNGE"
  | "IDLE";

export interface ParsedImapCommand {
  tag: string;
  command: ImapCommandName;
  uidMode: boolean;
  args: string[];
  /** True when arguments contained transient auth credentials (never log raw args). */
  containsSecret: boolean;
}

const SUPPORTED_COMMANDS = new Set<ImapCommandName>([
  "CAPABILITY",
  "NOOP",
  "LOGOUT",
  "NAMESPACE",
  "LOGIN",
  "LIST",
  "LSUB",
  "SELECT",
  "EXAMINE",
  "STATUS",
  "FETCH",
  "SEARCH",
  "STORE",
  "COPY",
  "MOVE",
  "EXPUNGE",
  "IDLE",
]);

const UID_CAPABLE_COMMANDS = new Set<ImapCommandName>(["FETCH", "SEARCH", "STORE", "COPY", "MOVE"]);

/**
 * Tokenizes an IMAP4rev1 command line, preserving parenthesized groups and quoted strings.
 */
function tokenizeImapLine(line: string): string[] {
  const tokens: string[] = [];
  let i = 0;

  while (i < line.length) {
    while (i < line.length && line[i] === " ") i++;
    if (i >= line.length) break;

    const ch = line[i];
    if (ch === '"') {
      i++;
      let value = "";
      let closed = false;
      while (i < line.length) {
        const cur = line[i];
        if (cur === "\\") {
          if (i + 1 >= line.length) {
            throw new ImapProtocolError("syntax", "Unterminated escape sequence in quoted string.");
          }
          value += line[i + 1] ?? "";
          i += 2;
          continue;
        }
        if (cur === '"') {
          closed = true;
          i++;
          break;
        }
        value += cur ?? "";
        i++;
      }
      if (!closed) {
        throw new ImapProtocolError("syntax", "Unterminated quoted string in IMAP command.");
      }
      tokens.push(value);
      continue;
    }

    if (ch === "(") {
      let depth = 0;
      const start = i;
      let inQuotes = false;
      while (i < line.length) {
        const cur = line[i];
        if (cur === '"' && line[i - 1] !== "\\") {
          inQuotes = !inQuotes;
        } else if (!inQuotes) {
          if (cur === "(") depth++;
          else if (cur === ")") {
            depth--;
            if (depth === 0) {
              i++;
              break;
            }
          }
        }
        i++;
      }
      if (depth !== 0) {
        throw new ImapProtocolError("syntax", "Unbalanced parenthesis in IMAP command.");
      }
      tokens.push(line.slice(start, i));
      continue;
    }

    const start = i;
    while (i < line.length && line[i] !== " ") i++;
    tokens.push(line.slice(start, i));
  }

  return tokens;
}

/**
 * Parses a single RFC 3501 IMAP command line (`<tag> <command> [args...]`).
 */
export function parseImapCommand(rawLine: string): ParsedImapCommand {
  const stripped = rawLine.replace(/\r?\n$/, "");
  if (new TextEncoder().encode(stripped).byteLength > MAX_IMAP_LINE_BYTES) {
    throw new ImapProtocolError(
      "syntax",
      `IMAP command exceeds ${MAX_IMAP_LINE_BYTES}-byte line limit.`,
    );
  }
  if (stripped.includes("\0") || stripped.includes("\r") || stripped.includes("\n")) {
    throw new ImapProtocolError("syntax", "IMAP command contains illegal control characters.");
  }

  const tokens = tokenizeImapLine(stripped);
  if (tokens.length < 2) {
    throw new ImapProtocolError("syntax", "IMAP command requires a tag and command name.");
  }

  const tag = tokens[0] ?? "";
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(tag)) {
    throw new ImapProtocolError("syntax", `Invalid IMAP command tag "${tag}".`);
  }

  const rawCmd = (tokens[1] ?? "").toUpperCase();
  let uidMode = false;
  let commandName: string;
  let args: string[];

  if (rawCmd === "UID") {
    uidMode = true;
    const sub = (tokens[2] ?? "").toUpperCase();
    if (!UID_CAPABLE_COMMANDS.has(sub as ImapCommandName)) {
      throw new ImapProtocolError("unsupported", `Unsupported UID subcommand "${sub}".`);
    }
    commandName = sub;
    args = tokens.slice(3);
  } else {
    commandName = rawCmd;
    args = tokens.slice(2);
  }

  if (!SUPPORTED_COMMANDS.has(commandName as ImapCommandName)) {
    throw new ImapProtocolError("unsupported", `Unsupported IMAP command "${commandName}".`);
  }

  return {
    tag,
    command: commandName as ImapCommandName,
    uidMode,
    args,
    containsSecret: commandName === "LOGIN",
  };
}

export type JmapMethodCall = [method: string, args: Record<string, unknown>, callId: string];

export interface JmapRequestEnvelope {
  using: string[];
  methodCalls: JmapMethodCall[];
}

export interface ImapToJmapContext {
  /** Primary JMAP account ID for the authenticated device password. */
  accountId: string;
  /** Map of delegated mailbox address (`team@acme.com`) -> JMAP account ID. */
  sharedAccountIds?: Record<string, string>;
  /** Currently selected JMAP mailbox ID (for FETCH/SEARCH/STORE/COPY/MOVE). */
  selectedMailboxId?: string;
  /** Currently selected resolved IMAP mailbox metadata. */
  selectedMailbox?: ResolvedImapMailbox;
  /** Optional map of normalized IMAP name -> JMAP mailbox ID. */
  mailboxIdByImapName?: Record<string, string>;
  /** Optional ephemeral UID -> JMAP emailId map (kept only in memory per session). */
  emailIdsByUid?: Record<string, string>;
}

export type ImapTranslationResult =
  | {
      kind: "jmap";
      targetAccountId: string;
      resolvedMailbox?: ResolvedImapMailbox;
      envelope: JmapRequestEnvelope;
    }
  | {
      kind: "local";
      responses: string[];
      closesConnection?: boolean;
      startsEventSourceIdle?: boolean;
    };

function resolveTargetAccount(mailbox: ResolvedImapMailbox, ctx: ImapToJmapContext): string {
  if (mailbox.scope === "personal") {
    return ctx.accountId;
  }
  const delegated = mailbox.delegatedMailbox ?? "";
  const sharedId = ctx.sharedAccountIds?.[delegated];
  if (!sharedId) {
    throw new ImapProtocolError(
      "missing_context",
      `No delegated JMAP account grant for "${delegated}".`,
    );
  }
  return sharedId;
}

function buildMailboxFilter(mailbox: ResolvedImapMailbox): Record<string, unknown> {
  if (mailbox.role) {
    return { role: mailbox.role };
  }
  return { name: mailbox.folderPath };
}

function parseFetchProperties(itemsArg: string): string[] {
  const cleaned = itemsArg.replace(/^\(/, "").replace(/\)$/, "").toUpperCase();
  const props = new Set<string>(["id", "blobId", "mailboxIds", "keywords"]);
  if (cleaned.includes("ALL") || cleaned.includes("FULL") || cleaned.includes("FAST")) {
    props.add("size");
    props.add("receivedAt");
    props.add("sentAt");
    props.add("from");
    props.add("to");
    props.add("cc");
    props.add("subject");
    props.add("messageId");
  }
  if (cleaned.includes("ENVELOPE") || cleaned.includes("HEADER")) {
    props.add("sentAt");
    props.add("from");
    props.add("to");
    props.add("cc");
    props.add("replyTo");
    props.add("subject");
    props.add("inReplyTo");
    props.add("messageId");
  }
  if (cleaned.includes("RFC822.SIZE")) props.add("size");
  if (cleaned.includes("INTERNALDATE")) props.add("receivedAt");
  if (cleaned.includes("BODYSTRUCTURE")) props.add("bodyStructure");
  if (cleaned.includes("BODY[") || cleaned.includes("RFC822")) {
    props.add("textBody");
    props.add("htmlBody");
    props.add("bodyValues");
  }
  return Array.from(props);
}

function parseSearchFilter(args: string[], selectedMailboxId: string): Record<string, unknown> {
  const filter: Record<string, unknown> = { inMailbox: selectedMailboxId };
  let i = 0;
  while (i < args.length) {
    const token = (args[i] ?? "").toUpperCase();
    if (token === "ALL") {
      i++;
    } else if (token === "UNSEEN") {
      filter.notKeyword = "$seen";
      i++;
    } else if (token === "SEEN") {
      filter.hasKeyword = "$seen";
      i++;
    } else if (token === "FLAGGED") {
      filter.hasKeyword = "$flagged";
      i++;
    } else if (token === "FROM" && args[i + 1] !== undefined) {
      filter.from = args[i + 1];
      i += 2;
    } else if (token === "TO" && args[i + 1] !== undefined) {
      filter.to = args[i + 1];
      i += 2;
    } else if (token === "SUBJECT" && args[i + 1] !== undefined) {
      filter.subject = args[i + 1];
      i += 2;
    } else if (token === "TEXT" && args[i + 1] !== undefined) {
      filter.text = args[i + 1];
      i += 2;
    } else if (token === "SINCE" && args[i + 1] !== undefined) {
      filter.after = args[i + 1];
      i += 2;
    } else if (token === "BEFORE" && args[i + 1] !== undefined) {
      filter.before = args[i + 1];
      i += 2;
    } else {
      i++;
    }
  }
  return filter;
}

function parseSequenceIds(sequenceSet: string, ctx: ImapToJmapContext): string[] {
  const parts = sequenceSet
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const ids: string[] = [];
  for (const part of parts) {
    const mapped = ctx.emailIdsByUid?.[part];
    ids.push(mapped ?? `uid:${part}`);
  }
  return ids;
}

function parseStoreFlags(flagList: string): string[] {
  const inner = flagList.replace(/^\(/, "").replace(/\)$/, "").trim();
  if (!inner) return [];
  return inner
    .split(/\s+/)
    .map((flag) => IMAP_FLAG_TO_JMAP_KEYWORD[flag.toLowerCase()] ?? flag.toLowerCase());
}

/**
 * Translates a parsed IMAP4rev1 command into either a stateless JMAP RFC 8620/8621
 * request envelope or a local protocol response.
 */
export function translateImapToJmap(
  parsed: ParsedImapCommand,
  ctx: ImapToJmapContext,
): ImapTranslationResult {
  const using = [JMAP_CORE_CAPABILITY, JMAP_MAIL_CAPABILITY];

  switch (parsed.command) {
    case "CAPABILITY":
      return {
        kind: "local",
        responses: [
          "* CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN NAMESPACE UIDPLUS MOVE IDLE",
          `${parsed.tag} OK CAPABILITY completed`,
        ],
      };

    case "NOOP":
      return {
        kind: "local",
        responses: [`${parsed.tag} OK NOOP completed`],
      };

    case "LOGOUT":
      return {
        kind: "local",
        responses: [
          "* BYE Cockpit Tower IMAP gateway logging out",
          `${parsed.tag} OK LOGOUT completed`,
        ],
        closesConnection: true,
      };

    case "NAMESPACE":
      return {
        kind: "local",
        responses: [
          `* NAMESPACE (("" "${IMAP_HIERARCHY_DELIMITER}")) (("${IMAP_SHARED_PREFIX}${IMAP_HIERARCHY_DELIMITER}" "${IMAP_HIERARCHY_DELIMITER}")) NIL`,
          `${parsed.tag} OK NAMESPACE completed`,
        ],
      };

    case "IDLE":
      return {
        kind: "local",
        responses: ["+ idling"],
        startsEventSourceIdle: true,
      };

    case "LOGIN":
      throw new ImapProtocolError(
        "unsupported",
        "LOGIN must be exchanged transiently for a JMAP session via HTTP Basic auth, never translated to a JMAP method call.",
      );

    case "LIST":
    case "LSUB": {
      const methodCalls: JmapMethodCall[] = [
        [
          "Mailbox/get",
          {
            accountId: ctx.accountId,
            properties: ["id", "name", "role", "parentId", "totalEmails", "unreadEmails"],
          },
          `${parsed.tag}-primary`,
        ],
      ];
      let idx = 0;
      for (const [, sharedAccountId] of Object.entries(ctx.sharedAccountIds ?? {})) {
        methodCalls.push([
          "Mailbox/get",
          {
            accountId: sharedAccountId,
            properties: ["id", "name", "role", "parentId", "totalEmails", "unreadEmails"],
          },
          `${parsed.tag}-shared-${idx++}`,
        ]);
      }
      return {
        kind: "jmap",
        targetAccountId: ctx.accountId,
        envelope: { using, methodCalls },
      };
    }

    case "SELECT":
    case "EXAMINE":
    case "STATUS": {
      const targetName = parsed.args[0];
      if (!targetName) {
        throw new ImapProtocolError("syntax", `${parsed.command} requires a mailbox name.`);
      }
      const resolved = parseImapMailboxName(targetName);
      const targetAccountId = resolveTargetAccount(resolved, ctx);
      const queryCallId = `${parsed.tag}-mbx-q`;
      const methodCalls: JmapMethodCall[] = [
        [
          "Mailbox/query",
          {
            accountId: targetAccountId,
            filter: buildMailboxFilter(resolved),
            limit: 1,
          },
          queryCallId,
        ],
        [
          "Mailbox/get",
          {
            accountId: targetAccountId,
            "#ids": { resultOf: queryCallId, name: "Mailbox/query", path: "/ids" },
            properties: ["id", "name", "role", "totalEmails", "unreadEmails"],
          },
          `${parsed.tag}-mbx-g`,
        ],
      ];
      if (parsed.command !== "STATUS") {
        methodCalls.push([
          "Email/query",
          {
            accountId: targetAccountId,
            filter: {
              inMailbox:
                ctx.mailboxIdByImapName?.[resolved.imapName] ?? `__resolve:${resolved.imapName}`,
            },
            sort: [{ property: "receivedAt", isAscending: true }],
            limit: 500,
          },
          `${parsed.tag}-emails-q`,
        ]);
      }
      return {
        kind: "jmap",
        targetAccountId,
        resolvedMailbox: resolved,
        envelope: { using, methodCalls },
      };
    }

    case "FETCH": {
      if (!ctx.selectedMailboxId) {
        throw new ImapProtocolError("missing_context", "FETCH requires a selected mailbox.");
      }
      const seqSet = parsed.args[0];
      const items = parsed.args[1];
      if (!seqSet || !items) {
        throw new ImapProtocolError("syntax", "FETCH requires sequence set and data items.");
      }
      const targetAccountId = ctx.selectedMailbox
        ? resolveTargetAccount(ctx.selectedMailbox, ctx)
        : ctx.accountId;
      const ids = parseSequenceIds(seqSet, ctx);
      return {
        kind: "jmap",
        targetAccountId,
        resolvedMailbox: ctx.selectedMailbox,
        envelope: {
          using,
          methodCalls: [
            [
              "Email/get",
              {
                accountId: targetAccountId,
                ids,
                properties: parseFetchProperties(items),
              },
              `${parsed.tag}-fetch`,
            ],
          ],
        },
      };
    }

    case "SEARCH": {
      if (!ctx.selectedMailboxId) {
        throw new ImapProtocolError("missing_context", "SEARCH requires a selected mailbox.");
      }
      const targetAccountId = ctx.selectedMailbox
        ? resolveTargetAccount(ctx.selectedMailbox, ctx)
        : ctx.accountId;
      return {
        kind: "jmap",
        targetAccountId,
        resolvedMailbox: ctx.selectedMailbox,
        envelope: {
          using,
          methodCalls: [
            [
              "Email/query",
              {
                accountId: targetAccountId,
                filter: parseSearchFilter(parsed.args, ctx.selectedMailboxId),
                limit: 500,
              },
              `${parsed.tag}-search`,
            ],
          ],
        },
      };
    }

    case "STORE": {
      if (!ctx.selectedMailboxId) {
        throw new ImapProtocolError("missing_context", "STORE requires a selected mailbox.");
      }
      const seqSet = parsed.args[0];
      const action = (parsed.args[1] ?? "").toUpperCase();
      const flagsArg = parsed.args[2];
      if (!seqSet || !action || !flagsArg) {
        throw new ImapProtocolError("syntax", "STORE requires sequence set, action, and flags.");
      }
      const targetAccountId = ctx.selectedMailbox
        ? resolveTargetAccount(ctx.selectedMailbox, ctx)
        : ctx.accountId;
      const ids = parseSequenceIds(seqSet, ctx);
      const keywords = parseStoreFlags(flagsArg);
      const update: Record<string, Record<string, unknown>> = {};
      for (const id of ids) {
        const patch: Record<string, unknown> = {};
        if (action.startsWith("+FLAGS")) {
          for (const kw of keywords) patch[`keywords/${kw}`] = true;
        } else if (action.startsWith("-FLAGS")) {
          for (const kw of keywords) patch[`keywords/${kw}`] = null;
        } else if (action.startsWith("FLAGS")) {
          const kwMap: Record<string, boolean> = {};
          for (const kw of keywords) kwMap[kw] = true;
          patch.keywords = kwMap;
        } else {
          throw new ImapProtocolError("syntax", `Unsupported STORE action "${action}".`);
        }
        update[id] = patch;
      }
      return {
        kind: "jmap",
        targetAccountId,
        resolvedMailbox: ctx.selectedMailbox,
        envelope: {
          using,
          methodCalls: [
            ["Email/set", { accountId: targetAccountId, update }, `${parsed.tag}-store`],
          ],
        },
      };
    }

    case "COPY":
    case "MOVE": {
      if (!ctx.selectedMailboxId) {
        throw new ImapProtocolError(
          "missing_context",
          `${parsed.command} requires a selected mailbox.`,
        );
      }
      const seqSet = parsed.args[0];
      const destName = parsed.args[1];
      if (!seqSet || !destName) {
        throw new ImapProtocolError(
          "syntax",
          `${parsed.command} requires sequence set and destination mailbox.`,
        );
      }
      const destResolved = parseImapMailboxName(destName);
      const sourceAccountId = ctx.selectedMailbox
        ? resolveTargetAccount(ctx.selectedMailbox, ctx)
        : ctx.accountId;
      const destAccountId = resolveTargetAccount(destResolved, ctx);
      const destMailboxId =
        ctx.mailboxIdByImapName?.[destResolved.imapName] ?? `__resolve:${destResolved.imapName}`;
      const ids = parseSequenceIds(seqSet, ctx);

      if (sourceAccountId !== destAccountId) {
        const create: Record<string, Record<string, unknown>> = {};
        for (const id of ids) {
          create[id] = { id, mailboxIds: { [destMailboxId]: true } };
        }
        const calls: JmapMethodCall[] = [
          [
            "Email/copy",
            {
              fromAccountId: sourceAccountId,
              accountId: destAccountId,
              create,
              onSuccessDestroyOriginal: parsed.command === "MOVE",
            },
            `${parsed.tag}-${parsed.command.toLowerCase()}`,
          ],
        ];
        return {
          kind: "jmap",
          targetAccountId: destAccountId,
          resolvedMailbox: destResolved,
          envelope: { using, methodCalls: calls },
        };
      }

      const update: Record<string, Record<string, unknown>> = {};
      for (const id of ids) {
        if (parsed.command === "MOVE") {
          update[id] = { mailboxIds: { [destMailboxId]: true } };
        } else {
          update[id] = { [`mailboxIds/${destMailboxId}`]: true };
        }
      }
      return {
        kind: "jmap",
        targetAccountId: sourceAccountId,
        resolvedMailbox: destResolved,
        envelope: {
          using,
          methodCalls: [
            [
              "Email/set",
              { accountId: sourceAccountId, update },
              `${parsed.tag}-${parsed.command.toLowerCase()}`,
            ],
          ],
        },
      };
    }

    case "EXPUNGE": {
      if (!ctx.selectedMailboxId) {
        throw new ImapProtocolError("missing_context", "EXPUNGE requires a selected mailbox.");
      }
      const targetAccountId = ctx.selectedMailbox
        ? resolveTargetAccount(ctx.selectedMailbox, ctx)
        : ctx.accountId;
      const queryCallId = `${parsed.tag}-expunge-q`;
      return {
        kind: "jmap",
        targetAccountId,
        resolvedMailbox: ctx.selectedMailbox,
        envelope: {
          using,
          methodCalls: [
            [
              "Email/query",
              {
                accountId: targetAccountId,
                filter: { inMailbox: ctx.selectedMailboxId, hasKeyword: "$deleted" },
                limit: 500,
              },
              queryCallId,
            ],
            [
              "Email/set",
              {
                accountId: targetAccountId,
                "#destroy": { resultOf: queryCallId, name: "Email/query", path: "/ids" },
              },
              `${parsed.tag}-expunge-d`,
            ],
          ],
        },
      };
    }
  }
}
