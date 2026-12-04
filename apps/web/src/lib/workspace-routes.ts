export type WorkspaceSectionId =
  | "mail"
  | "chat"
  | "contacts"
  | "agents"
  | "calendar"
  | "meetings"
  | "apps"
  | "settings"
  | "admin";

export type SettingsTabId = "security" | "connections" | "mail" | "links";
export type AdminTabId = "overview" | "users" | "mailboxes" | "domains" | "security" | "compliance";

export interface ParsedWorkspaceRoute {
  section: WorkspaceSectionId;
  mailFolder?: string;
  chatChannel?: string;
  settingsTab?: SettingsTabId;
  adminTab?: AdminTabId;
}

export interface LinkClickLikeEvent {
  metaKey: boolean;
  ctrlKey: boolean;
  shiftKey: boolean;
  altKey: boolean;
  button: number;
  defaultPrevented?: boolean;
}

const SIMPLE_SECTIONS = new Set<WorkspaceSectionId>([
  "contacts",
  "agents",
  "calendar",
  "meetings",
  "apps",
]);

const SETTINGS_TABS = new Set<SettingsTabId>(["security", "connections", "mail", "links"]);
const ADMIN_TABS = new Set<AdminTabId>([
  "overview",
  "users",
  "mailboxes",
  "domains",
  "security",
  "compliance",
]);

const SYSTEM_MAIL_FOLDERS = new Set([
  "inbox",
  "starred",
  "snoozed",
  "sent",
  "drafts",
  "archive",
  "archived",
  "spam",
  "trash",
  "trashed",
]);

function stripQueryAndHash(raw: string): string {
  const withoutHash = raw.split("#")[0] ?? "";
  const withoutQuery = withoutHash.split("?")[0] ?? "";
  return withoutQuery;
}

function normalizePathname(pathname: string): string {
  const clean = stripQueryAndHash(pathname).trim();
  if (!clean || clean === "/") return "/";
  const withLeadingSlash = clean.startsWith("/") ? clean : `/${clean}`;
  const trimmed = withLeadingSlash.replace(/\/+$/, "");
  return trimmed || "/";
}

function safeDecodeSegment(segment: string): string | null {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

function isValidDynamicSegment(segment: string): boolean {
  if (!segment || segment.length > 128) return false;
  if (segment === "." || segment === "..") return false;
  if (segment.includes("/") || segment.includes("\\")) return false;
  for (let i = 0; i < segment.length; i += 1) {
    const code = segment.charCodeAt(i);
    if (code <= 32 || code === 127) return false;
  }
  return true;
}

function normalizeMailFolderForState(raw: string): string {
  const lower = raw.toLowerCase();
  if (lower === "archive" || lower === "archived") return "archived";
  if (lower === "trash" || lower === "trashed") return "trashed";
  if (SYSTEM_MAIL_FOLDERS.has(lower)) return lower;
  return raw;
}

function normalizeMailFolderForPath(raw: string): string {
  const lower = raw.toLowerCase();
  if (lower === "archived" || lower === "archive") return "archive";
  if (lower === "trashed" || lower === "trash") return "trash";
  if (SYSTEM_MAIL_FOLDERS.has(lower)) return lower;
  return raw;
}

function parseSegments(segments: string[]): ParsedWorkspaceRoute | null {
  if (segments.length === 0) {
    return { section: "mail", mailFolder: "inbox" };
  }

  const rootRaw = segments[0]?.toLowerCase() ?? "";
  const root = rootRaw === "messages" ? "chat" : rootRaw;

  if (root === "mail") {
    if (segments.length === 1) {
      return { section: "mail", mailFolder: "inbox" };
    }
    if (segments.length === 2) {
      const folder = safeDecodeSegment(segments[1] ?? "");
      if (folder && isValidDynamicSegment(folder)) {
        return { section: "mail", mailFolder: normalizeMailFolderForState(folder) };
      }
    }
    return null;
  }

  if (root === "chat") {
    if (segments.length === 1) {
      return { section: "chat" };
    }
    if (segments.length === 2) {
      const channel = safeDecodeSegment(segments[1] ?? "");
      if (channel && isValidDynamicSegment(channel)) {
        return { section: "chat", chatChannel: channel };
      }
    }
    return null;
  }

  if (SIMPLE_SECTIONS.has(root as WorkspaceSectionId)) {
    if (segments.length === 1) {
      return { section: root as WorkspaceSectionId };
    }
    return null;
  }

  if (root === "settings") {
    if (segments.length === 1) {
      return { section: "settings", settingsTab: "security" };
    }
    if (segments.length === 2) {
      const tab = safeDecodeSegment(segments[1] ?? "")?.toLowerCase();
      if (tab && SETTINGS_TABS.has(tab as SettingsTabId)) {
        return { section: "settings", settingsTab: tab as SettingsTabId };
      }
    }
    return null;
  }

  if (root === "admin") {
    if (segments.length === 1) {
      return { section: "admin", adminTab: "overview" };
    }
    if (segments.length === 2) {
      const tab = safeDecodeSegment(segments[1] ?? "")?.toLowerCase();
      if (tab && ADMIN_TABS.has(tab as AdminTabId)) {
        return { section: "admin", adminTab: tab as AdminTabId };
      }
    }
    return null;
  }

  return null;
}

export function isWorkspacePath(pathname: string): boolean {
  const normalized = normalizePathname(pathname);
  if (normalized === "/") return true;
  const segments = normalized.split("/").filter(Boolean);
  if (segments.length === 0) return true;
  // Do not treat /messages as a canonical path (only legacy #messages hash)
  if (segments[0]?.toLowerCase() === "messages") return false;
  return parseSegments(segments) !== null;
}

export function parseWorkspaceRoute(pathname: string, hash?: string): ParsedWorkspaceRoute {
  const normalized = normalizePathname(pathname);

  if (normalized === "/" && hash) {
    const cleanHash = hash.trim().replace(/^#+/, "").replace(/^\/+/, "");
    if (cleanHash) {
      const hashPath = stripQueryAndHash(cleanHash);
      const hashSegments = hashPath.split("/").filter(Boolean);
      const parsedFromHash = parseSegments(hashSegments);
      if (parsedFromHash) {
        return parsedFromHash;
      }
    }
  }

  if (normalized === "/") {
    return { section: "mail", mailFolder: "inbox" };
  }

  const segments = normalized.split("/").filter(Boolean);
  return parseSegments(segments) ?? { section: "mail", mailFolder: "inbox" };
}

export function buildWorkspacePath(route: Partial<ParsedWorkspaceRoute>): string {
  const section = route.section ?? "mail";

  switch (section) {
    case "mail": {
      if (route.mailFolder && route.mailFolder.trim().length > 0) {
        const slug = normalizeMailFolderForPath(route.mailFolder.trim());
        return `/mail/${encodeURIComponent(slug)}`;
      }
      return "/mail";
    }
    case "chat": {
      if (route.chatChannel && route.chatChannel.trim().length > 0) {
        return `/chat/${encodeURIComponent(route.chatChannel.trim())}`;
      }
      return "/chat";
    }
    case "contacts":
      return "/contacts";
    case "agents":
      return "/agents";
    case "calendar":
      return "/calendar";
    case "meetings":
      return "/meetings";
    case "apps":
      return "/apps";
    case "settings": {
      if (route.settingsTab && SETTINGS_TABS.has(route.settingsTab)) {
        return `/settings/${route.settingsTab}`;
      }
      return "/settings";
    }
    case "admin": {
      if (route.adminTab && ADMIN_TABS.has(route.adminTab)) {
        return `/admin/${route.adminTab}`;
      }
      return "/admin";
    }
  }
}

export function isModifiedLinkClick(e: LinkClickLikeEvent): boolean {
  return Boolean(
    e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0,
  );
}
