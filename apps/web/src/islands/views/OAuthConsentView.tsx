import {
  isValidRedirectUri,
  OIDC_STANDARD_SCOPES,
  type OidcScope,
  TOWER_SCOPES,
} from "@tower/contracts";
import { Badge, Button, Card, cn, Switch } from "@tower/ui";
import {
  AlertTriangle,
  BookUser,
  Calendar,
  CheckCircle2,
  ExternalLink,
  Inbox,
  KeyRound,
  Lock,
  LogIn,
  Moon,
  ShieldAlert,
  ShieldCheck,
  Sun,
  XCircle,
} from "lucide-react";
import { useEffect, useState } from "react";

type ConsentAudience = "mcp" | "public_api" | "dav" | "oidc";
type ConsentOutcome = "pending" | "approved" | "denied";

type VerifiedClientState =
  | { status: "idle" }
  | { status: "loading" }
  | {
      status: "verified";
      clientId: string;
      name: string;
      clientType?: string;
    }
  | { status: "invalid"; reason: string }
  | { status: "unavailable"; reason: string };

const DEFAULT_OAUTH_SCOPES: readonly OidcScope[] = ["openid", "profile", "email"];

interface ReachableMailbox {
  id: string;
  address: string;
  displayName: string;
  kind: "personal" | "shared";
}

interface ReachableCollection {
  id: string;
  name: string;
  kind: "calendar" | "addressbook";
}

type CollectionGrantLevel = "none" | "read" | "write";

export interface OAuthConsentViewProps {
  appName?: string;
  clientName?: string;
  clientId?: string;
  audience?: string;
  scope?: string;
  redirectUri?: string;
  state?: string;
  codeChallenge?: string;
  codeChallengeMethod?: string;
  nonce?: string;
}

const VALID_SCOPES_SET = new Set<string>([...OIDC_STANDARD_SCOPES, ...TOWER_SCOPES]);

const AUDIENCE_META: Record<
  ConsentAudience,
  { label: string; tone: "primary" | "info" | "success" | "warning"; summary: string }
> = {
  mcp: {
    label: "Remote MCP",
    tone: "primary",
    summary: "Grants access only to approved Remote MCP tools.",
  },
  public_api: {
    label: "Workspace API",
    tone: "info",
    summary: "Grants access only to the selected workspace permissions.",
  },
  dav: {
    label: "Calendar & Contacts sync",
    tone: "success",
    summary: "Grants access only to your selected calendars and address books.",
  },
  oidc: {
    label: "Sign-in only",
    tone: "warning",
    summary: "This app wants to verify your account identity and sign you in.",
  },
};

const SCOPE_DESCRIPTIONS: Record<string, { title: string; detail: string; optIn?: boolean }> = {
  openid: {
    title: "Verify your identity",
    detail: "Confirm your unique account ID so you can sign in.",
  },
  profile: {
    title: "View profile details",
    detail: "See your display name and basic profile details.",
  },
  email: {
    title: "View primary email address",
    detail: "See your verified workspace email address.",
  },
  groups: {
    title: "View group memberships",
    detail: "See which workspace groups you belong to.",
  },
  roles: {
    title: "View workspace roles",
    detail: "See your assigned workspace role (for example, member or admin).",
  },
  offline_access: {
    title: "Stay signed in",
    detail: "Keep your session active without prompting you again until you revoke access.",
  },
  "mail:read": {
    title: "Read emails",
    detail: "List, search, and read messages in the mailboxes you allow.",
  },
  "mail:write": {
    title: "Organize emails & drafts",
    detail: "Update folders, labels, flags, and drafts in allowed mailboxes.",
  },
  "mail:send": {
    title: "Send outbound email",
    detail: "Send emails from the mailboxes you allow.",
  },
  "chat:read": {
    title: "Read team chat channels",
    detail: "Read messages in channels you can access.",
  },
  "chat:write": {
    title: "Post team chat messages",
    detail: "Send replies and reactions in channels you can access.",
  },
  "calendar:read": {
    title: "View granted calendars",
    detail: "See events and availability on the calendars you allow.",
  },
  "calendar:write": {
    title: "Create & edit calendar events",
    detail: "Create, update, and delete events on the calendars you allow.",
  },
  "calendar:invite": {
    title: "Send external calendar invitations",
    detail: "Email meeting invitations and updates to external attendees. Off by default.",
    optIn: true,
  },
  "contacts:read": {
    title: "View granted address books",
    detail: "Search and read contacts in the address books you allow.",
  },
  "contacts:write": {
    title: "Edit granted address books",
    detail: "Create, update, or delete contacts in the address books you allow.",
  },
  "meetings:read": {
    title: "View video meetings",
    detail: "See scheduled and active video meeting rooms.",
  },
  "meetings:write": {
    title: "Create video meetings",
    detail: "Create meeting links and attach them to calendar events.",
  },
  "mcp:access": {
    title: "Connect to Remote MCP tools",
    detail: "Use approved Remote MCP tools on your behalf.",
  },
  "jmap:access": {
    title: "Sync mail (JMAP)",
    detail: "Synchronize messages in allowed mailboxes over JMAP.",
  },
  "dav:access": {
    title: "Sync calendars & contacts (CalDAV / CardDAV)",
    detail: "Synchronize granted calendars and address books with compatible apps.",
  },
};

function classifyAudienceForDisplay(raw: string): ConsentAudience {
  const lowered = raw.trim().toLowerCase();
  if (!lowered || lowered === "oidc" || lowered === "sso") {
    return "oidc";
  }
  if (lowered === "mcp" || lowered.endsWith("/mcp") || lowered.includes(":mcp")) {
    return "mcp";
  }
  if (
    lowered === "dav" ||
    lowered === "caldav" ||
    lowered === "carddav" ||
    lowered.endsWith("/dav")
  ) {
    return "dav";
  }
  if (
    lowered === "public_api" ||
    lowered === "api" ||
    lowered === "public-api" ||
    lowered === "tower:api" ||
    lowered === "urn:tower:api" ||
    lowered.startsWith("https://") ||
    lowered.startsWith("http://")
  ) {
    return "public_api";
  }
  return "public_api";
}

function parseRequestedScopes(rawScope: string): {
  scopes: OidcScope[];
  rejectedTokens: string[];
} {
  const tokens = rawScope
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  if (tokens.length === 0) {
    return { scopes: [...DEFAULT_OAUTH_SCOPES], rejectedTokens: [] };
  }

  const uniqueValid: OidcScope[] = [];
  const rejectedTokens: string[] = [];

  for (const token of tokens) {
    if (token === "*" || !VALID_SCOPES_SET.has(token)) {
      rejectedTokens.push(token);
      continue;
    }
    const validScope = token as OidcScope;
    if (!uniqueValid.includes(validScope)) {
      uniqueValid.push(validScope);
    }
  }

  return {
    scopes: uniqueValid.length > 0 ? uniqueValid : [...DEFAULT_OAUTH_SCOPES],
    rejectedTokens,
  };
}

function buildInitialSelectedScopes(scopes: OidcScope[]): Record<string, boolean> {
  const selection: Record<string, boolean> = {};
  for (const scopeItem of scopes) {
    // `calendar:invite` is strictly off by default as an explicit opt-in!
    selection[scopeItem] = scopeItem !== "calendar:invite";
  }
  return selection;
}

function parseVerifiedOrigin(redirectUri: string): {
  valid: boolean;
  origin: string;
  isLoopback: boolean;
  reason?: string;
} {
  const trimmed = redirectUri.trim();
  if (!trimmed) {
    return {
      valid: false,
      origin: "No redirect_uri provided",
      isLoopback: false,
      reason: "A registered HTTPS or RFC 8252 loopback redirect URI is required.",
    };
  }
  if (!isValidRedirectUri(trimmed)) {
    return {
      valid: false,
      origin: trimmed,
      isLoopback: false,
      reason:
        "Redirect URI rejected. Only public HTTPS URLs or RFC 8252 loopback IPs (127.0.0.1 / [::1]) are permitted.",
    };
  }
  try {
    const parsed = new URL(trimmed);
    const isLoopback =
      parsed.protocol === "http:" &&
      (parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]");
    return {
      valid: true,
      origin: parsed.origin,
      isLoopback,
    };
  } catch {
    return {
      valid: false,
      origin: trimmed,
      isLoopback: false,
      reason: "Malformed redirect URI.",
    };
  }
}

function buildSafeCallbackUrl(redirectUri: string, params: Record<string, string>): string | null {
  if (!isValidRedirectUri(redirectUri)) return null;
  try {
    const url = new URL(redirectUri);
    for (const [key, value] of Object.entries(params)) {
      if (value) url.searchParams.set(key, value);
    }
    return url.toString();
  } catch {
    return null;
  }
}

async function readConsentErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const data = (await res.json()) as {
      error_description?: string;
      error?: string;
      message?: string;
    };
    const description = data.error_description?.trim();
    const code = data.error?.trim();
    const message = data.message?.trim();
    if (description && code && !description.toLowerCase().includes(code.toLowerCase())) {
      return `${description} (${code})`;
    }
    return description || message || code || fallback;
  } catch {
    return fallback;
  }
}

export function OAuthConsentView({
  appName = "Cockpit Tower",
  // SEC-02: Caller-supplied `client_name` query prop is intentionally never trusted or rendered.
  clientName: _untrustedClientName = "",
  clientId: initialClientId = "",
  audience: initialAudience = "",
  scope: initialScope = "",
  redirectUri: initialRedirectUri = "",
  state: initialState = "",
  codeChallenge: initialCodeChallenge = "",
  codeChallengeMethod: initialCodeChallengeMethod = "",
  nonce: initialNonce = "",
}: OAuthConsentViewProps) {
  const [dark, setDark] = useState(false);

  const [resolvedParams, setResolvedParams] = useState(() => {
    const rawAudience = initialAudience.trim();
    const displayAudience = classifyAudienceForDisplay(rawAudience);
    const parsedScopes = parseRequestedScopes(initialScope);
    return {
      clientId: initialClientId.trim(),
      rawAudience,
      displayAudience,
      requestedScopes: parsedScopes.scopes,
      rejectedTokens: parsedScopes.rejectedTokens,
      redirectUri: initialRedirectUri.trim(),
      state: initialState.trim(),
      codeChallenge: initialCodeChallenge.trim(),
      codeChallengeMethod: initialCodeChallengeMethod.trim(),
      nonce: initialNonce.trim(),
    };
  });

  const [verifiedClient, setVerifiedClient] = useState<VerifiedClientState>(() =>
    initialClientId.trim()
      ? { status: "loading" }
      : {
          status: "invalid",
          reason: "Missing OAuth client_id. Start authorization from a registered application.",
        },
  );

  const [selectedScopes, setSelectedScopes] = useState<Record<string, boolean>>(() =>
    buildInitialSelectedScopes(resolvedParams.requestedScopes),
  );

  // Real user mailboxes (loaded and rendered only when a mail or JMAP scope is requested)
  const [mailboxes, setMailboxes] = useState<ReachableMailbox[]>([]);
  const [mailboxesLoading, setMailboxesLoading] = useState(false);
  const [selectedMailboxIds, setSelectedMailboxIds] = useState<string[]>([]);
  const [allowAllReachableMailboxes, setAllowAllReachableMailboxes] = useState(false);

  // Real calendars & address books for collectionGrants when calendar/contacts/dav scopes are requested
  const [collections, setCollections] = useState<ReachableCollection[]>([]);
  const [collectionsLoading, setCollectionsLoading] = useState(false);
  const [collectionGrants, setCollectionGrants] = useState<Record<string, CollectionGrantLevel>>(
    {},
  );

  const [outcome, setOutcome] = useState<ConsentOutcome>("pending");
  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [authRequired, setAuthRequired] = useState(false);
  const [signInHref, setSignInHref] = useState("/login?next=%2Foauth-consent");
  const [issuedRedirectUrl, setIssuedRedirectUrl] = useState<string | null>(null);

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
    if (typeof window !== "undefined") {
      const nextTarget = `${window.location.pathname}${window.location.search}`;
      setSignInHref(`/login?next=${encodeURIComponent(nextTarget)}`);
    }
  }, []);

  // Safely reconcile with browser URL search params if client-navigated
  useEffect(() => {
    if (typeof window === "undefined") return;
    const sp = new URLSearchParams(window.location.search);
    const hasQuery =
      sp.has("audience") ||
      sp.has("resource") ||
      sp.has("scope") ||
      sp.has("redirect_uri") ||
      sp.has("state") ||
      sp.has("client_id") ||
      sp.has("code_challenge") ||
      sp.has("code_challenge_method") ||
      sp.has("nonce");
    if (!hasQuery) return;

    // SEC-02: Preserve the exact raw `audience` (or `resource`) query parameter for API submission;
    // compute `displayAudience` strictly for friendly UI badge rendering.
    // Never trust or ingest caller-supplied `client_name`.
    const nextRawAudience = (sp.get("audience") ?? sp.get("resource") ?? initialAudience).trim();
    const nextDisplayAudience = classifyAudienceForDisplay(nextRawAudience);
    const parsedScopes = parseRequestedScopes(sp.get("scope") ?? initialScope);
    const nextParams = {
      clientId: (sp.get("client_id") ?? initialClientId).trim(),
      rawAudience: nextRawAudience,
      displayAudience: nextDisplayAudience,
      requestedScopes: parsedScopes.scopes,
      rejectedTokens: parsedScopes.rejectedTokens,
      redirectUri: (sp.get("redirect_uri") ?? initialRedirectUri).trim(),
      state: (sp.get("state") ?? initialState).trim(),
      codeChallenge: (sp.get("code_challenge") ?? initialCodeChallenge).trim(),
      codeChallengeMethod: (sp.get("code_challenge_method") ?? initialCodeChallengeMethod).trim(),
      nonce: (sp.get("nonce") ?? initialNonce).trim(),
    };
    setResolvedParams(nextParams);
    setSelectedScopes(buildInitialSelectedScopes(nextParams.requestedScopes));
  }, [
    initialAudience,
    initialClientId,
    initialCodeChallenge,
    initialCodeChallengeMethod,
    initialNonce,
    initialRedirectUri,
    initialScope,
    initialState,
  ]);

  // SEC-02: Fetch server-verified OAuth client metadata from the public lookup route.
  useEffect(() => {
    const clientId = resolvedParams.clientId.trim();
    if (!clientId) {
      setVerifiedClient({
        status: "invalid",
        reason: "Missing OAuth client_id. Start authorization from a registered application.",
      });
      return;
    }

    let cancelled = false;
    setVerifiedClient({ status: "loading" });

    async function loadVerifiedClientMetadata() {
      try {
        const res = await fetch(`/api/v1/oauth/clients/${encodeURIComponent(clientId)}/public`, {
          headers: { Accept: "application/json" },
        });
        if (cancelled) return;

        if (res.ok) {
          const data = (await res.json().catch(() => null)) as {
            client?: {
              id?: string;
              clientId?: string;
              name?: string;
              clientType?: string;
              disabled?: boolean;
              enabled?: boolean;
            };
            id?: string;
            clientId?: string;
            name?: string;
            clientType?: string;
            disabled?: boolean;
            enabled?: boolean;
          } | null;
          const record = data?.client ?? data;
          const verifiedName = typeof record?.name === "string" ? record.name.trim() : "";
          const isDisabled = record?.disabled === true || record?.enabled === false;

          if (isDisabled) {
            setVerifiedClient({
              status: "invalid",
              reason: `Application "${verifiedName || clientId}" is currently disabled and cannot be authorized.`,
            });
            return;
          }
          if (!verifiedName) {
            setVerifiedClient({
              status: "invalid",
              reason: `OAuth client "${clientId}" returned incomplete server metadata and cannot be verified.`,
            });
            return;
          }

          setVerifiedClient({
            status: "verified",
            clientId: record?.clientId?.trim() || clientId,
            name: verifiedName,
            ...(typeof record?.clientType === "string" ? { clientType: record.clientType } : {}),
          });
          return;
        }

        if (res.status === 404 || res.status === 400 || res.status === 403 || res.status === 410) {
          const serverReason = await readConsentErrorMessage(
            res,
            `Unknown or disabled OAuth client "${clientId}". Do not approve this authorization request.`,
          );
          setVerifiedClient({
            status: "invalid",
            reason: serverReason,
          });
          return;
        }

        setVerifiedClient({
          status: "unavailable",
          reason:
            "Unable to verify client registration with the authorization server right now. Check the redirect origin carefully before proceeding.",
        });
      } catch {
        if (!cancelled) {
          setVerifiedClient({
            status: "unavailable",
            reason:
              "Unable to verify client registration with the authorization server right now. Check the redirect origin carefully before proceeding.",
          });
        }
      }
    }

    void loadVerifiedClientMetadata();
    return () => {
      cancelled = true;
    };
  }, [resolvedParams.clientId]);

  const wantsMailAccess = resolvedParams.requestedScopes.some(
    (s) => s === "mail:read" || s === "mail:write" || s === "mail:send" || s === "jmap:access",
  );

  // Load user's real reachable mailboxes strictly when a mail/JMAP scope is requested
  useEffect(() => {
    if (!wantsMailAccess) {
      setMailboxes([]);
      setSelectedMailboxIds([]);
      setAllowAllReachableMailboxes(false);
      setMailboxesLoading(false);
      return;
    }

    let cancelled = false;
    setMailboxesLoading(true);

    async function loadMailboxes() {
      try {
        const res = await fetch("/api/v1/mail/mailboxes", {
          headers: { Accept: "application/json" },
        });
        if (cancelled || !res.ok) return;
        const data = (await res.json().catch(() => null)) as {
          mailboxes?: Array<{
            id?: string;
            primaryAddress?: string;
            address?: string;
            displayName?: string;
            kind?: string;
          }>;
        } | null;
        if (!cancelled && Array.isArray(data?.mailboxes)) {
          const mapped: ReachableMailbox[] = data.mailboxes
            .filter((m): m is typeof m & { id: string } => Boolean(m.id))
            .map((m) => {
              const addr = m.primaryAddress || m.address || m.id;
              return {
                id: m.id,
                address: addr,
                displayName: m.displayName || addr,
                kind: m.kind === "shared" ? "shared" : "personal",
              };
            });
          setMailboxes(mapped);
          if (mapped.length > 0) {
            const primary = mapped.find((m) => m.kind === "personal") ?? mapped[0];
            if (primary) {
              setSelectedMailboxIds((prev) => (prev.length > 0 ? prev : [primary.id]));
            }
          }
        }
      } catch {
        // Leave mailboxes empty if unauthenticated or offline.
      } finally {
        if (!cancelled) setMailboxesLoading(false);
      }
    }

    void loadMailboxes();
    return () => {
      cancelled = true;
    };
  }, [wantsMailAccess]);

  const wantsCalendarCollections = resolvedParams.requestedScopes.some(
    (s) =>
      s === "calendar:read" ||
      s === "calendar:write" ||
      s === "calendar:invite" ||
      s === "dav:access",
  );
  const wantsContactCollections = resolvedParams.requestedScopes.some(
    (s) => s === "contacts:read" || s === "contacts:write" || s === "dav:access",
  );
  const wantsAnyCollections = wantsCalendarCollections || wantsContactCollections;

  // Load real calendars & address books whenever calendar/contacts/dav scopes are requested
  useEffect(() => {
    if (!wantsAnyCollections) {
      setCollections([]);
      setCollectionGrants({});
      return;
    }

    let cancelled = false;
    setCollectionsLoading(true);

    const defaultCalLevel: CollectionGrantLevel = resolvedParams.requestedScopes.some(
      (s) => s === "calendar:write" || s === "dav:access",
    )
      ? "write"
      : "read";
    const defaultBookLevel: CollectionGrantLevel = resolvedParams.requestedScopes.some(
      (s) => s === "contacts:write" || s === "dav:access",
    )
      ? "write"
      : "read";

    async function loadCollections() {
      try {
        const [calRes, bookRes] = await Promise.all([
          wantsCalendarCollections
            ? fetch("/api/v1/calendar/calendars", {
                headers: { Accept: "application/json" },
              }).catch(() => null)
            : Promise.resolve(null),
          wantsContactCollections
            ? fetch("/api/v1/contacts/books", { headers: { Accept: "application/json" } }).catch(
                () => null,
              )
            : Promise.resolve(null),
        ]);
        if (cancelled) return;

        const nextCollections: ReachableCollection[] = [];
        const initialGrants: Record<string, CollectionGrantLevel> = {};

        if (calRes?.ok) {
          const calData = (await calRes.json().catch(() => null)) as {
            calendars?: Array<{ id?: string; name?: string }>;
          } | null;
          if (Array.isArray(calData?.calendars)) {
            for (const cal of calData.calendars) {
              if (!cal.id) continue;
              nextCollections.push({
                id: cal.id,
                name: cal.name?.trim() || "Calendar",
                kind: "calendar",
              });
              initialGrants[cal.id] = defaultCalLevel;
            }
          }
        }

        if (bookRes?.ok) {
          const bookData = (await bookRes.json().catch(() => null)) as {
            books?: Array<{ id?: string; name?: string }>;
          } | null;
          if (Array.isArray(bookData?.books)) {
            for (const book of bookData.books) {
              if (!book.id) continue;
              nextCollections.push({
                id: book.id,
                name: book.name?.trim() || "Address Book",
                kind: "addressbook",
              });
              initialGrants[book.id] = defaultBookLevel;
            }
          }
        }

        if (!cancelled) {
          setCollections(nextCollections);
          setCollectionGrants((prev) => {
            const merged: Record<string, CollectionGrantLevel> = {};
            for (const col of nextCollections) {
              merged[col.id] = prev[col.id] ?? initialGrants[col.id] ?? "none";
            }
            return merged;
          });
        }
      } catch {
        // Leave collections empty if unauthenticated or offline.
      } finally {
        if (!cancelled) setCollectionsLoading(false);
      }
    }

    void loadCollections();
    return () => {
      cancelled = true;
    };
  }, [
    resolvedParams.requestedScopes,
    wantsAnyCollections,
    wantsCalendarCollections,
    wantsContactCollections,
  ]);

  function setCollectionGrant(collectionId: string, level: CollectionGrantLevel) {
    setCollectionGrants((prev) => ({
      ...prev,
      [collectionId]: level,
    }));
  }

  function toggleTheme() {
    const next = !dark;
    setDark(next);
    document.documentElement.classList.toggle("dark", next);
    localStorage.setItem("tower-theme", next ? "dark" : "light");
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", next ? "#0e131a" : "#ffffff");
  }

  function toggleScope(scopeKey: string) {
    setSelectedScopes((prev) => ({
      ...prev,
      [scopeKey]: !prev[scopeKey],
    }));
  }

  function toggleMailbox(mailboxId: string) {
    setSelectedMailboxIds((prev) =>
      prev.includes(mailboxId) ? prev.filter((id) => id !== mailboxId) : [...prev, mailboxId],
    );
  }

  const originCheck = parseVerifiedOrigin(resolvedParams.redirectUri);
  const audienceInfo = AUDIENCE_META[resolvedParams.displayAudience];
  const grantedScopesList = resolvedParams.requestedScopes.filter((s) =>
    Boolean(selectedScopes[s]),
  );
  const displayClientName =
    verifiedClient.status === "verified"
      ? verifiedClient.name
      : verifiedClient.status === "loading"
        ? "Verifying application…"
        : verifiedClient.status === "invalid"
          ? "Unrecognized Application"
          : resolvedParams.clientId || "Registered Application";
  const clientBlocked =
    verifiedClient.status === "invalid" ||
    verifiedClient.status === "loading" ||
    !resolvedParams.clientId;
  const canApprove = originCheck.valid && grantedScopesList.length > 0 && !busy && !clientBlocked;

  async function handleApprove() {
    setErrorMessage(null);
    setAuthRequired(false);
    if (!resolvedParams.clientId) {
      setErrorMessage(
        "Missing OAuth client_id. Start authorization from a registered application.",
      );
      return;
    }
    if (verifiedClient.status === "invalid") {
      setErrorMessage(verifiedClient.reason);
      return;
    }
    if (!originCheck.valid) {
      setErrorMessage(originCheck.reason ?? "Redirect URI could not be verified.");
      return;
    }
    if (grantedScopesList.length === 0) {
      setErrorMessage("Select at least one permission scope to approve authorization.");
      return;
    }

    const mailboxAllowlist = !wantsMailAccess
      ? []
      : allowAllReachableMailboxes
        ? mailboxes.map((mbx) => mbx.id)
        : selectedMailboxIds;
    const activeCollectionGrants: Record<string, "read" | "write"> = {};
    for (const col of collections) {
      const level = collectionGrants[col.id];
      if (level === "read" || level === "write") {
        activeCollectionGrants[col.id] = level;
      }
    }
    const isPkceAuthorizeFlow = Boolean(
      resolvedParams.codeChallenge || resolvedParams.codeChallengeMethod,
    );

    setBusy(true);
    try {
      const endpoint = isPkceAuthorizeFlow ? "/oauth/authorize" : "/api/v1/oauth/consent";
      // SEC-02: Submit the raw `audience` parameter value intact (never a UI display label).
      const audienceField = resolvedParams.rawAudience
        ? { audience: resolvedParams.rawAudience }
        : {};
      const payload = isPkceAuthorizeFlow
        ? {
            client_id: resolvedParams.clientId,
            clientId: resolvedParams.clientId,
            redirect_uri: resolvedParams.redirectUri,
            redirectUri: resolvedParams.redirectUri,
            response_type: "code",
            scope: grantedScopesList.join(" "),
            scopes: grantedScopesList,
            ...audienceField,
            mailboxAllowlist,
            collectionGrants: activeCollectionGrants,
            consentApproved: true,
            state: resolvedParams.state,
            code_challenge: resolvedParams.codeChallenge,
            codeChallenge: resolvedParams.codeChallenge,
            code_challenge_method: resolvedParams.codeChallengeMethod || "S256",
            codeChallengeMethod: resolvedParams.codeChallengeMethod || "S256",
            ...(resolvedParams.nonce ? { nonce: resolvedParams.nonce } : {}),
          }
        : {
            clientId: resolvedParams.clientId,
            redirectUri: resolvedParams.redirectUri,
            scopes: grantedScopesList,
            ...audienceField,
            mailboxAllowlist,
            collectionGrants: activeCollectionGrants,
            consentApproved: true,
            state: resolvedParams.state,
            ...(resolvedParams.codeChallenge
              ? { codeChallenge: resolvedParams.codeChallenge }
              : {}),
            ...(resolvedParams.codeChallengeMethod
              ? { codeChallengeMethod: resolvedParams.codeChallengeMethod }
              : {}),
            ...(resolvedParams.nonce ? { nonce: resolvedParams.nonce } : {}),
          };

      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const isUnauthorized = res.status === 401;
        setAuthRequired(isUnauthorized);
        const fallbackMsg = isUnauthorized
          ? "Your session has expired. Sign in to review and approve this request."
          : `Authorization request was rejected by the server (HTTP ${res.status}).`;
        const serverError = await readConsentErrorMessage(res, fallbackMsg);
        setErrorMessage(
          isUnauthorized && serverError === "login_required" ? fallbackMsg : serverError,
        );
        return;
      }

      const data = (await res.json().catch(() => ({}))) as {
        code?: string;
        state?: string;
        redirect_uri?: string;
      };
      const callbackUrl = data.code
        ? buildSafeCallbackUrl(data.redirect_uri ?? resolvedParams.redirectUri, {
            code: data.code,
            state: data.state ?? resolvedParams.state,
          })
        : null;
      setIssuedRedirectUrl(callbackUrl);
      setOutcome("approved");
    } catch {
      setErrorMessage(
        "Unable to reach the authorization server. Check your connection and try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  function handleDeny() {
    setErrorMessage(null);
    setAuthRequired(false);
    const denyUrl = originCheck.valid
      ? buildSafeCallbackUrl(resolvedParams.redirectUri, {
          error: "access_denied",
          state: resolvedParams.state,
        })
      : null;
    setIssuedRedirectUrl(denyUrl);
    setOutcome("denied");
  }

  const mailboxSummaryLabel = allowAllReachableMailboxes
    ? "All reachable mailboxes"
    : selectedMailboxIds.length === 0
      ? "0 mailboxes"
      : `${selectedMailboxIds.length} ${selectedMailboxIds.length === 1 ? "mailbox" : "mailboxes"} selected`;

  const grantedCollectionCount = collections.filter((col) => {
    const level = collectionGrants[col.id];
    return level === "read" || level === "write";
  }).length;

  return (
    <div className="flex min-h-full flex-col justify-between bg-muted/25 px-4 py-6 sm:px-6 lg:px-8 dark:bg-background">
      {/* Top minimal FlyCockpit bar */}
      <header className="mx-auto flex w-full max-w-xl items-center justify-between gap-3">
        <a
          href="/"
          className="inline-flex min-h-11 items-center gap-2.5 rounded-lg text-sm font-semibold text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        >
          <img
            src="/logos/tower.webp"
            alt=""
            width={36}
            height={36}
            className="size-9 shrink-0 object-contain"
          />
          <span className="truncate">{appName}</span>
        </a>
        <Button
          variant="ghost"
          size="icon-touch"
          aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
          title={dark ? "Switch to light mode" : "Switch to dark mode"}
          onClick={toggleTheme}
        >
          {dark ? (
            <Sun className="size-4" aria-hidden="true" />
          ) : (
            <Moon className="size-4" aria-hidden="true" />
          )}
        </Button>
      </header>

      {/* Centered Consent Card */}
      <div className="mx-auto my-6 w-full max-w-xl">
        <Card className="p-5 shadow-xs sm:p-7 dark:shadow-none">
          {outcome === "pending" ? (
            <div className="space-y-5">
              {/* Header: App Name + Audience Badge */}
              <div className="space-y-3 border-b border-border pb-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Badge tone="neutral">
                    <KeyRound className="size-3.5" aria-hidden="true" />
                    <span>Authorize Application</span>
                  </Badge>
                  <Badge tone={audienceInfo.tone}>
                    <Lock className="size-3.5" aria-hidden="true" />
                    <span>{audienceInfo.label}</span>
                  </Badge>
                </div>

                <div className="flex items-start gap-3">
                  <img
                    src="/logos/auth.webp"
                    alt=""
                    width={44}
                    height={44}
                    className="size-11 shrink-0 object-contain"
                  />
                  <div className="min-w-0">
                    <h1 className="break-words text-xl font-semibold tracking-tight text-foreground">
                      {verifiedClient.status === "verified"
                        ? `Authorize ${verifiedClient.name}`
                        : verifiedClient.status === "loading"
                          ? "Verifying application…"
                          : verifiedClient.status === "invalid"
                            ? "Unrecognized Application"
                            : `Authorize ${displayClientName}`}
                    </h1>
                    {resolvedParams.clientId ? (
                      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted-foreground">
                        <span>
                          Client ID:{" "}
                          <code className="break-all font-mono text-foreground/80">
                            {resolvedParams.clientId}
                          </code>
                        </span>
                        {verifiedClient.status === "verified" ? (
                          <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap font-medium text-state-success">
                            <ShieldCheck className="size-3" aria-hidden="true" />
                            <span>Verified app</span>
                          </span>
                        ) : null}
                      </div>
                    ) : null}
                    <p className="mt-1 text-xs text-muted-foreground">{audienceInfo.summary}</p>
                  </div>
                </div>

                {verifiedClient.status === "invalid" ? (
                  <div
                    role="alert"
                    className="flex items-start gap-2.5 rounded-lg border border-destructive/35 bg-destructive/10 p-3 text-xs text-destructive"
                  >
                    <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                    <div className="min-w-0">
                      <p className="font-semibold">Unknown or disabled OAuth application</p>
                      <p className="mt-0.5">{verifiedClient.reason}</p>
                    </div>
                  </div>
                ) : null}

                {verifiedClient.status === "unavailable" ? (
                  <div
                    role="note"
                    className="flex items-start gap-2.5 rounded-lg border border-state-warning/35 bg-state-warning-bg p-3 text-xs text-foreground"
                  >
                    <AlertTriangle
                      className="mt-0.5 size-4 shrink-0 text-state-warning"
                      aria-hidden="true"
                    />
                    <div className="min-w-0">
                      <p className="font-semibold text-state-warning">
                        Client identity lookup unavailable
                      </p>
                      <p className="mt-0.5 text-muted-foreground">{verifiedClient.reason}</p>
                    </div>
                  </div>
                ) : null}

                {/* Verified Redirect Origin */}
                <div
                  className={cn(
                    "flex items-start gap-2.5 rounded-lg border p-3 text-xs",
                    originCheck.valid
                      ? "border-border bg-muted/40 text-foreground"
                      : "border-destructive/35 bg-destructive/10 text-destructive",
                  )}
                >
                  {originCheck.valid ? (
                    <ShieldCheck
                      className="mt-0.5 size-4 shrink-0 text-state-success"
                      aria-hidden="true"
                    />
                  ) : (
                    <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  )}
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">
                        {originCheck.valid ? "Redirects back to" : "Unverified redirect URL"}
                      </span>
                      {originCheck.valid ? (
                        <Badge tone={originCheck.isLoopback ? "info" : "success"}>
                          {originCheck.isLoopback ? "Local app" : "Verified HTTPS"}
                        </Badge>
                      ) : null}
                    </div>
                    <p className="break-all font-mono text-xs text-muted-foreground">
                      {originCheck.origin}
                    </p>
                    {originCheck.reason ? (
                      <p className="text-xs text-destructive">{originCheck.reason}</p>
                    ) : null}
                  </div>
                </div>
              </div>

              {resolvedParams.rejectedTokens.length > 0 ? (
                <div
                  role="note"
                  className="flex items-start gap-2.5 rounded-lg border border-state-warning/35 bg-state-warning-bg p-3 text-xs text-foreground"
                >
                  <AlertTriangle
                    className="mt-0.5 size-4 shrink-0 text-state-warning"
                    aria-hidden="true"
                  />
                  <div className="min-w-0">
                    <p className="font-semibold text-state-warning">
                      Unsupported or wildcard scopes ignored
                    </p>
                    <p className="mt-0.5 break-all text-muted-foreground">
                      Removed: {resolvedParams.rejectedTokens.join(", ")}. Only finite explicit
                      scopes may be granted.
                    </p>
                  </div>
                </div>
              ) : null}

              {errorMessage ? (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
                >
                  <XCircle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  <div className="min-w-0 flex-1 space-y-2">
                    <p>{errorMessage}</p>
                    {authRequired ? (
                      <a
                        href={signInHref}
                        className="inline-flex min-h-11 items-center justify-center gap-1.5 rounded-lg bg-primary px-3.5 text-xs font-medium text-primary-foreground no-underline shadow-xs transition-opacity duration-150 hover:opacity-92 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring dark:shadow-none"
                      >
                        <LogIn className="size-3.5" aria-hidden="true" />
                        <span>Sign in to continue</span>
                      </a>
                    ) : null}
                  </div>
                </div>
              ) : null}

              {/* Finite Untickable Scopes */}
              <fieldset className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <legend className="text-sm font-semibold text-foreground">
                    Requested permissions
                  </legend>
                  <span className="text-xs text-muted-foreground">
                    {grantedScopesList.length} of {resolvedParams.requestedScopes.length} selected
                  </span>
                </div>

                <div className="space-y-2">
                  {resolvedParams.requestedScopes.map((scopeKey) => {
                    const meta = SCOPE_DESCRIPTIONS[scopeKey] ?? {
                      title: scopeKey,
                      detail: "Explicit finite permission scope.",
                    };
                    const checked = Boolean(selectedScopes[scopeKey]);
                    const isOptIn = scopeKey === "calendar:invite" || Boolean(meta.optIn);

                    return (
                      <label
                        key={scopeKey}
                        className={cn(
                          "flex min-h-11 cursor-pointer items-start gap-3 rounded-xl border p-3 transition-colors duration-150",
                          checked
                            ? "border-primary/40 bg-accent/45"
                            : "border-border bg-background hover:bg-muted/40",
                        )}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleScope(scopeKey)}
                          className="mt-0.5 size-4.5 shrink-0 cursor-pointer accent-primary"
                        />
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-medium text-foreground">
                              {meta.title}
                            </span>
                            <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                              {scopeKey}
                            </code>
                            {isOptIn ? <Badge tone="warning">Opt-in · Off by default</Badge> : null}
                          </div>
                          <p className="text-xs text-muted-foreground">{meta.detail}</p>
                        </div>
                      </label>
                    );
                  })}
                </div>
              </fieldset>

              {/* Mailbox Allowlist Selector (strictly gated on mail/JMAP scopes) */}
              {wantsMailAccess ? (
                <fieldset className="space-y-3 rounded-xl border border-border bg-muted/30 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Inbox className="size-4 text-primary" aria-hidden="true" />
                      <legend className="text-sm font-semibold text-foreground">
                        Mailbox allowlist
                      </legend>
                    </div>
                    <Badge
                      tone={
                        allowAllReachableMailboxes
                          ? "warning"
                          : selectedMailboxIds.length === 0
                            ? "neutral"
                            : "primary"
                      }
                    >
                      {mailboxSummaryLabel}
                    </Badge>
                  </div>

                  <p className="text-xs text-muted-foreground">
                    Your primary mailbox is selected by default. Uncheck any mailbox you want to
                    keep private.
                  </p>

                  <div className="border-t border-border pt-3">
                    <Switch
                      checked={allowAllReachableMailboxes}
                      onCheckedChange={(next) => {
                        setAllowAllReachableMailboxes(next);
                        if (!next && selectedMailboxIds.length === 0 && mailboxes.length > 0) {
                          const primary =
                            mailboxes.find((m) => m.kind === "personal") ?? mailboxes[0];
                          if (primary) {
                            setSelectedMailboxIds([primary.id]);
                          }
                        }
                      }}
                      label="All reachable mailboxes"
                      description="Includes any personal or delegated mailboxes your account can access."
                    />
                  </div>

                  {!allowAllReachableMailboxes ? (
                    <div className="space-y-2 pt-1">
                      {mailboxesLoading ? (
                        <p className="rounded-lg border border-border bg-background px-3 py-2.5 text-xs text-muted-foreground">
                          Loading your accessible mailboxes…
                        </p>
                      ) : mailboxes.length === 0 ? (
                        <p className="rounded-lg border border-border bg-background px-3 py-2.5 text-xs text-muted-foreground">
                          No mailboxes found for the current session. Sign in first if this app
                          needs mailbox access.
                        </p>
                      ) : (
                        mailboxes.map((mbx) => {
                          const checked = selectedMailboxIds.includes(mbx.id);
                          return (
                            <label
                              key={mbx.id}
                              className={cn(
                                "flex min-h-11 cursor-pointer items-center gap-3 rounded-lg border px-3 py-2.5 transition-colors duration-150",
                                checked
                                  ? "border-primary/40 bg-card"
                                  : "border-border bg-background hover:bg-muted/40",
                              )}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleMailbox(mbx.id)}
                                className="size-4.5 shrink-0 cursor-pointer accent-primary"
                              />
                              <div className="min-w-0 flex-1">
                                <p className="truncate text-sm font-medium text-foreground">
                                  {mbx.displayName}
                                </p>
                                <p className="break-all font-mono text-xs text-muted-foreground">
                                  {mbx.address}
                                </p>
                              </div>
                              <Badge tone="neutral" className="shrink-0">
                                {mbx.kind}
                              </Badge>
                            </label>
                          );
                        })
                      )}
                    </div>
                  ) : null}
                </fieldset>
              ) : null}

              {/* Calendar & Address Book Collection Grants */}
              {wantsAnyCollections ? (
                <fieldset className="space-y-3 rounded-xl border border-border bg-muted/30 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Calendar className="size-4 text-primary" aria-hidden="true" />
                      <legend className="text-sm font-semibold text-foreground">
                        Calendars &amp; Address Books
                      </legend>
                    </div>
                    <Badge tone={grantedCollectionCount === 0 ? "neutral" : "primary"}>
                      {grantedCollectionCount}{" "}
                      {grantedCollectionCount === 1 ? "collection" : "collections"} granted
                    </Badge>
                  </div>

                  <p className="text-xs text-muted-foreground">
                    Grant explicit read, write, or no access per calendar and address book for
                    CalDAV, CardDAV, and Calendar/Contacts API scopes.
                  </p>

                  {collectionsLoading ? (
                    <p className="rounded-lg border border-border bg-background px-3 py-2.5 text-xs text-muted-foreground">
                      Loading your calendars and address books…
                    </p>
                  ) : collections.length === 0 ? (
                    <p className="rounded-lg border border-border bg-background px-3 py-2.5 text-xs text-muted-foreground">
                      No accessible calendars or address books found for the current session.
                    </p>
                  ) : (
                    <div className="space-y-2 pt-1">
                      {collections.map((col) => {
                        const level = collectionGrants[col.id] ?? "none";
                        return (
                          <div
                            key={col.id}
                            className={cn(
                              "flex items-center justify-between gap-3 rounded-lg border px-3 py-2 transition-colors duration-150",
                              level !== "none"
                                ? "border-primary/40 bg-card"
                                : "border-border bg-background",
                            )}
                          >
                            <div className="flex min-w-0 flex-1 items-center gap-2.5">
                              {col.kind === "calendar" ? (
                                <Calendar
                                  className="size-4 shrink-0 text-primary"
                                  aria-hidden="true"
                                />
                              ) : (
                                <BookUser
                                  className="size-4 shrink-0 text-primary"
                                  aria-hidden="true"
                                />
                              )}
                              <div className="min-w-0">
                                <p className="truncate text-sm font-medium text-foreground">
                                  {col.name}
                                </p>
                                <p className="text-xs text-muted-foreground">
                                  {col.kind === "calendar" ? "Calendar" : "Address Book"}
                                </p>
                              </div>
                            </div>
                            <select
                              aria-label={`Access for ${col.kind} ${col.name}`}
                              value={level}
                              onChange={(e) =>
                                setCollectionGrant(col.id, e.target.value as CollectionGrantLevel)
                              }
                              className="min-h-11 rounded-md border border-input bg-background px-2.5 text-xs text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                            >
                              <option value="none">None</option>
                              <option value="read">Read</option>
                              <option value="write">Write</option>
                            </select>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </fieldset>
              ) : null}

              {/* Allow / Deny Actions */}
              <div className="grid grid-cols-1 gap-2.5 pt-1 sm:grid-cols-2">
                <Button
                  variant="outline"
                  size="touch"
                  disabled={busy}
                  className="w-full"
                  onClick={handleDeny}
                >
                  <XCircle className="size-4" aria-hidden="true" />
                  <span>Deny Access</span>
                </Button>
                <Button
                  variant="primary"
                  size="touch"
                  disabled={!canApprove}
                  className="w-full"
                  onClick={() => void handleApprove()}
                >
                  <CheckCircle2 className="size-4" aria-hidden="true" />
                  <span>{busy ? "Allowing access…" : "Allow Access"}</span>
                </Button>
              </div>
            </div>
          ) : outcome === "approved" ? (
            <div role="status" className="space-y-4">
              <div className="flex items-start gap-3">
                <div className="flex size-11 shrink-0 items-center justify-center rounded-xl bg-state-success-bg text-state-success">
                  <CheckCircle2 className="size-5" aria-hidden="true" />
                </div>
                <div className="min-w-0 flex-1">
                  <h1 className="text-lg font-semibold text-foreground">Authorization approved</h1>
                  <p className="mt-0.5 break-words text-xs text-muted-foreground">
                    Granted access to{" "}
                    <strong className="font-medium text-foreground">{displayClientName}</strong> (
                    <strong className="text-foreground">{audienceInfo.label}</strong>).
                  </p>
                </div>
              </div>

              <div className="space-y-2.5 rounded-xl border border-border bg-muted/35 p-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-muted-foreground">Access type</span>
                  <Badge tone={audienceInfo.tone}>{audienceInfo.label}</Badge>
                </div>
                {wantsMailAccess ? (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-muted-foreground">Mailbox grant</span>
                    <span className="font-medium text-foreground">{mailboxSummaryLabel}</span>
                  </div>
                ) : null}
                {wantsAnyCollections ? (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-muted-foreground">Collection grants</span>
                    <span className="font-medium text-foreground">
                      {grantedCollectionCount}{" "}
                      {grantedCollectionCount === 1 ? "collection" : "collections"}
                    </span>
                  </div>
                ) : null}
                <div className="space-y-1.5 border-t border-border pt-2">
                  <span className="text-muted-foreground">Approved scopes</span>
                  <div className="flex flex-wrap gap-1.5">
                    {grantedScopesList.map((scopeKey) => (
                      <Badge key={scopeKey} tone="primary" className="font-mono">
                        {scopeKey}
                      </Badge>
                    ))}
                  </div>
                </div>
                {resolvedParams.state ? (
                  <div className="border-t border-border pt-2">
                    <span className="text-muted-foreground">State: </span>
                    <code className="break-all font-mono text-foreground">
                      {resolvedParams.state}
                    </code>
                  </div>
                ) : null}
              </div>

              <div className="flex flex-col gap-2 sm:flex-row">
                {issuedRedirectUrl ? (
                  <a
                    href={issuedRedirectUrl}
                    className="inline-flex min-h-11 flex-1 items-center justify-center gap-2 rounded-lg bg-primary px-3.5 text-sm font-medium text-primary-foreground shadow-xs transition-colors duration-150 hover:opacity-92 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                  >
                    <span>Return to {displayClientName}</span>
                    <ExternalLink className="size-4" aria-hidden="true" />
                  </a>
                ) : null}
                <Button
                  variant="outline"
                  size="touch"
                  className="flex-1"
                  onClick={() => setOutcome("pending")}
                >
                  Review grant
                </Button>
              </div>
            </div>
          ) : (
            <div role="status" className="space-y-4">
              <div className="flex items-start gap-3">
                <div className="flex size-11 shrink-0 items-center justify-center rounded-xl bg-destructive/12 text-destructive">
                  <XCircle className="size-5" aria-hidden="true" />
                </div>
                <div className="min-w-0 flex-1">
                  <h1 className="text-lg font-semibold text-foreground">Authorization denied</h1>
                  <p className="mt-0.5 break-words text-xs text-muted-foreground">
                    No access or permissions were granted to{" "}
                    <strong className="font-medium text-foreground">{displayClientName}</strong>.
                  </p>
                </div>
              </div>

              <div className="flex flex-col gap-2 sm:flex-row">
                {issuedRedirectUrl ? (
                  <a
                    href={issuedRedirectUrl}
                    className="inline-flex min-h-11 flex-1 items-center justify-center gap-2 rounded-lg border border-input bg-background px-3.5 text-sm font-medium text-foreground transition-colors duration-150 hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
                  >
                    <span>Return to application</span>
                    <ExternalLink className="size-4" aria-hidden="true" />
                  </a>
                ) : null}
                <Button
                  variant="outline"
                  size="touch"
                  className="flex-1"
                  onClick={() => setOutcome("pending")}
                >
                  Back to consent screen
                </Button>
              </div>
            </div>
          )}
        </Card>
      </div>

      {/* Footer */}
      <footer className="mx-auto w-full max-w-xl text-center text-xs text-muted-foreground">
        <p>You can review or revoke this app&apos;s access anytime in Security Settings.</p>
      </footer>
    </div>
  );
}

export default OAuthConsentView;
