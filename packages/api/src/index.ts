import {
  AttachmentBindingError,
  DraftLimitExceededError,
  nowIso,
  type TowerEnvBindings,
} from "@tower/db";
import { Hono } from "hono";
import {
  type CreateTowerApiOptions,
  getSessionCookieToken,
  HOST_SESSION_COOKIE_NAME,
  SESSION_COOKIE_NAME,
  TowerHttpError,
  TowerRuntime,
} from "./context.ts";
import { createTowerOrpcHandlers } from "./orpc/handler.ts";
import { registerAuthRoutes } from "./routes/auth.ts";
import { registerChatAgentRoutes } from "./routes/chat-agents.ts";
import { registerFileShareRoutes } from "./routes/file-shares.ts";
import { registerIdpScimRoutes } from "./routes/idp-scim.ts";
import { registerMailRoutes } from "./routes/mail.ts";
import { registerOpsComplianceRoutes } from "./routes/ops-compliance.ts";
import { registerProtocolRoutes } from "./routes/protocols.ts";

export {
  assertAgentNotPaused,
  authorizeChannelAccess,
  enforceAgentPostingPolicy,
  validateThreadRootInChannel,
} from "./chat-policy.ts";
export {
  type CreateTowerApiOptions,
  isAdminOrOwner,
  isDemoModeAllowed,
  isStrictAuth,
  notifySessionRevoked,
  readRequestTextWithLimit,
  requireInteractiveAdmin,
  requireInteractiveSession,
  resolveAuthorizedMailbox,
  TowerHttpError,
} from "./context.ts";
export {
  isReservedBackendPath,
  RESERVED_BACKEND_PREFIXES,
  ROUTE_POLICY_MANIFEST,
  type RoutePolicyMeta,
} from "./manifest.ts";
export { createTowerOrpcHandlers, generateOrpcOpenApiSpec } from "./orpc/handler.ts";
export {
  createTowerOrpcRouter,
  type TowerOrpcContext,
  type TowerOrpcRouter,
} from "./orpc/router.ts";

const CSRF_MUTATING_METHODS = new Set([
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "MKCOL",
  "MKCALENDAR",
  "PROPPATCH",
  "COPY",
  "MOVE",
  "LOCK",
  "UNLOCK",
]);

function isCsrfProtectedPath(pathname: string): boolean {
  return (
    pathname.startsWith("/api/") ||
    pathname === "/api" ||
    pathname.startsWith("/rpc/") ||
    pathname === "/rpc" ||
    pathname.startsWith("/jmap/") ||
    pathname === "/jmap" ||
    pathname.startsWith("/dav/") ||
    pathname === "/dav" ||
    pathname === "/.well-known/caldav" ||
    pathname === "/.well-known/carddav" ||
    pathname.startsWith("/oauth/") ||
    pathname === "/oauth" ||
    pathname.startsWith("/saml/") ||
    pathname === "/saml" ||
    pathname.startsWith("/scim/") ||
    pathname === "/scim"
  );
}

function hasAnySessionCookieHeader(cookieHeader: string | undefined): boolean {
  if (!cookieHeader) return false;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if ((name === HOST_SESSION_COOKIE_NAME || name === SESSION_COOKIE_NAME) && val.length > 0) {
      return true;
    }
  }
  return false;
}

/**
 * Creates the modular D1-backed Hono backend for Cockpit Tower.
 *
 * Database resolution order:
 *  1. Directly injected `options.db` (Cloudflare D1 or `LocalD1Database` in tests).
 *  2. `getEnv().TOWER_DB` when bound on Cloudflare Workers.
 *  3. Lazily initialized `LocalD1Database` ONLY when explicit dev/demo mode is enabled (`TOWER_DEV_DEMO=true` or `options.seedDemo=true`, and NOT `TOWER_STRICT_AUTH=true`).
 *  4. Fails closed with HTTP 503 when `TOWER_DB` is missing outside explicit dev/demo mode.
 */
export function createTowerApi(
  getEnv?: () => TowerEnvBindings,
  options: CreateTowerApiOptions = {},
) {
  const runtime = new TowerRuntime(getEnv, options);
  const app = new Hono();

  app.onError((err, c) => {
    if (err instanceof TowerHttpError) {
      return c.json({ error: err.message, code: err.code }, err.status);
    }
    // DB-layer client errors carry their own status/code contract (LegalHold pattern):
    // surface them cleanly instead of masking known client faults as generic 500s.
    if (
      err instanceof AttachmentBindingError ||
      err instanceof DraftLimitExceededError ||
      "status" in err
    ) {
      const status = (err as { status?: unknown }).status;
      if (typeof status === "number" && status >= 400 && status === Math.trunc(status)) {
        const code = (err as { code?: unknown }).code;
        return c.json(
          { error: err.message, ...(typeof code === "string" ? { code } : {}) },
          status as 400 | 401 | 403 | 404 | 409 | 422 | 429 | 507,
        );
      }
    }
    return c.json({ error: "Internal Server Error" }, 500);
  });

  // SEC-16: Exact-origin CSRF protection for cookie-authenticated state-changing requests
  app.use("*", async (c, next) => {
    if (!CSRF_MUTATING_METHODS.has(c.req.method.toUpperCase())) {
      await next();
      return;
    }

    const url = new URL(c.req.url);
    if (!isCsrfProtectedPath(url.pathname)) {
      await next();
      return;
    }

    // SEC-15: SP-initiated SAML HTTP-POST binding intentionally sends a cross-origin form POST
    // from an external SP to /saml/sso. /saml/sso is a read-only AuthnRequest entry point
    // (validates registered SP + registered ACS URL and mutates zero user state); strict
    // exact-origin CSRF checks remain enforced on all /api/*, /scim/*, /oauth/*, and other /saml/* mutations.
    const contentTypeMedia = (c.req.header("Content-Type") ?? "")
      .toLowerCase()
      .split(";", 1)[0]
      ?.trim();
    if (
      c.req.method.toUpperCase() === "POST" &&
      (url.pathname === "/saml/sso" || /^\/saml\/sso\/[^/]+\/acs$/.test(url.pathname)) &&
      contentTypeMedia === "application/x-www-form-urlencoded"
    ) {
      await next();
      return;
    }

    // Non-cookie Bearer / Basic / API-key requests are exempt from cookie CSRF checks
    if ((c.req.header("Authorization") ?? "").trim().length > 0) {
      await next();
      return;
    }

    const hasSessionCookie =
      getSessionCookieToken(c) !== null || hasAnySessionCookieHeader(c.req.header("Cookie"));
    if (!hasSessionCookie) {
      await next();
      return;
    }

    // JMAP RPC requires application/json for cookie-authenticated mutations to prevent
    // simple cross-site form/text POSTs from reaching the RPC handler.
    if (
      url.pathname === "/jmap" &&
      c.req.method.toUpperCase() === "POST" &&
      contentTypeMedia !== "application/json"
    ) {
      return c.json(
        {
          error: "JMAP RPC requires Content-Type: application/json",
          code: "UNSUPPORTED_MEDIA_TYPE",
        },
        415,
      );
    }

    const expectedOrigin = url.origin;
    const originHeader = c.req.header("Origin")?.trim() ?? "";
    const refererHeader = c.req.header("Referer")?.trim() ?? "";
    const secFetchSite = c.req.header("Sec-Fetch-Site")?.trim().toLowerCase() ?? "";

    if (originHeader) {
      if (originHeader !== expectedOrigin) {
        return c.json(
          { error: "Cross-origin cookie mutation rejected", code: "CSRF_ORIGIN_MISMATCH" },
          403,
        );
      }
      if (secFetchSite && secFetchSite !== "same-origin") {
        return c.json(
          { error: "Cross-site cookie mutation rejected", code: "CSRF_ORIGIN_MISMATCH" },
          403,
        );
      }
      await next();
      return;
    }

    if (refererHeader) {
      let refererOrigin = "";
      try {
        refererOrigin = new URL(refererHeader).origin;
      } catch {
        refererOrigin = "";
      }
      if (refererOrigin !== expectedOrigin) {
        return c.json(
          { error: "Cross-origin cookie mutation rejected", code: "CSRF_ORIGIN_MISMATCH" },
          403,
        );
      }
      if (secFetchSite && secFetchSite !== "same-origin") {
        return c.json(
          { error: "Cross-site cookie mutation rejected", code: "CSRF_ORIGIN_MISMATCH" },
          403,
        );
      }
      await next();
      return;
    }

    if (secFetchSite) {
      if (secFetchSite !== "same-origin") {
        return c.json(
          { error: "Cross-site cookie mutation rejected", code: "CSRF_ORIGIN_MISMATCH" },
          403,
        );
      }
      await next();
      return;
    }

    // No Origin, no Referer, and no browser fetch metadata (Sec-Fetch-Site)
    await next();
  });

  app.get("/api/health", async (c) => {
    const env = runtime.getEnv();
    const envRec = env as Record<string, unknown>;
    let repos = null;
    try {
      repos = await runtime.getRepos();
    } catch {
      repos = null;
    }
    return c.json({
      status: repos ? "ok" : "degraded",
      service: "flycockpit-tower",
      runtime: "cloudflare-workers",
      d1Bound: Boolean(env.TOWER_DB || repos),
      d1Mode: runtime.d1Mode,
      r2MailBound: Boolean(env.MAIL_BUCKET),
      vapidConfigured: Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY && env.VAPID_SUBJECT),
      realtimeConfigured: Boolean(env.CF_REALTIME_APP_ID),
      realtimeWs: Boolean(envRec.USER_REALTIME_HUB),
      optionalGateways: {
        imapEnabled: Boolean(env.IMAP_GATEWAY_HOST),
        smtpEnabled: Boolean(env.SMTP_GATEWAY_HOST),
      },
      timestamp: nowIso(),
    });
  });

  registerAuthRoutes(app, runtime);
  registerIdpScimRoutes(app, runtime);
  registerMailRoutes(app, runtime);
  registerChatAgentRoutes(app, runtime);
  registerFileShareRoutes(app, runtime);
  registerProtocolRoutes(app, runtime);
  registerOpsComplianceRoutes(app, runtime);

  // Track 2: Contract-first oRPC (/rpc/*), OpenAPI 3.1.1 REST (/api/v2/*), & spec (/api/v1/rpc/openapi.json)
  const orpcHandlers = createTowerOrpcHandlers(runtime);

  app.get("/api/v1/rpc/openapi.json", async (c) => {
    const spec = await orpcHandlers.getOpenApiSpec();
    return c.json(spec, 200, {
      "Cache-Control": "public, max-age=300",
    });
  });

  app.all("/rpc/*", async (c, next) => {
    const result = await orpcHandlers.rpcHandler.handle(c.req.raw, {
      prefix: "/rpc",
      context: { request: c.req.raw, honoContext: c },
    });
    if (result.matched) {
      return result.response;
    }
    await next();
  });

  app.all("/api/v2/*", async (c, next) => {
    const result = await orpcHandlers.openApiHandler.handle(c.req.raw, {
      prefix: "/api/v2",
      context: { request: c.req.raw, honoContext: c },
    });
    if (result.matched) {
      return result.response;
    }
    await next();
  });

  return app;
}
