# AGENTS.md — FlyCockpit/tower (Cockpit Tower)

Repository rules for `FlyCockpit/tower`, a clean-room MIT-licensed Cloudflare workspace suite for humans and AI agents (Mail, Team Messaging, Calendar, Video Calls, OIDC/SAML Identity Provider, Agent Identities & Remote MCP).

## Clean-Room & Licensing Rules

- Pure **MIT** codebase (`Copyright (c) 2026 FlyCockpit LLC`). Never add GPL, AGPL, or LGPL runtime dependencies (`pnpm check:boundaries` enforces this).
- Never copy code or internal schemas from external copyleft repositories.

## Stack & Hosting

- **Framework:** Astro 7 (`@astrojs/cloudflare` + `@astrojs/react`) + React 19 interactive workspace islands + Tailwind CSS v4 inside a pnpm 12 + Turborepo workspace (`better-t-stack` layout).
- **Unified Cloudflare Worker:** `apps/web/wrangler.jsonc` points `main` to `./src/worker.ts`, which routes reserved API/IdP/MCP/JMAP/DAV/WS prefixes to `@tower/api`, delegates web UI routes to `@astrojs/cloudflare/handler`, and exports Cloudflare Durable Objects (`UserRealtimeHub`, `ChatRoomHub`, `DeploymentCoordinator`, `MeetingRoomHub`), `email()`, `queue()`, and `scheduled()`.
- **Optional Gateways:** IMAP and SMTP sidecar containers under `packages/gateways/` are strictly optional; core Cloudflare deployments require zero VPS/VPN infrastructure.

## UI & FlyCockpit Design System Rules

- Shared FlyCockpit OKLCH neutral/dark surface hierarchy (`packages/ui/src/styles/globals.css`) with WCAG-AA-tested Indigo/Cobalt primary accent (`theme-contrast.test.ts`).
- **Single-scroller shell (`h-svh`):** `html` and `body` never scroll (`body { position: relative; overflow: clip }`). `<main>` is the only page scroller; full-viewport surfaces size to `--app-page-height` (`100cqh`).
- Never use `transition-all`. Keep mobile touch targets `>= 44px` (`min-h-11`). Respect `prefers-reduced-motion`.
- PWA service worker (`apps/web/public/sw.js`) updates silently and never forces full-page reload on deploy.

## Verification

Before handing off or committing changes:

- Run `pnpm verify` (`biome check`, `check-boundaries`, `check-types`, `test`, `build`).
- Never commit secrets or print secret values.
