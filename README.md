<p align="center">
  <img src=".github/assets/logo.png" alt="" width="160" height="160">
</p>

<h1 align="center">Cockpit Tower</h1>

<p align="center">Self-hosted Cloudflare workspace for humans and AI agents: mail, team messaging, video calls, and OIDC/SAML SSO.</p>

<p align="center">
  <a href="LICENSE"><img src="https://shieldcn.dev/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://nodejs.org"><img src="https://shieldcn.dev/badge/Node.js-26.13.1%2B-339933.svg?logo=nodedotjs" alt="Node.js 26.13.1+"></a>
  <a href="https://workers.cloudflare.com"><img src="https://shieldcn.dev/badge/Cloudflare-Workers-F38020.svg?logo=cloudflare" alt="Cloudflare Workers"></a>
  <a href="https://github.com/FlyCockpit"><img src="https://shieldcn.dev/badge/part%20of-FlyCockpit-0ea5e9.svg" alt="Part of FlyCockpit"></a>
</p>

Cockpit Tower is a self-hosted, MIT-licensed workspace that runs on a single Cloudflare Worker with D1, R2, Durable Objects, and Queues. It combines organization email, Slack-style team messaging, first-class AI agent identities over Remote MCP, calendar scheduling and video meeting rooms, an Authentik/Okta-style OIDC and SAML 2.0 Identity Provider with SCIM 2.0 provisioning, and an installable PWA with Cloudflare-native VAPID Web Push.

## Features

- **Mail.** Multi-domain inbound and outbound email with dual-slot SQLite FTS5 search, per-mailbox AES-256-GCM R2 encryption for raw MIME and attachments, HTML sanitization with default-blocked remote images and an SSRF-safe raster image proxy, spam scoring and reversible Naive Bayes filtering, rules, templates, mailbox delegations, JMAP, and EML/`mboxrd` import/export.
- **Team messaging.** Public and private channels, threads, emoji reactions, message pinning, Markdown-safe inline formatting, and Hibernation Durable Object WebSocket fan-out.
- **First-class agent identities & Remote MCP.** Agents are distinct workspace identities with an owning human sponsor, explicit per-channel membership, `@handle` mention policies, consecutive-turn limits, pause controls, and default-deny API keys (`0` mailboxes until explicitly granted). Agents connect over Remote MCP (`/mcp`) and scoped REST APIs.
- **Calendar & video calls.** CalDAV and CardDAV endpoints, iCalendar/iTIP invitations, session-less public RSVP links (`/rsvp/:token`), and Cloudflare RealtimeKit meeting rooms with guest greenrooms (`/meet/:id`), passcodes, waiting-room admission, and host admit/deny controls.
- **Identity Provider (OIDC, SAML 2.0 & SCIM 2.0).** ES256 JWT/JWKS OIDC Provider with PKCE S256 and persisted consent, SAML 2.0 IdP with X.509 v3 certificates and Exclusive C14N XML signatures, SCIM 2.0 user and group provisioning, and multi-factor authentication (FIDO2/WebAuthn Passkeys, RFC 6238 TOTP with replay protection, and Email OTP with anti-lockout recovery email rules).
- **Installable PWA & Web Push.** Native-feeling mobile and desktop PWA shell (`h-svh`, responsive navigation, silent service-worker updates) with pure Web Crypto RFC 8291/8292 VAPID push delivery.
- **Deliverability, compliance & backups.** Pluggable outbound transports (Cloudflare Email Routing, AWS SES v2, Resend), signed bounce/complaint webhook feedback and suppression lists, DMARC XML reporting, outbound DLP scanning with dual-control review holds, WORM-enforced archival, tamper-evident SHA-256 audit log chains, and MAC-authenticated chunked encrypted R2 backups.
- **Optional IMAP/SMTP gateways.** Experimental, strictly opt-in IMAP4rev1-to-JMAP and SMTP submission sidecar adapters in `packages/gateways` for legacy mail clients.

## How it works

Everything serves from one domain and one Cloudflare Worker (`apps/web/src/worker.ts`):

- `apps/web` — Astro 7 + React 19 PWA shell, Cloudflare Worker entrypoint (`fetch`, `email`, `queue`, `scheduled`), and SQLite-backed Hibernation Durable Objects (`UserRealtimeHub`, `ChatRoomHub`, `DeploymentCoordinator`, `MeetingRoomHub`).
- `packages/api` — Hono routers (`auth`, `idp-scim`, `mail`, `chat-agents`, `protocols`, `ops-compliance`) behind a zero-wildcard route policy manifest and generated OpenAPI 3.1.0 spec (`/api/openapi.json`).
- `packages/core` — Pure Web Crypto and standard `fetch` domain engines (crypto envelopes, Web Push, MIME, HTML sanitizer, spam/Bayes, DLP, OIDC/SAML, WebAuthn, iCal/vCard, transports, webhooks, DMARC, chunked backups).
- `packages/contracts` — Shared Zod v4 schemas, finite scope definitions, and explicit finite state machines (`OUTBOUND_MAIL_MACHINE`, `DLP_REVIEW_MACHINE`, `MEETING_ROOM_MACHINE`, `PARTICIPANT_ADMISSION_MACHINE`, `AUTH_CEREMONY_MACHINE`, `REALTIME_SOCKET_MACHINE`, `GUEST_MEETING_MACHINE`).
- `packages/db` — Typed Cloudflare D1 repositories, encrypted R2 object storage, and two-track (`core` + `custom`) D1 migration runner.
- `packages/ui` — FlyCockpit OKLCH Light/Dark theme tokens and `@base-ui/react` / `cva` / `vaul` / `sileo` primitives.
- `packages/gateways` — Optional experimental IMAP/SMTP sidecar adapters and Dockerfiles.

Production deployments are fail-closed by default: without `TOWER_BOOTSTRAP_SECRET` and `TOWER_ENCRYPTION_KEY`, bootstrap refuses initialization and unauthenticated requests redirect to `/login`.

## Quick start

### Deploy your own private instance on Cloudflare

Tower is designed to be cloned into a private shared-history repository (keeping `upstream` pointed at `FlyCockpit/tower`) so your organization can deploy to its own Cloudflare account while pulling upstream updates cleanly.

Prerequisites: Node.js `26.13.1+`, `pnpm@12.16.1`, GitHub CLI (`gh`), and a Cloudflare account.

```sh
git clone https://github.com/FlyCockpit/tower.git
cd tower
pnpm install
pnpm setup:client --org your-org --repo tower-yourorg --domain tower.your-org.com
```

`pnpm setup:client`:

1. Creates your private repository and pushes the shared git history from `FlyCockpit/tower`.
2. Creates the `production` GitHub Environment on your repository.
3. Generates cryptographic and VAPID push keys (`TOWER_ENCRYPTION_KEY`, `TOWER_KEK_PRIMARY`, `TOWER_AUTH_SECRET`, `TOWER_BOOTSTRAP_SECRET`, `VAPID_PRIVATE_KEY` / `VAPID_PUBLIC_KEY`) and uploads them alongside your `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, and `TOWER_PRIMARY_DOMAIN` into the `production` environment (never writing secrets to git or disk).

Trigger the **Verify & Deploy** workflow (`.github/workflows/deploy.yml`) in GitHub Actions. It provisions D1, R2 buckets, and Queues (`pnpm provision:cf`), resolves your D1 UUID, binds your custom domain (`routes` with `custom_domain: true`), runs two-track D1 migrations remotely, deploys the Worker, and syncs secrets. Then open `https://<your-domain>/login`, select **Operator Bootstrap**, and create your first admin account with `TOWER_BOOTSTRAP_SECRET`.

### Local development

```sh
pnpm install
pnpm db:migrate
pnpm build
pnpm --filter web exec wrangler dev --ip 127.0.0.1 --port 4399 --var TOWER_DEV_DEMO:true
```

Open `http://127.0.0.1:4399`. Local demo seeding and fallback auth activate only when `TOWER_DEV_DEMO=true` is passed explicitly and never ship in production config.

## Customizing and upgrading

Client customizations stay isolated from upstream files so `git merge upstream/main` (or the included **Sync Upstream** workflow in `.github/workflows/sync-upstream.yml`) remains conflict-free:

- **Instance configuration:** Edit [`instance.config.ts`](instance.config.ts) for default branding, domain, optional gateway hosts, and custom app links.
- **Custom code:** Place client-specific modules under [`custom/`](custom/README.md).
- **Two-track D1 migrations:** Upstream schema changes ship under `packages/db/migrations/core/`; client-owned `custom_*` tables and columns live under [`custom/migrations/`](custom/migrations/README.md). Both tracks are applied in order (`core` then `custom`), SHA-256 verified in `_tower_migrations`, and validated in CI by `pnpm db:check-migrations` (including a live `core 1 → custom 1 → core 2` upgrade simulation).

## Known gaps

- **RealtimeKit WebRTC browser SDK:** Meeting rooms, admission controls, guest greenrooms, and Cloudflare RealtimeKit token/kick APIs are implemented; mounting the live browser WebRTC media stream requires wiring `@cloudflare/realtimekit` once RealtimeKit account credentials are configured.
- **Cloudflare Email Routing `SEND_EMAIL` binding:** Outbound transports can be configured immediately via AWS SES v2 or Resend in **Admin → Deliverability**, or via Cloudflare Email Routing once you enable Email Routing on your zone and add the `send_email` binding in `apps/web/wrangler.jsonc`.
- **Optional IMAP/SMTP gateways:** Containers in `packages/gateways` are experimental and fail fast unless `TOWER_EXPERIMENTAL_GATEWAY=true` is explicitly set (configured in `packages/gateways/compose.optional-gateways.yaml`).

## Development

```sh
pnpm verify              # Biome, clean-room/UI boundaries, D1 migration safety gate, typecheck, Vitest, Astro build
pnpm db:check-migrations # Two-track migration safety checks & live SQLite client-fork upgrade simulation
pnpm db:migrate          # Apply pending core + custom migrations to local D1
pnpm test:e2e            # End-to-end real-browser suite against isolated fail-closed wrangler dev + local D1/R2/DOs
```

## Documentation

- [`AGENTS.md`](AGENTS.md) — contributor and coding-agent rules
- [`instance.config.ts`](instance.config.ts) — client-owned non-secret deployment overlay
- [`custom/README.md`](custom/README.md) — client extension directory contract
- [`custom/migrations/README.md`](custom/migrations/README.md) — two-track D1 migration guide
- `/api/openapi.json` — generated OpenAPI 3.1.0 specification served by every instance

## Contributing

Issues and pull requests are welcome. Run `pnpm verify` before opening a pull request, and read [`AGENTS.md`](AGENTS.md) for repository rules.

## Security

Please report security vulnerabilities privately rather than opening a public issue.

## License

Copyright (c) 2026 FlyCockpit LLC. Licensed under the [MIT License](LICENSE).
