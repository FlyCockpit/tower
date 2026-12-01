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

### Deploy your own private instance on Cloudflare (4 steps)

Tower is designed to be forked or cloned into your own private repository (keeping `upstream` pointed at `FlyCockpit/tower`) so your organization deploys to its own Cloudflare account while pulling upstream updates cleanly.

#### 1. Fork (or clone) this repository

Fork `FlyCockpit/tower` to your GitHub account or organization (recommended: private repository).

#### 2. Create a Cloudflare API token

In the Cloudflare Dashboard (**My Profile → API Tokens → Create Custom Token**), create a token with the exact permissions required for one-click deployment, Email Routing, Email Sending, and optional RealtimeKit video calls:

| Scope       | Permission            | Access | Required for                                                           |
| :---------- | :-------------------- | :----- | :--------------------------------------------------------------------- |
| **Account** | Workers Scripts       | Edit   | Deploy the Worker, Durable Objects, and Worker secrets                 |
| **Account** | Workers R2 Storage    | Edit   | Provision mail, attachment, and backup buckets                         |
| **Account** | D1                    | Edit   | Provision and migrate D1 databases                                     |
| **Account** | Queues                | Edit   | Provision outbound mail and dead-letter queues                         |
| **Account** | Account Settings      | Read   | Resolve account metadata during provisioning                           |
| **Account** | Realtime _(optional)_ | Edit   | Automatic Cloudflare RealtimeKit video & screen-share app provisioning |
| **Zone**    | Zone                  | Read   | Look up your zone for custom domain and mail DNS                       |
| **Zone**    | Zone Settings         | Edit   | Enable Cloudflare Email Routing on your zone                           |
| **Zone**    | DNS                   | Edit   | Create and verify MX, SPF, and DMARC records                           |
| **Zone**    | Workers Routes        | Edit   | Attach custom domain routes (`tower.your-org.com`) to the Worker       |
| **Zone**    | Email Routing Rules   | Edit   | Configure inbound catch-all Email Routing to the Tower Worker          |

_(In Cloudflare's token UI, scope Account permissions to your account and Zone permissions to your domain zone. `Edit` implies `Read`; you do not need account-level `email_routing_account_rule`.)_

#### 3. Enable Email Sending for your mail domain

In the Cloudflare Dashboard, open your mail zone and go to **Email → Email Sending** to enable Email Sending for your mail domain. Cloudflare publishes the zone's DKIM public key records automatically so outbound email verifies cleanly.

#### 4. Configure GitHub Environment `production` and push

Create a GitHub Environment named **`production`** in your repository (**Settings → Environments → New environment**) and configure:

- **Secrets:**
  - `CLOUDFLARE_ACCOUNT_ID` — your Cloudflare Account ID
  - `CLOUDFLARE_API_TOKEN` — the API token from Step 2
  - `TOWER_BOOTSTRAP_SECRET` — one-time secret used to create the initial super-admin account
  - `TOWER_ENCRYPTION_KEY`, `TOWER_KEK_PRIMARY`, `TOWER_AUTH_SECRET` — random high-entropy cryptographic secrets (or let `pnpm setup:client` generate and upload them for you)
- **Variables:**
  - `TOWER_PRIMARY_DOMAIN` — hostname where Tower is served (e.g. `tower.your-org.com`)
  - `TOWER_MAIL_DOMAIN` — domain used for organization email (e.g. `your-org.com`)

Push to `main` (or trigger **Verify & Deploy** in `.github/workflows/deploy.yml`). The workflow provisions D1, R2 buckets, Queues, and Email Routing DNS (`pnpm provision:cf`), resolves your D1 UUID, binds your custom domain (`routes` with `custom_domain: true`), runs two-track D1 migrations remotely, deploys the Worker, and syncs secrets.

Open `https://<your-domain>/login`, select **Operator Bootstrap**, and create your first admin account with `TOWER_BOOTSTRAP_SECRET`. Bootstrap automatically verifies your primary mail domain's DNS records so fresh deploys with pre-wired DNS start green on first login.

#### Automated CLI bootstrap (`pnpm setup:client`)

Prefer to automate repo creation, key generation, and GitHub Environment configuration in one command? Prerequisites: Node.js `26.13.1+`, `pnpm@12.16.1`, GitHub CLI (`gh`), and a Cloudflare account.

```sh
git clone https://github.com/FlyCockpit/tower.git
cd tower
pnpm install
pnpm setup:client --org your-org --repo tower-yourorg --domain tower.your-org.com
```

`pnpm setup:client`:

1. Creates your private repository and pushes the shared git history from `FlyCockpit/tower`.
2. Creates the `production` GitHub Environment on your repository.
3. Generates cryptographic and VAPID push keys (`TOWER_ENCRYPTION_KEY`, `TOWER_KEK_PRIMARY`, `TOWER_AUTH_SECRET`, `TOWER_BOOTSTRAP_SECRET`, `VAPID_PRIVATE_KEY` / `VAPID_PUBLIC_KEY`) and uploads them alongside your `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `TOWER_PRIMARY_DOMAIN`, and `TOWER_MAIL_DOMAIN` into the `production` environment (never writing secrets to git or disk).

### Local development

```sh
pnpm install
pnpm db:migrate
pnpm build
pnpm --filter web exec wrangler dev --ip 127.0.0.1 --port 4399 --var TOWER_DEV_DEMO:true
```

Open `http://127.0.0.1:4399`. Local demo seeding and fallback auth activate only when `TOWER_DEV_DEMO=true` is passed explicitly and never ship in production config.

## Optional Meeting Recording & Whisper Transcription

AI meeting transcription (`@cf/openai/whisper-large-v3-turbo` via Cloudflare Workers AI) is **globally disabled by default** (`TOWER_ENABLE_TRANSCRIPTION=false`). Unless a deployer explicitly opts in, `.github/workflows/deploy.yml` does not inject the Workers AI (`AI`) binding into the deployed Worker at all, and all transcription endpoints return fail-closed opt-out errors.

To enable recording ingestion and/or AI transcription on your `production` GitHub Environment:

- **Optional Secret — `CF_REALTIME_WEBHOOK_SECRET`:** Verifies signed Cloudflare RealtimeKit recording webhooks and ingests finished meeting recordings into encrypted R2 storage.
- **Optional Variable — `TOWER_ENABLE_TRANSCRIPTION=true`:** Injects the Workers AI binding during deploy and unlocks per-meeting host-moderated Whisper (`@cf/openai/whisper-large-v3-turbo`) transcription (transcripts are stored encrypted at rest in R2).

**Automatic idle lifecycle:** Meeting rooms automatically clean up idle sessions after **15 minutes** with zero active participants — **ad-hoc meetings** auto-end permanently, while **scheduled and recurring rooms** auto-pause back to a standby state so participants can rejoin on the next occurrence without recreating the room.

## Typed oRPC & OpenAPI 3.1.1 API

Cockpit Tower exposes a contract-first typed RPC and OpenAPI surface defined in `packages/contracts` alongside standard RFC and agent protocols:

- **`POST /rpc/*`** — Typed oRPC transport used by browser islands and TypeScript clients (`@tower/contracts`), with end-to-end Zod input/output validation and finite scope enforcement.
- **`/api/v2/*`** — OpenAPI REST projection of the exact same oRPC contract procedures for standard HTTP/JSON integrations.
- **`GET /api/v1/rpc/openapi.json`** — Generated **OpenAPI 3.1.1** specification for the `/api/v2/*` contract surface, ready for native Swift, Kotlin, and Rust SDK codegen (complementing the legacy `/api/openapi.json` spec).
- **Standards & agent endpoints:**
  - **JMAP** — Modern mail sync & submission (`/.well-known/jmap`, `/jmap`)
  - **CalDAV** — Calendars, **RFC 6638** Scheduling Inbox/Outbox, and **`VTODO`** tasks (`/dav/calendars/*`)
  - **CardDAV** — Address books and **RFC 6578** incremental sync tombstones (`/dav/addressbooks/*`)
  - **Identity & provisioning** — **OIDC** (ES256/PKCE S256), **SAML 2.0**, and **SCIM 2.0**
  - **Remote MCP** — Stateless Streamable-HTTP Model Context Protocol (`/mcp`) for scoped AI agent identities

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
- `/api/v1/rpc/openapi.json` — generated OpenAPI 3.1.1 specification for the `/api/v2/*` oRPC contract surface (SDK codegen)
- `/api/openapi.json` — legacy OpenAPI 3.1.0 specification served by every instance

## Contributing

Issues and pull requests are welcome. Run `pnpm verify` before opening a pull request, and read [`AGENTS.md`](AGENTS.md) for repository rules.

## Security

Please report security vulnerabilities privately rather than opening a public issue.

## License

Copyright (c) 2026 FlyCockpit LLC. Licensed under the [MIT License](LICENSE).
