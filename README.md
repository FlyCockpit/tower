# Cockpit Tower

Self-hosted, MIT-licensed Cloudflare workspace for humans and AI agents — **Mail**, **Team Messaging (Slack replacement)**, **First-Class Agent Identities & Remote MCP**, **Calendar & Cloudflare Realtime Video Calls**, **OIDC / SAML 2.0 Identity Provider (Passkeys, TOTP, Email OTP)**, and **Installable Native-Feeling PWA with VAPID Web Push**.

Part of the **FlyCockpit** suite.

## Quick Start (Local)

```bash
pnpm install
pnpm dev:web
```

## Client Onboarding & Automated Cloudflare Deploy

Use the interactive `gh` CLI onboarding script to create a private shared-history copy (or fork) in your GitHub organization, auto-generate cryptographic & VAPID push keys, and upload your Cloudflare credentials into the `production` GitHub Environment:

```bash
pnpm setup:client --org your-org --repo tower --domain tower.your-org.com
```

Because shared git history is preserved and client configuration is isolated in `instance.config.ts` and `custom/`, running the **Sync Upstream** GitHub Action opens clean upgrade PRs without overwriting your customizations.

## Verification

```bash
pnpm verify
```

## License

MIT — Copyright (c) 2026 FlyCockpit LLC.
