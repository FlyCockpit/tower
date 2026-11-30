# Optional Protocol Sidecar Gateways (`@tower/gateways`)

> **Strictly Optional:** Core **Cockpit Tower** runs **100% serverless on Cloudflare** (Workers, D1, R2, Queues, Durable Objects, Cloudflare Realtime) with **zero VPS or VPN required**.
>
> Only deploy these sidecar containers if you operate a VPS/VPN host and specifically want legacy third-party IMAP or SMTP desktop/mobile mail clients. Both remain hidden in the Cockpit Tower UI unless `IMAP_GATEWAY_HOST` / `SMTP_GATEWAY_HOST` are explicitly configured.

## Modules

- [`src/gateway-auth.ts`](./src/gateway-auth.ts) — Pure Web Crypto HMAC-SHA256 signed client-IP assertion builder & verifier (replay nonce + 60s timestamp tolerance) so sidecars safely pass true end-user client IPs to the Cloudflare Worker for IP allowlists & rate limits.
- [`src/imap-adapter.ts`](./src/imap-adapter.ts) — Stateless IMAP4rev1 command parser & namespace mapper (`INBOX`, `Sent`, `Drafts`, `Archive`, `Spam`, `Trash`, custom folders, and `Shared/<mailbox>/...` for delegated mailboxes) translating to JMAP RFC 8620/8621 envelopes without storing mail or credentials.
- [`src/smtp-adapter.ts`](./src/smtp-adapter.ts) — SMTP submission envelope validator (256 KiB MIME validation budget, exact sender match, rejects visible `To`/`Cc` missing from `RCPT TO`, derives private `Bcc` from envelope-only recipients) and Worker outbound forwarder.

## Hardened Optional Containers

- [`Dockerfile.imap`](./Dockerfile.imap) — Non-root (`10001:10001`), read-only rootfs IMAP-to-JMAP sidecar (`993`, `143`).
- [`Dockerfile.smtp`](./Dockerfile.smtp) — Non-root (`10001:10001`), read-only rootfs SMTP submission sidecar (`587`, `465` only; no port 25 inbound).
- [`compose.optional-gateways.yaml`](./compose.optional-gateways.yaml) — Profile-gated (`--profile optional-gateways`) Docker Compose configuration with `cap_drop: [ALL]`, `read_only: true`, and `no-new-privileges:true`.
