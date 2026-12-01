# `tower-gateway` — Strictly Optional Single-Binary Rust IMAP + SMTP Gateway

Core **Cockpit Tower** runs 100% serverless on Cloudflare (Workers, D1, R2, Queues, Durable Objects) with **zero VPS or VPN required**.

`tower-gateway` is a strictly optional, clean-room, single-binary Rust sidecar for operators who explicitly want legacy desktop/mobile IMAP4rev1/rev2 (`993`/`143`) and SMTP submission (`465`/`587`) access backed by Tower's JMAP and `/api/v1/gateway/smtp-submit` APIs.

## License Hygiene

Every crate dependency is strictly permissive (**MIT**, **Apache-2.0**, **ISC**, **BSD**, or **Unicode-3.0**). Zero GPL/AGPL/LGPL crates and zero OpenSSL system dependencies (`rustls` + `ring` only).

## Fail-Fast Safety Gate

The binary refuses to start unless `TOWER_EXPERIMENTAL_GATEWAY=true` is set (or `--allow-test` is passed for local testing) and `TOWER_UPSTREAM_URL` is configured.

## Environment Variables

| Variable                     | Default              | Description                                                                 |
| ---------------------------- | -------------------- | --------------------------------------------------------------------------- |
| `TOWER_EXPERIMENTAL_GATEWAY` | _(required: `true`)_ | Explicit opt-in gate for running the optional gateway                       |
| `TOWER_UPSTREAM_URL`         | _(required)_         | Cockpit Tower HTTPS URL (or loopback HTTP in test mode)                     |
| `TLS_CERT_PATH`              | _(required in prod)_ | Path to PEM certificate chain                                               |
| `TLS_KEY_PATH`               | _(required in prod)_ | Path to PEM private key                                                     |
| `GATEWAY_HMAC_SECRET`        | _(optional)_         | Shared HMAC-SHA256 secret for `X-Tower-Gateway-Auth` client-IP attestation  |
| `IMAP_TLS_ADDR`              | `0.0.0.0:993`        | Implicit TLS IMAP4rev1/rev2 listener                                        |
| `IMAP_STARTTLS_ADDR`         | `0.0.0.0:143`        | Plain-to-STARTTLS IMAP listener (refuses `LOGIN`/`AUTHENTICATE` before TLS) |
| `SMTP_TLS_ADDR`              | `0.0.0.0:465`        | Implicit TLS SMTP submission listener                                       |
| `SMTP_STARTTLS_ADDR`         | `0.0.0.0:587`        | Plain-to-STARTTLS SMTP submission listener (refuses `AUTH` before TLS)      |
| `HEALTH_ADDR`                | `127.0.0.1:8080`     | Lightweight `/healthz` JSON health endpoint                                 |
| `SMTP_MAX_MESSAGE_BYTES`     | `10485760` (10 MiB)  | Configurable max SMTP message size (`262144`–`10485760` bytes)              |

## Building & Testing

```bash
nice -n 10 cargo test --manifest-path packages/gateways/rust/Cargo.toml -j4
nice -n 10 cargo build --release --manifest-path packages/gateways/rust/Cargo.toml -j4
```

## Docker Compose

```bash
docker compose -f packages/gateways/compose.optional-gateways.yaml --profile optional-gateways up -d
```
