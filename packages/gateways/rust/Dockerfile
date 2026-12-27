# =============================================================================
# Strictly Optional Cockpit Tower Single-Binary Rust IMAP + SMTP Gateway
# Clean-room MIT/Apache-2.0 crates only (tokio + rustls + reqwest)
#
# Build context is the repository root so this also works when invoked as
#   docker build -f packages/gateways/rust/Dockerfile .
# (compose.optional-gateways.yaml points its context at ../.. accordingly).
# =============================================================================

FROM rust:1.100-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY packages/gateways/rust/Cargo.toml packages/gateways/rust/Cargo.lock* ./
COPY packages/gateways/rust/src ./src

RUN cargo build --release --locked 2>/dev/null || cargo build --release

FROM alpine:3.25

RUN addgroup -g 10001 -S tower \
    && adduser -u 10001 -S -G tower -H -s /sbin/nologin tower

# CA bundle copied from the builder stage (same Alpine release family) instead
# of `apk add ca-certificates`, so the runtime stage needs no network access.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

COPY --from=builder /src/target/release/tower-gateway /usr/local/bin/tower-gateway

USER 10001:10001

EXPOSE 993 143 465 587 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/tower-gateway"]
