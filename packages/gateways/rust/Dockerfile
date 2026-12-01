# =============================================================================
# Strictly Optional Cockpit Tower Single-Binary Rust IMAP + SMTP Gateway
# Clean-room MIT/Apache-2.0 crates only (tokio + rustls + reqwest)
# =============================================================================

FROM rust:1.85-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src

RUN cargo build --release --locked 2>/dev/null || cargo build --release

FROM alpine:3.21

RUN apk add --no-cache ca-certificates \
    && addgroup -g 10001 -S tower \
    && adduser -u 10001 -S -G tower -H -s /sbin/nologin tower

COPY --from=builder /src/target/release/tower-gateway /usr/local/bin/tower-gateway

USER 10001:10001

EXPOSE 993 143 465 587 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/tower-gateway"]
