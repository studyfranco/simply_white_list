# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /usr/src/simply_white_list

# Cache dependency compilation first
COPY Cargo.toml Cargo.lock ./
COPY vendor/sea-orm ./vendor/sea-orm
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src target/release/deps/simply_white_list*

# Build application binary
COPY src ./src
COPY static ./static
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1129 --system appuser \
    && useradd --uid 1129 --gid 1129 --system --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app
RUN mkdir -p /app/data && chown -R 1129:1129 /app

COPY --from=builder /usr/src/simply_white_list/target/release/simply_white_list /usr/local/bin/simply_white_list
COPY --from=builder /usr/src/simply_white_list/static /app/static

USER 1129:1129

ENV BIND_HOST=0.0.0.0 \
    PORT=3004 \
    DATABASE_URL=sqlite:///app/data/simply_white_list.db?mode=rwc \
    STATIC_DIR=/app/static \
    RUST_LOG=info,simply_white_list=info

EXPOSE 3004

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS http://127.0.0.1:3004/ready || exit 1

CMD ["/usr/local/bin/simply_white_list"]
