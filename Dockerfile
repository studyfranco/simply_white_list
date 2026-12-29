# Build stage
FROM rust:slim AS builder

WORKDIR /app

# Copy the source code
COPY Cargo.toml ./
COPY src src
COPY static static

RUN set -x \
    && apt update \
    && DEBIAN_FRONTEND=noninteractive apt install -y build-essential ca-certificates pkg-config libssl-dev git make --no-install-recommends \
    && apt clean autoclean -y \
    && rm -rf /var/cache/* /var/lib/apt/lists/* /var/log/* /var/tmp/* /tmp/*

# Build the release binary
RUN cargo build --release

# Runtime stage
FROM ghcr.io/studyfranco/docker-baseimages-debian:testing-minimal

RUN set -x \
    && apt update \
    && apt dist-upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt install -y ca-certificates curl tzdata --no-install-recommends \
    && apt autopurge -yy \
    && apt clean autoclean -y \
    && rm -rf /var/cache/* /var/lib/apt/lists/* /var/log/* /var/tmp/* /tmp/* \
    && mkdir -p /app /app/data \
    && chmod 0755 /app /app/data

WORKDIR /app

# Copy the binary and static files
COPY --from=builder /app/target/release/simply_white_list /usr/local/bin/simply_white_list
COPY static /app/static

# Expose API/Frontend port
EXPOSE 3004

# Default environment configuration
ENV BIND_HOST=0.0.0.0 \
    PORT=3004 \
    DATABASE_URL=sqlite://data/simply_white_list.db?mode=rwc \
    STATIC_DIR=/app/static \
    RUST_LOG=info,simply_white_list=info

# Readiness, not liveness.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS http://127.0.0.1:3004/ready || exit 1

# Rootless-compatible image (no hardcoded USER): set `user:` in docker-compose.yml when running non-root.
# Define command
CMD ["simply_white_list"]
