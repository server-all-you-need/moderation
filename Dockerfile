# syntax=docker/dockerfile:1.7
#
# Build context is the repository root:
#   docker build -f moderation/Dockerfile -t sayn/moderation .

# =================================================================
# Stage 1: Builder
# =================================================================
FROM rust:1.99.1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        cmake \
        build-essential \
        pkg-config \
        libssl-dev \
        libsasl2-dev \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY control-plane/Cargo.toml control-plane/Cargo.lock ./control-plane/
COPY control-plane/crates ./control-plane/crates
COPY moderation/Cargo.toml moderation/Cargo.lock ./moderation/
COPY moderation/crates ./moderation/crates
COPY moderation/migrations ./moderation/migrations
COPY moderation/internal ./moderation/internal
COPY moderation/config.development.yaml ./moderation/

WORKDIR /src/moderation
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked -p moderation

# =================================================================
# Stage 2: Runtime
# =================================================================
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
        libsasl2-2 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --system --no-create-home moderation

WORKDIR /app

COPY --from=builder /src/moderation/target/release/moderation /usr/local/bin/moderation
COPY moderation/config.development.yaml /app/config.yaml

USER 10001
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/moderation"]
CMD ["--config=/app/config.yaml"]
