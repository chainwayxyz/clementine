# Base images are pinned by digest. Keep the Rust version equal to rust-toolchain.toml.
FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 as builder
ARG TX_SENDER_FEATURES=citrea,json-rpc
WORKDIR /clementine
COPY . .
RUN cargo build --release --package clementine-tx-sender --bin clementine-tx-sender --features "${TX_SENDER_FEATURES}"

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# reqwest loads the system trust store when it builds a client and fails if it is empty.
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/*

RUN useradd -u 1000 appuser

WORKDIR /app

COPY --from=builder --chown=appuser:appuser /clementine/target/release/clementine-tx-sender /app/clementine-tx-sender

USER appuser

CMD ["/app/clementine-tx-sender"]
