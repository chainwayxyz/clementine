# Compile Clementine reproducibly. The toolchain image is pinned by digest because
# it provides the Rust toolchain, C compiler, linker, glibc, and the runtime
# image's CA bundle. See docs/usage.md.
FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS toolchain

FROM toolchain AS builder
# sp1-prover-types compiles its protobuf files with protoc. Keep protoc out of
# PATH: core/build.rs regenerates core/src/proto when PATH has protoc, and
# release builds use the checked-in code. Keep the version in step with
# .github/actions/build-prerequisites.
ARG PROTOC_VERSION=36.2
ARG PROTOC_SHA256=121f6c7afe1d4d0e3ea6aab9432038599250134cbf4474cb1167d2c7decd4278
RUN curl --fail --location --silent --show-error --output /tmp/protoc.zip \
      "https://github.com/protocolbuffers/protobuf/releases/download/v${PROTOC_VERSION}/protoc-${PROTOC_VERSION}-linux-x86_64.zip" \
    && echo "${PROTOC_SHA256}  /tmp/protoc.zip" | sha256sum --check --strict \
    && unzip -q /tmp/protoc.zip -d /opt/protoc \
    && rm /tmp/protoc.zip
ENV PROTOC=/opt/protoc/bin/protoc
WORKDIR /clementine
COPY . .
RUN cargo build --locked --release --bin clementine-core --bin clementine-cli

# Release binaries, exported with `--target binaries --output type=local,dest=<dir>`.
# scripts/docker/build-image.sh replaces this stage with the binaries in dist
# through `--build-context binaries=dist`, so the image does not rebuild them.
FROM scratch AS binaries
COPY --from=builder /clementine/target/release/clementine-core /clementine/target/release/clementine-cli /

# The binaries link the builder's glibc and libstdc++, so keep this image on the
# builder's Debian release or a newer one. The image is reproducible, so this
# stage must not use RUN: apt and useradd write the build time and the current
# package versions into the image.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY --from=toolchain /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=binaries --chmod=0755 /clementine-core /clementine-cli /
USER 1000:1000
ENTRYPOINT [ "/clementine-core" ]
EXPOSE 17000
