# proofyard-kani: Kani 0.68.0 with its bundled CBMC/goto-cc, Rust 1.100.1 with
# thumbv7em-none-eabihf, vendored proptest for offline builds, gcc with ASan/UBSan.
# arm64 only. Build context must contain the Kani bundle and vendor-seed/.
# Build on a linux/arm64 verifier host as `ce`:
#   nice -n 19 taskset -c 0-3 podman build --cpuset-cpus=0-3 --memory=6g -t localhost/proofyard-kani:0.1.0 .
FROM docker.io/library/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

ARG RUSTUP_VERSION=1.29.4
ARG RUSTUP_SHA256=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125
ARG RUST_VERSION=1.100.1
ARG KANI_VERSION=0.68.0
ARG KANI_SHA256=0042d2688bf1550270def4a79c96aaeea138631818cb4ab5480120f2d51a942c
ARG PROPTEST_VERSION=1.12.0

ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo \
    KANI_HOME=/opt/kani \
    PATH=/opt/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LC_ALL=C \
    TZ=UTC

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gcc g++ libc6-dev make python3 \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSLo /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/aarch64-unknown-linux-gnu/rustup-init" \
 && echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - \
 && chmod +x /tmp/rustup-init \
 && /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rm /tmp/rustup-init \
 && rustup target add --toolchain "${RUST_VERSION}" thumbv7em-none-eabihf

COPY kani-${KANI_VERSION}-aarch64-unknown-linux-gnu.tar.gz /tmp/kani-bundle.tar.gz
RUN echo "${KANI_SHA256}  /tmp/kani-bundle.tar.gz" | sha256sum -c - \
 && cargo install --locked kani-verifier --version "${KANI_VERSION}" \
 && cargo-kani setup --use-local-bundle /tmp/kani-bundle.tar.gz \
 && rm -rf /tmp/kani-bundle.tar.gz /opt/cargo/registry /opt/cargo/git \
 && chown -R root:root /opt/kani \
 && for b in cbmc goto-cc goto-instrument goto-analyzer kissat; do \
      ln -s "/opt/kani/kani-${KANI_VERSION}/bin/$b" "/usr/local/bin/$b"; \
    done

# Vendored crates for CARGO_NET_OFFLINE=true builds. Harness crates point at them with
# /opt/vendor/config.toml (source replacement) and reuse /opt/vendor/Cargo.lock.
COPY vendor-seed/ /opt/vendor-seed/
RUN cd /opt/vendor-seed \
 && grep -q "proptest = \"=${PROPTEST_VERSION}\"" Cargo.toml \
 && cargo generate-lockfile \
 && mkdir -p /opt/vendor \
 && cargo vendor --locked --versioned-dirs /opt/vendor/crates > /opt/vendor/config.toml \
 && cp Cargo.lock /opt/vendor/Cargo.lock \
 && rm -rf target /opt/cargo/registry /opt/cargo/git \
 && chmod -R a+rX /opt

RUN userdel -r ubuntu \
 && useradd -u 1000 -U -m -s /bin/bash prover \
 && mkdir -p /work /harness /out \
 && chown 1000:1000 /work /out

LABEL org.opencontainers.image.title="proofyard-kani" \
      org.opencontainers.image.version="0.1.0" \
      io.proofyard.kani="${KANI_VERSION}" \
      io.proofyard.rust="${RUST_VERSION}" \
      io.proofyard.kani-toolchain="nightly-2026-08-21"

USER 1000:1000
WORKDIR /work
