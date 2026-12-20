# proofyard-verus: Verus 0.2026.12.13.c2ee748 (arm64-linux release) with its bundled Z3
# and the Rust toolchain it was built against (1.100.1). arm64 only.
# Build context must contain the Verus release zip.
# Build on a linux/arm64 verifier host as `ce`:
#   nice -n 19 taskset -c 0-3 podman build --cpuset-cpus=0-3 --memory=6g -t localhost/proofyard-verus:0.1.0 .
FROM docker.io/library/ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

ARG RUSTUP_VERSION=1.29.4
ARG RUSTUP_SHA256=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125
ARG RUST_VERSION=1.100.1
ARG VERUS_VERSION=0.2026.12.13.c2ee748
ARG VERUS_SHA256=5911851bd2a2083bf4072359f14d06c57f92c31ab17237f6e75506f3d4dfc5ac

ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/opt/rustup \
    CARGO_HOME=/opt/cargo \
    VERUS_Z3_PATH=/opt/verus/z3 \
    PATH=/opt/verus:/opt/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LC_ALL=C \
    TZ=UTC

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev unzip python3 \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSLo /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/aarch64-unknown-linux-gnu/rustup-init" \
 && echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c - \
 && chmod +x /tmp/rustup-init \
 && /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rm /tmp/rustup-init

COPY verus-${VERUS_VERSION}-arm64-linux.zip /tmp/verus.zip
RUN echo "${VERUS_SHA256}  /tmp/verus.zip" | sha256sum -c - \
 && unzip -q /tmp/verus.zip -d /opt \
 && mv /opt/verus-arm64-linux /opt/verus \
 && rm /tmp/verus.zip \
 && chmod -R a+rX /opt

RUN userdel -r ubuntu \
 && useradd -u 1000 -U -m -s /bin/bash prover \
 && mkdir -p /work /harness /out \
 && chown 1000:1000 /work /out

LABEL org.opencontainers.image.title="proofyard-verus" \
      org.opencontainers.image.version="0.1.0" \
      io.proofyard.verus="${VERUS_VERSION}" \
      io.proofyard.rust="${RUST_VERSION}"

USER 1000:1000
WORKDIR /work
