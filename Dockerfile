# syntax=docker/dockerfile:1
# Build with BuildKit (the default in current Docker); TARGETARCH is set by BuildKit.
# The builder and the runtime image must agree on glibc: trixie (2.41) on both sides.
FROM rust:1.89-slim-trixie AS builder

ARG TARGETARCH
# cvc5 1.3.1: the pinned Cedar fork cannot decode some models of 1.4.1 (HTTP 500 "failed to decode model")
ARG CVC5_VERSION=1.3.1
ARG CVC5_SHA256_AMD64=1a1cda20d2df4938fa4944a69f33ddc9172e319ece0eed0aa09c4d7abede3ed1
ARG CVC5_SHA256_ARM64=fe2b661834a82fd8830f7a757c340f0e20041fa41e19b038fa02ace0eaf1c6f2

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*

# Download cvc5, check its checksum and keep only the binary
RUN case "${TARGETARCH}" in \
      amd64) arch=x86_64; sum="${CVC5_SHA256_AMD64}" ;; \
      arm64) arch=arm64;  sum="${CVC5_SHA256_ARM64}" ;; \
      *) echo "unsupported TARGETARCH '${TARGETARCH}': build with BuildKit on amd64 or arm64" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /tmp/cvc5.zip "https://github.com/cvc5/cvc5/releases/download/cvc5-${CVC5_VERSION}/cvc5-Linux-${arch}-static.zip" \
    && echo "${sum}  /tmp/cvc5.zip" > /tmp/cvc5.sha256 \
    && sha256sum -c /tmp/cvc5.sha256 \
    && unzip -q /tmp/cvc5.zip -d /tmp/cvc5-extracted \
    && mv "/tmp/cvc5-extracted/cvc5-Linux-${arch}-static/bin/cvc5" /tmp/cvc5

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
# The integration tests' dev-dependency: cargo needs its manifest to resolve the lock file, even for a release build.
COPY tests/cases/ tests/cases/

# The cache mounts keep downloaded crates between builds. There is none for target/: cargo does not
# track the glibc of the builder, so a stale target/ can link against the wrong one.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release --locked \
    && cp target/release/kubernetes-cedar-authorizer /tmp/kubernetes-cedar-authorizer

# Minimal runtime image (glibc and libgcc only; cvc5 is a static binary)
FROM gcr.io/distroless/cc-debian13

COPY --from=builder /tmp/kubernetes-cedar-authorizer /usr/local/bin/
COPY --from=builder /tmp/cvc5 /usr/local/bin/

ENV RUST_BACKTRACE=1
ENV RUST_LOG=debug,h2=error

ENTRYPOINT ["/usr/local/bin/kubernetes-cedar-authorizer"]
