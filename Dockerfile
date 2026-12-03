FROM rust:1.100.1-trixie AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app/x8
COPY rust-toolchain.toml Cargo.toml Cargo.lock LICENSE ./
COPY src/ src/
# the vendored curl-sys carries the fix of CVE-2026-92392
COPY vendor/ vendor/

RUN cargo build --release --locked

FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/x8/target/release/x8 /usr/local/bin/x8
# the notices of the licences of the program and of the vendored libcurl
COPY --from=builder /app/x8/LICENSE /usr/share/licenses/x8/LICENSE
COPY --from=builder /app/x8/vendor/curl-sys/curl/COPYING /usr/share/licenses/x8/curl-COPYING
COPY --from=builder /app/x8/vendor/curl-sys/curl/LICENSES /usr/share/licenses/x8/curl-LICENSES
ENTRYPOINT [ "x8" ]
