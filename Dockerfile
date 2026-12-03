# syntax=docker/dockerfile:1.7

FROM rust:1.86-bookworm AS builder

WORKDIR /src

# Install nightly toolchain + rust-src for compiling bpfel-unknown-none and bpf-linker
RUN rustup toolchain install nightly --profile minimal --component rust-src \
    && apt-get update \
    && apt-get install -y --no-install-recommends curl zstd ca-certificates pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-x86_64-unknown-linux-musl.tar.zst \
       | tar --zstd -xf - -C /usr/local/bin \
    && chmod +x /usr/local/bin/bpf-linker

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY kernpulse-common ./kernpulse-common
COPY kernpulse-ebpf ./kernpulse-ebpf
COPY kernpulse-core ./kernpulse-core
COPY kernpulse-cli ./kernpulse-cli

RUN cargo build --release --bin kernpulse

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/target/release/kernpulse /usr/local/bin/kernpulse
COPY config.example.toml /etc/kernpulse/config.toml

EXPOSE 9464

ENTRYPOINT ["/usr/local/bin/kernpulse"]
CMD ["run", "--config", "/etc/kernpulse/config.toml", "--json-logs"]
