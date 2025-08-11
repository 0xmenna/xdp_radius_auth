# Minimal extension: add Rust only
FROM nsdcourse/ebpf:latest

ARG DEBIAN_FRONTEND=noninteractive

# Ensure curl/CA exist (cheap, and no eBPF deps duplicated)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

# Install Rust (stable, minimal profile) system-wide
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable \
 && rustup component add rustfmt clippy

# Optional metadata
LABEL org.opencontainers.image.title="ebpf-rust" \
      org.opencontainers.image.description="nsdcourse/ebpf + Rust toolchain" \
      org.opencontainers.image.licenses="GPL-2.0-only"
