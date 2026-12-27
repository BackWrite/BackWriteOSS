# SPDX-License-Identifier: Apache-2.0
# Multi-stage production container for Backwrite OSS (`bw` CLI + gateway daemon)
FROM rust:1.85-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY xtask ./xtask
RUN cargo build --release --locked -p bw-cli --bin bw

FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/BackWrite/BackWriteOSS"
LABEL org.opencontainers.image.description="Backwrite zero-Docker database security gateway & CoW branching control plane"
LABEL org.opencontainers.image.licenses="Apache-2.0"
COPY --from=builder /src/target/release/bw /usr/local/bin/bw
USER 65532:65532
ENV BACKWRITE_HOME=/var/lib/backwrite
EXPOSE 7432
ENTRYPOINT ["/usr/local/bin/bw"]
CMD ["daemon", "start", "--bind", "127.0.0.1:7432"]
