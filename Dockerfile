# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/mlmtu
COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked \
    && strip target/release/mlmtu

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /usr/src/mlmtu/target/release/mlmtu /usr/local/bin/mlmtu

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/mlmtu"]
