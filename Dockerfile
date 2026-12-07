# Builds honeyhook-server and the honeyhook CLI.
#
#   docker build --target server -t honeyhook-server .   # the server alone
#   docker build --target demo   -t honeyhook-demo .     # both binaries plus Python, for demo/
#
# The server image runs as a non-root user and holds nothing but the binary.

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p honeyhook-server -p honeyhook-cli

FROM debian:bookworm-slim AS server
COPY --from=build /src/target/release/honeyhook-server /usr/local/bin/honeyhook-server
COPY LICENSE NOTICE /usr/share/doc/honeyhook/
USER 65534:65534
EXPOSE 8000
ENTRYPOINT ["honeyhook-server"]

FROM python:3.12-slim-bookworm AS demo
COPY --from=build /src/target/release/honeyhook-server /src/target/release/honeyhook /usr/local/bin/
COPY LICENSE NOTICE /usr/share/doc/honeyhook/
