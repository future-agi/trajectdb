# Reproducible multi-stage Rust build for TrajectDB
# Base images are pinned to the digest of their multi-platform index. To move to a newer build of a tag, look
# the digest up with `docker buildx imagetools inspect <image:tag>` and change it here.
FROM rust:1.100-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS builder
ARG TRAJECTDB_GIT_SHA=""
ENV TRAJECTDB_GIT_SHA=${TRAJECTDB_GIT_SHA}
WORKDIR /build
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
# Cargo.toml names each example (with required-features), so their sources must be present.
COPY examples ./examples
RUN cargo build --release --locked --bin trajectdb

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --no-create-home --shell /usr/sbin/nologin -u 10001 traject \
    && mkdir -p /data /tmp/trajectdb /var/lib/trajectdb-coord \
    && chown -R 10001:10001 /data /tmp/trajectdb /var/lib/trajectdb-coord
COPY --from=builder /build/target/release/trajectdb /usr/local/bin/trajectdb
USER 10001:10001
WORKDIR /data
EXPOSE 4317 4318 5432 7000 8081 9000
ENV TRAJECTDB_HEALTH_BIND="0.0.0.0:8081"
HEALTHCHECK --interval=10s --timeout=3s --retries=3 CMD ["/usr/local/bin/trajectdb", "healthcheck", "--timeout-secs", "3"]
ENTRYPOINT ["/usr/local/bin/trajectdb"]
CMD ["serve", "--data", "/data", "--bind", "0.0.0.0:4318", "--health-bind", "0.0.0.0:8081", "--workers", "16"]
