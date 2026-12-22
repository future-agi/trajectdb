# Reproducible multi-stage Rust build for TrajectDB
# Production CI recommendation: pin base image digests (@sha256:...) and sign artifacts via cosign + CycloneDX SBOM.
FROM rust:1.100-slim-bookworm AS builder
ARG TRAJECTDB_GIT_SHA=""
ENV TRAJECTDB_GIT_SHA=${TRAJECTDB_GIT_SHA}
WORKDIR /build
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
# Cargo.toml names each example (with required-features), so their sources must be present.
COPY examples ./examples
RUN cargo build --release --locked --bin trajectdb

FROM debian:bookworm-slim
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
