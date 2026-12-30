FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

LABEL org.opencontainers.image.title="TrajectDB Studio" \
      org.opencontainers.image.description="Standalone pgAdmin-style browser IDE & explorer for TrajectDB"

WORKDIR /app
COPY server.py index.html /app/

RUN useradd -r -m -u 10001 studio && chown -R studio:studio /app
USER studio

# Non-loopback bind requires -e TRAJECTDB_STUDIO_SECRET=<strong-random-secret> at `docker run`;
# starting without a secret exits non-zero (fail-closed).
ENV TRAJECTDB_STUDIO_HOST=0.0.0.0 \
    TRAJECTDB_STUDIO_PORT=5050 \
    TRAJECTDB_URL=http://host.docker.internal:4318

EXPOSE 5050

ENTRYPOINT ["python3", "/app/server.py"]
