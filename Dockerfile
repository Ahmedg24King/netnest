FROM python:3.12-slim

LABEL org.opencontainers.image.title="NetNest" \
      org.opencontainers.image.description="Private per-device family bandwidth dashboard"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FAMILY_HOST=0.0.0.0 \
    FAMILY_PORT=8080 \
    FAMILY_DB_PATH=/data/usage.sqlite3

WORKDIR /app
COPY server.py /app/server.py
COPY static /app/static
COPY collectors /app/collectors
RUN apt-get update \
    && apt-get install -y --no-install-recommends wireguard-tools \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --create-home appuser \
    && mkdir -p /data \
    && chown appuser:appuser /data
USER appuser
EXPOSE 8080
VOLUME ["/data"]
CMD ["python", "/app/server.py"]
