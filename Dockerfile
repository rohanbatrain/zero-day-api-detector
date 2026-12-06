FROM python:3.15-slim

LABEL org.opencontainers.image.title="zero-day-api-detector" \
      org.opencontainers.image.description="Out-of-band unsupervised anomaly detection for APIs" \
      org.opencontainers.image.source="https://github.com/rohanbatrain/zero-day-api-detector" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MODEL_PATH=/app/models/isolation_forest.pkl

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY service ./service
COPY stream ./stream
COPY retraining ./retraining
COPY deploy ./deploy
COPY dashboard ./dashboard
COPY scripts ./scripts
COPY data ./data
COPY models ./models

RUN mkdir -p /app/reports /app/logs \
    && chmod +x /app/scripts/docker_entrypoint.sh \
    && chown -R app:app /app

USER app

EXPOSE 8000 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD curl -fsS http://localhost:8000/health || exit 1

ENTRYPOINT ["/app/scripts/docker_entrypoint.sh"]
CMD ["uvicorn", "service.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
