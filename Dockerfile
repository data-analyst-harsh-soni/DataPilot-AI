# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    APP_ENV=production \
    AUTO_CREATE_TABLES=false \
    STRICT_CONFIG_VALIDATION=true \
    ENABLE_BACKGROUND_WORKER=false \
    ENABLE_JOB_SCHEDULER=false \
    ENABLE_NOTIFICATION_DISPATCHER=false

WORKDIR /app

# Create dedicated unprivileged runtime user and group
RUN groupadd --system datapilot \
    && useradd --system --gid datapilot --create-home --home-dir /home/datapilot datapilot

COPY requirements.txt /app/requirements.txt
RUN pip install --upgrade pip \
    && pip install --no-cache-dir -r /app/requirements.txt

COPY app /app/app
COPY migrations /app/migrations
COPY .env.example /app/.env.example

# Initialize persistent storage directory layout with non-root ownership
RUN mkdir -p \
      /app/data/uploads \
      /app/data/raw \
      /app/data/processed \
      /app/data/quarantine \
      /app/data/job_artifacts \
      /app/data/remediation_staging \
      /app/data/remediation_archive \
      /app/data/temp \
    && chown -R datapilot:datapilot /app

USER datapilot

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--timeout-graceful-shutdown", "30"]
