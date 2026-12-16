# API image. Build context is the repository root: docker build -f backend/Dockerfile .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# git: diff mode (fixed argv) and `git apply` for uploaded patches, always on a temporary copy.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/backend
COPY backend/pyproject.toml backend/requirements.lock ./
COPY backend/revagent ./revagent
RUN pip install -c requirements.lock ".[tools,ai]"

ARG GIT_SHA=""
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /data && chown appuser /data
USER appuser
ENV REVAGENT_DB_URL=sqlite:////data/revagent.db \
    GIT_SHA=${GIT_SHA} \
    PORT=8000
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/api/v1/health' % os.environ.get('PORT', '8000'))"

# Migrations run at start-up (FastAPI lifespan).
CMD ["sh", "-c", "exec uvicorn revagent.api:app --host 0.0.0.0 --port ${PORT}"]
