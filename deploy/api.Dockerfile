# Single image for the API and the Celery worker (same dependencies).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin app

WORKDIR /app

# Project metadata and source (scanner engine, API, migrations)
COPY backend/pyproject.toml /app/pyproject.toml
COPY backend/alembic.ini /app/alembic.ini
COPY backend/alembic /app/alembic
COPY backend/securecheck /app/securecheck
COPY backend/scanner /app/scanner

RUN pip install . \
    && mkdir -p /data/reports \
    && chown -R app:app /app /data

USER app

EXPOSE 8000

CMD ["uvicorn", "securecheck.main:app", "--host", "0.0.0.0", "--port", "8000"]
