# syntax=docker/dockerfile:1
FROM python:3.15-slim-trixie AS builder
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv
WORKDIR /srv
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-build

FROM python:3.15-slim-trixie AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends libmagic1t64 libarchive13t64 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 scanner \
    && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin scanner \
    && install -d -o 1000 -g 1000 -m 0700 /quarantine /state /control /data
ENV PATH=/srv/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LIBARCHIVE=libarchive.so.13 \
    QUARANTINE_DIR=/quarantine \
    STATE_DIR=/state
WORKDIR /srv
COPY --from=builder /srv/.venv /srv/.venv
COPY alembic.ini ./
COPY rules ./rules
COPY app ./app
RUN python -m compileall -q app
USER 1000:1000
CMD ["python", "-m", "app.main"]

FROM runtime AS test
USER root
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never uv sync --frozen --no-build
COPY scripts ./scripts
COPY docs ./docs
COPY tests ./tests
COPY .env.example docker-compose.yml ./
RUN chown 1000:1000 /srv
USER 1000:1000
CMD ["pytest"]
