# syntax=docker/dockerfile:1

# uv binary (pinned to the version used to generate uv.lock).
FROM ghcr.io/astral-sh/uv:0.13.15 AS uv

FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH" \
    LINUXHUB_CONFIG_DIR=/app/config \
    LINUXHUB_WORK_DIR=/tmp/linuxhub-collector \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# Build arguments:
#   CLAMAV_DB=update   download virus signatures at build time (default)
#   CLAMAV_DB=skip     build offline / mount signatures at runtime
#   INSTALL_PLAYWRIGHT=1  install Chromium for Playwright sources
ARG CLAMAV_DB=update
ARG INSTALL_PLAYWRIGHT=0
ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        dpkg \
        rpm \
        gpg \
        file \
        xz-utils \
        bzip2 \
        zstd \
        clamav \
        clamav-freshclam \
    && rm -rf /var/lib/apt/lists/*

RUN if [ "$CLAMAV_DB" = "update" ]; then freshclam --quiet; fi

COPY --from=uv /uv /uvx /usr/local/bin/

WORKDIR /app

# Dependency layer first so rule changes do not invalidate it.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

COPY src ./src
RUN uv sync --frozen --no-dev

COPY config ./config

RUN if [ "$INSTALL_PLAYWRIGHT" = "1" ]; then \
        uv run playwright install --with-deps chromium; \
    fi

RUN useradd --create-home --uid 10001 collector \
    && mkdir -p /tmp/linuxhub-collector \
    && chown -R collector:collector /app /tmp/linuxhub-collector /var/lib/clamav

ENV HOME=/home/collector

USER collector

ENTRYPOINT ["python", "-m", "collector"]
CMD ["--help"]
