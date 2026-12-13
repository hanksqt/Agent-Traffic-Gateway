# agw-node:local (PROJECT_SPEC.md Section 4.4). Build from the repo root.
FROM python:3.14-slim-trixie

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl iproute2 iputils-ping openssl procps \
    && rm -rf /var/lib/apt/lists/*

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    OTEL_INSTRUMENTATION_A2A_SDK_ENABLED=false

RUN pip install --no-cache-dir uv==0.13.15

WORKDIR /build
# Dependencies first, so code edits do not reinstall them.
COPY pyproject.toml uv.lock .python-version README.md LICENSE ./
RUN uv sync --locked --no-dev --extra services --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --extra services --no-editable

COPY docker/entrypoint-node.sh /usr/local/bin/entrypoint-node.sh
ENTRYPOINT ["/usr/local/bin/entrypoint-node.sh"]
