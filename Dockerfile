FROM ghcr.io/astral-sh/uv:python3.11-bookworm-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    PORT=8020

WORKDIR /app

COPY pyproject.toml ./
COPY compliance ./compliance
COPY gcp_compliance ./gcp_compliance
COPY evidence ./evidence
COPY scanner ./scanner
COPY tracker ./tracker
COPY data ./data
COPY policies ./policies
COPY config.py LICENSE README.md ./

RUN uv sync --no-dev

EXPOSE 8020

CMD ["sh", "-c", "uv run uvicorn compliance.gateway_app:app --host 0.0.0.0 --port ${PORT:-8020}"]
