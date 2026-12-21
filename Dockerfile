FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY gateway ./gateway
COPY engine ./engine
COPY executor ./executor
COPY policies ./policies
COPY scripts ./scripts

RUN pip install --upgrade pip && pip install . \
    && useradd --create-home --uid 10001 firewall \
    && mkdir -p /app/data \
    && chown -R firewall:firewall /app

USER firewall

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

CMD ["uvicorn", "gateway.main:app", "--host", "0.0.0.0", "--port", "8000"]
