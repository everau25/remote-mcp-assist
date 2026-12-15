FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    RELAY_HOST=0.0.0.0 \
    RELAY_PORT=19443 \
    RELAY_TEMPLATE_DIR=/app/templates \
    RELAY_TRUST_PROXY=auto

RUN groupadd --system appuser \
    && useradd --system --gid appuser --home-dir /app --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/templates

WORKDIR /app

COPY relay/relay_server.py /app/relay_server.py
COPY probe/helper.ps1 probe/helper.py /app/templates/

RUN chown -R appuser:appuser /app \
    && chmod 0555 /app /app/templates \
    && chmod 0444 /app/relay_server.py /app/templates/helper.ps1 /app/templates/helper.py

USER appuser

EXPOSE 19443

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python3", "-c", "import os, urllib.request; port = os.environ.get('RELAY_PORT', '19443'); r = urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3); assert r.status == 200"]

CMD ["python3", "/app/relay_server.py"]
