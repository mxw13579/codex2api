FROM python:3.13-slim

WORKDIR /app
COPY requirements-v2.txt ./
RUN pip install --no-cache-dir -r requirements-v2.txt && \
    install -d -m 0700 /var/lib/guard-v2

COPY app/__init__.py app/main.py app/config.py app/capabilities.py \
     app/blocked_templates.py app/template_cache.py app/l0_scanner.py app/policy.py \
     app/v2_activation.py app/v2_pipeline.py app/v2_profile.py app/v2_status.py ./app/
COPY app/moderation/*.py ./app/moderation/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    GUARD_RUNTIME_MODE=v2 \
    GUARD_V2_PROFILE_DB=/var/lib/guard-v2/profile.sqlite3 \
    GUARD_V2_KEYS_FILE=/run/secrets/guard-v2-keys \
    GUARD_V2_EXTERNAL_ENABLED=false

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import http.client; c = http.client.HTTPConnection('127.0.0.1', 18081, timeout=2); c.request('GET', '/health'); raise SystemExit(c.getresponse().status != 200)"]

CMD ["uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "18081", "--workers", "1", "--no-proxy-headers", "--no-access-log"]
