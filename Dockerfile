# ThreatFlow dashboard: FastAPI + the SOC agent pipeline + static front-end (no Node needed).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    THREATFLOW_DB=/app/var/threatflow.db \
    PORT=8000

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY agents/ agents/
COPY server/ server/
COPY web/ web/
COPY main.py .

RUN useradd --create-home --uid 10001 threatflow && mkdir -p /app/var && chown -R threatflow /app/var
USER threatflow

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/api/health')" || exit 1

# One worker only: the simulator thread and SQLite writer live in-process.
CMD ["sh", "-c", "uvicorn server.app:app --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*'"]
