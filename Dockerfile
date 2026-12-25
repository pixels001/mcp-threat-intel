ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
RUN chmod +x docker-entrypoint.sh \
 && useradd --create-home --uid 10001 appuser \
 && mkdir /state && chown appuser:appuser /state

ENV CACHE_DB_PATH=/state/cache.db \
    AUDIT_LOG_PATH=/state/audit.jsonl \
    KEV_PATH=/state/kev.json \
    GRAPH_OUTPUT_DIR=/state/graphs \
    REPORT_OUTPUT_DIR=/state/reports \
    THREAT_INTEL_LOG_DIR=/logs

VOLUME /state
USER appuser
ENTRYPOINT ["./docker-entrypoint.sh"]
