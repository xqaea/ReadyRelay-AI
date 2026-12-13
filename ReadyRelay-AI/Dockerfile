FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=5000 \
    AUTO_INIT_DB=false

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --system readyrelay \
    && useradd --system --gid readyrelay --home-dir /app readyrelay \
    && mkdir -p /app/instance \
    && chown -R readyrelay:readyrelay /app

COPY --chown=readyrelay:readyrelay . .
USER readyrelay

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=4)" || exit 1

CMD ["sh", "-c", "flask --app app init-db && exec gunicorn --bind 0.0.0.0:${PORT:-5000} --workers ${WEB_CONCURRENCY:-2} --threads ${GUNICORN_THREADS:-4} --timeout 40 app:app"]
