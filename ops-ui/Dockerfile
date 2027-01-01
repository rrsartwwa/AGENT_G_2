FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OPS_UI_BIND_HOST=0.0.0.0 \
    OPS_UI_PORT=8080

WORKDIR /app

COPY --chown=10001:10001 server.py /app/server.py
COPY --chown=10001:10001 static /app/static

USER 10001:10001
EXPOSE 8080

ENTRYPOINT ["python3", "/app/server.py"]
