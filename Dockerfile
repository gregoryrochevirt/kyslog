# kyslog — serveur syslog (réception UDP/TCP, SQLite FTS5, API FastAPI + SPA). Déploiement : deploiement/installer.sh
FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 TZ=Europe/Paris

WORKDIR /app
COPY site/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY site/app/ /app/app/
# console de secours : docker exec kyslog kyslog-ctl reset-admin | enroll-code [--new] | version
RUN printf '#!/bin/sh\ncd /app && exec python -m app.ctl "$@"\n' > /usr/local/bin/kyslog-ctl && chmod 755 /usr/local/bin/kyslog-ctl

RUN groupadd -g 1000 kyslog && useradd -u 1000 -g 1000 -M -d /tmp -s /usr/sbin/nologin kyslog \
 && mkdir -p /data && chown 1000:1000 /data
USER 1000:1000

# 8080 = API/SPA ; 5514 udp/tcp = syslog (publié en 514 sur l'hôte)
EXPOSE 8080 5514/udp 5514/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health', timeout=4)" || exit 1

# Un seul worker : les écoutes syslog, la file d'insertion et le direct (SSE) vivent dans le processus.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--no-server-header"]
