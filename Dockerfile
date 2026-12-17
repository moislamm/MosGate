FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    MOSGATE_DATA=/data \
    MOSGATE_RECORDINGS=/recordings \
    MOSGATE_HOST=0.0.0.0 \
    MOSGATE_PORT=8080 \
    MOSGATE_HTTPS_PORT=8443 \
    MOSGATE_GUACD_HOST=guacd \
    MOSGATE_GUACD_PORT=4822 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates ffmpeg \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir \
      "paramiko>=3.4,<5" \
      "cryptography>=43,<46" \
      "argon2-cffi>=23,<26" \
      "Pillow>=10,<12" \
 && useradd --uid 1000 --create-home mosgate \
 && mkdir -p /data /recordings && chown mosgate:mosgate /data /recordings

WORKDIR /app
COPY app.py /app/app.py
COPY index.html /app/index.html
COPY guacamole-common.min.js /app/guacamole-common.min.js
COPY icon.png /app/icon.png
COPY favicon.png /app/favicon.png
COPY VERSION /app/VERSION
RUN chmod 644 /app/app.py /app/index.html /app/guacamole-common.min.js \
      /app/icon.png /app/favicon.png /app/VERSION

USER mosgate
VOLUME ["/data", "/recordings"]
EXPOSE 8080 8443
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"
CMD ["python3", "/app/app.py"]
