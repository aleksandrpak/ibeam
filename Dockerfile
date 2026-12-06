# Hardened multi-stage image for aleksandrpak/ibeam (linux/arm64 + linux/amd64).
FROM docker.io/library/debian:bookworm-slim AS cpgw

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    unzip \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /tmp/clientportal.gw.zip https://download2.interactivebrokers.com/portal/clientportal.gw.zip \
    && echo "2f2d380b2f9424520ff5f9c11fe45e82ef39459329ac056258a3274bea6f76f9  /tmp/clientportal.gw.zip" | sha256sum -c - \
    && unzip -q /tmp/clientportal.gw.zip -d /srv/clientportal.gw \
    && rm -rf /tmp/clientportal.gw.zip \
       /srv/clientportal.gw/bin/run.bat \
       /srv/clientportal.gw/root/demo.zip \
       /srv/clientportal.gw/root/webapps/demo \
       /srv/clientportal.gw/root/vertx.jks \
       /srv/clientportal.gw/root/conf*.yaml \
       /srv/clientportal.gw/root/logback.xml \
    && mkdir -p /srv/clientportal.gw/root

FROM docker.io/library/python:3.11-slim-bookworm AS py-builder

COPY requirements.txt /tmp/requirements.txt
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
    && /opt/venv/bin/pip uninstall -y pip setuptools wheel \
    && rm -rf /tmp/requirements.txt

FROM docker.io/library/python:3.11-slim-bookworm AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    JAVA_HOME="/usr/lib/jvm/default-java" \
    HOME="/tmp/ibeam-home" \
    PYTHONDONTWRITEBYTECODE="1" \
    PYTHONUNBUFFERED="1" \
    SE_OFFLINE="true" \
    SRC_ROOT="/srv/ibeam" \
    IBEAM_INPUTS_DIR="/srv/inputs/" \
    IBEAM_RUNTIME_DIR="/tmp/ibeam-runtime" \
    IBEAM_OUTPUTS_DIR="/tmp/ibeam-outputs" \
    IBEAM_GATEWAY_DIR="/srv/clientportal.gw" \
    IBEAM_CHROME_BINARY_PATH="/usr/bin/chromium" \
    IBEAM_CHROME_DRIVER_PATH="/usr/bin/chromedriver" \
    IBEAM_DISABLE_DEV_SHM_USAGE="true" \
    IBEAM_SECRETS_SOURCE="fs" \
    IBEAM_LOG_TO_FILE="false" \
    PYTHONPATH="/srv:/srv/ibeam"

RUN apt-get update && apt-get install -y --no-install-recommends \
    default-jre-headless \
    chromium \
    chromium-driver \
    ca-certificates \
    fonts-liberation \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ibeam \
    && useradd --uid 10001 --gid 10001 --home-dir /tmp/ibeam-home --no-create-home --shell /usr/sbin/nologin ibeam \
    && mkdir -p /srv/inputs /srv/ibeam /srv/clientportal.gw

COPY --from=py-builder /opt/venv /opt/venv
COPY --from=cpgw /srv/clientportal.gw /srv/clientportal.gw
COPY ibeam /srv/ibeam

RUN chown -R root:root /opt/venv /srv/ibeam /srv/clientportal.gw /srv/inputs \
    && chmod -R a-w /opt/venv /srv/ibeam /srv/clientportal.gw \
    && chmod 0755 /srv/inputs

WORKDIR /srv/ibeam
USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/opt/venv/bin/python", "-c", "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"IBEAM_HEALTH_SERVER_PORT\", \"5001\")}/livez', timeout=3).read()"]

CMD ["python", "ibeam_starter.py"]
