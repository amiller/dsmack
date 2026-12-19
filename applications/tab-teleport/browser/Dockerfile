FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends chromium xvfb openbox x11vnc novnc websockify \
    python3 procps xdotool age fonts-liberation fonts-noto-color-emoji ca-certificates tzdata && rm -rf /var/lib/apt/lists/*
RUN useradd -m b && mkdir -p /etc/chromium/policies/managed
COPY browser/policies.json /etc/chromium/policies/managed/
COPY extension /opt/ext
RUN python3 -c "import json;p='/opt/ext/manifest.json';m=json.load(open(p));m['background']={'service_worker':'receiver.js','type':'module'};json.dump(m,open(p,'w'))"
COPY browser/start.sh browser/bridge.py browser/fixture.py /opt/
USER b
CMD ["/opt/start.sh"]
