# Build from the repository root (workload.py image). One image for both services: run.py and pi in `agent`,
# sentinel.mjs in `sentinel`.
FROM node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c
RUN apt-get update && apt-get install -y --no-install-recommends python3 age ripgrep fd-find ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/dsmack/applications/agent-turns/audit
COPY applications/agent-turns/audit/package.json applications/agent-turns/audit/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY applications/agent-turns/find.py /opt/dsmack/applications/agent-turns/
COPY applications/agent-turns/dashcam/dashcam.py /opt/dsmack/applications/agent-turns/dashcam/
COPY applications/relay-broker/near.mjs applications/relay-broker/near-attestation.mjs applications/relay-broker/near-policy.mjs \
     applications/relay-broker/request-log.mjs /opt/dsmack/applications/relay-broker/
COPY applications/agent-turns/audit/run.py applications/agent-turns/audit/sentinel_env.py applications/agent-turns/audit/sentinel.mjs ./
RUN chmod -R a=rX /opt/dsmack && node_modules/.bin/pi --version && install -d -o 1000 -g 1000 /workspace/state /workspace/artifacts
USER 1000:1000
