# The agent image of a browser turn: the installed agent-turns image with this checkout's find.py and the browser
# client tt.py as /usr/local/bin/tt. Build with mac.py image --browser; PARENT_REPOSITORY names the parent, which the
# build reads from a local OCI layout (any installed workload.img holds it).
ARG PARENT_REPOSITORY
FROM --platform=linux/arm64 ${PARENT_REPOSITORY}@sha256:d4fcf41e60510335d109f3ec843da6dab8a813ef8ba4dc854c44423d8f075bed
USER root
COPY applications/agent-turns/find.py applications/agent-turns/tt.py /opt/agent-turns/
COPY applications/agent-turns/dashcam/dashcam.py /opt/agent-turns/dashcam/
RUN chmod -R a=rX /opt/agent-turns && ln -s /opt/agent-turns/tt.py /usr/local/bin/tt
USER 1000:1000
