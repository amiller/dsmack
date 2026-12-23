# The guest image: the dev browser image with its writable paths moved to the workload's state volume (the guest rootfs
# is read-only), the WireGuard SOCKS relay and the host link. BROWSER is the arm64 build of browser/Dockerfile.
# PRIVATE holds /tmp and the profile: the state volume for the standalone guest, /run/dsmack for the browser service of
# an agent turn, which mounts it alone (every service of a compose shares the state volume).
ARG BROWSER
FROM ${BROWSER}
ARG PRIVATE=/workspace/state
ENV PRIVATE=${PRIVATE}
USER root
RUN rm -rf /tmp /home/b && ln -s $PRIVATE/tmp /tmp && ln -s $PRIVATE/home /home/b
COPY --chmod=755 dsmack-egress-arm64 /usr/local/bin/dsmack-egress
COPY guest.sh link.py /opt/
USER b
ENTRYPOINT ["/opt/guest.sh"]
