# The guest image: the dev browser image with its writable paths moved to the workload's state volume (the guest rootfs
# is read-only), the WireGuard SOCKS relay and the host link. BROWSER is the arm64 build of browser/Dockerfile.
ARG BROWSER
FROM ${BROWSER}
USER root
RUN rm -rf /tmp /home/b && ln -s /workspace/state/tmp /tmp && ln -s /workspace/state/home /home/b \
 && mkdir -p /workspace/state && chown b:b /workspace/state
COPY dsmack-egress-arm64 /usr/local/bin/dsmack-egress
COPY guest.sh link.py /opt/
USER b
ENTRYPOINT ["/opt/guest.sh"]
