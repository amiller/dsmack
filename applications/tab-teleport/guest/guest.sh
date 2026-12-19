#!/bin/sh
# Guest entry: writable dirs on the state volume, the WireGuard SOCKS relay (when a profile was given), the host link
# (when HOST_LINK is set; the browser service of an agent turn has none), then the browser.
# Without WG_PROFILE nothing answers on 127.0.0.1:1080, so only loopback pages load.
set -e
mkdir -p /workspace/state/tmp /workspace/state/home
[ -z "$WG_PROFILE" ] || /usr/local/bin/dsmack-egress local 127.0.0.1:1080 &
unset WG_PROFILE
[ -z "$HOST_LINK" ] || python3 /opt/link.py "$HOST_LINK" &
exec /opt/start.sh
