#!/bin/sh
# Guest entry: writable dirs under $PRIVATE, the WireGuard SOCKS relay (when a profile was given), the host link
# (when HOST_LINK is set; the browser service of an agent turn has none), then the browser.
# Without WG_PROFILE nothing answers on 127.0.0.1:1080, so only loopback pages load. An agent turn's tab arrives as the
# private inputs TAB_0, TAB_1, ... (base64 of the gzipped bundle) and waits in /tmp/tab.json for the bridge's /teleport.
set -e
mkdir -p "$PRIVATE/tmp" "$PRIVATE/home"
[ -z "$WG_PROFILE" ] || /usr/local/bin/dsmack-egress local 127.0.0.1:1080 &
[ -z "$TAB_0" ] || python3 -c 'import base64,gzip,os
parts=sorted((k for k in os.environ if k.startswith("TAB_")),key=lambda k:int(k[4:]))
open("/tmp/tab.json","wb").write(gzip.decompress(base64.b64decode("".join(os.environ[k] for k in parts))))'
unset WG_PROFILE $(env | sed -n 's/^\(TAB_[0-9]*\)=.*/\1/p')
[ -z "$HOST_LINK" ] || python3 /opt/link.py "$HOST_LINK" &
exec /opt/start.sh
