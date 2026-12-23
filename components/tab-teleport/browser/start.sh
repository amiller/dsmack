#!/bin/sh
# One loop iteration per trait set: the bridge writes /tmp/traits.json and stops chromium to apply new traits.
set -ef  # no globbing: chromium flags such as --host-resolver-rules carry a literal *
: "${VIEW:?set VIEW to vnc or none}"
python3 /opt/bridge.py & python3 /opt/fixture.py &
[ -f /tmp/traits.json ] || echo '{}' > /tmp/traits.json
while true; do
  eval "$(python3 -c "
import json,os,shlex;t=json.load(open('/tmp/traits.json'))
print('W=%d H=%d'%tuple(t.get('screen',[1440,900])))
f=['--user-agent='+t['userAgent']] if 'userAgent' in t else []
if 'languages' in t: f+=['--lang='+t['languages'][0],'--accept-lang='+','.join(t['languages'])]
f+=json.loads(os.environ.get('CHROMIUM_ARGS','[]'))
print('TZ=%s'%shlex.quote(t.get('timeZone','UTC')));print('FLAGS=%s'%shlex.quote(' '.join(shlex.quote(x) for x in f)))")"
  export TZ
  Xvfb :1 -screen 0 ${W}x${H}x24 -nolisten tcp & XP=$!
  sleep 1; export DISPLAY=:1
  openbox & OP=$!
  VP=
  if [ "$VIEW" = vnc ]; then
    x11vnc -display :1 -forever -shared -nopw -rfbport 5900 -quiet & VP=$!
    [ -n "$WP" ] || { websockify --web /usr/share/novnc 6080 localhost:5900 >/dev/null 2>&1 & WP=$!; }
  fi
  eval chromium --no-first-run --no-default-browser-check --password-store=basic --disable-dev-shm-usage \
    --user-data-dir=/home/b/profile --load-extension=/opt/ext --window-position=0,0 --window-size=${W},${H} \
    --start-maximized $FLAGS about:blank || true
  kill $VP $OP $XP; wait $VP $OP $XP 2>/dev/null || true
done
