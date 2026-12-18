# Tab teleport

Moves a logged-in tab (cookies with their attributes, local and session storage, and browser traits) from your own browser into a browser in a container, where an agent can act as you.

The container is three swappable layers:

- **browser**: Chromium on an Xvfb display in plain Debian (`browser/`), started with the sender's user agent, languages, timezone and screen size;
- **view**: `VIEW=vnc` runs x11vnc (raw VNC on 127.0.0.1:5901 for any client, noVNC at http://127.0.0.1:6081/vnc.html); `VIEW=none` runs no view;
- **control**: the `extension/` in the container's browser polls a loopback bridge (`browser/bridge.py`, 127.0.0.1:7901) and runs `apply`, `navigate`, `capture`, `probe` and `screenshot` with extension APIs only, no `chrome.debugger`.

## Dev run on your own machine (unattested)

```
docker compose -p tt up -d --build
python3 dev_test.py          # fixture login, capture, fresh browser, teleport with new traits, compare
```

Send a real tab, either way:

- Command line: `python3 sender/teleport.py --browser brave --domain youtube.com --url https://www.youtube.com/ --dev`. Run it yourself, since it unlocks your keyring. It needs `yt-dlp`.
- Extension: load `extension/` unpacked in your browser (chrome://extensions, Developer mode, Load unpacked), open the tab, click Tab Teleport, then Teleport this tab.

Then watch at http://127.0.0.1:6081/vnc.html or drive it:

```
curl -s -H 'Content-Type: application/json' 127.0.0.1:7901/run -d '{"op":"probe"}'
```

The bridge accepts only JSON with no web-page origin, so pages open in your own browser can't drive it. `docker compose -p tt down` discards the copied session.
