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

- Command line: `python3 sender/teleport.py --browser chrome --domain youtube.com --url https://www.youtube.com/ --dev`. Run it yourself, since it unlocks your keyring. It needs `yt-dlp`.
- Extension: load `extension/` unpacked in your browser (chrome://extensions, Developer mode, Load unpacked), open the tab, click Tab Teleport, then Teleport this tab.

Then watch at http://127.0.0.1:6081/vnc.html or drive it:

```
curl -s -H 'Content-Type: application/json' 127.0.0.1:7901/run -d '{"op":"probe"}'
```

The bridge accepts only JSON with no web-page origin, so pages open in your own browser can't drive it. `docker compose -p tt down` discards the copied session.

## Attested guest on a Mac

`guest/` runs the same browser as a networked dsmack workload. The guest rootfs is read-only, so the guest image moves
`/tmp` and the home directory to `$PRIVATE`, by default the state volume. Chromium runs with `--no-sandbox` and sends every connection, DNS included, through `dsmack-egress local` on 127.0.0.1:1080, a SOCKS5
server on a userspace WireGuard netstack. The WireGuard profile is the private input `WG_PROFILE`. The measured egress
allows only the WireGuard endpoint over UDP and the host link.

Nothing reaches a guest inbound, so the guest dials out: `link.py` long-polls `guest/host.py` on the Mac's
127.0.0.1:18795 (the guest's 192.168.127.254 through gvproxy), answers from the bridge, and answers `/attest`
(report_data in, `/v1/Attest` out) and `/info` from the dstack socket. Clients use host.py exactly like the bridge.

Build on a Linux Docker host with arm64 emulation, with the base image bundle the Mac runner boots:

```
(cd ../../applications/egress-relay/peer && CGO_ENABLED=0 GOARCH=arm64 go build -o ../../../components/tab-teleport/dsmack-egress-arm64 .)
python3 guest/workload.py <repo> <base files> dsmack-egress-arm64 wl --seconds 900 --wg-endpoint <Proton IP:51820>
```

Copy `wl/disk/workload.img` and `wl/compose-manifest.json` into a run directory on the Mac, then:

```
python3 guest/host.py &
python3 guest/run-mac.py <runner dir> <run dir> <WireGuard profile> &
python3 guest/drive.py <out dir>      # /v1/Attest with a fresh nonce, fixture login, screenshot, exit IP via ipinfo.io
python3 guest/verify.py --enrollment <dir> --manifest run/compose-manifest.json --cdhash <runner> --os-image <image> <out dir>/attest.json <report_data>
```

## Send a tab to the attested guest on your Mac

The sender checks the guest before it reads any cookies: the guest's `/v1/Attest` answer must carry a fresh nonce,
be signed by an App Attest key enrolled in `AppleAttestRegistryV1` (read from Base Sepolia), come from the runner
build, image and manifest pinned in `sender/guest-pins.json`, and name the `browser` service.

```
ssh -O forward -L 18795:127.0.0.1:18795 mini-mesh       # the Mac's host link, over the existing ssh master
python3 sender/teleport.py --browser chrome --domain youtube.com --url https://www.youtube.com/ --to http://127.0.0.1:18795
```

The Mac's host link relays the bundle into the guest, so on someone else's Mac the bundle must instead be sealed to
the guest's key (`/v1/GetSecret`).

## Send a tab to an agent turn

An [agent turn](../../applications/agent-turns/README.md#browser-questions) runs this guest image, built with `PRIVATE=/run/dsmack`, as
the browser of a Claude Code agent that answers a question about the tab. `--emit` writes the bundle to stdout, and the
Mac takes it as a private input of the next turn and deletes it after that run:

```
python3 sender/teleport.py --browser chrome --domain claude.ai --url https://claude.ai/settings/billing --emit | ssh mini-mesh 'umask 077; cat > ~/.dsmack/private-inputs/tab-claude.json'
DSMACK_MAC_HOST=mini-mesh python3 ../../applications/agent-turns/skill/dsmack-agent run --tab-secret claude --prompt 'Which plan is paid this month?' --answers 'Pro,Max 5x,Max 20x,Team,Enterprise,none,unclear' --runs 3 --tools 'Read,Bash(tt:*)' --out claude-billing-card-1
```
