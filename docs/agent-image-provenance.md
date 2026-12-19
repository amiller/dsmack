# Agent images on Docker Hub

The container images named by digest in the compose manifests of the card verifier's bundled cards
(`applications/card-verifier/cards`) are on Docker Hub under the same digests. The file hashes below were read
from the images as pulled from Docker Hub.

## Agent image of the bounty-payee card

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:d4fcf41e60510335d109f3ec843da6dab8a813ef8ba4dc854c44423d8f075bed
```

- Built with `applications/agent-turns/Dockerfile` (`mac.py image`) FROM sha256:dedc08251681f537d3c4fc8d3e9a3bc70f666bf979946e6daadee35178f0c418.
- `/opt/agent-turns/find.py`, sha256 a18df2376637a40a9da1bfeb563a8444e3692bd07dc587d6a67cf83a7dbc5427 (git blob
  b66657d), is byte-identical to `applications/agent-turns/find.py` from 1d669ef through 4386846, the commit that
  pinned the card's workload a503c760.
- `/opt/agent-turns/sentinel_env.py` matches 1d669ef. `/opt/sentinel/harness` matches
  `base-vm/browser-sandbox-v1/source/guest/sentinel/harness` at 545d7c9.

## Agent image of the browser-fixture card

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:8d9dd445170f021237a193e228bce9fdce5943d508961eafb7639486881930a8
```

- Built with `applications/agent-turns/browser.Dockerfile` (`mac.py image --browser`) FROM the bounty-payee agent
  image above, adding find.py and tt.py.
- `/opt/agent-turns/find.py`, sha256 6d1c4fdeef6b6ee2a9b1e94bd7a16b0404902cbd86cf84035462d15dd73a89fd (git blob
  82df35d), is byte-identical to `applications/agent-turns/find.py` at 2531be8 and at 45b14ac, the commit that pinned
  the card's workload b94885c2.
- `/opt/agent-turns/tt.py`, sha256 23ef8bf434070f8104ba40aba7c1b2472537ab905ad29fb6c278eba341fbc60d (git blob
  f6a6324), is byte-identical to `applications/agent-turns/tt.py` from 71ecf41.

## Browser image of the browser-fixture card

```sh
docker pull socrates1024/dsmack-tab-teleport-browser@sha256:29cd6cb56f844e32fd756712d4d59245fb6dd757eb48116d60b46da143b3f702
```

- Built with `applications/tab-teleport/browser/Dockerfile` (Debian bookworm-slim, Chromium and X from apt at build
  time), then `applications/tab-teleport/guest/Dockerfile`.
- `/opt/bridge.py`, `fixture.py`, `start.sh`, `link.py`, `guest.sh` and `/opt/ext` are byte-identical to
  `applications/tab-teleport/{browser,guest,extension}` at 71ecf41 through d11cf92; `/opt/ext/manifest.json` is
  `extension/manifest.json` after the Dockerfile's rewrite of its `background` key.
- `/usr/local/bin/dsmack-egress`, sha256 5faf0beeeaafe61cb93c10b1e5b39e427a6fbe4350eb9e916eb1c92039d36e88, is a static
  arm64 Go build of `applications/egress-relay/peer`.

## The parent image sha256:dedc0825

Its own build is not public. Its layers are inside both agent images, and its config history lists the steps:
the Node image steps (Node 22.23.4) on Debian bookworm, apt from snapshot.debian.org 20260721, then

- `/usr/local/bin/claude`: Claude Code 2.1.187, an arm64 ELF, sha256
  b49be8a5e565bf2d45b50d2de62017b25462131acc9425d2fdb98b8f29c9dce2. The parent's build and `applications/agent-turns/Dockerfile` check this hash.
- `/usr/local/bin/dsmack-claude-wrapper` (sha256 31a541a779aaffc645dd9966248f1ffc3f25b7b999e1253e8ef558391f142c2f) and
  `dsmack-claude-wrapper-subscription` (sha256 e396cd293fe9b53fc728098bdbf66e0dccb69a1cf0b5f4f6b8dfceae863e2c5a).
- `/etc/claude-code/managed-settings.json`, setting the model to `opus`.

To list an image's history and files:

```sh
crane config socrates1024/dsmack-agent-turns@sha256:d4fcf41e60510335d109f3ec843da6dab8a813ef8ba4dc854c44423d8f075bed | jq .history
crane export socrates1024/dsmack-agent-turns@sha256:d4fcf41e60510335d109f3ec843da6dab8a813ef8ba4dc854c44423d8f075bed - | tar -t
```
