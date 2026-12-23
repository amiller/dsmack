# Agent images on Docker Hub

The container images named by digest in the compose manifests of the proof verifier's bundled proofs
(`components/dsmack-verify/proofs`) and of the workloads pinned in `applications/agent-turns/skill/dsmack-agent` are
on Docker Hub under the same digests. The file hashes below were read
from the images as pulled from Docker Hub.

## Agent image of the bounty-payee proof

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:d4fcf41e60510335d109f3ec843da6dab8a813ef8ba4dc854c44423d8f075bed
```

- Built with `applications/agent-turns/Dockerfile` (`mac.py image`) FROM sha256:dedc08251681f537d3c4fc8d3e9a3bc70f666bf979946e6daadee35178f0c418.
- `/opt/agent-turns/find.py`, sha256 a18df2376637a40a9da1bfeb563a8444e3692bd07dc587d6a67cf83a7dbc5427 (git blob
  b66657d), is byte-identical to `applications/agent-turns/find.py` from 1d669ef through 4386846, the commit that
  pinned the proof's workload a503c760.
- `/opt/agent-turns/sentinel_env.py` matches 1d669ef. `/opt/sentinel/harness` matches
  `base-vm/browser-sandbox-v1/source/guest/sentinel/harness` at 545d7c9.

## Agent image of the browser-fixture proof

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:8d9dd445170f021237a193e228bce9fdce5943d508961eafb7639486881930a8
```

- Built with `applications/agent-turns/browser.Dockerfile` (`mac.py image --browser`) FROM the bounty-payee agent
  image above, adding find.py and tt.py.
- `/opt/agent-turns/find.py`, sha256 6d1c4fdeef6b6ee2a9b1e94bd7a16b0404902cbd86cf84035462d15dd73a89fd (git blob
  82df35d), is byte-identical to `applications/agent-turns/find.py` at 2531be8 and at 45b14ac, the commit that pinned
  the proof's workload b94885c2.
- `/opt/agent-turns/tt.py`, sha256 23ef8bf434070f8104ba40aba7c1b2472537ab905ad29fb6c278eba341fbc60d (git blob
  f6a6324), is byte-identical to `applications/agent-turns/tt.py` from 71ecf41.

## Browser image of the browser-fixture proof

```sh
docker pull socrates1024/dsmack-tab-teleport-browser@sha256:29cd6cb56f844e32fd756712d4d59245fb6dd757eb48116d60b46da143b3f702
```

- Built with `components/tab-teleport/browser/Dockerfile` (Debian bookworm-slim, Chromium and X from apt at build
  time), then `components/tab-teleport/guest/Dockerfile`.
- `/opt/bridge.py`, `fixture.py`, `start.sh`, `link.py`, `guest.sh` and `/opt/ext` are byte-identical to
  `applications/tab-teleport/{browser,guest,extension}` at 71ecf41 through d11cf92; `/opt/ext/manifest.json` is
  `extension/manifest.json` after the Dockerfile's rewrite of its `background` key.
- `/usr/local/bin/dsmack-egress`, sha256 5faf0beeeaafe61cb93c10b1e5b39e427a6fbe4350eb9e916eb1c92039d36e88, is a static
  arm64 Go build of `applications/egress-relay/peer`.

## Agent image of the browser-proton-fixture proof (workload 9bb8e2c5)

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:77211b3844c37d30e6c5a5d48ed2e5361b21f4ee47b5827760cc2c434bde2537
```

- Built with `applications/agent-turns/browser.Dockerfile` FROM the bounty-payee agent image.
- `/opt/agent-turns/find.py` (sha256 da2f4f69e827563dfd3f873fa7dcdc0bb8059a7339ba2737ffc36a686d5d180d, git blob
  08cdcc9) and `tt.py` (git blob f6a6324) are byte-identical to `applications/agent-turns` at 1ea83b4, the commit
  that pinned workload 9bb8e2c5.

## Browser image of the browser-proton-fixture proof (workload 9bb8e2c5)

```sh
docker pull socrates1024/dsmack-tab-teleport-browser@sha256:dfd217d62281cf1e5a006128f3a0595692cba3e7896c9bdfa42cbc5f97591f03
```

- `/opt/bridge.py` (sha256 2b8fc43b67b5b7e9c3432043bae34b104ec44bd0496fdac10082a69a825b357a, git blob f26b797),
  `fixture.py`, `start.sh`, `guest.sh`, `link.py`, the Chromium policies and `/opt/ext` are byte-identical to
  `applications/tab-teleport/{browser,guest,extension}` at 1ea83b4; `/opt/ext/manifest.json` is
  `extension/manifest.json` after the Dockerfile's rewrite of its `background` key.

## Agent image of the record and view proofs before line ranges (workloads da002885 and 5a020919)

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:ada98efeaed62b3b498a77631d36ff8f7abd4cca0a96aae9d2d8b8261a083f52
```

- Used by record-fixture, record-fixture-2, view-fixture-country and view-fixture-user.
- Built with `applications/agent-turns/browser.Dockerfile` FROM the bounty-payee agent image.
- `/opt/agent-turns/find.py` (sha256 ffc5a8557a913c4e934b6cb8047188450190346424fdc2ddfe0420fb966dff75, git blob
  2dc0aa9) and `tt.py` (git blob 736687f) are byte-identical to `applications/agent-turns` at 5108847, the commit
  that pinned both workloads.

## Browser image of the record proofs before line ranges (workload da002885)

```sh
docker pull socrates1024/dsmack-tab-teleport-browser@sha256:e68aaf48960b6b6532c547446f7078e82e680019aa8deea8a5d4337682b02582
```

- `/opt/bridge.py` (sha256 7efd974f256972545be4497b4b5c70288251c47b64be6fe43fd52bd5e00676f1, git blob e3131f1),
  `fixture.py`, `start.sh`, `guest.sh`, `link.py`, the Chromium policies and `/opt/ext` (manifest.json as above) are
  byte-identical to `applications/tab-teleport` at 5108847.

## Agent image of the line-range record and view proofs (workloads 5fa402db and ab8e877f)

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:5753555bd81344489837b66d17ce519a54b7f68a051c30c9f25f17ee7f6b0170
```

- Used by record-fixture-lines, view-fixture-fill, view-fixture-no-fill, view-fixture-payment,
  view-fixture-line-user and the record proof inside view-fixture-line-cite.
- Built with `applications/agent-turns/browser.Dockerfile` FROM the bounty-payee agent image.
- `/opt/agent-turns/find.py` (sha256 496c2df26816902cd022af5f7d5f3b818a2f98c1ebaf107919715d53106f45f0, git blob
  7763754) and `tt.py` (git blob 736687f) are byte-identical to `applications/agent-turns` at 23ef94b, the commit that
  pinned both workloads (built from b583624).

## Browser image of the line-range record proofs (workload 5fa402db)

```sh
docker pull socrates1024/dsmack-tab-teleport-browser@sha256:74bbde3cb3b562478bf5d11dab7facdf1a5b4d7b336621552582d673730480b0
```

- `/opt/bridge.py` (sha256 dfcf353526fde521492b1c6c00397d9713180102d539f5f5ed4e9e40b902bc67, git blob 59398fe),
  which seals each page's lines.json and salts.json, `fixture.py`, `start.sh`, `guest.sh`, `link.py`, the Chromium
  policies and `/opt/ext` (manifest.json as above) are byte-identical to `applications/tab-teleport` at 23ef94b.

## Agent image of the view-fixture-line-cite proof (workload 24f776cd)

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:9b4378dca08eda54fdb3602bba9321567f27205082b1202426f5fbbc115510a2
```

- Built with `applications/agent-turns/browser.Dockerfile` FROM the bounty-payee agent image, adding find.py, tt.py
  and dashcam.py.
- `/opt/agent-turns/find.py` (sha256 37c7786d2d62f6511f79895369ad65ddb8bf18c71afd2f232b4941ae18c34742, git blob
  e53b3c7), `tt.py` (git blob 736687f) and `dashcam/dashcam.py` (git blob 1fde4de) are byte-identical to
  `applications/agent-turns` at 730ab6f, the commit that pinned workload 24f776cd.

The browser images dfd217d6, e68aaf48 and 74bbde3c each hold `/usr/local/bin/dsmack-egress` sha256
ad3bd2f11ea25d57e41b2d42c8bc9d6d68d535fd768a20a2a32c15002d2209ee, copied in by
`components/tab-teleport/guest/Dockerfile`.

## Agent image of the Codex workload (workload 5ae51949)

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:3806b3eabd7e5d033f5f19ae006352c02eadb2b197b0638ebe39d1082520c7a2
```

- Built with `applications/agent-turns/Dockerfile` FROM the parent sha256:dedc0825, with every file time set to 0:
  its first 13 layers hold the same files (names, modes, owners, contents) as the parent's 13 layers, under other
  layer digests.
- `/usr/local/bin/codex`, sha256 8258eb0e4ebc1e36afd199f9f043b3b7c81fd3bbd164f497838d5a3c0566c8a5, is codex-cli
  0.177.4 for Linux arm64 from the npm tarball the Dockerfile pins; `/usr/local/bin/claude` is the parent's.
- `/opt/agent-turns/find.py` (sha256 c395796210f262537e4851d81374119ed5a72f65ff1be9de94535276992f4988, git blob
  2fabcce), `sentinel_env.py`, `dashcam/dashcam.py`, `dashcam/sentinel_rec.py` and `/opt/sentinel/harness` are
  byte-identical to the repository at 08df445, the commit that pinned workload 5ae51949.

## The parent image sha256:dedc0825

Its own build is not public. Its layers are inside every agent image above except the Codex one, which holds the
same files under other layer digests, and its config history lists the steps:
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
