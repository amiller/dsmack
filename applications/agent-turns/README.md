# Agent turns

A turn is one VM run of a pinned agent:

```text
(agent, state_in, inputs, prompt) -> (state_out, outputs, transcripts, verdict)
```

A one-off finding is a turn with no state and a question with fixed answers. A
personal agent is a chain of turns: each starts from the state the previous one
wrote, and a dstack app keeps the head and releases the turn's state key only to
a run whose `state_in` is the head.

The turn has no evidence object of its own. The request is the run's one
committed input, the results are its declared outputs, and the execution receipt
already signs both.

## Request

File slot `turn`, delivered to the workload and committed by the receipt:

```json
{
  "schema": "dsmack-agent-turn/1",
  "agent": {
    "cli_version": "2.1.187",
    "cli_sha256": "b49be8a5e565bf2d45b50d2de62017b25462131acc9425d2fdb98b8f29c9dce2",
    "model": "claude-opus-4-8",
    "tools": ["Read", "Grep", "Glob"],
    "max_turns": 30,
    "wall_seconds": 900,
    "settings": {"disableAllHooks": true}
  },
  "prompt": "Can any workload container read the provider API key?",
  "answers": ["yes", "no", "unclear"],
  "runs": 3,
  "aggregate": "unanimous",
  "inputs_sha256": "<tree digest of the read-only inputs>",
  "state_in": null
}
```

`answers`, `runs` and `aggregate` are there when the turn asks a question. A
request without them is an edit turn: one run, tools from `Read, Grep, Glob,
Edit, Write`, on a git checkout of a copy of the inputs, and the staged diff is
the `patch` artifact.
`state_in` is the sha256 of the state ciphertext the turn starts from, or null.
The ciphertext itself arrives on the private input disk, which is not hashed, so
the workload checks it against `state_in` before decrypting. The check digest,
which names a reusable check for CI, is the request without `inputs_sha256` and
`state_in`.

## Outputs

Declared artifacts, flat names (the receipt allows 16 single-segment names):

| Artifact | Contents |
|---|---|
| `state` | new state ciphertext; absent for a stateless turn |
| `patch` | `git diff --binary` of an edit turn against the inputs |
| `verdict` | `{answer, aggregate, run_answers, observed_models}`; `answer` is null when the rule is not met |
| `verdict` (edit turn) | `{answer: null, summary, num_turns, observed_models}` |
| `run-N-transcript` | raw stream-json of run N |
| `run-N-verdict` | `{answer, rationale, citations, num_turns, observed_models}` |
| `run-N-stderr` | CLI stderr |
| `dashcam-head` | final hash of an interactive session's recording ([dashcam](dashcam/README.md)) |

## Where each field comes from in the compose receipt v4

| Turn field | Receipt field |
|---|---|
| agent image, network, credential profile, limits | `manifest_sha256`, `observed.services[].resolved_manifest_digest` |
| agent pin (CLI hash, model, tools, bounds) | request `agent`, inside `runtime_inputs_commitment.inputs_sha256` |
| prompt, answer type | request, same commitment |
| inputs | request `inputs_sha256`, same commitment; the tree is on the measured workload disk |
| state_in | request `state_in`, same commitment |
| state_out | `outputs.artifacts[name=state].sha256` |
| outputs | `outputs.artifacts` |
| transcript digests | `outputs.artifacts[name=run-N-transcript].sha256` |
| verdict | contents of the `verdict` artifact |

The commitment is `dsmack.task-commitment/3` with scope
`{"include": ["files"], "file_slots": ["turn"]}`, so a verifier recomputes it from
the request bytes alone. What is new: the request schema, the artifact names, and
the rule that a chain's `state_in` equals the previous `state_out`.

The mac-compose runner ([personal-agent/](personal-agent/README.md)) has no receipt v4.
There `compose_hash` commits `STATE_IN` through the compose environment, and the
guest's `/attest` assertion signs `{state_in, state_out, turn}`. `turn.py` reads
both kinds into the same turn.

## Run

`find.py` runs a stateless turn as the `agent` service of the compose; the
sentinel endpoint, with its per-run token, arrives in `SENTINEL_ENDPOINT`.

```sh
python3 find.py --spec turn.json --inputs /inputs --output /workspace/artifacts
```

`turn.py` reads turns and checks a chain. `from_receipt(receipt, request_bytes,
outputs_dir)` takes a receipt the [run-result verifier](../pilot-client/verifier/README.md)
has accepted; `from_guest_attest` checks a turn's guest Attest (below);
`from_mac_compose(evidence, compose_bytes, cdhash, blobs_dir)` checks
the App Attest evidence itself; `check_chain(turns, genesis)` returns the head.

## Dispatch to the Mac

`skill/dsmack-agent run` snapshots a local working tree and runs an edit turn in
the attested guest on a Mac; [`skill/SKILL.md`](skill/SKILL.md) tells a
local agent how to use it. No operator host or coordinator takes part in a turn.

The compose (`manifest()` in `mac.py`) has two services on one image:

- `agent` runs `find.py --attest --from-env` on the request and snapshot, which
  arrive base64-encoded in the private env values `TURN` and `TREE_0`..`TREE_7`
  (the gzipped tar in chunks under Linux's 128 KiB limit per env string). It has no network: with `network.service_egress` it sits only on
  the guest's service bridge, where it reaches `sentinel`.
- `sentinel` runs `sentinel_env.py`, which hands the credential to
  [`sentinel.py`](../../base-vm/browser-sandbox-v1/source/guest/sentinel/) on a pipe
  in `claude-subscription` mode. It alone may reach api.anthropic.com
  (160.79.104.0/23:443) and the resolver. The credential is a Claude setup token
  (`claude setup-token`, one year, inference only), which the sentinel sends as a
  Bearer token and never refreshes.

This is #103's route: the credential proxy is part of the application's measured
compose, so the base image carries no provider code and needs no change for it.

Per turn, the laptop sends the Mac `request.json`, `tree.tar` and three helpers
from this checkout. The Mac pipes `~/.dsmack/private-inputs/claude-oauth-token`
through `export_subscription.py` into `private_inputs.py`, which writes the
private input disk: one runtime-input envelope with `TURN`, `TREE_*` and the
sentinel endpoint (agent only), and the credential and a fresh sentinel token
(sentinel only). They are env values rather than file slots because the
8783a3be runner fails any manifest with file slots (`KeyError: 'slot'` in
`lifecycle.parser_validate`); env values are capped at 1 MiB in total, so the
gzipped snapshot must stay under about 700 KiB. It then boots the fixed workload disk once with `DsmackRunner.app
hvf-v3`. `turn.from_guest_attest` checks the runner key's App Attest attestation,
the Attest assertion over the rebuilt client data, the replayed event log ending
in `system-ready`, that `run` is the launch assertion's client data, the compose
(`MANIFEST`) and image (`OS_IMAGE`) hashes, that the caller is the `agent`
service, and `report_data` against the artifacts. The private disk is not
measured; `report_data` binds the request and the results, and `find.py`
checks the snapshot against the request's `inputs_sha256`.

Pins in `skill/dsmack-agent`: runner `CDHASH` `0c3d3c90…` (the Layover hosts'
DsmackRunner, enrolled on the mini), base `OS_IMAGE` `8783a3be…` (the Layover
guests' base), `MANIFEST` and `WORKLOAD` from `mac.py workload` of image
`sha256:d4fcf41e…`.

### Build (once per image, on the operator host)

On zed as `devops`, in `/data/devops/dsmack-agent-turns`: `qualified-claude-2.1.187/`
is the OCI layout of the qualified parent, `base-8783a3be/` the base bundle,
`source/` a `git archive` of this checkout, and `agent-turns` a docker-container
buildx builder.

```sh
M="python3 -B source/applications/agent-turns/mac.py"
$M image --builder agent-turns --parent qualified-claude-2.1.187 --out image-1      # prints the image digest
$M workload --image image-1 --base base-8783a3be --out workload-1                   # prints manifest and workload sha256
```

A question turn (`run --answers`) exports a transcript per run and no patch, so
it boots its own workload: `$M workload --image image-1 --base base-8783a3be
--question-runs 3 --out workload-q3`, installed in `~/dsmack-agent-question-20261218`
with `runner` linked to the edit dir's. The image layout and base bundle can be
taken from any installed `workload.img`, which is a tar of `oci-layout/` and
`base-bundle/` among others.

### Browser questions

A browser question (`run --tab-secret NAME --answers ... --runs 3 --tools 'Read,Bash(tt:*)'`)
asks the agent about a teleported [tab-teleport](../tab-teleport/README.md) tab. The tab is a
secret, so it is not an input: `teleport.py --emit` writes it to the Mac as
`~/.dsmack/private-inputs/tab-NAME.json`, the Mac puts it on the private input disk as
`TAB_0`, `TAB_1`, ... (the gzipped bundle in base64) for the `browser` service alone, and
deletes the file when the run ends. The request carries `"tab": true` and no tab, so the
tab is in neither `inputs_sha256` nor the outputs.

The compose gets a third service, `browser`: the tab-teleport guest image built with
`PRIVATE=/run/dsmack`, with no host link. Every service of a compose shares the `state`,
`artifacts` and `shared` volumes and the uid 1000, so the browser keeps `/tmp`, its Chromium
profile and the stored tab in the guest's `/run/dsmack`, which only the browser service mounts.
It reaches the web only through `dsmack-egress local`, a SOCKS5 server on a userspace
WireGuard netstack, with the Mac's Proton profile (`~/.config/egress/wg-tab-teleport-mini.conf`)
as the private input `WG_PROFILE`; its measured egress is UDP to the Proton endpoint. The
sentinel alone reaches api.anthropic.com and the agent has no egress. Before each run
`find.py` posts an empty bundle to the bridge's `/teleport`, which applies the stored tab, and
the agent, started in an empty directory, drives the browser only through `tt` (`tt.py`),
which prints a page's URL, title and text but never its cookies, saves screenshots for the
Read tool, and sends real X input. Claude Code allows Bash for `tt` and nothing else.

The agent image is the installed one with this checkout's `find.py` and `tt.py` on top
(`browser.Dockerfile`). In `tab-teleport/guest`, with `dsmack-egress-arm64` built as in its README and the
source readable by all (the guest runs as uid 1000 and `COPY` keeps the checkout's modes):

```sh
$M image --browser --builder agent-turns --parent <oci-layout of sha256:d4fcf41e…> --out image-b
docker buildx build --builder default --platform linux/arm64 --load -t tab-teleport-browser:arm64 -f ../browser/Dockerfile ..
docker buildx build --builder default --platform linux/arm64 --load --build-arg BROWSER=tab-teleport-browser:arm64 \
  --build-arg PRIVATE=/run/dsmack -t tab-teleport-guest:agent .
docker save tab-teleport-guest:agent > <work>/browser/image.tar
python3 -c 'import sys,workload;from pathlib import Path;print(workload.oci_layout(Path(sys.argv[1])))' <work>/browser
$M workload --image image-b --base base-8783a3be --question-runs 3 --browser <work>/browser/image \
  --wg-endpoint 146.70.202.18:51820 --out workload-b
```

installed in `~/dsmack-agent-browser-proton-20261218` like the question workload. The base is
8783a3be because its validator knows `network.service_egress` and the `/run/dsmack` mount.

A claude.ai card, from the repo root on the laptop, with the billing page open in Chrome:

```sh
python3 applications/tab-teleport/sender/teleport.py --browser chrome --domain claude.ai --url https://claude.ai/settings/billing --emit | ssh mini-mesh 'umask 077; cat > ~/.dsmack/private-inputs/tab-claude.json'
DSMACK_MAC_HOST=mini-mesh python3 applications/agent-turns/skill/dsmack-agent run --tab-secret claude --prompt 'Which plan is paid this month?' --answers 'Pro,Max 5x,Max 20x,Team,Enterprise,none,unclear' --runs 3 --tools 'Read,Bash(tt:*)' --out local-data/claude-billing-card-1
```

### Record once, view later

A record turn browses a teleported tab once and keeps what it saw for the user alone; a view, a separate attested
turn, answers a question over some of it later. One recording serves any number of views.

- Record (`run --record NAME --tools 'Bash(tt:*)' --prompt BRIEF`): one run on the browser workload with the
  artifacts `recording-enc`, `verdict` and `attestation`. The agent runs `tt snap` on each page the brief names; the
  bridge, not the agent, writes the page's URL, title and time (`NNN/page.json`), its whole text (`NNN/text.txt`)
  and a JPEG of the viewport (`NNN/screen.jpg`) into the browser service's `/run/dsmack`. When the run ends,
  `find.py` hands the transcript to the bridge, which adds it as `transcript.jsonl`, writes beside each page's text
  `NNN/salts.json` (a random 16-byte salt per line, lines split on `\n`) and `NNN/lines.json` (sha256(salt || line)
  per line), computes C (`tree_digest` of the
  recording: sha256 of the canonical `[[path, sha256], ...]`) and encrypts a tar of the recording with `age` to
  `request.record.recipient`, the public key of `~/.config/dsmack/recording.key`. The `verdict` is
  `{answer: null, recording: {C, sha256 of recording-enc, snapshots: [{time, origin}]}, num_turns, observed_models}`,
  so the attestation binds the recipient (in the request), C and the ciphertext, and nothing the agent read or wrote
  is published. Snapshot times are the guest's clock; origins drop path and query, since a page's URL can carry a token.
- View (`run --view RECORD_OUT --answers ... --runs 3 --tools Read,Grep,Glob [--stage ...]`): a question turn on
  the view workload (no browser, no egress). The CLI decrypts `RECORD_OUT/artifacts/recording-enc` in memory, checks
  it hashes to the record verdict's C, and sends as the inputs `index` (the recording's `[[path, sha256], ...]`),
  `files/`, the files matching `--stage` globs (default all; never a `salts.json`), and for each `--stage
  NNN/text.txt:A-B`, `lines/NNN/lines.json` and `lines/NNN/text.txt:A-B` (lines A to B and their salts). The request
  carries `recording: {C, record_attestation}` (the sha256 of the record turn's attestation); `find.py` checks that
  `index` hashes to C, each staged file is in it, each `lines.json` is in it and each staged line hashes with its
  salt to its entry, removes `index` and `lines/`, writes each range's lines alone as `files/NNN/text.txt:A-B`, and
  runs the agent in `files/`. The verdict adds `staged`, the files and ranges the view saw. The view's transcripts
  hold every file the agent read, so `--stage` decides what a view's card shows; staging line ranges keeps the rest
  of each page out of it. The staged inputs, but the index, are kept in `OUT/inputs` for the card, and `OUT/record`
  links to RECORD_OUT.

Every question, record or view run ends by writing `OUT/card/`, the card the verifier
([card-verifier](../card-verifier/README.md)) reads; `card OUT [--made-by URL] [--note TEXT] [--tar]` writes it again
with the maker's source link and note, and `--tar` also writes the bundle `OUT/card.tar`. The pins are the skill's
runner and base image and the run's manifest, and the evidence block is the newest block both of the verifier's RPCs
have. A view's card holds its record's in `record/`. `leak CARD --against RECORD_OUT` decrypts the recording in
memory and searches every file of a view's card (directory or bundle) for each recorded page line of 8 or more
characters that the view did not stage as a line range, and for each page's URL; it prints the file, offset and page
line of each hit, never the text, and exits 1 on a hit.

`studio DIR [--port N]` serves the same steps as a page on 127.0.0.1, at a URL with a random token that it prints. It
lists the record turns' OUT dirs under DIR with each record card's verifier result and their views. Opening a
recording decrypts it in the studio process and shows each page's numbered lines beside its screenshot; the maker
drags over lines to stage ranges (or stages a page's whole text or screenshot), writes the question and answers, and
the page shows the bytes the view would carry from the recording and `leak`'s scan of them, of the question and of
the record card. Run starts `run --view` into a new OUT under DIR, and the finished card opens in the card verifier's
own page; Write bundle runs `card OUT --tar`. The recording's text goes only to the page; the studio writes nothing
but what `run` and `card` write.

The view's inputs travel as private env values, so the staged files must stay under about 550 KiB gzipped; stage
the text files (`--stage '*/text.txt,*/page.json'`) when the screenshots do not fit.

Build both workloads from the browser build above with `$M workload --image image-b --base base-8783a3be --record
--browser <work>/browser/image --wg-endpoint 146.70.202.18:51820 --out workload-r` and `$M workload --image image-b
--base base-8783a3be --question-runs 3 --out workload-v`, installed in `~/dsmack-agent-record-lines-20261218` and
`~/dsmack-agent-view-lines-20261218` with `runner` linked as above (the whole-file workloads before line ranges stay in
`~/dsmack-agent-record-20261218` and `~/dsmack-agent-view-20261218` for their cards).

```sh
python3 applications/tab-teleport/sender/teleport.py --browser chrome --domain claude.ai --url https://claude.ai/settings/billing --emit | ssh mini-mesh 'umask 077; cat > ~/.dsmack/private-inputs/tab-claude-rec.json'
DSMACK_MAC_HOST=mini-mesh python3 applications/agent-turns/skill/dsmack-agent run --record claude-rec --tools 'Bash(tt:*)' \
  --prompt 'The browser starts on https://claude.ai/settings/billing. Run `tt snap` there, then `tt scroll 10` and `tt snap` once more for the invoice list. Then `tt open https://claude.ai/settings/account` and `tt snap`. Do nothing else and do not leave claude.ai.' --out local-data/claude-record-1
DSMACK_MAC_HOST=mini-mesh python3 applications/agent-turns/skill/dsmack-agent run --view local-data/claude-record-1 --stage '*/text.txt' \
  --prompt 'Which Claude plan is this account currently subscribed to and paying for? Quote only what the answer needs.' --answers Free,Pro,Max,Ultra,Team,Enterprise,unclear \
  --runs 3 --tools Read,Grep,Glob --out local-data/claude-view-plan-1
```

Put the printed digests in `skill/dsmack-agent`, then install on the Mac in
`~/dsmack-agent-turns-20261121`:

- `runner/DsmackRunner.app`: a link to the enrolled app with `CDHASH`;
  `runner/enrollment/`: its key's `attestation.cbor`, `clientData.bin`, `keyId.txt`;
  `runner/runtime/`: `base/{scratch,result}-template.ext4` and `helper/gvproxy-darwin`;
  `runner/base/`: the base bundle (`cp -c` clones).
- `workload/`: `workload.img` and `compose-manifest.json` from `workload-1`.

`skill/dsmack-agent doctor` checks all of this, the token file, the disk and
whether another turn is running, without launching. The Mac's compute pools pause
while a runner VM they cannot see runs, so the turn links its run dir into `~/ds`
and `~/dl` for its lifetime, as Layover's `run-mini.sh` does.

```sh
python3 -m pytest -q applications/agent-turns
```
