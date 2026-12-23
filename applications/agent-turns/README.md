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

A Codex agent is pinned the same way, with `cli` naming it, the `codex exec`
sandbox, and `settings` as `-c` overrides:

```json
{"cli": "codex", "cli_version": "0.177.4",
 "cli_sha256": "8258eb0e4ebc1e36afd199f9f043b3b7c81fd3bbd164f497838d5a3c0566c8a5",
 "model": "gpt-6.2-sol", "sandbox": "danger-full-access", "wall_seconds": 2000,
 "settings": {"web_search": "disabled"}, "count_reroutes": false}
```

Codex's model calls reach chatgpt.com only through the sentinel, which records
each request and response in the dashcam chain. Every call must have requested
the pinned model, and the provider must have reported only that model: in
`response.model` of the terminal event and in any `openai-model` header. A
missing `response.model` counts as a mismatch. A mismatch, or a `model
rerouted:` item in Codex's output, fails the run unless `count_reroutes` is
true; then the run's verdict counts them.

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
| `run-N-verdict` | `{answer, rationale, citations, num_turns, observed_models}`; Codex adds `model_calls` (`dashcam.py models` records of the run's calls), `reroutes` and `mismatches` |
| `run-N-stderr` | CLI stderr |
| `dashcam-head` | final hash of the recording ([dashcam](dashcam/README.md)): an interactive session's, or a Codex turn's sentinel chain |
| `dashcam-chain` | a Codex turn's closed sentinel chain; `turn.py` checks it against `dashcam-head` and lists its model calls |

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

The Codex workload (`mac.py workload --agent codex`, selector
`agent-turns-codex-v1`) asks a question three times. Its `agent` runs `codex
exec --json` with a custom provider whose `base_url` is the sentinel endpoint
plus `/backend-api/codex`, `supports_websockets=false` and a placeholder
`env_key`. Its `sentinel` runs `sentinel.py` in `chatgpt-subscription` mode
under `dashcam/sentinel_rec.py --models-only`. It forwards only paths under
`/backend-api/codex/` to chatgpt.com, sets the access token and account id
from a Codex `auth.json`, and refreshes the access token at auth.openai.com the
way codex-cli 0.177.4 does. Both hosts sit in Cloudflare's 104.16.0.0/13 and
172.64.0.0/13, its only egress besides the resolver. The chain stays in the
sentinel container; `find.py` reads it from `GET /<token>/dashcam`, closes a
copy as `dashcam-chain`, and `report_data` binds its head. Of each call the chain
keeps the path, status, requested model, `response.model` and `openai-model`
headers; request headers, prompts, output, usage and the account's plan, usage
window and credit headers are not recorded, so the chain can go on a proof.

This is #103's route: the credential proxy is part of the application's measured
compose, so the base image carries no provider code and needs no change for it.

Per turn, the laptop sends the Mac `request.json`, `tree.tar` and three helpers
from this checkout. The Mac pipes `~/.dsmack/private-inputs/claude-oauth-token`
through `export_subscription.py`, or `~/.dsmack/codex/auth.json` compacted, into `private_inputs.py`, which writes the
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
guests' base), and per workload in `WORKLOADS` its Mac dir and the manifest and
workload sha256 that `mac.py workload` prints.

### Run a Codex proof

The Codex workload is installed on the mini in `~/dsmack-agent-turns-codex-20261219-models`
(image `sha256:3806b3ea…`, `runner` linked to `~/dsmack-agent-turns-20261121/runner`),
and codex-cli 0.177.4 for macOS (the npm package's `codex` binary) in `~/.dsmack/bin/codex`.
Once, on the Mac, log in to ChatGPT for turns only, in a Codex home of its own
(`~/.dsmack/codex`, mode 0700). The sentinel may refresh this login's tokens inside a
guest, and the refreshed tokens stay there, so keep it apart from the Codex login you
use day to day:

```sh
CODEX_HOME=~/.dsmack/codex ~/.dsmack/bin/codex login --device-auth && chmod 600 ~/.dsmack/codex/auth.json
```

Then, from the repo root on the laptop:

```sh
export DSMACK_MAC_HOST=mini-mesh
python3 applications/agent-turns/skill/dsmack-agent doctor --agent codex
python3 applications/agent-turns/skill/dsmack-agent run --agent codex --repo <checkout> --out <new dir> \
  --prompt 'Can Bounty.sol pay anyone but the attested payee?' --answers yes,no,unclear
```

`run` prints the verdict; `<new dir>/turn.json` has the checked turn with
`models`, each call's requested and served model. For a refusal proof pass
`--count-reroutes`, and the verdict's `reroutes` and `mismatches` count them.

### Build (once per image, on the operator host)

On zed as `devops`, in `/data/devops/dsmack-agent-turns`: `qualified-claude-2.1.187/`
is the OCI layout of the qualified parent, `base-8783a3be/` the base bundle,
`source/` a `git archive` of this checkout, and `agent-turns` a docker-container
buildx builder.

```sh
M="python3 -B source/applications/agent-turns/mac.py"
$M image --builder agent-turns --parent qualified-claude-2.1.187 --out image-1      # prints the image digest
$M workload --agent claude --image image-1 --base base-8783a3be --out workload-1    # prints manifest and workload sha256
$M workload --agent codex --image image-1 --base base-8783a3be --out workload-codex-1  # the same for the Codex workload
```

A question turn (`run --answers`) exports a transcript per run and no patch, so
it boots its own workload: `$M workload --agent claude --image image-1 --base base-8783a3be
--question-runs 3 --out workload-q3`, installed in `~/dsmack-agent-question-20261218`
with `runner` linked to `~/dsmack-agent-turns-20261121/runner`. The image layout and base bundle can be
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
$M workload --agent claude --image image-b --base base-8783a3be --question-runs 3 --browser <work>/browser/image \
  --wg-endpoint 146.70.202.18:51820 --out workload-b
```

installed in `~/dsmack-agent-browser-proton-20261218` like the question workload. The base is
8783a3be because its validator knows `network.service_egress` and the `/run/dsmack` mount.

A claude.ai proof, from the repo root on the laptop, with the billing page open in Chrome:

```sh
python3 components/tab-teleport/sender/teleport.py --browser chrome --domain claude.ai --url https://claude.ai/settings/billing --emit | ssh mini-mesh 'umask 077; cat > ~/.dsmack/private-inputs/tab-claude.json'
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
  hold every file the agent read, so `--stage` decides what a view's proof shows; staging line ranges keeps the rest
  of each page out of it. The staged inputs, but the index, are kept in `OUT/inputs` for the proof, and `OUT/record`
  links to RECORD_OUT.

Every question, record or view run ends by writing `OUT/card/`, the proof the verifier
([dsmack-verify](../../components/dsmack-verify/README.md)) reads; `proof OUT [--made-by URL] [--note TEXT] [--tar]` writes it again
with the maker's source link and note, and `--tar` also writes the bundle `OUT/card.tar`. The pins are the skill's
runner and base image and the run's manifest, and the evidence block is the newest block both of the verifier's RPCs
have. A view's proof holds its record's in `record/`. `leak PROOF --against RECORD_OUT` decrypts the recording in
memory and searches every text file of a view's proof (directory or bundle) for each recorded page line of 3 or more
characters that the view did not stage, and for each page's URL, also through whitespace, Unicode normal form, JSON
escapes, HTML entities and %-escapes (a line under 8 characters only as a whole word); it prints the file, offset and
page line of each hit, never the text, lists the files it did not scan (binary evidence, images), and exits 1 on a
hit. `proof` runs it on each view proof it writes.

`find.py` takes only the agent settings `{"disableAllHooks": true}` (Claude Code) and `{"web_search": "disabled"}`
(Codex, whose sentinel provider config is applied after them), and only 16-byte salts for staged lines. Of the
pinned workloads only the view workload d9028a09 has this `find.py`; the verifier checks both on every proof.

`studio DIR [--port N]` serves the same steps as a page on 127.0.0.1, at a URL with a random token that it prints. It
lists the record turns' OUT dirs under DIR with each record proof's verifier result and their views. Opening a
recording decrypts it in the studio process and shows each page's numbered lines beside its screenshot; the maker
drags over lines to stage ranges (or stages a page's whole text or screenshot), writes the question and answers, and
the page shows the bytes the view would carry from the recording and `leak`'s scan of them, of the question and of
the record proof. Run starts `run --view` into a new OUT under DIR, and the finished proof opens in the proof verifier's
own page; Write bundle runs `proof OUT --tar`. The recording's text goes only to the page; the studio writes nothing
but what `run` and `proof` write.

The view's inputs travel as private env values, so the staged files must stay under about 550 KiB gzipped; stage
the text files (`--stage '*/text.txt,*/page.json'`) when the screenshots do not fit.

Build both workloads from the browser build above with `$M workload --agent claude --image image-b --base base-8783a3be --record
--browser <work>/browser/image --wg-endpoint 146.70.202.18:51820 --out workload-r` and `$M workload --agent claude --image image-b
--base base-8783a3be --question-runs 3 --out workload-v`, installed in `~/dsmack-agent-record-lines-20261218` and
`~/dsmack-agent-view-salt-20261219` with `runner` linked as above (the view before 16-byte salts and fixed settings
stays in `~/dsmack-agent-view-lines-20261219`, the first line-range view workload in
`~/dsmack-agent-view-lines-20261218`, and the whole-file workloads before line ranges in
`~/dsmack-agent-record-20261218` and `~/dsmack-agent-view-20261218`, for their proofs). A view may cite a page staged
as `text.txt:A-B` either as that file, at its own line numbers, or as `text.txt` at a page line inside a staged range.

```sh
python3 components/tab-teleport/sender/teleport.py --browser chrome --domain claude.ai --url https://claude.ai/settings/billing --emit | ssh mini-mesh 'umask 077; cat > ~/.dsmack/private-inputs/tab-claude-rec.json'
DSMACK_MAC_HOST=mini-mesh python3 applications/agent-turns/skill/dsmack-agent run --record claude-rec --tools 'Bash(tt:*)' \
  --prompt 'The browser starts on https://claude.ai/settings/billing. Run `tt snap` there, then `tt scroll 10` and `tt snap` once more for the invoice list. Then `tt open https://claude.ai/settings/account` and `tt snap`. Do nothing else and do not leave claude.ai.' --out local-data/claude-record-1
DSMACK_MAC_HOST=mini-mesh python3 applications/agent-turns/skill/dsmack-agent run --view local-data/claude-record-1 --stage '*/text.txt' \
  --prompt 'Which Claude plan is this account currently subscribed to and paying for? Quote only what the answer needs.' --answers Free,Pro,Max,Ultra,Team,Enterprise,unclear \
  --runs 3 --tools Read,Grep,Glob --out local-data/claude-view-plan-1
```

Put the printed digests in `WORKLOADS` in `skill/dsmack-agent`. On the Mac,
`~/dsmack-agent-turns-20261121` holds the runner and every other workload dir
links `runner` to it:

- `runner/DsmackRunner.app`: a link to the enrolled app with `CDHASH`;
  `runner/enrollment/`: its key's `attestation.cbor`, `clientData.bin`, `keyId.txt`;
  `runner/runtime/`: `base/{scratch,result}-template.ext4` and `helper/gvproxy-darwin`;
  `runner/base/`: the base bundle (`cp -c` clones).
- each workload dir's `workload/`: `workload.img` and `compose-manifest.json` from
  its `mac.py workload` output; the edit workload is in `~/dsmack-agent-edit-20261219`
  and the Codex workload in `~/dsmack-agent-turns-codex-20261219-models`.

`skill/dsmack-agent doctor [--agent codex]` checks all of this, the credential file, the disk and
whether another turn is running, without launching; `--agent` picks whose credential it checks. The Mac's compute pools pause
while a runner VM they cannot see runs, so the turn links its run dir into `~/ds`
and `~/dl` for its lifetime, as Layover's `run-mini.sh` does.

```sh
python3 -m pytest -q applications/agent-turns
```
