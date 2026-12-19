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
 "model": "gpt-6.2-sol", "sandbox": "danger-full-access", "wall_seconds": 170,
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
under `dashcam/sentinel_rec.py`. It forwards only paths under
`/backend-api/codex/` to chatgpt.com, sets the access token and account id
from a Codex `auth.json`, and refreshes the access token at auth.openai.com the
way codex-cli 0.177.4 does. Both hosts sit in Cloudflare's 104.16.0.0/13 and
172.64.0.0/13, its only egress besides the resolver. The chain stays in the
sentinel container; `find.py` reads it from `GET /<token>/dashcam`, closes a
copy as `dashcam-chain`, and `report_data` binds its head.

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
guests' base), and per agent in `AGENTS` the `manifest` and `workload_sha256`
from `mac.py workload` (Claude: image `sha256:d4fcf41e…`).

### Run a Codex card

Once, on the Mac, log in to ChatGPT for turns only, in a Codex home of its own.
The sentinel may refresh this login's tokens inside a guest, and the refreshed
tokens stay there, so keep it apart from the Codex login you use day to day:

```sh
mkdir -m700 -p ~/.dsmack/codex
CODEX_HOME=~/.dsmack/codex npx -y @openai/codex@0.177.4 login --device-auth
chmod 600 ~/.dsmack/codex/auth.json
```

Build the image and the Codex workload (below), set `manifest` and
`workload_sha256` of `AGENTS['codex']` in `skill/dsmack-agent` to the two
digests `mac.py workload --agent codex` prints, and install the
workload's `workload.img` and `compose-manifest.json` on the Mac in
`~/dsmack-agent-turns-20261121/workload-codex/`. Then, from the laptop:

```sh
export DSMACK_MAC_HOST=<the Mac>
skill/dsmack-agent doctor --agent codex
skill/dsmack-agent run --agent codex --repo <checkout> --out <new dir> \
  --prompt 'Can Bounty.sol pay anyone but the attested payee?' --answers yes,no,unclear
```

`run` prints the verdict; `<new dir>/turn.json` has the checked turn with
`models`, each call's requested and served model. For a refusal card pass
`--count-reroutes`, and the verdict's `reroutes` and `mismatches` count them.

### Build (once per image, on the operator host)

On zed as `devops`, in `/data/devops/dsmack-agent-turns`: `qualified-claude-2.1.187/`
is the OCI layout of the qualified parent, `base-8783a3be/` the base bundle,
`source/` a `git archive` of this checkout, and `agent-turns` a docker-container
buildx builder.

```sh
M="python3 -B source/applications/agent-turns/mac.py"
$M image --builder agent-turns --qualified qualified-claude-2.1.187 --out image-1   # prints the image digest
$M workload --agent claude --image image-1 --base base-8783a3be --out workload-1    # prints manifest and workload sha256
$M workload --agent codex --image image-1 --base base-8783a3be --out workload-codex-1  # the same for the Codex workload
```

Put the printed digests in `skill/dsmack-agent`, then install on the Mac in
`~/dsmack-agent-turns-20261121`:

- `runner/DsmackRunner.app`: a link to the enrolled app with `CDHASH`;
  `runner/enrollment/`: its key's `attestation.cbor`, `clientData.bin`, `keyId.txt`;
  `runner/runtime/`: `base/{scratch,result}-template.ext4` and `helper/gvproxy-darwin`;
  `runner/base/`: the base bundle (`cp -c` clones).
- `workload/`: `workload.img` and `compose-manifest.json` from `workload-1`;
  `workload-codex/`: the same from `workload-codex-1`.

`skill/dsmack-agent doctor [--agent codex]` checks all of this, the credential file, the disk and
whether another turn is running, without launching. The Mac's compute pools pause
while a runner VM they cannot see runs, so the turn links its run dir into `~/ds`
and `~/dl` for its lifetime, as Layover's `run-mini.sh` does.

```sh
python3 -m pytest -q applications/agent-turns
```
