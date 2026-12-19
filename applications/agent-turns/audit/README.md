# Audit turn

An agent turn that audits a pinned commit of public code. The agent is pi, it reads the code with read-only tools,
its model calls reach only NEAR AI Cloud models whose TEE attestation the turn's sentinel has checked, and its
findings, transcript and model calls leave the guest encrypted to one recipient key. Anyone else sees the guest's
attestation over the run, the chain head, the token usage, and a sha256 and time for each finding.

The example fixes one setting of each field of the disclosure policy in issue
[#197](https://github.com/amiller/dsmack/issues/197) (models `attested`, egress `offline`, steering `sealed`, outputs
to one `recipient_key`). It has no general policy schema: `run.py` refuses any other value.

## Request

A `dsmack-agent-turn/1` request with a `disclosure` object and the target it was cut from:

```json
{
  "schema": "dsmack-agent-turn/1",
  "agent": {"harness": "pi", "version": "1.10.0", "tarball_sha256": "a8b6f0e0…", "package_lock_sha256": "…",
            "models_json": {"providers": {"sentinel": {…}}}, "model": "z-ai/glm-5.3-flash",
            "tools": ["read", "grep", "find", "ls"], "wall_seconds": 720, "max_calls": 60},
  "prompt": "These files are a subset of Zebra …",
  "target": {"repo": "https://github.com/ZcashFoundation/zebra", "commit": "3b562af0…", "paths": ["zebra-chain/src/amount.rs", …]},
  "inputs_sha256": "<tree digest of the snapshot>",
  "state_in": null,
  "disclosure": {"models": ["attested"], "egress": "offline", "steering": "sealed",
                 "outputs": {"recipient_key": "age1…", "public": ["sha256", "time"]}}
}
```

Each field is enforced by code in the measured image, not by the prompt:

- `models: ["attested"]`. The sentinel forwards only to the request's model, only after the NEAR check below accepts
  the gateway and the model, and encrypts each call's messages and tools to the attested model key. `models.json` (this directory) is the
  pi provider file, committed in the request; it points pi at the sentinel.
- `egress: "offline"`. The agent container has no network except the sentinel. The sentinel reaches only the hosts
  under [Egress](#egress-the-hosts-the-sentinel-may-reach).
- `steering: "sealed"`. The prompt is in the request, which the guest's attestation binds with the results, so a
  verifier sees exactly the prompt that ran. Nothing reaches the agent during the run.
- `outputs`. Findings, pi's JSON event stream, pi's stderr and the sentinel's chain are gzipped and encrypted with
  [age](https://age-encryption.org) (X25519) to `recipient_key`. The public outputs are the per-finding sha256 and
  time, the chain head and the usage. No plaintext transcript or verdict is declared. The captured stdout and stderr
  are public, so `run.py` prints nothing but a traceback on failure, whose messages name a check and carry no model
  or file text, and the sentinel writes errors to the chain and one fixed line to stderr
  ([ADR 0004](../../../docs/decisions/0004-no-plaintext-reports.md)).

`tarball_sha256` records the sha256 of `pi-coding-agent-1.10.0.tgz` on npm; nothing checks it. What is enforced is
`package_lock_sha256`: `run.py` checks it against the image's `package-lock.json`, which pins every package the image
installs, pi's tarball included, by sha512 (`npm ci --ignore-scripts`).

## Outputs

| Artifact | Contents |
|---|---|
| `sealed-findings` | `{findings: [{title, severity, path, line, detail}], time}` |
| `sealed-transcript` | pi's `--mode json` event stream |
| `sealed-stderr` | pi's stderr |
| `sealed-chain` | the sentinel's chain: start, attestation reports, every request and response in plaintext, close |
| `findings-index` | `[{sha256, time}]`, one per finding, sha256 of its canonical JSON |
| `chain-head` | the chain's last hash ([dashcam](../dashcam/README.md) format) |
| `usage` | model, calls, prompt and completion tokens, and the attested gateway and model measurements |
| `attestation` | the guest Attest by the `agent` service over `dsmack-agent-audit-report/1`: the request and every other artifact |

Every `sealed-*` artifact is gzip then age. The findings are the ```json block that must end pi's final message.
`run.py` admits a finding only if its path is a file of the inputs and its line is in range, and refuses the run,
leaving no artifacts, if that block is missing, if pi called a tool outside `read, grep, find, ls`, used another model,
or did not end with a final answer.

## What the sentinel checks before a model call

The compose has two services on one image. `agent` runs `run.py`, which runs pi with
`--offline --no-session --no-extensions --no-mcp --no-skills --no-prompt-templates --no-context-files --no-approve`
and only the four read-only tools; pi has no shell, so it cannot write the chain, the artifacts or the dstack
socket. `sentinel` runs `sentinel.mjs`, which holds the NEAR key and is the agent's only network peer. It reuses
relay-broker's NEAR client and check (`NearProvider.attest`, `verifyNearAttestation`, `near-policy.mjs`) unchanged,
under Node with `@nearai/inference-sdk` 0.2.0 from the lockfile.

On the first chat call the sentinel fetches NEAR's gateway report and the model's report for a fresh 32-byte nonce
and refuses the call (HTTP 502, recorded on the chain with the reason) unless all of these hold:

- **Gateway CPU.** The TDX quote verifies against Intel's collateral, TCB status is `UpToDate`, debug is off, and the
  nonce, signing address and TLS key fingerprint are in its report data.
- **Gateway OS and code.** MRSEAM, MRTD, RTMR1 and RTMR2 are in `near-policy.mjs`'s lists. MRCONFIGID binds the
  `app_compose`, RTMR3's event log replays, and every image in the compose is digest-pinned and admitted by
  `near-policy.mjs`: most by a Rekor entry signed by the repository's allowed GitHub workflow or key,
  `certbot/dns-cloudflare` by name, and one `compose-manager-launcher` digest by its pinned value.
- **Gateway TLS.** Every connection to `cloud-api.near.ai` is pinned to the attested SPKI fingerprint.
- **Model CPU and code.** The same quote, OS, compose and image checks for each model instance in the report, and for
  its compose-manager quote when there is one, whose action log hash must be in that quote's report data.
- **Model GPU.** NVIDIA NRAS verifies the GPU evidence for the same nonce, and the SDK checks NRAS's ES384 signature.
- **Model key.** The model's public key hashes to the attested signing address. In every call the sentinel then
  encrypts the messages, tool definitions and tool choice to that key (SDK 0.2.0 field encryption), and decrypts the
  response's choices.

It also refuses a call with the wrong token, another model, a path other than `/v1/chat/completions`, or past
`max_calls`, and records the refusal. It injects the NEAR key; the agent never sees it, and the chain holds no
credential headers. It adds `stream_options.include_usage` to streamed calls and sums the token counts NEAR reports.

What the check does not cover:

- **Model weights.** No measurement names the weights a model instance loads. The model name is what NEAR reports.
- **Serving containers deployed by compose-manager.** Both models in `models.json` are deployed through
  compose-manager, so their measured `app_compose` is the launcher (compose-manager, its OpenTelemetry collector,
  the launcher and certbot, in the GLM report of the first run). The quote binds the compose-manager's action log,
  but no policy here checks which images those actions start.
- **What admitted images do.** The gateway runs the OpenTelemetry collector and the GLM CVM runs compose-manager's.
  The policy admits them by provenance; where they send data is not checked.
- **Who wrote a response.** The sentinel does not fetch NEAR's per-completion signature (`/v1/signature/{id}`), and
  does not compare a response's `model` field with the request. A response is encrypted to the sentinel's per-call
  key, which travels in the request headers, so decrypting it does not show that the attested model key wrote it.
- **RTMR0** (the hardware configuration) is not pinned.
- **AMD SEV-SNP models.** `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated` reports an empty `intel_quote` and an SNP
  `dstack_attestation`; SDK 0.2.0 cannot check it, so the check refuses it. Checking it needs SDK 0.5.0
  and a pinned `snpLaunchMeasurement` (SDK 0.5.0's guide: by default it accepts any launch measurement).
- **Freshness after the first call.** The check runs once per turn. Later calls stay pinned to the attested gateway
  SPKI and encrypted to the attested model key, so a rotated instance fails rather than being re-checked.
- **Fields outside the encryption.** The gateway sees the model name, sampling parameters, the `stream` flag, the
  usage counts, sizes and timing, and NEAR bills the key.
- **Revocation** depends on the collateral Intel PCS and NVIDIA NRAS serve at the time of the call.
- **Availability.** Every turn repeats the Intel, NVIDIA and Rekor lookups. Rekor answers HTTP 429 to a client that
  has made many lookups, and a 429 refuses the turn.

On 2026-12-18 NEAR's gateway ran dstack-0.5.15 (`os_image_hash` `4597735f…`), which `near-policy.mjs` refused.
Its MRTD `20038376…` is teep's reproduced value for that release. Its RTMR1 `786417fa…` (which teep lists only for the
model tier) and RTMR2 `255b32bf…` are now in the gateway lists marked `LOCAL`: they come from the live quote, not
from a reproduced build.

## Egress: the hosts the sentinel may reach

The manifest admits IP networks only. The sentinel's `service_egress` is the guest resolver plus TCP 443 to the
addresses these hosts resolved to on 2026-12-18 (`workload.py`, `HOSTS`); a changed address fails the call.

| Host | Used for |
|---|---|
| `cloud-api.near.ai` | attestation reports, chat calls |
| `api.trustedservices.intel.com` | TDX collateral (PCK CRL, TCB info, QE identity) |
| `certificates.trustedservices.intel.com` | Intel SGX root CA CRL, behind CloudFront; AWS's CloudFront prefixes `3.168.0.0/14` and `3.166.0.0/15` |
| `nras.attestation.nvidia.com` | GPU evidence and NRAS signing keys |
| `rekor.sigstore.dev` | image provenance entries |

The two CloudFront prefixes are the widest entries: they let the sentinel reach any site served from them. The
agent cannot use that, since its only peer is the sentinel and the sentinel only sends what the list above needs.

## Run

Build once on a Docker host with an arm64 buildx builder (`workload.py`), then copy `workload.img` and
`compose-manifest.json` to `~/dsmack-agent-turns-20261121/workload-audit/` on the Mac, beside the dsmack-agent
workload. The runner, base image and launch are `skill/dsmack-agent`'s, which now takes the workload directory, its
selector and a `credential.sh` helper; this one prints `~/.config/near-key` on the Mac.

```sh
python3 -B workload.py image --builder <buildx builder> --out image-1        # prints the image digest
python3 -B workload.py workload --image image-1 --base <base-8783a3be bundle> \
  --python-sha256 <sha256 of /usr/bin/python3.11 in the image> --out workload-1
```

Put the manifest sha256 in `audit.py`'s `MANIFEST`. Then, with a checkout of the target at the commit and an age
identity for the recipient:

```sh
export DSMACK_MAC_HOST=<ssh host of the Mac>
python3 audit.py run --target-repo zebra --target-url https://github.com/ZcashFoundation/zebra \
  --commit 3b562af0b85bee99b185b9ea7d2f6bd597f9c2b1 --paths zebra-chain/src/amount.rs … \
  --prompt "$(cat zebra-prompt.txt)" --recipient age1… --identity identity --model z-ai/glm-5.3-flash \
  --wall-seconds 720 --out run-1
python3 audit.py verify --out run-1 --identity identity
```

`verify` checks the guest Attest (`turn.check_guest_attest`: the runner key's App Attest attestation, the launch,
the event log, the compose and image hashes, the `agent` caller) with `report_data` over the request and every
artifact, decrypts the sealed artifacts into `run-1/sealed/`, verifies the chain against `chain-head` with
`dashcam.py`, and checks that the chain starts with this request's sha256, closes with exactly the `usage` artifact,
records the attestation before the first call, and that `findings-index` matches the decrypted findings.

```sh
python3 -m pytest -q applications/agent-turns/audit
(cd applications/agent-turns/audit && npm ci --ignore-scripts && node --test sentinel.test.mjs)
```

The snapshot travels in the private input disk's env values, so its gzipped tar must fit 8 parts of 96 KiB in
base64 (about 576 KiB gzipped); `audit.py` refuses a larger one.

## First run: no findings in Zebra's value-rule code, 2026-12-19

One turn on the Mac mini's enrolled runner (`CDHASH` `0c3d3c90…`, base `8783a3be…`), image
`sha256:bbab977b…`, compose manifest `1df0dc06…`, model `z-ai/glm-5.3-flash`. The target was
[Zebra](https://github.com/ZcashFoundation/zebra) at `3b562af0b85bee99b185b9ea7d2f6bd597f9c2b1`, paths
`zebra-chain/src/amount.rs`, `zebra-chain/src/amount/`, `zebra-chain/src/value_balance.rs`,
`zebra-chain/src/value_balance/`, `zebra-consensus/src/transaction.rs` and
`zebra-consensus/src/transaction/check.rs`: 12 files, 380 KiB, 63 KiB gzipped in base64. The prompt is
`zebra-prompt.txt`.

- `audit.py verify` accepted it: guest Attest by `agent` (counter 470418, launch counter 470420) over request
  `da590c41…` and every artifact, the chain from its start to its close at head `12eb0cd5…`, and the findings index.
- The sentinel checked the gateway (dstack-0.5.15, `compose_hash` `f8d01d5b…`) and two GLM instances (`os_image_hash`
  `3bb7d262…`, TCB `UpToDate`, GPU evidence verified, one shared signing address `0x3b753b44…`) before the first call.
  The chain has no refusals or errors.
- 32 calls in 561 s: 1,730,989 prompt tokens and 47,713 completion tokens. pi made 20 `read`, 12 `ls`, 6 `grep` and
  3 `find` calls.
- No findings. The agent's closing summary says each value rule it traced (amount constraints, the value balance
  sums and `remaining_transaction_value`, the NU6.3 and NU8 non-negative balancing checks, the JoinSplit
  `vpub_old`/`vpub_new` rule) matches its spec, and that every `expect` or `unreachable!` it found depends on
  internal state rather than on transaction bytes.
