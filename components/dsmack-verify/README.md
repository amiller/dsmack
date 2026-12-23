# Agent-check proof verifier

An agent-check proof says that a pinned Claude Code agent, running in an attested dsmack guest on an App Attest
Mac, was given a prompt and some input files and answered X. This directory checks such a proof layer by layer
against Base Sepolia and prints, for each layer, what it checks, the values it read, and the result, followed by
what the verification trusts and what it does not establish. It has no imports outside this directory.

    node verify.mjs proofs/bounty-payee                  # report on stdout
    node verify.mjs proofs/bounty-payee --rpc URL        # adds a Base Sepolia RPC; all RPCs must agree
    node bundle.mjs proofs/bounty-payee > b.tar          # the proof as one bundle file
    node verify.mjs b.tar                               # a bundle, as a file or an https URL, reads as its directory does
    node verify.mjs proofs/bounty-payee --json --expect expect.json   # for a program; see below
    node test.mjs bounty-payee                          # the proof passes; tampered copies fail at the right layer
    python3 -m http.server 8000                         # the same report as a page:
    open http://127.0.0.1:8000/site/?proof=bounty-payee  # &rpc=URL adds an RPC; &expect=<JSON> as --expect
    ./deploy.sh                                         # serves the committed HEAD at https://dsmack-verify.socrates1024.workers.dev
    PROOF_SITE=https://dsmack-verify.socrates1024.workers.dev node test.mjs bounty-payee   # compares with the deployed proofs/<proof>.tar

Each layer passes, fails, states a fact, or is unchecked: a read it needs could not be made (a network error,
a timeout, GitHub's rate limit of 60 anonymous API calls an hour, or an RPC error, such as from an RPC that has
pruned the evidence block's state). The exit code is 0 when every check passes, 1 when any fails, and 2 when none
fails but some layer is unchecked; the headline then names the layers not checked. RPCs that answer differently fail
the layer.

`--json` prints the result for a program: `result` (pass, fail or unchecked), the layers, `claim`, `trusted`,
`not_checked`, and the proof's `verdict` and `request`. `--expect` takes a JSON object with any of `prompt`,
`answers`, `answer`, `manifest`, `model`, `tools`, `runs`, `aggregate`, `staged` (a view's exact files and ranges),
`reroutes` and `mismatches` (a Codex proof's counts), `record_C`, `origin` (every staged page's, or a record proof's every
snapshot's), `bound_block_min` (the proof's own request's block) and `record_bound_block_min` (the block the pages were
recorded after), and adds an Expectations layer that fails if any differs from the proof, a block is below its minimum,
or a field is unknown. A view's expectation that gives `bound_block_min` must also give `record_bound_block_min`.
In a browser or node, `verifyCard(load, { rpcs, expect })` from `verify.mjs` returns the same, with `load(name)`
returning a proof file's bytes.

`dist/dsmack-verify.mjs` is the one file a proof page's command runs: `./build.sh` bundles `cli.mjs` with `verify.mjs`,
`attest.mjs`, `bundle.mjs` and `review.mjs` (esbuild 0.24.2), and `dist.test.mjs` fails when the committed file differs
from a fresh build. Given a proof page URL it fetches `/proofs/<id>.tar` and `/p/<id>.expect.json` from that site, checks
the proof, and ends with one line: `VERIFIED: <the proof in one sentence> receipt: block <latest Base Sepolia block>`, or
`FAILED: …` or `NOT CHECKED: …` (exit 0, 1, 2). For a review proof (`review.mjs`: the question names an item and an ed25519
key) the sentence is built from the attested question, and `--challenge <phrase> --sig <sig>` also checks that the key
signed the phrase; `sign <private.pem> <phrase>` makes that signature.

    curl -fsSL https://raw.githubusercontent.com/amiller/dsmack/<tag>/components/dsmack-verify/dist/dsmack-verify.mjs | node --input-type=module - https://dsmack-verify.socrates1024.workers.dev/p/<id>

`deploy.sh` needs a `dsmack-verify-vX.Y.Z` tag at HEAD, pushed, and runs `node agent.mjs proofs <out> <site> <tag>`, which
writes for each proof `c/<id>.html` (the reader's page: the decision it serves, a short headline from the proof's
`context.json`, the command pinned to the tag, what the proof reveals, how a reader could still be fooled, and the
verifier's trust roots folded away; it checks the proof in the browser on load), `c/<id>.json` (`dsmack.proof-summary/2`,
the same for a program, with `status: "unchecked"`), `c/<id>.expect.json` and `c/index.json`. Every proof must pass
when the site is built, but the site publishes no result of its own. `llms.txt` and `AGENTS.md` say how to check a proof.

Another site can show a proof's result in one line, linked to the full report:

    <script type="module" src="https://dsmack-verify.socrates1024.workers.dev/embed.mjs"></script>
    <dsmack-proof src="https://…/card.tar" expect='{"answer":"alice"}'></dsmack-proof>

The element verifies the bundle in the reader's browser and sets `data-result` to pass, fail, unchecked or error
(`site/embed-example.html`).

The page also builds a tar (proof, evidence, report, inputs, verifier source) with a `DISCUSS.md` that starts your
own agent from the trusted and unchecked lists.

Every chain read goes to each built-in RPC (`RPCS` in `verify.mjs`: sepolia.base.org, run by Coinbase, and
base-sepolia.rpc.sentio.xyz, run by Sentio; both serve eth_call back to the registry's deployment) and to any added one, and the answers must be identical. An added
RPC's errors are listed in the layer and do not decide it. `latest` reads use the newest block both built-in RPCs have.
The page shows a banner when its URL adds RPCs. The site is served with `frame-ancestors 'none'`.

## A proof

`proofs/<name>/` holds:

- `card.json`: `source` (a GitHub repo, branch and commit: the inputs must equal the files at the commit and the
  commit must be on the branch; or a `made_by` link and `note`, shown as the proof maker's and not checked), `pins` (runner CDHash, base image, compose manifest), `chain` (must name the
  addresses pinned in `verify.mjs`) and `evidence_block` (number and hash, chosen by the proof maker).
- `request.json`: the dsmack-agent-turn/1 request: prompt, answers, runs, aggregation rule, agent (model, Claude
  Code version and sha256, tools, limits), `inputs_sha256`, and for new proofs `bound_block`.
- `verdict`, `run-N-transcript`, `attestation`: the guest's artifacts.
- `compose-manifest.bin`, `launch-client-data.bin`, `launch-assertion.cbor`: the runner's launch files.
- `inputs.txt` and `inputs/`: the input files. A browser proof whose request has `"tab": true` has none: the tab
  reached the browser service as a private input and is not in the proof.

A bundle (`node bundle.mjs <proof-dir>`) is a ustar file of the proof's files plus `BUNDLE_FORMAT`
(`dsmack.card-bundle/1`); the deployed site serves one for each proof as `proofs/<name>.tar`.

A record proof (request with `record`) has no transcripts: its `verdict` gives the recording's C, the sha256 of
`recording-enc` (not in the proof) and each snapshot's time and origin, and a **Recording** layer takes the place of
Runs. A view proof (request with `recording`) holds its record proof in `record/`; its **Recording** layer, in place of Inputs, verifies that proof in full and checks that the request names
its attestation's sha256 and its C, and that the view ran after the record. A view of a line-range workload also holds
its staged inputs in `inputs/`: files staged whole under `files/`, and under `lines/NNN/` each staged range of a page's
text (`text.txt:A-B`, the lines and their salts) and the page's `lines.json` (sha256(salt || line) of every line).
The layer checks that they and the row `["index", C]` hash to `request.inputs_sha256`, and that each staged line hashes
with its salt to its entry in `lines.json`; the page's other lines are in the proof only as salted hashes.

A proof directory may also hold `expect.json`, the `--expect` a relying party would pass for it; `proofs.test.mjs` checks
that it passes and fails with the prompt, answer, `bound_block_min` or `record_bound_block_min` changed.

Every proof's `request.agent.settings` must be `{"disableAllHooks": true}` (Claude Code) or `{"web_search":
"disabled"}` (Codex), and each staged line's salt 16 bytes of hex. The view workload d9028a09 (find.py at 1e5ba8c)
also enforces both in the guest; the earlier workloads do not, and the verifier holds their proofs to them.

A Codex proof (`request.agent.cli` is `codex`) adds `dashcam-chain` and `dashcam-head`. Its transcripts are
`codex exec --json` output, and its **Runs** layer checks that the chain hashes to the head `report_data` binds,
then lists each model call's requested model, `response.model`, `openai-model` headers and status. A call served
another model fails the layer unless `request.agent.count_reroutes` is set, in which case the verdict's `reroutes`
and `mismatches` must equal the counts in the transcripts and the chain. The chain holds only those model fields;
the sentinel does not record the account's headers, prompts or output. A POST through the sentinel to a path other than
Responses fails the layer, since its model is not read; a run's items other than commands and a plan (a web search, a
file change, an MCP call) fail it too. With `count_reroutes` the proof's headline is the number of rerouted calls.

## The layers

| Layer | Checks | Rests on |
|---|---|---|
| Trust roots | the RPCs agree and serve chain 84532; the proof names the pinned AppleAttestRegistryV1 and Canary; CDRegistry = `attest.cds()`; the evidence block has the proof's hash. Every later read is at that block. | the RPCs |
| Freshness | if the request has `bound_block`, that block exists with that hash. Old proofs have none: stated, not counted. | the RPCs |
| Inputs | the files hash to `request.inputs_sha256` as find.py `tree_digest` does, equal the files at `source.commit`, and the commit is on `source.branch` | GitHub |
| Runs | each transcript is a successful run of the pinned model and Claude Code version; every tool call is allowed by `agent.tools`, and a `Bash(tt:*)` call runs only `tt` with no shell operator; the final answer, parsed and checked as the workload's find.py does (fields, answer set, citations within the inputs), is the verdict's run answer; the verdict follows the rule | the model name Anthropic's API reported |
| Report binding | `report_data` = sha256 of find.py's report over the request, transcripts and verdict | find.py in the agent image |
| Guest | the attestation names the pinned base image and manifest, and its caller is the service whose entrypoint is find.py | the base image and the runner |
| Mac key | the App Attest key is enrolled and unexpired, and the block is before the root's `ROOT_NOT_AFTER`, at the evidence block | Apple's root in AppleEndorsements.sol; the RPCs |
| Runner build | the launch and attestation assertions verify under that key, and their CDHash is the proof's pin and the approved CDRegistry build | the CDRegistry owner; the RPCs |
| Launch | the launch client data names the manifest; the attestation's `run` is its hash | |
| Canary | entries staked on this build and image (today: none), and whether either is burned, at the latest block. Stated, not counted unless burned. | the RPCs |

The report renders the prompt the agent saw: `request.prompt` plus the suffix find.py's `prompt()` appends, as
of the dsmack commit that pinned the workload (`WORKLOADS` in `verify.mjs`). The transcripts do not record the
prompt. It also renders every tool call with a preview of its result, each run's rationale, and the manifest's
services, images, commands, private env, egress and artifacts.

## Recomputing the hashes yourself

From a proof directory:

```sh
sha256sum compose-manifest.bin                     # = pins.manifest
sha256sum launch-client-data.bin                   # = the attestation's run
printf agent | sha256sum                           # = the attestation's caller
# inputs_sha256 (find.py tree_digest: canonical JSON of [[path, sha256]], paths sorted by component)
python3 -c "
import json,hashlib; from pathlib import PurePosixPath as P
c=lambda v: json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
fs=sorted((l.strip()[7:] for l in open('inputs.txt')),key=lambda p:P(p).parts)
print(hashlib.sha256(c([[p,hashlib.sha256(open('inputs/'+p,'rb').read()).hexdigest()] for p in fs])).hexdigest())"
# report_data (first 32 bytes)
python3 -c "
import json,hashlib
c=lambda v: json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
f=lambda n: hashlib.sha256(open(n,'rb').read()).hexdigest()
print(hashlib.sha256(c({'schema':'dsmack-agent-turn-report/1','request':f('request.json'),'patch':None,
  'transcripts':[f(f'run-{i}-transcript') for i in (1,2,3)],'verdict':f('verdict'),'dashcam':None,'state_out':None})).hexdigest())"
# the attestation's fields
node -e 'import("../../attest.mjs").then(async m=>{const a=await m.decodeAttestation(new Uint8Array(require("fs").readFileSync("attestation")));
  for(const k of ["os_image_hash","manifest_sha256","run","caller","report_data","key_id"])console.log(k,m.hex(a[k]))})'
# the registry at the evidence block
B=$(jq .evidence_block.number card.json) R=https://sepolia.base.org
cast block $B -f hash --rpc-url $R
cast call 0x04f57D219B1CEaE7f000C2a3360Ce49CffF3162e "cds()(address)" --block $B --rpc-url $R
cast call 0x04f57D219B1CEaE7f000C2a3360Ce49CffF3162e "keys(bytes32)(uint256,uint256,uint64,uint32,bool)" 0x<key_id> --block $B --rpc-url $R
cast call <cds> "rpIdHash(bytes32)(bytes32)" 0x<runner_cdhash> --block $B --rpc-url $R
cast call <cds> "owner()(address)" --rpc-url $R
cast storage 0x95afFDb230772F350dF71d1DF5597FCC69a690D3 0 --block $B --rpc-url $R   # number of Canary entries
```

## The guest's images

The bundled proofs' compose manifests name these images by digest, and they are on Docker Hub:

```sh
docker pull socrates1024/dsmack-agent-turns@sha256:d4fcf41e60510335d109f3ec843da6dab8a813ef8ba4dc854c44423d8f075bed          # bounty-payee agent
docker pull socrates1024/dsmack-agent-turns@sha256:8d9dd445170f021237a193e228bce9fdce5943d508961eafb7639486881930a8          # browser-fixture agent
docker pull socrates1024/dsmack-tab-teleport-browser@sha256:29cd6cb56f844e32fd756712d4d59245fb6dd757eb48116d60b46da143b3f702 # browser-fixture browser
```

The find.py in each agent image is byte-identical to `applications/agent-turns/find.py` at the commit that
pinned its workload, which is the source this verifier reads the prompt suffix and report format from.
`docs/agent-image-provenance.md` lists the matching commits, the Claude Code binary and how each image was built.

`tamper/forged-key/` is bounty-payee with the answers flipped to "yes", `report_data` rebound and both assertions
re-signed by a fresh key (`forged-key.json`). `test.mjs` checks that an added RPC returning that key from `keys()`
is rejected.

`attest.mjs` is vendored from dsmack `dstack-compat/secret-release/policy.mjs` at d399e790; the header names the
changes.
