# Agent-check card verifier

An agent-check card says that a pinned Claude Code agent, running in an attested dsmack guest on an App Attest
Mac, was given a prompt and some input files and answered X. This directory checks such a card layer by layer
against Base Sepolia and prints, for each layer, what it checks, the values it read, and the result, followed by
what the verification trusts and what it does not establish. It has no imports outside this directory.

    node verify.mjs cards/bounty-payee                  # report on stdout; exit 1 if any check fails
    node verify.mjs cards/bounty-payee --rpc URL        # another Base Sepolia RPC
    node test.mjs bounty-payee                          # the card passes; tampered copies fail at the right layer
    python3 -m http.server 8000                         # the same report as a page:
    open http://127.0.0.1:8000/#bounty-payee            # ?rpc=URL to change the RPC

The page also builds a tar (card, evidence, report, inputs, verifier source) with a `DISCUSS.md` that starts your
own agent from the trusted and unchecked lists.

## A card

`cards/<name>/` holds:

- `card.json`: a title (shown, not checked), `source` (a repo and commit the inputs must equal, or a `made_by`
  link shown as unchecked), `pins` (runner CDHash, base image, compose manifest), `chain` (must name the
  addresses pinned in `verify.mjs`) and `evidence_block` (number and hash, chosen by the card maker).
- `request.json`: the dsmack-agent-turn/1 request: prompt, answers, runs, aggregation rule, agent (model, Claude
  Code version and sha256, tools, limits), `inputs_sha256`, and for new cards `bound_block`.
- `verdict`, `run-N-transcript`, `attestation`: the guest's artifacts.
- `compose-manifest.bin`, `launch-client-data.bin`, `launch-assertion.cbor`: the runner's launch files.
- `inputs.txt` and `inputs/`: the input files. A browser card whose request has `"tab": true` has none: the tab
  reached the browser service as a private input and is not in the card.

A record card (request with `record`) has no transcripts: its `verdict` gives the recording's C, the sha256 of
`recording-enc` (not in the card) and each snapshot's time and origin, and a **Recording** layer takes the place of
Runs. A view card (request with `recording`) names its record card in `card.json` (`"record": "<card dir>"`, a
sibling); its **Recording** layer, in place of Inputs, verifies that card in full and checks that the request names
its attestation's sha256 and its C, and that the view ran after the record.

## The layers

| Layer | Checks | Rests on |
|---|---|---|
| Trust roots | RPC is chain 84532; the card names the pinned AppleAttestRegistryV1 and Canary; CDRegistry = `attest.cds()`; the evidence block has the card's hash. Every later read is at that block. | the RPC |
| Freshness | if the request has `bound_block`, that block exists with that hash. Old cards have none: stated, not counted. | the RPC |
| Inputs | the files hash to `request.inputs_sha256` as find.py `tree_digest` does, and equal the files at `source.commit` on GitHub | GitHub for the comparison |
| Runs | each transcript is a successful run of the pinned model and Claude Code version, using only allowed tools; its final answer is the verdict's run answer; the verdict follows the rule | the model name Anthropic's API reported |
| Report binding | `report_data` = sha256 of find.py's report over the request, transcripts and verdict | find.py in the agent image |
| Guest | the attestation names the pinned base image and manifest, and its caller is the service whose entrypoint is find.py | the base image and the runner |
| Mac key | the App Attest key is enrolled and unexpired at the evidence block | Apple's root in AppleEndorsements.sol |
| Runner build | the launch and attestation assertions verify under that key, and their CDHash is the card's pin and the approved CDRegistry build | the CDRegistry owner |
| Launch | the launch client data names the manifest; the attestation's `run` is its hash | |
| Canary | entries staked on this build and image (today: none), and whether either is burned. Stated, not counted unless burned. | |

The report renders the prompt the agent saw: `request.prompt` plus the suffix find.py's `prompt()` appends, as
of the dsmack commit that pinned the workload (`WORKLOADS` in `verify.mjs`). The transcripts do not record the
prompt. It also renders every tool call with a preview of its result, each run's rationale, and the manifest's
services, images, commands, private env, egress and artifacts.

## Recomputing the hashes yourself

From a card directory:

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
B=$(jq .evidence_block.number card.json) R=https://base-sepolia-rpc.publicnode.com
cast block $B -f hash --rpc-url $R
cast call 0x04f57D219B1CEaE7f000C2a3360Ce49CffF3162e "cds()(address)" --block $B --rpc-url $R
cast call 0x04f57D219B1CEaE7f000C2a3360Ce49CffF3162e "keys(bytes32)(uint256,uint256,uint64,uint32,bool)" 0x<key_id> --block $B --rpc-url $R
cast call <cds> "rpIdHash(bytes32)(bytes32)" 0x<runner_cdhash> --block $B --rpc-url $R
cast call <cds> "owner()(address)" --rpc-url $R
cast storage 0x95afFDb230772F350dF71d1DF5597FCC69a690D3 0 --block $B --rpc-url $R   # number of Canary entries
```

## Known gaps

- The agent image's parent (sha256:dedc0825…, the qualified Claude Code 2.1.187 image) is not public, so the
  find.py and Claude Code binary inside the attested agent image cannot be rebuilt from public sources. The
  prompt suffix and report format this verifier uses are find.py's source at the pinning commit.
- CDRegistry's owner is one account; it alone calls `setBuild`. Reading at the evidence block keeps a card
  verifiable after a later `setBuild`, but the card maker chooses that block.
- Reads at the evidence block need an RPC that still serves that block's state; pruned nodes refuse old blocks.
- The receipt-evidence digest inside the launch client data is shown, not opened.
- The two bundled cards predate `bound_block`, so nothing attested says when they ran.
- The private-input disk that carries the inputs and the Claude credential is not measured; find.py's in-guest
  digest check is what binds the inputs.

`attest.mjs` is vendored from dsmack `dstack-compat/secret-release/policy.mjs` at d399e790; the header names the
changes.
