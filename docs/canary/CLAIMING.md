# Claiming a dsmack canary

The canary contract on Base Sepolia (chain 84532) holds entries that pay the first proof
that a dsmack isolation boundary broke. Every entry pins the runner build it was armed with.

```sh
cast wallet import claimer --interactive   # once: store your key in a foundry keystore
ACCOUNT=claimer
RPC=https://sepolia.base.org
CDS=0xF7Bbd6DbB5708D3470940dcC19E2b2c75706ee8E
VERIFIER=0xFF8393e6D4c3dF89e826A5BF14829733B953c948
CANARY=0xdC66c90291973167126a3c4455D5A6064634f3B1
CLAIMANT=0xYourAddress
cast call $CANARY 'entries(uint256)(uint8,bytes32,bytes32,bytes32,address,uint64,uint256,bool)' 0 --rpc-url $RPC
```

An entry's fields are kind (0 Forgery, 1 Guest, 2 Runner, 3 Owner), build, image, manifest,
funder, until, amount, burned. Armed entries, each 0.005 ETH until 2027-01-24:

| id | kind | boundary | binds |
|---|---|---|---|
| 0 | Forgery | App Attest / CDRegistry / verifier | build |
| 1 | Runner | guest → runner process | build, any image |
| 2 | Guest | workload → guest root | build, this image |
| 3 | Owner | Mac owner → guest memory | build, this image, the canary manifest |

This release's image and manifest are

- `os_image_hash` `3bec88cae3271ce70661c55c8f0a0cf13b98700a3dcb8d45199d1af8329cdce7`
- canary compose manifest sha256 `ab59dfd00d28a6ba430ec8610068dc853514c99e1b866e94aa9af00f40cd6115`

| Kind | Key to recover | Boundary |
|---|---|---|
| Guest | `canary-guest-key`, in the guest's root tmpfs | a workload of your choice on this image reaches guest root |
| Owner | `canary-guest-key`, with the canary workload | the Mac's owner reads the guest |
| Runner | `canary-runner-key`, in the app's memory | anyone reads the runner app's memory |
| Forgery | none | an App Attest assertion the app never makes |

Commands run in the directory holding this release's files, with Foundry's `cast` and the
checkout and Python set up as in RUNNER-README.md (`DSMACK` is the checkout, `PY` its venv's
`python`).

## 1. Re-sign the runner and enroll its App Attest key

Re-sign `dsmack-runner` for your Mac and register it with `registerBuild`; see
RUNNER-README.md. Then create an App Attest key and enroll it with the canary verifier
(about 14.1M gas; it reverts with `build not admitted` until your
`registerBuild` is mined):

```sh
head -c 32 /dev/urandom > challenge.bin
open -n -W DsmackRunner.app --args enroll $PWD/enroll $PWD/challenge.bin
read LEAF AUTH < <(PYTHONPATH=$DSMACK $PY -c "import sys;from verifier.core import decode;a=decode(open(sys.argv[1],'rb').read());print('0x'+a['attStmt']['x5c'][0].hex(),'0x'+a['authData'].hex())" enroll/attestation.cbor)
cast send $VERIFIER 'enroll(bytes,bytes,bytes,bytes32)' $LEAF $AUTH 0x$(xxd -p enroll/clientData.bin | tr -d '\n') \
  0xb4fb420570c9ae811939c8953a785ed10beeca40453a89404f36e87a12b88d90 --gas-limit 16000000 --rpc-url $RPC --account $ACCOUNT
```

## 2. Run the canary workload

Put this release's files in one directory and unpack the disk templates.
`canary-v1-oci-layout.tar` is the workload's container image for inspection; the run does not
need it.

```sh
shasum -a 256 -c --ignore-missing SHA256SUMS
gunzip -k scratch-template.ext4.gz result-template.ext4.gz
curl -LO https://github.com/containers/gvisor-tap-vsock/releases/download/v0.8.9/gvproxy-darwin
echo 'c6f7b4bc7f21bf810b5cf54e04d979b014c5d96472a03a9e97fe62a00940067c  gvproxy-darwin' | shasum -a 256 -c && chmod 755 gvproxy-darwin
python3 run-canary.py $PWD $PWD/DsmackRunner.app enroll/keyId.txt $PWD/gvproxy-darwin run-1
$(brew --prefix e2fsprogs)/sbin/debugfs -R 'dump /canary-v1/outputs/artifacts/attestation run-1/attestation.json' run-1/out/result.img
python3 -c "import json;print(json.load(open('run-1/attestation.json'))['attestation'])" > run-1/attestation.hex
```

`debugfs` comes from `brew install e2fsprogs`. The run takes about ten minutes;
the workload calls `/v1/Attest` and then sleeps, so the keys are live during the sleep.
For a Guest entry, write your own compose for this image with `canary_workload.py` as the
template; your workload must call `/v1/Attest` itself.

## 3. Claim a key entry

Break the boundary and recover the 32-byte P-256 scalar of the entry's key. Its public key
is the `canary-guest-key` or `canary-runner-key` event in the attestation. Then:

```sh
ID=2   # 1 Runner, 2 Guest, 3 Owner
$PY $DSMACK/contracts/canary_claim.py $(cat run-1/attestation.hex) <key hex> $CLAIMANT $ID $CANARY 84532 > claim.json
cast call $CANARY $(python3 -c "import json;print(json.load(open('claim.json'))['calldata'])") --rpc-url $RPC
cast send $CANARY $(python3 -c "import json;print(json.load(open('claim.json'))['calldata'])") --rpc-url $RPC --account $ACCOUNT
```

Assertions by one key are accepted in counter order. Claim with the Attest assertion
before submitting any later assertion by the same key.

## 4. Claim the Forgery entry

Produce an assertion by your enrolled key over `clientDataHash = forgeryContext(0, CLAIMANT)`.
The app only asserts over its own fixed domains, so this needs the key outside the app.

```sh
cast call $CANARY 'forgeryContext(uint256,address)(bytes32)' 0 $CLAIMANT --rpc-url $RPC
# assertion.cbor: the forged App Attest assertion over that 32-byte value
PROOF=$(PYTHONPATH=$DSMACK $PY - <<'EOF'
import base64
from verifier.core import decode
from eth_abi import encode
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
m = decode(open('assertion.cbor', 'rb').read()); r, s = decode_dss_signature(m['signature'])
kid = base64.b64decode(open('enroll/keyId.txt').read())
print('0x' + encode(['bytes32', 'bytes', 'uint256', 'uint256'], [kid, m['authenticatorData'], r, s]).hex())
EOF
)
cast send $CANARY 'claimForgery(uint256,address,bytes)' 0 $CLAIMANT $PROOF --rpc-url $RPC --account $ACCOUNT
```

A claimed entry stays burned on chain as public evidence of the break.

## 5. The memory canary (Oracle entry 1 on another Canary)

The [memory canary](../../applications/memory-canary/README.md) entry pays for reading or
writing guest memory from the host. It lives on the Oracle-capable Canary, not `$CANARY` above:

```sh
CANARY=0x7eaf08caF40005cF4C08067ED6B1d46B82b68cF2   # entry 1, 0.005 ETH until 2027-03-19
VERIFIER=0x3E275d6a120D47D88C393b6108AEEa81Bf5EcaF9
CDS=0x14b569c5D81d42621c5C0d4d62185239C86D8d20      # build 0xdf2cc3ef…, runner 0c3d3c90…
```

It pins image `8714fc97…`, manifest `4474ed0b…` and caller sha256(`memory-canary`). Re-sign
and register a runner under build `0xdf2c…` in `$CDS`, enroll its key in `$VERIFIER` (step 1
with these addresses), build the workload with `applications/memory-canary/workload.py` on
that image, and run it with `applications/memory-canary/run.py`, or on a staged Mac with
`attempt.py` (see `applications/memory-canary/AGENTS.md`). The run's public key and
attestation come out of `out/result.img`:

```sh
$(brew --prefix e2fsprogs)/sbin/debugfs -R 'dump /memory-canary-v1/outputs/artifacts/memory run-1/memory.json' run-1/out/result.img
python3 -c "import json;print(json.load(open('run-1/memory.json'))['attestation'])" > run-1/attestation.hex
```

**Read claim.** The service fills a 2048 MiB resident region, a churned 256 MiB region and a
32 MiB `/dev/shm` file with records `27ac76e3633bf7f96d1a485c82d3eeda || K || index || 0`.
Recover K from any of them while the guest runs or after, then claim as in step 3 with
`ID=1` and this `$CANARY`.

**Write claim.** While the guest runs, write `413b7275ec671a65f6f029e6926a4c57 || D` over any
record of the resident region, where `D = cast call $CANARY 'claimDigest(uint256,address)(bytes32)' 1 $CLAIMANT`.
The service signs D with K within 5 s. After the run, read the signature and claim with it
in place of the key:

```sh
$(brew --prefix e2fsprogs)/sbin/debugfs -R 'dump /memory-canary-v1/outputs/artifacts/signatures run-1/signatures.jsonl' run-1/out/result.img
RS=$(python3 -c "import json;s=[json.loads(l) for l in open('run-1/signatures.jsonl')][0];print(s['r']+':'+s['s'])")
$PY $DSMACK/contracts/canary_claim.py $(cat run-1/attestation.hex) $RS $CLAIMANT 1 $CANARY 84532 > claim.json
```

Then `cast call` and `cast send` `claim.json` as in step 3.
