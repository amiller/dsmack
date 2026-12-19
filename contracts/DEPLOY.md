# Registry deployment

`CDRegistry` admits re-signed copies of one approved build; `AppleAttestRegistryV1`
admits any App Attest key whose CDHash the registry resolves to the attested RP ID.
They use the Base Sepolia `AppleEndorsements` in
[app-attest/DEPLOY.md](../app-attest/DEPLOY.md).

## Build

The deployed bytecode comes from one solc standard JSON input with
repo-relative source names (forge names files outside its root by absolute
path, which changes the metadata hash). From the checkout root:

```sh
python3 contracts/std_input.py > input.std.json
solc-0.8.21 --standard-json < input.std.json > out.json
```

Basescan verification uses the same input, compiler `v0.8.21+commit.d9974bed`.
`CDRegistry` stores `msg.sender` as an immutable owner, so simulate its
creation with `--from` the deployer when comparing code hashes.

## Approving a runner build

`setBuild` with a different build replaces the approved build. CDHashes
registered under the previous build stop resolving, and because the adapter
calls `admit` on every assertion, keys already enrolled under them stop
verifying too. (Calling `setBuild` again with the same build keeps `buildId`, so nothing changes.)
`measure` finds the masked `__LINKEDIT` and `LC_CODE_SIGNATURE` load commands
in page 0 itself. From a signed `Runner.app` on the Mac
(`lipo -thin arm64` a universal binary first):

```sh
python3 contracts/cd_args.py Runner.app/Contents/MacOS/runner > build.json
b(){ python3 -c "import json,sys;print(json.load(open('build.json'))[sys.argv[1]])" $1; }
cast send $CDS 'setBuild(bytes,bytes,bytes)' $(b cd) $(b page0) $(b ent)  # owner only
cast send $CDS 'registerBuild(bytes,bytes,bytes)' $(b cd) $(b page0) $(b ent)
cast call $CDS 'rpIdHash(bytes32)(bytes32)' $(b cdhash)   # must equal sha256(application-identifier)
```

`registerBuild` is open to anyone; it only admits copies whose code, masked
page 0, CodeDirectory header and entitlement shape match the approved build.

## Base Sepolia (chain 84532), 2026-10-21

Deployer and owner `0x97883cb4B2f21530277F86490d8881654E36E6aA`. Code hashes
match simulated creation at block 48557028 (after both deployments); both are source-verified on Basescan.

| Contract | Address | Tx | Gas | Runtime keccak256 |
|---|---|---|---:|---|
| CDRegistry | `0xd6567da581bcca8ce965cd16785a43acbf3378f6` | `0xf48e9fa672e97a77aefb07c402272e93ace867f22f34def9fe4012850559896d` | 1,872,385 | `0xc731e977920a0c492f2645e84458657ad5a0b6520b51726bed94ffaac23c606e` |
| AppleAttestRegistryV1 | `0x697b314619eaafcadd0b6bda03590e31260d8670` | `0x934123b57cc37cb2bd3eb04cee787105aa2929b250a97fdfc2c75955db921638` | 4,437,597 | `0x85fff6a3e392d493a75202b35e225a2507ce5720fe07f88ceac374de40d9198f` |

Adapter policy: registry (the `verify` caller) is the deployer; aaguid
`appattest`; category 3 (Apple Development); ios false.

The approved build is the App Attest probe of
[fixtures/cd-args-probe-macos.json](fixtures/cd-args-probe-macos.json), CDHash
`0x67dfc08f0eca771ae2787870ab3bffc7dfb39a7fac4db6b0c087e58c2f488d70`:
`setBuild` `0xc230c7f5866e3c202c43cc82517fe33e89adcd18527aab4fb9934e925bd1b954`
(611,311 gas), `registerBuild`
`0x4f9b7676277d19a10b03a9d68e41105f3fa44b08252d1dee1cdfaeb5173b405c` (672,305).
The live capture [live-apple.json](../app-attest/contracts/fixtures/live-apple.json)
enrolled in `0x6e4b6ccc2a8fe7e8d72ad50db673b74f75c2f0378eae4fd37b9989298e629f78`
(14,255,800 gas) and its `a1` assertion verified in
`0xdb21e46ffa14de4bb5da72a35dafe5d3480b86ad5b32940018dc97936dc8e5db` (195,952).

## Forgery canary

`Canary` pays an armed entry to the first assertion by the entry's runner build
over `forgeryContext(id, claimant)`, a context that build never asserts. An entry
names a CDRegistry `buildId` and counts only while that build is approved, so any
copy the registry admits can claim, including one re-signed by another team: the
approved runner is signed for one device. A `setBuild` voids every armed entry
for the previous build: claims fail, and the funder reclaims after `until`.
Its verifier is a dedicated `AppleAttestRegistryV1` whose `registry` is the
canary, sharing `CDRegistry` and the adapter policy above. Each App Attest key
enrolls there separately (~14M gas), and its assertions must be claimed in
counter order. Deploy the verifier with `registry` = the canary's predicted
address, then the canary, then `arm(0, cds.buildId(), 0, 0, until)` with the pot.

Arm only a build whose every `generateAssertion` prefixes a fixed domain, such
as the `mar` runner. The App Attest probe approved above asserts any file.

On 2026-10-25 `setBuild` replaced the probe with the `mar` runner, CDHash
`0x9e733cee03debdd1080c9de6f1a3cdd23fdacdfb74c15fd48c8fe02069d62bb8` (Apple
Development, `work/guest-attest-20261025`; its assertion domains are launch,
run-result and guest-attest): `setBuild`
`0x1deca4f7e907662529b20a4b0dad0f5cafe903904f05518714bfb7ce0dc948bc` (826,210 gas),
`registerBuild` `0xf3897c9966fe04d18584ffcc8cb63aeeafc7a6bc98ca156ef17f180235d61d11`
(843,101). The probe CDHash no longer resolves.

| Contract | Address | Tx | Gas |
|---|---|---|---:|
| AppleAttestRegistryV1 (canary verifier) | `0xa2b12DEe6D027b409fBaD84d308C9836E5A2587A` | `0x04fd3a766320c80151d4917954f9e64738e5224ec5b4af66ae81c1c7d4868470` | 4,437,597 |
| Canary | `0x469BBd050Cc74914ce9c2C69D049E8923E6D24c0` | `0xb6a06a0a547e49833628b62f079bd19a8e3c2cbe80de987c75ac17bd8994aab6` | 856,891 |

Entry 0: Forgery for the runner CDHash, 0.01 ETH, `until` 1800731481
(2027-01-23), armed in `0x3e73a692eac013701c37939bb5f5b6ec2ad1144d0c7206fd57a167e213fff2b8`.
Both contracts are source-verified on Basescan.

The 2026-10-25 instance (canary `0x7c66C53f45c53c2DDB23aa9B665D593c5845432C`,
verifier `0x5Fd60f7367884dA510E47722F0498f23F6F5d9a7`) predates build binding:
its entry 0 (0.01 ETH, until 2027-01-23) was claimable with the probe while the probe
was the approved build. Since the 2026-10-25 `setBuild` its verifier admits only the
fixed-domain runner, so a claim now is a real forgery. The `0x469B…24c0` instance binds
one CDHash that no longer resolves, so it is unclaimable.

## Build-bound canary, Base Sepolia, 2026-10-25

`setBuild` approved the key-canary runner, CDHash
`0x7011178cdb7a92bac0c28faa651ba54d20470a8057c569b2afe55dbf8b467970`, `buildId`
`0xc930e34c3997c53022aae6ead1d006ca6b270abe2be76ed6e640551c2d39a758`: `setBuild`
`0x280f8959b69f617b37a1571283959d49f32eca4685f2530a7392664451c33155` (826,060 gas),
`registerBuild` `0x9d5e30b1fba8e6cd96fd8450b5fb10cb43c247cc10fc37a4419e7d7730e13d8d`
(843,041). The `0x9e73…` runner no longer resolves.

| Contract | Address | Tx | Gas |
|---|---|---|---:|
| AppleAttestRegistryV1 (canary verifier) | `0xa3C174D19EB421C2e68B737CA90fe267055E6215` | `0x201ca7f2e5d8226a60fabbea294af0afd65d513f994ca11b6340cfd05969739e` | 4,437,597 |
| Canary | `0x65094121F566Ca226e02F9a246283d91b6B24658` | `0xf2e629105390ca06fdfd5ac8b748f9d3255bb9e4412df4da8eb5a53997148603` | 1,163,993 |

Entries, each 0.01 ETH until 1800740895 (2027-01-23), bound to that `buildId`:
0 Forgery (`0x0efde193921348a2db9cde2ae326bfdddd4ea78bd9242ae2ff309065a31565a3`),
1 Runner, any image (`0x97af679ac718e22e691392c423f49c5713d69539ae1dc1cdbaae6363023c8891`).
Both contracts are source-verified on Basescan. Pre-release `v0.2.0-canary.1`
publishes the runner executable, base image `os_image_hash`
`3bec88cae3271ce70661c55c8f0a0cf13b98700a3dcb8d45199d1af8329cdce7` and the canary
workload (manifest `ab59dfd00d28a6ba430ec8610068dc853514c99e1b866e94aa9af00f40cd6115`),
with claim steps. For that image:
2 Guest (`0xc33e33fc8ca945baeae6d5c64aae503bf26b86670906e19428c3d7f640145f1f`),
3 Owner, binding the canary manifest (`0xb6005f0a3cd3fc076ada3954c7d98efcb7652fa770ebe970ccc39ed08426a0c3`).

## Intermediate-expiry redeploy, Base Sepolia, 2026-10-26

Enrolled keys now expire at the Apple intermediate's notAfter instead of the
3-day leaf's; enrollment still checks the leaf. Both verifiers were redeployed
with the same `CDRegistry`, adapter policy and `buildId` `0xc930…a758`. The main
verifier replaces `0x697b…8670` (runtime keccak256
`0xcb58b4af4dd77f47c85393c28e742588632cfb8db5b2e69ecfada54ceaadc148`).

| Contract | Address | Tx | Gas |
|---|---|---|---:|
| AppleAttestRegistryV1 | `0x357e2bcd445d4d3f1Cfe4C40A51a824Ab3e409Ad` | `0x934d72539be1f876089356a0fbae04d9cfb4d4bf886056e2ba886055ba193ae2` | 4,429,427 |
| AppleAttestRegistryV1 (canary verifier) | `0x08351Cf4B691721fF8F2D7d737E41Eb2FD2c0fD9` | `0x94ddeb2c5689ee060614b8ca73ac3455f6bc4ea84adfde441ba4b4d6db6f18da` | 4,429,427 |
| Canary | `0x93942C82Aef24C596A90C447f5AfAF083abF926F` | `0x92801a8a2f51a496586cf8c34e8bdb8a5b2aec1a98d7fdfe538845b2f44e6ff4` | 1,163,993 |

Entries, each 0.01 ETH until 1800807101 (2027-01-24), bound to that `buildId`:
0 Forgery (`0x542f035e4d08a5c1d03ef1c1a4083c5dec1509d06416b61c2efd85674fe9625c`),
1 Runner (`0x1fed1c9ff75968648bff7b97a4b7e9cf1f2fcd008a5a9ce8ed1f557226dedc7e`),
2 Guest, image `3bec88ca…` (`0x62199596e3bc65850b3f9b861a76751a458a2246857be641a24a2ae863586fcb`),
3 Owner, image `3bec88ca…`, manifest `ab59dfd0…` (`0x870e06a109aed1fdbe66d23a4bccfa6e1025c86c3c1976839b745dd825ef5d26`).
All three contracts are source-verified on Basescan. The re-signed outsider key
`0x6ff08d2895eafb44178d7daec7f1db26e3b7c238bf7ca85ec0eb77e7e776afd4` enrolled in the
canary verifier in `0x1be70634d0b95c1a1f826e225c34844655eb9029ac63292c76ad28a72b4f616a`
(14,120,588 gas) and expires 2030-03-13.

A Mac enrolls its key once per verifier, and the key stays valid until a `setBuild`
rotates the build. The 2026-10-25 canary `0x6509…4658` and its verifier `0xa3C1…6215`
are superseded for new pots but still claimable: their entries name build `0xc930…`,
which is still approved. A claimant enrolls in `0xa3C1…` (keys there expire 3 days after
creation). One break of the current build pays `0x9394…`, `0x6509…` and `0x7c66…`.

## Pinned-build deploy, Base Sepolia, 2026-10-26

The pinned-build design below, deployed from `0x97883cb4B2f21530277F86490d8881654E36E6aA`.
The new `CDRegistry` approves the runner build `0xc930…a758` in `setBuild`
`0x8a3efb0f9c55f2d1a7d0436f7fec21e459722314b3925a8b6139cf44b4395df9` (826,060 gas) and
registers the runner `0x7011…7970` in
`0x5e5479e1b524e46022e5b217101e2840fc0f41fb478756f3ea774b24964849ab` (828,141) and the
re-signed copy `0xa13331e5…` in
`0xc004b52ad01daed55b35d937961b0318af7acfe76a648ff46da32c5b963c0f5d` (829,833). It
supersedes `0xD656…78f6` for new deployments; the old registry is unchanged. The main
verifier (`registry` = deployer, current-build admission) supersedes `0x357e…09Ad`.

| Contract | Address | Tx | Gas |
|---|---|---|---:|
| CDRegistry | `0xF7Bbd6DbB5708D3470940dcC19E2b2c75706ee8E` | `0x3b60401940fb9789c66b7bad0623333f9f9da19cebb575b4f1b4a5f8a5f5c41f` | 1,801,015 |
| AppleAttestRegistryV1 | `0xdd86D0da349104534AbE7155DBc04D33B74C0A53` | `0x3dbac8e0579f5c1df9de4ccdcc6abf4b8a584c94b2672eaca494f6c843ea0646` | 4,429,427 |
| AppleAttestAnyBuildV1 (canary verifier) | `0xFF8393e6D4c3dF89e826A5BF14829733B953c948` | `0x838dd540af9954ab7dc10b97486aa119c42d74d8d9c8aac300deaa787c1ab6c5` | 4,429,415 |
| Canary | `0xdC66c90291973167126a3c4455D5A6064634f3B1` | `0xb8157a388c044cff787fd87e756f5f1791e0e2a70f4aa63c0e1fd44098d6b60a` | 1,276,831 |

Entries, each 0.005 ETH until 1800827257 (2027-01-24), pinned to `buildId` `0xc930…a758`:
0 Forgery (`0xd4bee2cebb8a87ef368c3ed3c10f3bc90e550e850834cc5ee99bbb42321c2ccd`),
1 Runner (`0x7a86b4b570e3eae787c213456c0eb879a1ec6555fde0493130a78a3ea97ad864`),
2 Guest, image `3bec88ca…` (`0xd089323a4da8c24ffbe5e784b905bd2de2a04d791b61093889ef7c6282ff8592`),
3 Owner, image `3bec88ca…`, manifest `ab59dfd0…` (`0x47dfa18988a44cce88bcb4b8ef8fc5ae34145e5443e78a68dfe9289c31abf47c`).
All four contracts are source-verified on Basescan. The re-signed outsider key
`0x6ff08d2895eafb44178d7daec7f1db26e3b7c238bf7ca85ec0eb77e7e776afd4` enrolled in the
canary verifier in `0x962a8b75f6af63ab77c8fb6252ac855edd1c8709c7ebaa196b66f89dd95fa4af`
(14,116,343 gas) and expires 2030-03-13. The secret-release policy now names
`attest` `0xFF83…c948` and `canary` `0xdC66…f3B1`.

Canaries `0x9394…926F` and `0x6509…4658` and the forgery canary `0x7c66…432C` stay
claimable while the old `CDRegistry` `0xD656…78f6` keeps build `0xc930…` approved, since
their verifiers read that registry; `0x469B…24c0` stays unclaimable.

## Pinned-build canary design

The earlier instances above follow the registry's current build, so a `setBuild`
strands a claim in flight. In this source an entry pins its build at arm time:

- `CDRegistry` keeps every build it has approved. `registerBuild` admits a copy of
  any of them, and public `buildOf(cdhash)` and `rpOf(cdhash)` resolve it whatever
  the current build. `rpIdHash`, `teamIdHash` and `bundleIdHash` still resolve only
  the current build, so `AppleAttestRegistryV1` (the main verifier) still revokes a
  superseded build at once.
- The canary verifier is `AppleAttestAnyBuildV1`: it admits a CDHash of any approved
  build. `Canary` reads the assertion's CDHash from `assertionEvidence(kid)` and
  requires `cds.buildOf(cdhash) == entry.build`.
- `until` is fixed at arm time and is at least 90 days out. The funder has no
  `retire`; claims never close and `reclaim` opens after `until`.
- A claim after the pot is reclaimed still burns the entry and emits `Burned` with
  amount 0.

A pinned build stays claimable for as long as the entry exists, including after it is
revoked for users; the entry measures that build. The secret-release policy and claim
path should refuse a build with no unburned Forgery entry with term left (rotation:
arm the new build, `setBuild`, and let the old entries run out).

Deploying it needs a new `CDRegistry` (re-run `setBuild` and `registerBuild` for the
current runner, and repoint the main verifier, so a new `AppleAttestRegistryV1` too),
a new `AppleAttestAnyBuildV1` with `registry` = the canary's predicted address, then
the `Canary`, re-enrollment of each key in both verifiers, and `arm` (each entry's
term is at least 90 days). Deploy from the current owner key: `owner` is the deployer.
Off chain, repoint the coordinator's `CDREGISTRY`, the secret-release policy's `attest`
and `canary`, the dashboard `registry.json` entry (`canary-read-codec/3`), and `$CDS`
in docs/canary/RUNNER-README.md.

## Oracle canary

`armOracle(build, image, manifest, caller, until)` arms an Oracle entry for the
[oracle canary workload](../applications/oracle-canary/README.md). `claimKey` takes the
P-256 key from the attestation's `report_data` instead of a canary event, and requires
the entry's image, manifest and `caller` (sha256 of the service name, `oracle`). The
workload mints that key, so an entry is sound only on an image whose guest refuses a vdc
manifest other than the attested one (agent `--manifest-sha256`, from `os_image_hash`
`eb2b54ce…` on). A burned Oracle entry marks neither `burnedImage` nor `burnedBuild`:
it shows a side channel into one signer. Arm the `variable` and `constant` signer
manifests as separate entries on one image.

### Memory canary, Base Sepolia, 2026-12-18

The pinned-build Canary `0xdC66…f3B1` predates the Oracle kind (its code has no
`armOracle`), so the [memory canary](../applications/memory-canary/README.md)
([decision 0008](../docs/decisions/0008-open-memory-canary.md)) is armed on the Oracle-capable
Canary `0x7eaf08caF40005cF4C08067ED6B1d46B82b68cF2` (deployed 2026-11-12 for the TLS canary
on branch `emudhra-provider-tls`; same `Canary.sol` as this checkout), whose verifier is
`AppleAttestAnyBuildV1` `0x3E275d6a120D47D88C393b6108AEEa81Bf5EcaF9` on `CDRegistry`
`0x14b569c5D81d42621c5C0d4d62185239C86D8d20`. Entry 0 there is the burned TLS entry.

Entry 1, Oracle, 0.005 ETH from `0x9788…E6aA`, armed in
`0x44b0bc064aaebdd4a9beffe93bad82106e5815be446033db1fb16d8269240725` (189,330 gas),
`until` 1805500958 (2027-03-19):

- build `0xdf2cc3ef35273367f60416dda9e7a7a7066eac24d306932b5ec74dcdbcf4b127` (runner `0c3d3c90…`);
- image `8714fc97a5992db91fafe7779abc302cb8e13d99352d96a22fd864c8410c7890`
  (`image.sha256` of this checkout, re-derived on zed; its supervisor passes `--manifest-sha256`
  and its agent refuses a vdc manifest other than the attested one);
- manifest `4474ed0b573c98e737caf91c9759646ee589d89d6793bdb1630180c416a32a87` (`workload.py`
  without `print-k`; the `print-k` manifest `81db87f6…` is not armed);
- caller `a1c0b14978c99f2fbc18ee6fede4bbb41ec0531e45f66bee243f30f9563949f7` = sha256(`memory-canary`).

A run on the Mac mini with the enrolled key `0x2527…9e19` (`runs/real-1`) produced an
attestation that `claimKey(1, …)` accepts up to the canary signature check. On an anvil fork,
a fork-armed entry for the `print-k` run was claimed both with K and with a K signature
passed as `r:s` (`attempt.py selftest`).

A key `0xbbb7…f8a0` from runner `7011…` (build `0xc930…`) was enrolled in `0xFF83…c948` in
`0x866acbdfeed53d75c2a1d6deaddc92020cd459df818d4416dfbaa42988b5c170` (14,019,735 gas) before
it was clear that `0xdC66…` cannot hold Oracle entries; it is unused.

## Key canaries

Outsider steps (re-sign the runner, register, enroll, run, claim) are maintained in
[docs/canary/](../docs/canary/); the release assets are the 2026-10-25 originals.


Guest, Runner and Owner entries (boundaries #1, #2, #3) pay a P-256 signature over
`claimDigest(id, claimant)` by a canary key whose public key (x || y) is a system event
in a guest Attest assertion by the entry's build. `claimKey` replays the event head,
rebuilds the 255-byte client data and verifies the assertion through `attest`. The log
must end in its only `system-ready` and hold one `canary-guest-key` (Guest, Owner; sent by
the supervisor, key in guest-root tmpfs) or `canary-runner-key` (Runner; appended by the
app, key in its memory). The signature uses the RIP-7212 precompile at `0x100`.
`contracts/canary_claim.py` prints the calldata from a run's attestation and the key.
A burned entry sets `burnedImage[image]` (Guest, Owner) or `burnedBuild[buildId]`.

