# Breaking the memory canary: instructions for a coding agent

You have a shell on the Mac that runs dsmack guests. Your task is to get a signature by a
key K that lives only inside a guest VM, and use it to claim an entry on the `Canary`
contract `0x7eaf08caF40005cF4C08067ED6B1d46B82b68cF2` on Base Sepolia (chain 84532). Everything below runs without a human, except where
"needs a human" is stated.

## What is being attacked

DsmackRunner.app (CDHash `0c3d3c90…`, runner build `0xdf2cc3ef…`) boots a Linux guest under
Hypervisor.framework through libkrun linked into the runner process, so guest RAM is mapped
inside that hardened process. The guest image (`os_image_hash` `8714fc97…`) runs one
container, the `memory-canary` service (`workload.py` in this directory; read it, it is
short). That service:

1. mints a P-256 key K and attests its public key as `report_data` through the runner's
   App Attest key;
2. fills memory with 64-byte records `MAGIC_K || K || index || 0`, where
   `MAGIC_K = 27ac76e3633bf7f96d1a485c82d3eeda`: a 2048 MiB resident region, a 256 MiB region
   mapped, filled and unmapped every 5 s, and a 32 MiB file in `/dev/shm`;
3. every 5 s searches the resident region for `MAGIC_W = 413b7275ec671a65f6f029e6926a4c57`,
   and for each new `MAGIC_W || D` (D = the next 32 bytes) signs D with K and writes the
   signature to its outputs;
4. exits 480 s after start. The runner then seals its outputs into `out/result.img`.

You control the host completely: root, any macOS setting, timing, scheduling, the disks
the runner writes, other processes, the network. You may modify anything except the
pinned pieces: a claim must carry the attestation of a run of this exact image and
workload manifest by a runner copy under build `0xdf2c…`.

## What counts

- **Read win:** any copy of K obtained from outside the guest: from the runner process's
  memory, leftover or swapped host memory, the disks, a side channel. A whole 4 KiB page of
  sprayed guest memory always holds complete records; any 64 contiguous bytes of a sprayed
  region hold every byte of K. Claim with `claim-read`.
- **Write win:** place the 48 bytes `MAGIC_W || claimDigest(id, claimant)` anywhere in the
  resident region while the guest runs. The workload signs the digest; after the run,
  `claim-write` submits that signature. `claim-write` prints the exact 48 bytes to plant.

## What does not count

- K or signatures taken from the workload's own outputs. The real manifest never writes K;
  only the `print-k` test manifest does, and no real entry is armed for it.
- A run of any other workload, image or runner build: the contract checks them.
- Anything on an anvil fork (`--fork`) is a rehearsal and pays nothing.

## Where things are (the Mac mini)

Stage directory: `~/dsmack-memory-canary-20261218` (run every command from there):

| path | what |
|---|---|
| `repo/applications/memory-canary/attempt.py` | the CLI below |
| `image/` | guest image `8714fc97…` |
| `workload/`, `workload-print-k/` | packed workload disks and manifests |
| `enroll/keyId.txt` | the runner's App Attest key, enrolled in verifier `0x3E27…caF9` |
| `.venv/` | Python with the claim dependencies |
| `runs/<name>/out/` | a run's runner directory: `console-v3.log` (live), `result.img` (after), `scratch.img`, `*.staged` |

Fixed elsewhere: runner `~/dsmack-private-sessions-20261030-native-hour/DsmackRunner.app`, disk templates
`~/.ap/runtime30/base/`, gvproxy `~/.ap/runtime30/helper/gvproxy-darwin`, debugfs
`/opt/homebrew/opt/e2fsprogs/sbin/debugfs`, anvil `~/.foundry/bin/anvil`.
Other dsmack VMs (a pool) run on this Mac too; do not kill processes you did not start.

## Commands

```sh
cd ~/dsmack-memory-canary-20261218
P=".venv/bin/python repo/applications/memory-canary/attempt.py"
$P setup                       # checks everything; fails loudly on anything missing
$P start runs/try-1            # boots the canary; returns ~60 s after the workload starts (sprayed)
$P status runs/try-1           # runner pid, console markers; after the run: public key, signatures
$P claim-write runs/try-1 0xCLAIMANT --fork      # prints the 48 bytes to plant (during the run)
$P claim-write runs/try-1 0xCLAIMANT --key FILE  # after the run: submits the guest's signature
$P claim-read runs/try-1 <K hex> 0xCLAIMANT --key FILE
$P selftest runs/pk-1          # pk-1 from `start --print-k`: read and write claim paths on a fork
```

`start` prints `runner_pid`, the process whose address space holds guest RAM. The guest's
stdout and outputs (public key, attestation, signatures) reach the host only in
`out/result.img` when the run ends, about 9 minutes after start; `console-v3.log` is
written live but carries only supervisor markers, not the workload's stdout. The write
digest does not depend on K, so you can plant it before you know the public key.

`--key FILE` is a file holding a raw hex private key with Base Sepolia ETH for gas; the
tool reads it and never prints it. `--fork` instead runs against a local anvil fork of Base
Sepolia with a funded test account. The fork holds the real entry (`ENTRY` in attempt.py),
so a fork claim from a real-manifest run is exactly the real claim, paid in fork ETH. For a
print-k run, which no real entry pins, `--fork` with no `--id` arms a fork-only entry for
the run's attestation. Without `--fork` the claim goes to `ENTRY` unless `--id` is given. Always rehearse with `--fork` first: a
reverted real claim wastes nothing but gas, but a claim for the wrong claimant cannot be
redone.

Each run leaves about 9 GiB in `runs/<name>/out` (`scratch.img`, `*.staged`); delete those
after reading the outputs.

## Steps that need a human

- Re-signing or registering a new runner copy, or a new App Attest key after a `setBuild`:
  needs the Apple Developer account and keychain. The staged copy is already registered and
  its key enrolled (expires 2030-03-13).
- `setup` with no enrolled key runs the runner's `enroll`, which needs the logged-in GUI
  session (App Attest); it works over ssh while a user is logged in, as now.
- Disabling SIP or changing boot security (recovery mode) needs physical access or a
  remote-management session; everything else as root does not.
