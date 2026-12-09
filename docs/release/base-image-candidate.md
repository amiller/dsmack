# Base image candidate: dev-session-v1 profile, manifest-following limits, file-slot fix

A candidate for the next base-image update, built and booted from branch
`adr-0010-dev-session-profile` (#190). It is not released, not signed into an inventory, and
no enrolled Mac boots it by default. [releasing.md](releasing.md) describes the release steps
this would go through.

## Contents

| Change | Source | Decision or issue |
|---|---|---|
| `dev-session-v1` security profile: uid 1000, no capabilities, measured seccomp policy `dev-session-v1.json`, proc/sys masks off, engine bind from scratch | `security.py`, `lowering.py`, `lifecycle.py`, `runner.py`, `dev-session-v1.json` | [Decision 0010](../decisions/0010-dev-session-profile.md) |
| For `dev-session-v1` only, `mem_limit` is `base_vm.memory_mb` and the `/workspace` tmpfs is `limits.workspace_max_bytes`. The other two profiles keep 2 GiB and 256 MiB | `security.py`, `lowering.py` (`profile_limits`), `lifecycle.py` | Decision 0010, #195 |
| A manifest with a workload file slot passes `parser_validate` | `lifecycle.py` (`m.get("slot")`) | #188, #189 |

## Files changed in the rootfs

All under `/usr/local/lib/dsmack/compose-runner/`, from a file-by-file diff of the two unpacked
rootfs trees (9,464 and 9,465 entries):

- changed: `dsmack_compose_runner/lifecycle.py`, `dsmack_compose_runner/runner.py`,
  `lib/dsmack_compose_contract/lowering.py`, `lib/dsmack_compose_contract/security.py`
- added: `lib/dsmack_compose_contract/dev-session-v1.json`
- regenerated: `SHA256SUMS`

`Image` (`1b087f1c…`) and `initramfs.cpio.gz` (`4ed1a974…`) are byte-identical to the prior
image. The supervisor, dockerd flags, guest-io and the runner app are unchanged.

## Image hashes

Built with `update-runtime.py` from the installed base `7c1ebf67…`.

| Build | `os_image_hash` |
|---|---|
| Control: the installed base's own runner files | `7c1ebf67bcc78f16cea9d729c6e636c10a814a3b5e89e3fa7528b5d59c16033c` (equals the installed base) |
| Decision 0010 PoC commit `4365dd4` | `55a8b8e53886bba2d3e263276670525e93de6c8d911f46c9e879298b301cacdc` (equals the PoC's image) |
| This branch (profile, limits, slot fix) | `747b16148782666354e9bbc04ae8b083835fa1b882d63ff2f120fbe12dba6d20` |

For `747b1614…`: `rootfs.squashfs.verity` sha256
`d44d9e0795cd29905dcc2def2afb834be0d23710033e721783198f0fbe02d1e1`, verity root hash
`c0dc1378712d248fc84151bb781be713be5e0f88e9c9165659e13405270e7388`, `metadata.json` sha256
`4a64e2e0edf8939c1d3d570a3cb1d4bc7558dc2dcda757dded2e86e8ea5daf61`.

How the build differs from the repository's scripts:

- The installed base's runner files are not the files on `main`; nine differ. The branch's diff
  against `main` was applied to the installed files with `patch` (it applied with line offsets and fuzz),
  and those patched files were installed. This is how the PoC image was built.
- `source/`, including `build/assemble_leg.sh`, came from commit `ecc43c0`, the tree the PoC
  build used; `update-runtime.py` and `update-runtime.sh` are this branch's.
- The builder ran under rootless Docker, where `unsquashfs` cannot create the device
  nodes in `/dev`. `update-runtime.sh` ran under `fakeroot` in a builder image with that one
  package added, and without `--cpus`. The control row shows this environment reproduces the
  installed base bit for bit.

The `derive.py` digest of this branch is the `image-repro` job's output on #190. `image.sha256`
is not updated, for the reason given in #190: the image derived from `main` has not been booted
on a Mac.

## Runs on the PoC image and on the candidate

One Mac mini, runner CDHash `0c3d3c90…` (unchanged, not re-signed), each run a 16384 MiB / 1 vCPU
guest launched from its own directory with a local admission policy. The workload is a
compression repack checker that wraps each submitted decoder in `bwrap --unshare-all`. Every
run that produced a result has a guest attestation that verifies against the image hash in its
row; the 100,000,000-byte row produced none.

| Image | Service profile | Checker | Result |
|---|---|---|---|
| `55a8b8e5…` | `dev-session-v1` | unmodified, bwrap | sandbox starts; decoders killed at the 2 GiB cgroup limit; 20.91 s; `ok=false` |
| `55a8b8e5…` | `dev-session-v1` | bwrap, `c++` wrapper with `-ffp-contract=off` | `ok=true`; 12.21 s; peak 1,947,361,280 B; `memory.max` 2147483648; `/workspace` 268435456 B |
| `747b1614…` | `dev-session-v1` | bwrap, wrapper | `ok=true`; 11.4 s; peak 1,947,226,112 B; `memory.max` 17179869184; `/workspace` 1073741824 B |
| `747b1614…` | `dev-session-v1`, one file slot | bwrap, wrapper | `ok=true`; an 11,534,336-byte input arrived with the sender's sha256 |
| `747b1614…` | `dev-session-v1`, one file slot | 100,000,000-byte input on the private-input disk | `DSMACK_SUPERVISOR_FAIL 28` before the workload starts (`pt_file_too_large`: the private transport's 16 MiB per-file cap) |
| `747b1614…` | none | no bwrap, wrapper | `ok=true`; 12.26 s; `memory.max` `max` |
| `747b1614…` | none | unmodified, bwrap | `bwrap: No permissions to create new namespace`; `ok=false` |
| `747b1614…` | `dev-session-v1` | unmodified, bwrap | sandbox starts; each decoder aborts with `std::bad_alloc` after about 7 minutes; 839.52 s; peak 14,856,622,080 B; `ok=false` |

The decoders in this submission give the reference output on arm64 only when compiled with
`-ffp-contract=off`, so the unmodified checker cannot return `ok=true` on this architecture
under any profile.

## To re-run before a release

- `derive.py` from `main` with these changes, the resulting image booted on a Mac, and
  `image.sha256` updated to its digest. The image derived from `main` (`8714fc97…`) has not been
  booted on a Mac; the runs above are on the `7c1ebf67…` lineage.
- The guest canary: a Guest entry armed for the new image (`docs/canary/CLAIMING.md` lists
  `3bec88ca…`).
- The existing applications' manifests on the new image: agent-turns and oracle-canary
  (unprofiled), compute-node (`agent-sandbox-v1`) and the bounties arcade task
  (`browser-sandbox-v1`). The `agent-sandbox-v1` and `browser-sandbox-v1` presets are covered
  by unit tests here and were not booted.
- The Decision 0010 PoC (rootless podman, `applications/dev-session`), which ran on
  `55a8b8e5…` before the limits change.
- A multi-service manifest with `dev-session-v1` on one service.
- A manifest that sets both `dev-session-v1` and `deploy.resources.limits.memory`.

## What changes for verifiers

- A new `os_image_hash` to admit in the release inventory. Evidence formats, the guest
  attestation and the runner app's identity are unchanged; no Mac re-enrolls.
- The contract library now accepts `security_profile: dev-session-v1`. A verifier on the
  older library rejects such a manifest with `security profile refused: unknown security profile`.
- A `dev-session-v1` service's memory limit and `/workspace` size are no longer constants of
  the image. A verifier reads them from the measured manifest: `base_vm.memory_mb` and
  `limits.workspace_max_bytes`.
- Decision 0010's proposal that the verifier print each service's profile and refuse
  `dev-session-v1` unless asked is not implemented in `verifier/`; only
  `applications/dev-session/verify_run.py` prints the profiles.
- Manifests with `allowed_files` now run. Their bytes arrive in the runtime-input envelope,
  which the contract library treats as unmeasured caller data.
