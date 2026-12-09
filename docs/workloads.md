# What a program needs to run in the guest

A workload is a container image plus a manifest. The guest runs it under rules
the workload cannot change, so an existing program (a checker, a judge, a
build) runs unmodified only if it meets the conditions below. Each names the
code that sets it, under
`base-vm/browser-sandbox-v1/source/runner-content/lib/dsmack_compose_contract/`.

| Condition | Set by | Typical failure |
|---|---|---|
| Creates no namespaces and needs no capabilities | `lowering.py` `gen_service`: every service runs as uid 1000 with a read-only root. A service may name a preset in `security_profile` (`security.py`) and nothing else. | A checker that wraps the code it scores in `bwrap` exits with `bwrap: No permissions to create new namespace`. |
| Writes only under `/workspace/state` and `/workspace/artifacts` | `manifest.py` `STATE_ROOT`, `ARTIFACTS_ROOT`: the only writable mounts. They are memory-backed and capped by `workspace_max_bytes`. | A program that hard-codes `/tmp` fails. The image can make `/tmp` a symlink into `/workspace/state`. |
| Is built for arm64 | The guest is arm64 Linux. | A dependency that builds only on x86-64. |
| Gives the same answer on arm64 as on the reference machine | Same. | g++ `-O2` fuses multiply-add on aarch64 and not on baseline x86-64, so float-dependent output differs. Compile with `-ffp-contract=off` and record the compiler and flags in the result. |
| Needs no network unless the manifest declares it | `network.mode` is `none`, or `nat` with listed `egress` tuples. | A build step that downloads at run time. |
| Takes inputs through env values, or carries them in the image | Env values are the working input channel. File slots are in the manifest format but fail on current bases ([#188](https://github.com/amiller/dsmack/issues/188)). | A 100 MB input has to be baked into the image, so each new input means a new image. |

Memory, vCPUs and run time are not fixed: the manifest declares them
(`limits`, `deploy.resources.limits`) up to 64 vCPUs, 64 GiB and 86,400 s, and
the launch policy must allow them. The scratch disk is 4 GiB.

An attested result is a statement about the arm64 run. Where a score must match
an x86 reference, the fourth condition is the application's to meet.

A program that has to sandbox other code is waiting on
[Decision 0010](https://github.com/amiller/dsmack/pull/190). Until then the
guest isolates the whole workload from the outside, and parts of one workload
are not isolated from each other.
