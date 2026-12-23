# Dsmack

Dsmack brings Apple App Attest verification to peer networks and smart contracts.
It recognizes independently signed copies of the same Mac program, so developers
can build and sign the software under their own Apple accounts. Peers can then
verify the app behind a signed message.

[Website](https://amiller.github.io/dsmack/) ·
[Architecture](docs/architecture.md) ·
[Protocol](docs/protocol.md) ·
[Run a task](docs/running.md) ·
[Host from your own team](docs/own-team.md) ·
[Claim a bounty](docs/participate.md) ·
[App Attest verifiers](app-attest/README.md) ·
[Development](docs/development.md)

<p align="center">
  <a href="https://amiller.github.io/dsmack/bounties.html"><img src="docs/images/bounty-flow-transparent.webp" width="680" alt="A requester funds a smart contract; a Mac mini submits a result and execution evidence; the worker claims the reward."></a>
</p>
<p align="center"><em>The bounty application: fund a task, submit work with evidence, and claim the reward.</em></p>

## Applications

- **Peer-to-peer services:** authenticate the software on another Mac before
  exchanging requests or secrets.
- **Development bounties:** verify a contributor's execution evidence and test
  results before authorizing payment from a smart contract.
- **Private agent:** a browser coding agent whose tools run in an attested Linux
  guest on a Mac, with model calls encrypted from the browser to a NEAR TEE
  model. Live on Base Sepolia testnet at
  [pod.dstack.soc1024.com/private-agent](https://pod.dstack.soc1024.com/private-agent/).
- **Browser proofs:** a signed-in browser tab moves into an attested guest on
  your Mac, and a link anyone can check shows a few lines of what the account
  showed, such as one Amazon purchase, and nothing else. See
  [applications/browser-proofs](applications/browser-proofs/README.md).

The repository includes verifiers written in Solidity, a zero-knowledge proof
implementation, and DsmackRunner—a signed macOS app that runs workloads inside a
Linux VM. The bounty application uses that runtime to check submitted code.
Arcade's Board-search task is its first example.

DsmackRunner reads the Linux image and task configuration at launch. The tools
and dependencies for each task go in its container, so different workloads can
reuse the same macOS app and Linux image.

<details>
<summary>VM execution path</summary>

```text
App Attest policy + approved code + signed messages       app-attest/, contracts/
  └─ VM execution runtime                                runner-vm/
       └─ Linux base + task container                    base-vm/
            └─ bounty checks and reward decisions        applications/bounties/
```

[Architecture](docs/architecture.md) explains the VM, disks and execution
records. [Running a task](docs/running.md) covers installation, execution,
verification and cleanup.

</details>

## Repository map

| Path | Role |
|---|---|
| [`applications/private-agent-web/`](applications/private-agent-web/README.md) | Browser chat and sealed coding jobs on attested Mac nodes |
| [`applications/relay-broker/`](applications/relay-broker/README.md) | Grants, inference credit, payments and native libp2p forwarding |
| [`applications/browser-p2p/`](applications/browser-p2p/README.md) | Mac-owned quick tunnel and static browser peer |
| [`applications/payments/`](applications/payments/README.md) | Base Sepolia allowance, metering and settlement loop |
| [`applications/browser-proofs/`](applications/browser-proofs/README.md) | Proofs of what a signed-in account showed; the Amazon purchase example |
| [`components/dsmack-verify/`](components/dsmack-verify/README.md) | Verifier for agent-turn proofs: one command, a web page, and the proof site |
| [`components/tab-teleport/`](components/tab-teleport/README.md) | Moves a signed-in tab from your browser into the attested guest |
| [`app-attest/`](app-attest/README.md) | App Attest verification in Solidity and a Noir proof circuit |
| [`contracts/`](contracts/DEPLOY.md) | Approved-code and App Attest key registries; bounty escrow in `work-escrow/` |
| [`runner-vm/`](runner-vm/README.md) | Signed macOS app and its libkrun/Apple Hypervisor backend |
| [`base-vm/browser-sandbox-v1/`](base-vm/browser-sandbox-v1/README.md) | Linux guest, container runtime and input/output transport |
| [`applications/pilot-client/`](applications/pilot-client/README.md) | Shared Mac installation, launch, workload preparation and Linux verification tools |
| [`applications/bounties/`](applications/bounties/README.md) | Bounty service, worker tools and settlement; Arcade tasks under `examples/arcade/` |
| [`applications/bounty-dashboard/`](applications/bounty-dashboard/README.md) | Read-only view of contracts, tasks, attempts and payments |
| `verifier/` | Python App Attest verification |
| [`trust/`](trust/README.md) | Apple's App Attestation root certificate |
| `tools/release/` | Runner executable inspection |

## Build

The native archive needs Rust with the `aarch64-apple-darwin` target; the app
needs an Apple silicon Mac with Xcode:

```sh
runner-vm/native/build.sh
runner-vm/packaging/build.sh runner-vm/native/source-tree/target/aarch64-apple-darwin/release
```

The guest image, on a Linux builder:

```sh
python3 base-vm/browser-sandbox-v1/derive.py --builder dsmack-builder \
  --base-bundle BASE --templates TEMPLATES --kernel-source linux-6.18.40.tar.xz --out OUT
```

Signing and release steps are in [docs/release/releasing.md](docs/release/releasing.md).

## Run

The [bounty worker tools](applications/bounties/runner/README.md) set up a
Mac, enroll it and run a task end to end. [docs/running.md](docs/running.md)
gives the underlying install, enroll, run, verify and cleanup commands.

## Test

Set up the tools as in [CONTRIBUTING.md](CONTRIBUTING.md), then:

```sh
./test.sh
```

It runs `npm ci` where `node_modules` is missing or stale, installs Playwright's Chromium and Firefox, caches Deno imports, then runs every suite (python, node, private-agent-web with its browser tests, go, deno, contracts), each test under node or deno by its imports; `./test.sh private-agent-web` runs one.
