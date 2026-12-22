---
status: proposed
date: 2026-12-18
builds-on: 0005
---

# Anyone can arm a canary for their own workload, and dsmack's reference canary spreads its key across guest memory

## Context

`Canary.sol` pays the first proof that a dsmack boundary broke. The Guest, Owner and Runner entries each pay for one 32-byte P-256 scalar, and Forgery pays for an App Attest assertion the app never makes. The Owner entry asks whether the Mac's owner can read the guest. Its key is one file in guest tmpfs, `/run/rootcontrol/canary-guest.key`, idle for the run.

The guest runs under Hypervisor.framework through libkrun linked into DsmackRunner, so guest RAM is mapped inside the hardened runner process. A host that can read any chosen guest page finds the key and claims. Most memory leaks are not like that. They hand over some pages the attacker did not choose:
- pages left over after the VM exits;
- swapped or compressed pages;
- stale I/O buffers;
- a page-granular side channel.

Such a leak almost never lands on the one page that holds the key. Those leaks threaten real workloads, which keep secrets all over their memory, but the Owner entry cannot express them. The same is true of a host that can write guest memory but not read it, since every key entry pays for reading.

The opposite error is a canary that pays for a flaw no real workload has. Examples: a test build that prints its key, or a researcher's workload that leaks its own key on purpose through timing or its outputs. A workload can always hand its own secret to the host, so a canary in which the claimant chooses code that can read the key measures nothing.

## Decision

**Open entries.** The Oracle path is the general mechanism. `armOracle(build, image, manifest, caller, until)` pins a workload: an image, a compose manifest and one service. That service mints a key K in guest memory and attests its public key as `report_data`. Anyone pays out by producing K's signature over `claimDigest(id, claimant)`. Anyone can arm an entry for any workload they write. The entry's claim is narrow: this workload, on this image and runner build, keeps K from the Mac's owner. The workload's code is public in the manifest, so a reader can see whether it leaks K by design. The contract does not change.

The researcher controls the Mac (root, any macOS version, any SIP bypass, timing, network and disks) and the workload's code by arming an entry for it. The only thing they cannot do is claim an entry with a workload other than the one it pins, which the image enforces: the guest refuses a vdc manifest other than the attested one.

**Reference workload `memory-canary`.** dsmack arms an entry for one workload whose code is short enough to read in a few minutes. It computes on K only when OpenSSL generates the key, and when it signs a claim that has been written into its own memory. It takes no input from the host: no network, and no files beyond its image. It runs as follows.

1. Mint K and attest `report_data` = K's public key (x || y). Write the attestation to the outputs.
2. Spray 64-byte records `MAGIC_K (16) || K (32) || index (8) || 0 (8)` into three places:
   - a resident anonymous region of most of the guest's free memory;
   - a churn region that is allocated, filled and freed every few seconds, so freed pages holding K pass through the guest kernel's free lists;
   - a file in `/dev/shm` (tmpfs).

   Any 64-byte-aligned window of any sprayed page yields K.
3. Every few seconds, read back the whole resident region. If a record now reads `MAGIC_W (16) || D (32) || ...`, sign D with K, used as the ECDSA message hash, and print the signature. The workload never writes `MAGIC_W`, and K and the magic are random, so only a write into guest memory from outside can produce such a record. A random bit flip cannot give D = `claimDigest(id, claimant)`.
4. Hold until the run's time limit.

So one predicate, K's signature over the claim digest, pays for two different breaks:
- **Read:** the host reads any sprayed page.
- **Write:** the host writes 48 chosen bytes over any resident record.

**Layout is set per entry.** Region sizes and churn period come from the manifest, so each entry pins its own. A researcher who thinks a leak needs another layout (huge pages, data shaped like pointers for a data-dependent prefetcher, a different churn) arms an entry with that layout.

## Consequences

Easier:
- A partial or page-granular read of guest memory, a leak of leftover memory after the run, and a write into guest memory can all claim. Claims stay valid after the run, since K is fixed for that run's attestation.
- A researcher who wants to test a different workload arms an entry for it instead of asking dsmack to change the canary.

False positives that remain, each a claim with no flaw that threatens other workloads:
- A bug in the reference workload's own code. It is about a hundred lines and takes no input.
- An entry for a workload that leaks K by design. It is visible in the manifest, and an Oracle burn marks neither `burnedImage` nor `burnedBuild`.
- Memory pressure from the spray. If the spray drives the guest into a state real workloads never reach, a claim may reflect that state. The resident region (2048 MiB of a 4096 MiB guest) stays below the guest's free memory, and the image has no swap device (`SwapTotal: 0`).

These would pay out but are real breaks, not false positives:
- guest swap onto the host-visible scratch disk;
- a guest random number generator the host can predict;
- a balloon device that hands freed pages to the host. The guest kernel supports free page reporting, but the runner attaches no balloon device.

Real workloads' secrets would be exposed the same way.

False negatives that remain, each a real break that cannot claim:
- A leak of fewer than 64 bytes per location. A timing side channel into code that computes on a secret is what the `variable` and `constant` Oracle signers measure.
- A write that cannot choose its bytes, or that lands only outside the resident region.
- A break specific to an image or runner build no entry pins.
- Any break whose holder values it above the entry's pot.

Ruled out: a canary whose claimant chooses code that can read K. A canary whose claimant chooses the placement, run by trusted holder code, would also work, but it needs a guest service and a menu of placement options; arming a new workload does the same job with no new trusted code.
