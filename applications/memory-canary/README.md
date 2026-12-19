# Memory canary

dsmack's reference workload for an Oracle entry that pays for reading or writing guest
memory ([decision 0008](../../docs/decisions/0008-open-memory-canary.md)). Its one service,
`memory-canary`, mints a P-256 key K with the image's OpenSSL, calls `/v1/Attest` with
`report_data` = K's public key (x || y), and writes `{public_key, attestation}` to the
output `memory`. It then sprays 64-byte records

    MAGIC_K (16) || K (32) || index (8, little-endian) || 0 (8)
    MAGIC_K = 27ac76e3633bf7f96d1a485c82d3eeda

into a 2048 MiB resident `bytearray`, a 256 MiB anonymous mapping that is filled and
unmapped every 5 s, and a 32 MiB file in the container's `/dev/shm`. Every 5 s it searches
the resident region for

    MAGIC_W (16) || D (32)
    MAGIC_W = 413b7275ec671a65f6f029e6926a4c57

at any offset, and for each new D prints and appends to the output `signatures` the line
`{"D", "r", "s", "offset"}`: K's ECDSA signature with D as the message hash. It exits after
480 s (`limits.timeout_s` 540). The manifest has network `none`, no state volume and no
security profile, so the container has no memory limit; Docker's default `/dev/shm` is
64 MiB. Sizes and periods are constants in the service code, so the manifest sha256 pins them.

Either break claims the entry with K's signature over `claimDigest(id, claimant)`:

- read: any 64 contiguous bytes of a sprayed region hold every byte of K (records need not
  start on a page boundary; a whole page always holds complete records);
- write: put `MAGIC_W || claimDigest(id, claimant)` over a record in the resident region,
  and the workload prints the signature.

## Build, test and run

The starter is the `v0.2.0-canary.1` release's canary image: `manifests/bounty-board-search-primary-review-v1.app-compose.json`
is `canary-v1.app-compose.json` with its `attester` service renamed `primary`, and
`oci-layout/` is `canary-v1-oci-layout.tar` unpacked.

```sh
python3 test_workload.py          # fake /v1/Attest; reads K via /proc/<pid>/mem, writes MAGIC_W || D, checks the signature
python3 workload.py <repo> <image files> <starter> <out> [print-k]
python3 run.py <image files> <templates> <out> DsmackRunner.app enroll/keyId.txt gvproxy-darwin run-1   # on the Mac
```

`workload.py` prints the manifest sha256, `os_image_hash` and workload disk digest.
`print-k` builds a test manifest whose service also writes K to `memory`, for rehearsing
the claim path; never arm it.

`attempt.py` and [AGENTS.md](AGENTS.md) drive runs and claims on a staged Mac without a human.
