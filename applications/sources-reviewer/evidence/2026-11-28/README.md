# Run of 28 November 2026 (US time) on the Mac mini

This is the attested review of the source notes in [How to hunt for Backdoors in Private Inference](https://safehivemind.com/posts/private-inference-november-2026).

- `summary`, `report`: what the guest wrote. It covers each fetch (status, TLS chain hashes, body hash), each quote with its context, each recomputed figure, and the run's time from the TLS `Date` headers and Roughtime.
- `attestation`: the runner's signed statement. It binds the OS image, the compose manifest, the launch and `report_data = sha256(report) || sha256(summary)`.
- `enrollment/`: the App Attest key's attestation, which chains to Apple's root and names the runner's CDHash.
- `compose-manifest.json`: the manifest that booted, which names image `sha256:e54be376…`.
- `verify-output.json`, `verify-negative.txt`: `verify.py` on this run, and its refusals when the CDHash, the OS image hash, the summary or the fetched pages are changed.

Left out: the fetched page bodies (26 MB of third-party pages, each listed in `report` by SHA-256) and the runner's `result.img`. Without them, `verify.py` checks every binding except the `bodies` artifact hash. With them, it checks that hash too. To get the bodies, rerun the task with `pack.py`, or ask us for this run's copy.
