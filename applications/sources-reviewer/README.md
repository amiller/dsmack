# Sources reviewer

A workload that re-checks a post's source notes from inside the attested guest and signs the result with the
guest's `/v1/Attest`. The report's authenticity rests on that attestation, which pins the code that produced it.
The report also records the SHA-256 of each server's certificate chain as the attested code saw it; a reader can
compare those with what a site serves, but they say nothing a third party could check about what the server sent.

The image digest commits to everything the task reads:

- `claims.json`: the post's notes, each with its URLs and the exact quotes to look for.
- `published.json`: the safehivemind/blogs commit, the git blob hashes of the files the measurements use, every
  published figure with the date window and rounding it was stated with, and the published model counts.
- `roughtime-servers.json`: the Roughtime servers and their long-term Ed25519 keys, copied from Cloudflare's
  `ecosystem.json` (its SHA-256 is in the file).
- `review.py` and `roughtime.py`: the task. `ed25519.py` (dsmack's verify-only RFC 8032 code) and the pypdf 7.1.0
  wheel, added by checksum, are its only other code.

## What a run does

For every URL in `claims.json`, `review.py` sends a GET with a generic User-Agent and follows redirects by hand
(at most 10). For each hop it records the guest clock, peer address, HTTP status, selected headers, TLS version and
cipher, and the SHA-256 of every certificate in the verified chain, then the SHA-256 of the final body. Two URL
kinds always get a second, fixed endpoint: an X post is also fetched from
`cdn.syndication.twimg.com/tweet-result`, and a GitHub blob page from `raw.githubusercontent.com`. A failed fetch
is recorded as it happened and not retried.

A quote counts as found if, after HTML entities, JSON escapes, curly quotes and whitespace are normalised, it occurs
in a body; a PDF body is also read as text with pypdf. The note's own bodies are searched first and then every body
fetched for the post, and the report says which (`found_in`: `note` or `post`), names the URL, endpoint and
normalisation that matched, and gives about one sentence of context around the match.

For the measurements it fetches `sum_providers.py`, `compare_phala.py`, `phala_x_posts.tsv`, `providers.json`,
`daily_by_provider.csv` and the archived provider pages from the pinned commit, and refuses to run any of them
whose git blob hash differs from `published.json`. It runs the two scripts unmodified twice: on the archived
pages, and on the provider list and all provider pages fetched live from openrouter.ai (in place of
`fetch_providers.sh`, which needs curl). Each published figure is recomputed from each run's
`daily_by_provider.csv` and compared at the precision the post used. Model counts, which provider pages only render
in a browser, come from `/api/v1/models` and each model's `/endpoints` list, counted per provider slug.

The report keeps three kinds of time apart. The guest clock is set by the host. The HTTP `Date` headers of
responses received over verified TLS give server time, reported as the earliest and latest with their hosts.
Roughtime replies are signed: every pinned server is queried at the start and again at the end (up to three UDP
attempts each, all recorded), and each reply is verified against the pinned long-term key. The start nonce chain is
seeded with the SHA-256 of the task's file digests and 32 random bytes, so a reply cannot have been fetched before
the run; the end chain is seeded with the SHA-256 of the canonical report without its `roughtime_end` field, so the
signed end time comes after the results were fixed. Within a round, each nonce also commits to the previous reply.

Artifacts: `report` (JSON, including the Roughtime requests and replies), `summary` (text), `bodies` (tar.gz of
every body, named by SHA-256), `live-daily` (the live CSV) and `attestation`. The attestation's `report_data` is
`sha256(report) || sha256(summary)`, and the report lists the SHA-256 of `bodies` and `live-daily`.

## Build and run

```sh
python3 pack.py image --builder BUILDER --out IMAGE      # docker-container buildx builder; SOURCE_DATE_EPOCH=0
python3 pack.py workload --image IMAGE --base BASE --out OUT
python3 ../compute-node/pool_mac_run.py RUNNER RUN 2400 mini-4096-1   # on the Mac, RUN holding OUT's two files
```

The image build is reproducible: with buildkit v0.33.1, rebuilding from this directory gives the digest in the
compose manifest (`--chmod=0755` keeps the checkout's umask out of the layer). The service may reach public IPv4
on TCP 443 and UDP 2002 and 2003 (the pinned Roughtime servers' ports), and gvproxy's resolver.

## Verify

Extract the artifacts from the run's `result.img`
(`debugfs -R 'rdump / DIR' result.img`, then `DIR/sources-reviewer-v1/outputs/artifacts`) and run

```sh
python3 verify.py --enrollment ENROLLMENT --cdhash CDHASH --os-image OS_IMAGE_HASH \
  --manifest OUT/compose-manifest.json --run RUN/out --artifacts ARTIFACTS
```

It checks the App Attest key's attestation to Apple's root and the runner CDHash, the assertion over the Attest
client data (OS image, manifest, launch, event log, caller `reviewer`, `report_data`), the launch assertion, that
the run booted this manifest, and that `report_data` and the listed artifact hashes match the files. It then
recomputes every Roughtime nonce and re-verifies every recorded reply against the keys in this checkout.

```sh
python3 -m pytest -q applications/sources-reviewer
```
