# Sources reviewer

A workload that re-checks a post's source notes from inside the attested guest and signs the result with the
guest's `/v1/Attest`. The report's authenticity rests on that attestation, which pins the code that produced it.
The report also records the SHA-256 of each server's certificate chain as the attested code saw it; a reader can
compare those with what a site serves, but they say nothing a third party could check about what the server sent.

The image holds three files, so its digest commits to all of them:

- `claims.json`: the post's notes, each with its URLs and the exact quotes to look for.
- `published.json`: the safehivemind/blogs commit, the git blob hashes of the files the measurements use, and
  every published figure with the date window and rounding it was stated with.
- `review.py`: the task.

## What a run does

For every URL in `claims.json`, `review.py` sends a GET with a generic User-Agent and follows redirects by hand
(at most 10). For each hop it records the guest clock, peer address, HTTP status, selected headers, TLS version and
cipher, and the SHA-256 of every certificate in the verified chain, then the SHA-256 of the final body. Two URL
kinds always get a second, fixed endpoint: an X post is also fetched from
`cdn.syndication.twimg.com/tweet-result`, and a GitHub blob page from `raw.githubusercontent.com`. A quote counts
as found if, after HTML entities, JSON escapes, curly quotes and whitespace are normalised, it occurs in any of
the claim's bodies; the report names the URL, endpoint and normalisation that matched. A failed fetch is recorded
as it happened and not retried. PDF text is not extracted, so a quote that only appears in a PDF's compressed
streams is reported as not found.

For the measurements it fetches `sum_providers.py`, `compare_phala.py`, `phala_x_posts.tsv`, `providers.json`,
`daily_by_provider.csv` and the archived provider pages from the pinned commit, and refuses to run any of them
whose git blob hash differs from `published.json`. It runs the two scripts unmodified twice: on the archived
pages, and on the provider list and all provider pages fetched live from openrouter.ai (in place of
`fetch_providers.sh`, which needs curl). Each published figure is recomputed from each run's
`daily_by_provider.csv` and compared at the precision the post used.

Artifacts: `report` (JSON), `summary` (text), `bodies` (tar.gz of every body, named by SHA-256), `live-daily`
(the live CSV) and `attestation`. The attestation's `report_data` is `sha256(report) || sha256(summary)`, and the
report lists the SHA-256 of `bodies` and `live-daily`.

## Build and run

```sh
python3 pack.py image --builder BUILDER --out IMAGE      # docker-container buildx builder; SOURCE_DATE_EPOCH=0
python3 pack.py workload --image IMAGE --base BASE --out OUT
python3 ../compute-node/pool_mac_run.py RUNNER RUN 1500 mini-4096-1   # on the Mac, RUN holding OUT's two files
```

The image build is reproducible: with buildkit v0.33.1, rebuilding from this directory gives the digest in the
compose manifest (`COPY --chmod=0755` keeps the checkout's umask out of the layer). The service may reach public IPv4 on port 443 and gvproxy's resolver, and nothing else.

## Verify

Extract the artifacts from the run's `result.img`
(`debugfs -R 'rdump / DIR' result.img`, then `DIR/sources-reviewer-v1/outputs/artifacts`) and run

```sh
python3 verify.py --enrollment ENROLLMENT --cdhash CDHASH --os-image OS_IMAGE_HASH \
  --manifest OUT/compose-manifest.json --run RUN/out --artifacts ARTIFACTS
```

It checks the App Attest key's attestation to Apple's root and the runner CDHash, the assertion over the Attest
client data (OS image, manifest, launch, event log, caller `reviewer`, `report_data`), the launch assertion, that
the run booted this manifest, and that `report_data` and the listed artifact hashes match the files.

```sh
python3 -m pytest -q applications/sources-reviewer
```
