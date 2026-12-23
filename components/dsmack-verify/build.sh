#!/usr/bin/env bash
# ./build.sh: bundle cli.mjs and the modules it imports into dist/dsmack-verify.mjs, the one file the proof pages' command
# fetches from GitHub at a release tag. proofs.test.mjs fails when the committed file differs from a fresh build.
# import.meta.url is defined away so that no module's own "run as a script" block fires inside the bundle.
set -euo pipefail
cd "$(dirname "$0")"
npx -y esbuild@0.24.2 cli.mjs --bundle --format=esm --platform=node --define:import.meta.url='"dsmack-verify"' --log-level=warning --outfile="${1:-dist/dsmack-verify.mjs}"
