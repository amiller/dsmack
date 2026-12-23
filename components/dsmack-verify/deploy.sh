#!/usr/bin/env bash
# ./deploy.sh: serve the committed verifier at HEAD, which a dsmack-verify-vX.Y.Z tag must point at, as the Cloudflare static
# Worker dsmack-verify; the proof pages' command fetches dist/dsmack-verify.mjs from GitHub at that tag.
set -euo pipefail
cd "$(dirname "$0")"
[ -z "$(git status --porcelain -- .)" ] || { echo "commit components/dsmack-verify first: the page names the commit it was built from" >&2; exit 1; }
git branch -r --contains HEAD | grep -q . || { echo "push HEAD first: the footer links to it on GitHub" >&2; exit 1; }
tag=$(git tag --points-at HEAD | grep '^dsmack-verify-v' | sort -V | tail -1)
[ -n "$tag" ] || { echo "tag HEAD dsmack-verify-vX.Y.Z and push the tag first: the pages' command fetches dist/ at that tag" >&2; exit 1; }
git ls-remote --exit-code --tags origin "$tag" >/dev/null || { echo "push $tag first" >&2; exit 1; }
commit=$(git rev-parse HEAD) out=$(mktemp -d)
git archive HEAD dist verify.mjs attest.mjs bundle.mjs embed.mjs _headers README.md llms.txt AGENTS.md proofs site | tar -x -C "$out"
for c in "$out"/proofs/*/; do node bundle.mjs "$c" > "${c%/}.tar"; done
echo '<!doctype html><meta http-equiv="refresh" content="0; url=site/"><a href="site/">Proof verifier</a>. Agents: read <a href="llms.txt">/llms.txt</a>; every proof is listed in <a href="c/index.json">/p/index.json</a>.' > "$out/index.html"
node agent.mjs proofs "$out" https://dsmack-verify.socrates1024.workers.dev "$tag"
printf '{"commit":"%s","built_at":"%s"}\n' "$commit" "$(date -u +%FT%TZ)" > "$out/site/build.json"
cd "$out" && npx -y wrangler@4 deploy --assets . --name dsmack-verify --compatibility-date 2026-12-01
