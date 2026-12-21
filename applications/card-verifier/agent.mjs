// node agent.mjs <cards-dir> <out-dir> <site-url> <commit>: for each card, the agent-facing summary out/c/<id>.json,
// its expectation out/c/<id>.expect.json, a static page out/c/<id>.html, and the index out/c/index.json.
import { readFile, readdir, writeFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
const tagOf = (c) => execFileSync("git", ["tag", "--points-at", c], { encoding: "utf8" }).split("\n").filter(Boolean)[0] ?? null;
import { verifyCard, headline } from "./verify.mjs";

const REPO = "amiller/dsmack", FILES = ["verify.mjs", "attest.mjs", "bundle.mjs"];
const sha = (b) => createHash("sha256").update(b).digest("hex");
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

async function summary(dir, id, site, commit, verifier) {
  const json = async (n) => JSON.parse(await readFile(join(dir, n), "utf8"));
  const context = await json("context.json"), card = await json("card.json"), request = await json("request.json"), verdict = await json("verdict");
  const view = "recording" in request, record = "record" in request;
  const recorded = view ? await json("record/verdict") : record ? verdict : null;
  const recordRequest = view ? await json("record/request.json") : record ? request : null;
  const snaps = recorded?.recording.snapshots ?? [];
  const pages = view ? [...new Set(verdict.staged.map((s) => Number(s.split("/")[0])))] : snaps.map((_, i) => i + 1);
  const origins = [...new Set(pages.map((p) => snaps[p - 1]?.origin))];
  const disclosed = view ? Object.fromEntries(await Promise.all(verdict.staged.filter((s) => s.includes(":")).map(async (s) =>
    [s, (await json(`inputs/lines/${s}`)).lines]))) : undefined;
  const lines = view && Object.keys(disclosed).length > 0;
  const model = request.agent.model, n = request.runs ?? 1;
  const agreed = verdict.run_answers?.filter((x) => x === verdict.answer).length;
  const kind = record ? "record" : view ? "view" : request.tab ? "browser-tab" : "repo-files";
  const where = record ? `${snaps.length} pages from ${origins.join(", ")}`
    : view ? `${Object.values(disclosed).flat().length || verdict.staged.length} ${Object.keys(disclosed).length ? "lines" : "files"} of ${pages.length} page${pages.length > 1 ? "s" : ""} from ${origins.join(", ")}, recorded after Base Sepolia block ${recordRequest.bound_block?.number},`
    : request.tab ? `a logged-in browser tab (${card.source.made_by ? "maker says: " + card.source.note : "site not stated"})`
    : `files of ${card.source.repo}@${card.source.commit?.slice(0, 12)}`;
  const line = record ? `${model}, in an attested dsmack guest on an App Attest Mac, recorded ${where} into an encrypted recording (C=${verdict.recording.C.slice(0, 12)}…); the card proves the recording exists and when, not what it says.`
    : `${model}, in an attested dsmack guest on an App Attest Mac, read ${where} and answered "${request.prompt}" with "${verdict.answer}" (${agreed} of ${n} runs, rule ${request.aggregate}).`;
  const origin = origins.length === 1 ? origins[0] : pages.map((p) => snaps[p - 1].origin);
  const expect = record ? { manifest: card.pins.manifest, record_C: verdict.recording.C, origin, bound_block_min: request.bound_block?.number }
    : { prompt: request.prompt, answers: request.answers, answer: verdict.answer, manifest: card.pins.manifest,
      ...(view ? { staged: verdict.staged, record_C: request.recording.C, origin,
        bound_block_min: request.bound_block?.number, record_bound_block_min: recordRequest.bound_block?.number } : {}) };
  const r = await verifyCard(async (n) => new Uint8Array(await readFile(join(dir, n))), { expect: JSON.parse(JSON.stringify(expect)) });
  const raw = `https://raw.githubusercontent.com/${REPO}/${commit}/applications/card-verifier`;
  const command = `d=$(mktemp -d) && ${FILES.map((f) => `curl -fsSL ${raw}/${f} -o $d/${f}`).join(" && ")} && node $d/verify.mjs ${site}/cards/${id}.tar --json --expect ${site}/c/${id}.expect.json`;
  const wl = r.prompt.commit;
  return {
    schema: "dsmack.card-summary/1",
    id, kind,
    plain: { ...context, note: "The card maker's plain description (context.json, not part of the attested card). The claim and checks below are what the card proves." },
    claim: line,
    to_verify: "Run verify.command in a shell; exit 0 means the bundle's attestation, the chain reads and the expectation all check out. site_check is only this site's word.",
    question: record ? null : request.prompt,
    answer: record ? null : verdict.answer,
    allowed_answers: request.answers ?? null,
    runs: record ? 1 : { agreed, of: n, rule: request.aggregate, answers: verdict.run_answers },
    source: { origins, pages: view ? verdict.staged : snaps.map((s, i) => `${String(i + 1).padStart(3, "0")} ${s.origin} at ${s.time}`),
      recorded_after_block: recordRequest?.bound_block?.number ?? null, asked_after_block: request.bound_block?.number ?? null,
      maker_note: card.source.note ?? null, made_by: card.source.made_by ?? null },
    disclosed: lines ? { staged_lines: disclosed, note: "From the account's pages the card reveals these lines, each staged page's line count, origin and snapshot time, and the record brief (record/request.json); every other line is in the card only as a salted hash. Claude Code's transcripts also carry the subscription's rate-limit events." }
      : view ? { staged_files: verdict.staged, note: "This older view staged whole files, which are not in the card; the transcripts hold whatever the agent read from them. The record brief, origins and snapshot times are in record/." } : record ? { note: "Only each page's origin and snapshot time; the pages are encrypted to the maker's key and not in the card." } : undefined,
    proven: [
      "A guest whose base image, compose manifest and runner build are the pins below ran on a Mac whose App Attest key is enrolled on Base Sepolia, and its attestation binds this request, the transcripts and the verdict.",
      ...(lines ? ["Each disclosed line is, byte for byte, a line of a page in the recording named by its record card (salted hash checked against lines.json, lines.json against the recording's file list C).",
] : []),
      ...(view ? [`The pages were recorded after block ${recordRequest.bound_block?.number}, and the question was asked after block ${request.bound_block?.number}.`] : []),
      ...(record ? [`The recording with hash C was sealed by the browser service after block ${request.bound_block?.number}.`] : []),
      record ? "" : `The model reported as ${model} returned "${verdict.answer}" in ${agreed} of ${n} runs, each answer checked against the allowed set.`,
    ].filter(Boolean),
    not_proven: r.unchecked.map((t) => t.text),
    trusted: r.trusted.map((t) => t.text),
    pins: {
      verifier: { repo: `https://github.com/${REPO}`, commit, files: verifier, tag: tagOf(commit) },
      workload: { manifest: card.pins.manifest, find_py: `https://github.com/${REPO}/blob/${wl}/applications/agent-turns/find.py`, example_commit: wl, example_path: "applications/agent-turns", tag: tagOf(wl) },
      runner_cdhash: card.pins.runner_cdhash, base_image: card.pins.os_image, chain: card.chain, evidence_block: card.evidence_block,
    },
    site_check: { result: r.result, headline: headline(r), checked_at: new Date().toISOString(), note: "The site's own run of verify.mjs when it was built. It is the site's word; run verify.command to check yourself." },
    verify: {
      command,
      needs: "node 18 or later, curl, and network access to GitHub raw, this site and the Base Sepolia RPCs sepolia.base.org and base-sepolia.rpc.sentio.xyz",
      exit_codes: { 0: "every check passed, including the expectation", 1: "a check failed, or the card differs from the expectation", 2: "nothing failed but a layer could not be checked (network, RPC or GitHub rate limit): retry" },
      expect: expect,
      expect_url: `${site}/c/${id}.expect.json`,
      expect_doc: "--expect takes a JSON file or https URL whose fields must equal the card's: prompt, answers, answer, manifest, model, tools, runs, aggregate, staged, record_C, origin; bound_block_min and record_bound_block_min are minimums. Write your own from the question you care about; an unknown field fails.",
      read: "In the --json output check result == \"pass\" and that the Expectations layer passed; claim, trusted and not_checked say what that means.",
    },
    links: { bundle: `${site}/cards/${id}.tar`, page: `${site}/c/${id}`, full_report: `${site}/site/?card=${id}`, json: `${site}/c/${id}.json` },
  };
}

const page = (s) => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(s.plain.says.slice(0, 90))}</title><link rel="alternate" type="application/json" href="${esc(s.links.json)}">
<link rel="stylesheet" href="../site/style.css"><body><main>
<h1>${esc(s.plain.says)}</h1>
<p><strong>For:</strong> ${esc(s.plain.for)}</p>
<p><strong>What you can conclude if the check passes:</strong> ${esc(s.plain.conclude)}</p>
<p><strong>How you could still be fooled:</strong></p><ol>${s.plain.fooled.map((x) => `<li>${esc(x)}`).join("")}</ol>
<h2>How to check</h2>
${s.plain.check ? `<p>${esc(s.plain.check)}</p>` : ""}
<p>Run this in a shell (node 18+, curl; about a minute). It fetches the verifier from GitHub at a pinned commit and checks the card against Base Sepolia without relying on this site. Exit 0: the card checks out and answers exactly the question above. 1: it does not. 2: a check could not be made; retry. Reading this page verifies nothing.</p>
<pre>${esc(s.verify.command)}</pre>
<p>Agents: <a href="${esc(s.links.json)}">${esc(s.links.json)}</a> has everything on this page as JSON, and <a href="../llms.txt">/llms.txt</a> explains how to read the result and write your own --expect.</p>
<details><summary>Verifier details</summary>
<p><small>The headline and the three sections above are the card maker's description (context.json, outside the attested card). What the card attests, word for word: ${esc(s.claim)}</small></p>
<p>In this browser: <dsmack-card src="${esc(s.links.bundle)}" expect='${esc(JSON.stringify(s.verify.expect))}'>not checked (needs JavaScript).</dsmack-card></p>
${s.source.maker_note ? `<p>The card maker says where the pages came from (not checked): ${esc(s.source.maker_note)}</p>` : ""}
<p>Verifier: dsmack <a href="https://github.com/amiller/dsmack/tree/${esc(s.pins.verifier.commit)}/applications/card-verifier">${esc(s.pins.verifier.commit.slice(0, 12))}</a>${s.pins.verifier.tag ? " (" + esc(s.pins.verifier.tag) + ")" : ""}.
Example: <a href="${esc(s.pins.workload.find_py)}">${esc(s.pins.workload.example_path)} at ${esc(s.pins.workload.example_commit.slice(0, 12))}</a>${s.pins.workload.tag ? " (" + esc(s.pins.workload.tag) + ")" : ""}, workload manifest ${esc(s.pins.workload.manifest.slice(0, 12))}….</p>
${s.disclosed?.staged_lines && Object.keys(s.disclosed.staged_lines).length ? `<h3>Everything this card discloses from the account's pages</h3><pre>${esc(Object.entries(s.disclosed.staged_lines).map(([k, v]) => k + "\n  " + v.join("\n  ")).join("\n"))}</pre>` : ""}
<h3>Checked by the verifier</h3><ul>${s.proven.map((x) => `<li>${esc(x)}`).join("")}</ul>
<h3>Not checked by the verifier</h3><ul>${s.not_proven.map((x) => `<li>${esc(x)}`).join("")}</ul>
<h2>Trusted without checking</h2><ul>${s.trusted.map((x) => `<li>${esc(x)}`).join("")}</ul>
<p><a href="${esc(s.links.full_report)}">Full layer-by-layer report</a> · <a href="${esc(s.links.bundle)}">card bundle</a></p>
</details>
</main><script type="module" src="../embed.mjs"></script>`;

if (import.meta.url === (await import("node:url")).pathToFileURL(process.argv[1]).href) {
  const [cards, out, site, commit] = process.argv.slice(2);
  if (!/^https:\/\/[^/]+$/.test(site) || !/^[0-9a-f]{40}$/.test(commit)) throw new Error("usage: node agent.mjs <cards-dir> <out-dir> <https://site, no trailing slash> <40-hex commit>");
  await mkdir(join(out, "c"), { recursive: true });
  const verifier = Object.fromEntries(await Promise.all(FILES.map(async (f) => [f, sha(await readFile(new URL(f, import.meta.url)))])));
  const index = [];
  for (const id of (await readdir(cards, { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name).sort()) {
    const s = await summary(join(cards, id), id, site, commit, verifier);
    await writeFile(join(out, "c", id + ".json"), JSON.stringify(s, null, 2) + "\n");
    await writeFile(join(out, "c", id + ".expect.json"), JSON.stringify(s.verify.expect, null, 2) + "\n");
    await writeFile(join(out, "c", id + ".html"), page(s));
    if (s.site_check.result !== "pass") throw new Error(`${id}: ${s.site_check.headline}`);
    index.push({ id, kind: s.kind, claim: s.claim, site_check: s.site_check.result, json: s.links.json });
    console.error(`${id}: ${s.site_check.headline}`);
  }
  await writeFile(join(out, "c", "index.json"), JSON.stringify({ schema: "dsmack.card-index/1", verifier_commit: commit, cards: index }, null, 2) + "\n");
}
