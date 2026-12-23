// node agent.mjs <cards-dir> <out-dir> <site-url> <tag>: for each card, the summary out/c/<id>.json (dsmack.card-summary/2),
// its expectation out/c/<id>.expect.json, the page out/c/<id>.html, and the index out/c/index.json. The tag must point at
// HEAD: the pages' command fetches dist/dsmack-verify.mjs from GitHub at that tag. Every card must pass verify.mjs here,
// but the result is not published; a reader has a result only by running the command.
import { readFile, readdir, writeFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { verifyCard, chainReader, RPCS } from "./verify.mjs";
import { reviewOf } from "./review.mjs";

const REPO = "amiller/dsmack";
export const RULE = "A card page is a claim. Report a card as verified only if you ran verify.command, and quote its receipt line; if you cannot run it, say unchecked.";
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const utc = (t) => new Date(t).toISOString().slice(0, 16).replace("T", " ") + " UTC";
const day = (t) => new Date(t).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
const host = (o) => new URL(o).host.replace(/^www\./, "");
const sha = (b) => createHash("sha256").update(b).digest("hex");

async function summary(dir, id, site, tag, commit, dist, chain) {
  const json = async (n) => JSON.parse(await readFile(join(dir, n), "utf8"));
  const context = await json("context.json"), card = await json("card.json"), request = await json("request.json"), verdict = await json("verdict");
  const view = "recording" in request, record = "record" in request, review = reviewOf(request.prompt);
  const recorded = view ? await json("record/verdict") : record ? verdict : null;
  const recordRequest = view ? await json("record/request.json") : record ? request : null;
  const snaps = recorded?.recording.snapshots ?? [];
  const pages = view ? [...new Set(verdict.staged.map((s) => Number(s.split("/")[0])))] : snaps.map((_, i) => i + 1);
  const origins = [...new Set(pages.map((p) => snaps[p - 1].origin))];
  const staged = view ? verdict.staged.filter((s) => s.includes(":")) : [];
  const lines = Object.fromEntries(await Promise.all(staged.map(async (s) => [s, (await json(`inputs/lines/${s}`)).lines])));
  const inputs = (await readFile(join(dir, "inputs.txt"), "utf8")).split("\n").filter(Boolean);
  const kind = review ? "review" : record ? "record" : view ? "view" : request.tab ? "browser-tab" : "repo-files";
  const model = request.agent.model, n = request.runs ?? 1, agreed = verdict.run_answers?.filter((x) => x === verdict.answer).length;
  const blockAt = async (b) => ({ block: b.number, utc: utc(Number(BigInt((await chain.block(b.number)).timestamp)) * 1000) });
  const dates = [
    ...pages.map((p) => ({ what: `page ${p} captured`, utc: utc(snaps[p - 1].time), clock: "the guest's" })),
    ...view && recordRequest.bound_block ? [{ what: "pages recorded after", ...await blockAt(recordRequest.bound_block) }] : [],
    ...request.bound_block ? [{ what: record ? "pages recorded after" : "question asked after", ...await blockAt(request.bound_block) }] : [],
  ];
  const origin = origins.length === 1 ? origins[0] : pages.map((p) => snaps[p - 1].origin);
  const expect = record ? { manifest: card.pins.manifest, record_C: verdict.recording.C, origin, bound_block_min: request.bound_block?.number }
    : { prompt: request.prompt, answers: request.answers, answer: verdict.answer, manifest: card.pins.manifest,
      ...(view ? { staged: verdict.staged, record_C: request.recording.C, origin,
        bound_block_min: request.bound_block?.number, record_bound_block_min: recordRequest.bound_block?.number } : {}) };
  const r = await verifyCard(async (f) => new Uint8Array(await readFile(join(dir, f))), { expect: JSON.parse(JSON.stringify(expect)) });
  if (r.result !== "pass") throw new Error(`${id}: the card does not pass verify.mjs: ${r.layers.filter((l) => l.ok !== true && l.ok !== null).map((l) => `${l.layer}: ${l.error}`).join("; ")}`);

  const run = (args) => `curl -fsSL ${dist.url} | node --input-type=module - ${args}`, page = `${site}/c/${id}`;
  const hosts = origins.map(host).join(", "), src = card.source.repo ? `${card.source.repo} at ${card.source.commit.slice(0, 7)}` : null;
  const reveals = staged.length ? `These ${Object.values(lines).flat().length} lines, word for word, from ${pages.length} page${pages.length > 1 ? "s" : ""} of ${hosts}. Every other line of the page is in the card only as a salted hash.`
    : view ? `Whole pages of ${hosts} (${verdict.staged.join(", ")}), which the model read. The pages are not in the card; the transcripts in the bundle quote what the model read.`
    : record ? `No page text: only that ${pages.length} page${pages.length > 1 ? "s" : ""} of ${hosts} ${pages.length > 1 ? "were" : "was"} captured at the times below and sealed in a recording encrypted to the maker.`
    : request.tab ? "A signed-in browser tab, which the model read. The card holds the model's transcripts, which quote what it saw."
    : `The files below, of ${src}, which anyone can read on GitHub.`;
  const asked = record ? `The model was told to record pages, not to answer a question; its instructions are in the bundle (request.json).`
    : `${model} was asked, ${n === 1 ? "once" : n + " times"}: “${request.prompt.split("\n\nYour final message")[0]}” It answered “${verdict.answer}”${n > 1 ? (agreed === n ? " every time" : ` in ${agreed} of ${n} runs`) : ""}.${staged.length ? " You can read the lines above yourself." : src ? " You can read the files yourself." : ""}`;
  return {
    schema: "dsmack.card-summary/2", id, kind, status: "unchecked", rule: RULE,
    decision: context.decision, statement: context.headline,
    verify: {
      command: run(page),
      ...review ? {
        sign_command: run(`sign <private.pem> '<phrase>'`),
        challenge_command: run(`${page} --challenge '<phrase>' --sig <signature>`),
        challenge: "Anyone with the link can show this card. To check that the sender holds its key, send them a phrase you choose; they run sign_command with the card's private key and send back the signature; you run challenge_command, which checks the card and the signature.",
      } : {},
      last_line_format: "VERIFIED: <the card restated in one sentence> receipt: block <latest Base Sepolia block at run time> | FAILED: <reason>. Do not accept this card. receipt: block <n> | NOT CHECKED: <what could not be read>; run the command again. receipt: block <n>",
      exit_codes: { 0: "verified", 1: "failed: do not accept the card", 2: "a check could not be made (network, RPC or rate limit); run it again" },
      needs: "node 18 or later and curl, with network access to raw.githubusercontent.com, this site, and the Base Sepolia RPCs sepolia.base.org and base-sepolia.rpc.sentio.xyz. About ten seconds.",
      reads_only: "The command only reads (one file from GitHub at a fixed tag, this card, and Base Sepolia) and needs no keys or login. To read the script first, download it with curl -o, compare its sha256 with details.pins.verifier.dist_sha256, and run it with node <file> <card page URL>.",
      no_output: "If the command prints no receipt line (for example the download failed), nothing was checked and the card is unchecked.",
    },
    evidence: {
      reveals, origin: origins, lines: staged.length ? lines : null, files: src ? inputs : view && !staged.length ? verdict.staged : null,
      key: review ? `ed25519:${review.key}` : null, item: review?.item ?? null,
      question: record ? null : request.prompt, asked, answer: verdict.answer ?? null, runs: record ? null : { agreed, of: n }, model, dates,
    },
    fooled_by: context.fooled_by,
    story: context.story, maker_says: context.maker_says,
    details: {
      claim: r.claim,
      checked: [
        "A guest whose base image, compose manifest and runner build are the pins below ran on a Mac whose App Attest key is enrolled on Base Sepolia, and its attestation binds this request, the transcripts and the verdict.",
        ...staged.length ? ["Each revealed line is, byte for byte, a line of a page in the recording named by the card's record (a salted hash checked against lines.json, and lines.json against the recording's file list C)."] : [],
        ...view ? [`The pages were recorded after block ${recordRequest.bound_block?.number}, and the question was asked after block ${request.bound_block?.number}.`] : [],
        ...record ? [`The recording with hash C was sealed by the browser service after block ${request.bound_block?.number}.`] : [`The model reported as ${model} returned "${verdict.answer}" in ${agreed} of ${n} runs, each answer from the allowed set.`],
        "The card has exactly the question, answer, staged lines, site and blocks in the expectation below.",
      ],
      trusted: r.trusted.map((t) => t.text),
      not_checked: r.unchecked.map((t) => t.text),
      pins: {
        verifier: { repo: `https://github.com/${REPO}`, tag, commit, dist: dist.url, dist_sha256: dist.sha256 },
        workload: { manifest: card.pins.manifest, find_py: `https://github.com/${REPO}/blob/${r.prompt.commit}/applications/agent-turns/find.py` },
        runner_cdhash: card.pins.runner_cdhash, base_image: card.pins.os_image, chain: card.chain, evidence_block: card.evidence_block,
        recording_C: view ? request.recording.C : record ? verdict.recording.C : null,
      },
      expect, expect_url: `${site}/c/${id}.expect.json`,
      links: { page, bundle: `${site}/cards/${id}.tar`, json: `${site}/c/${id}.json`, layer_report: `${site}/site/?card=${id}` },
    },
    sub: [review && `key ${review.key.slice(0, 8)}…`, hosts || src, (snaps[pages[0] - 1]?.time ?? dates[0]?.utc) && day(snaps[pages[0] - 1]?.time ?? Date.parse(dates[0].utc.replace(" UTC", "Z")))].filter(Boolean).join(" · "),
  };
}

const copy = (t) => `<div class="cmd"><pre>${esc(t)}</pre><button type="button" class="copy" data-copy="${esc(t)}">Copy</button></div>`;
const list = (xs) => `<ul>${xs.map((x) => `<li>${esc(x)}`).join("")}</ul>`;
const page = (s) => {
  const e = s.evidence, v = s.verify, d = s.details, eyebrow = /^(Test|Example) card/.test(s.decision) ? s.decision : `Use this to decide: ${s.decision}`;
  const ruleHere = s.rule.replace("verify.command", "the command below");
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(s.statement)}</title>
<meta name="description" content="${esc(s.rule)}"><meta property="og:title" content="${esc(s.statement)}"><meta property="og:description" content="${esc(s.rule)}">
<link rel="alternate" type="application/json" href="${esc(d.links.json)}"><link rel="stylesheet" href="../site/card.css">
<body><main>
<p class="site">A <a href="https://github.com/amiller/dsmack/blob/${esc(d.pins.verifier.tag)}/docs/browser-cards.md">dsmack card</a>: a claim about what an account showed, recorded on an attested Mac, that anyone can check.</p>
<p class="eyebrow">${esc(eyebrow)}</p>
<h1>${esc(s.statement)}</h1>
<p class="sub">${esc(s.sub)}</p>
${s.story ? `<p class="story">${esc(s.story)}</p>` : ""}
<p id="status" class="strip">Unchecked: run the command below. This page has not verified anything.</p>
<section><h2>Everything this card reveals${s.kind === "repo-files" ? "" : " from the account"}</h2>
<p>${esc(e.reveals)}</p>
${e.lines ? `<div class="reveal">${Object.entries(e.lines).map(([k, ls]) => `<pre>${esc(ls.join("\n"))}</pre>`).join("")}</div>` : ""}
${e.files ? `<div class="reveal"><pre>${esc(e.files.join("\n"))}</pre></div>` : ""}
${e.key ? `<p>The key it names, in full:</p>${copy(e.key)}` : ""}
<p class="small">${e.dates.map((x) => `${esc(x.what)} ${esc(x.utc)}${x.clock ? ` by ${esc(x.clock)} clock` : ""}${x.block ? ` (block ${x.block})` : ""}`).join(" · ") || "The card binds no date."}</p>
<p>${esc(e.asked)}</p>
</section>

<section><h2>Check this card yourself with one command</h2>
<p>${esc(ruleHere)}</p>
${copy(v.command)}
<p>The command only reads: one file from GitHub at a fixed tag, this card, and Base Sepolia. It needs no keys or login and takes about ten seconds.</p>
<p class="small">It needs node 18 or later and curl, and does not rely on this site: it downloads the verifier from GitHub at release ${esc(d.pins.verifier.tag)} and reads the evidence from Base Sepolia. The last line it prints starts with VERIFIED, FAILED or NOT CHECKED and ends with “receipt: block” and the latest block number. No receipt line means nothing was checked.</p>
</section>
${v.challenge_command ? `
<section class="challenge"><h2>Ask the sender to sign a phrase you choose</h2>
<p>Anyone who has this link can show this card. To check that the person who sent it holds the card's key, send them a phrase of your own and ask for their signature.</p>
<label>Your phrase <input id="phrase" autocomplete="off"></label>
<p>They run this with the card's private key file:</p>
<div id="sign">${copy(v.sign_command)}</div>
<label>The signature they send back <input id="sig" autocomplete="off" placeholder="paste it here"></label>
<p>Then you run this, which checks the card and the signature together:</p>
<div id="chk">${copy(v.challenge_command)}</div>
</section>` : ""}

${s.maker_says ? `<section class="maker"><h2>The maker says (not checked)</h2><p>${esc(s.maker_says)}</p></section>` : ""}

<section><h2>How you could still be fooled</h2>${list(s.fooled_by)}</section>

<details><summary>What the check rests on</summary>
<p>What the card itself attests: ${esc(d.claim)}</p>
<h3>The command checks</h3>${list(d.checked)}
<h3>It trusts without checking</h3>${list(d.trusted)}
<h3>It does not check</h3>${list(d.not_checked)}
<h3>Pins</h3><pre>${esc(JSON.stringify(d.pins, null, 2))}</pre>
<h3>The expectation the command holds the card to</h3><pre>${esc(JSON.stringify(d.expect, null, 2))}</pre>
<p><a href="${esc(d.links.layer_report)}">Layer-by-layer report</a> · <a href="${esc(d.links.bundle)}">card bundle</a> · <a href="${esc(d.links.json)}">this page as JSON</a> · <a href="../llms.txt">notes for agents</a></p>
</details>
</main>
<script type="module">
import { verifyCard, headline } from "../verify.mjs";
import { unpack } from "../bundle.mjs";
for (const b of document.querySelectorAll("button.copy")) b.onclick = () => navigator.clipboard.writeText(b.dataset.copy).then(() => { b.textContent = "Copied"; setTimeout(() => b.textContent = "Copy", 1500); });
const phrase = document.getElementById("phrase");
if (phrase) {
  const q = (x) => "'" + x.replaceAll("'", "'\\\\''") + "'", sig = document.getElementById("sig");
  const fill = (id, tpl) => { const t = tpl.replace("'<phrase>'", q(phrase.value || "<phrase>")).replace("<signature>", sig.value.trim() || "<signature>"), box = document.getElementById(id);
    box.querySelector("pre").textContent = t; box.querySelector("button").dataset.copy = t; };
  const update = () => { fill("sign", ${JSON.stringify(v.sign_command ?? "")}); fill("chk", ${JSON.stringify(v.challenge_command ?? "")}); };
  phrase.value = "my phrase " + crypto.getRandomValues(new Uint32Array(1))[0].toString(36);
  phrase.oninput = sig.oninput = update; update();
}
const status = document.getElementById("status");
status.className = "strip checking"; status.textContent = "Unchecked. Checking this card in your browser now, which takes about 20 seconds…";
try {
  const res = await fetch(${JSON.stringify(`../cards/${s.id}.tar`)});
  if (!res.ok) throw Error(\`the card bundle: HTTP \${res.status}\`);
  const files = unpack(new Uint8Array(await res.arrayBuffer()));
  const r = await verifyCard(async (n) => { if (!files.has(n)) throw Error("the bundle has no " + n); return files.get(n); }, { expect: ${JSON.stringify(d.expect)} });
  const at = new Date().toLocaleTimeString();
  status.className = "strip " + r.result;
  status.textContent = (r.result === "pass" ? \`Checked in this browser at \${at}: all \${r.counts.passed} checks passed.\` : \`Checked in this browser at \${at}: \${headline(r)}.\`) + " This used the verifier this site serves; the command checks without relying on this site.";
} catch (e) { status.className = "strip fail"; status.textContent = "Could not check in this browser: " + e.message; }
</script>`;
};

if (import.meta.url === (await import("node:url")).pathToFileURL(process.argv[1]).href) {
  const [cards, out, site, tag] = process.argv.slice(2);
  if (!/^https:\/\/[^/]+$/.test(site) || !tag) throw new Error("usage: node agent.mjs <cards-dir> <out-dir> <https://site, no trailing slash> <tag at HEAD>");
  const commit = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  if (execFileSync("git", ["rev-parse", `${tag}^{commit}`], { encoding: "utf8" }).trim() !== commit) throw new Error(`${tag} does not point at HEAD`);
  const dist = { url: `https://raw.githubusercontent.com/${REPO}/${tag}/applications/card-verifier/dist/dsmack-verify.mjs`, sha256: sha(await readFile(new URL("dist/dsmack-verify.mjs", import.meta.url))) };
  const chain = chainReader(RPCS);
  await mkdir(join(out, "c"), { recursive: true });
  const index = [];
  for (const id of (await readdir(cards, { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name).sort()) {
    const { sub, ...s } = await summary(join(cards, id), id, site, tag, commit, dist, chain);
    await writeFile(join(out, "c", id + ".json"), JSON.stringify(s, null, 2) + "\n");
    await writeFile(join(out, "c", id + ".expect.json"), JSON.stringify(s.details.expect, null, 2) + "\n");
    await writeFile(join(out, "c", id + ".html"), page({ ...s, sub }));
    index.push({ id, kind: s.kind, decision: s.decision, statement: s.statement, page: s.details.links.page, json: s.details.links.json });
    console.error(`${id}: built`);
  }
  await writeFile(join(out, "c", "index.json"), JSON.stringify({ schema: "dsmack.card-index/2", rule: RULE, verifier: { tag, commit }, cards: index }, null, 2) + "\n");
}
