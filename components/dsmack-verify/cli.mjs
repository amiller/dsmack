// The one-file verifier (build.sh bundles this with verify.mjs, attest.mjs, bundle.mjs and review.mjs into dist/dsmack-verify.mjs):
//   node cli.mjs <https://site/p/<id>> [--challenge <phrase> --sig <signature>] [--report]
//   node cli.mjs sign <private.pem> <phrase>          the holder of a review proof's key signs a reader's challenge
// It fetches the proof bundle /proofs/<id>.tar and expectation /p/<id>.expect.json from the page's site, checks the proof
// against Base Sepolia, and for a review proof the signature too. The last line is the result and ends with
// "receipt: block N", the latest Base Sepolia block the check read. Exit 0 verified, 1 failed, 2 could not check (retry).
import { readFile } from "node:fs/promises";
import { verifyCard, headline, text } from "./verify.mjs";
import { must } from "./attest.mjs";
import { unpack } from "./bundle.mjs";
import { reviewOf, question, holds, sign } from "./review.mjs";

const [cmd, ...rest] = process.argv.slice(2), flag = (k) => rest.includes(k) ? rest[rest.indexOf(k) + 1] : undefined;
if (cmd === "sign") {
  must(rest.length === 2, "usage: sign <private.pem> <phrase>");
  console.log(sign(await readFile(rest[0]), rest[1]));
  process.exit(0);
}
const [, site, id] = cmd?.match(/^(https?:\/\/[^/]+)\/p\/([\w.-]+?)(?:\.json|\.html)?\/?$/) ?? [];
must(site, "usage: <proof page, e.g. https://dsmack-verify.socrates1024.workers.dev/p/<id>> [--challenge <phrase> --sig <signature>] [--report] | sign <private.pem> <phrase>");
const challenge = flag("--challenge"), sig = flag("--sig");
must(!challenge === !sig, "--challenge and --sig go together");
const get = async (u) => { const r = await fetch(u); must(r.ok, `${u}: HTTP ${r.status}`); return r; };
const summary = await (await get(`${site}/p/${id}.json`)).json(), siteExpect = await (await get(`${site}/p/${id}.expect.json`)).json();
const files = unpack(new Uint8Array(await (await get(`${site}/proofs/${id}.tar`)).arrayBuffer()));
const request = JSON.parse(new TextDecoder().decode(files.get("request.json")));
// The last line's sentence comes from the attested question and answer (a review proof's names its item and key), so a site
// cannot put other words after VERIFIED; the page's headline is quoted as the site's.
const review = reviewOf(request.prompt ?? "");
must(!challenge || review, "this proof names no key, so there is nothing to sign");
const expect = review ? { ...siteExpect, prompt: question(review.item, review.key), answer: "yes", origin: "https://www.amazon.com" } : siteExpect;
const r = await verifyCard(async (n) => { must(files.has(n), `the bundle has no ${n}`); return files.get(n); }, { expect });
const signedOk = challenge ? holds(review.key, challenge, sig) : null;

if (rest.includes("--report")) console.log(text(r), "\n");
console.log(`Proof: ${site}/p/${id}`);
if (request.answers) console.log(`Question the model was asked: ${request.prompt}`, `\nIts answer: ${r.verdict.answer} (${r.verdict.run_answers?.filter((a) => a === r.verdict.answer).length} of ${request.runs} runs)`);
console.log(`Proof check: ${r.result === "pass" ? `all ${r.counts.passed} checks passed` : headline(r)}.`);
if (review && !challenge) console.log(`Not shown: that whoever sent you this link holds the key. Anyone with the link can show this proof. To check that they hold it, send them a phrase you choose, have them sign it (the proof page shows the command), and rerun this command with --challenge "<phrase>" --sig <signature>.`);
if (challenge) console.log(signedOk ? `Signature: the key ed25519:${review.key} signed "${challenge}".` : `Signature: INVALID. The signature does not match the proof's key ed25519:${review.key} and the phrase "${challenge}".`);

const said = review ? `the holder of key ed25519:${review.key.slice(0, 8)}… bought "${review.item}" on Amazon and has not reviewed it yet${signedOk ? `, and the presenter holds that key (signed "${challenge}")` : ""}.`
  : `${request.answers ? `the model answered "${r.verdict.answer}" to the question printed above` : `the recording of ${r.verdict.recording.snapshots.length} page(s) from ${[...new Set(r.verdict.recording.snapshots.map((x) => x.origin))].join(", ")} was sealed after block ${request.bound_block?.number}`} (the proof's page sums it up as "${String(summary.statement).replace(/\s+/g, " ")}").`;
const result = signedOk === false || r.result === "fail" ? "fail" : r.result;
const receipt = `receipt: block ${r.latest ?? "not read"}`;
console.log(result === "pass" ? `VERIFIED: ${said} ${receipt}`
  : result === "fail" ? `FAILED: ${signedOk === false ? "the signature does not match the proof's key" : headline(r).replace(/^FAILED at/, "the proof failed at")}. Do not accept this proof. ${receipt}`
  : `NOT CHECKED: ${headline(r).replace(/^NOT VERIFIED: /, "")}; run the command again. ${receipt}`);
process.exit({ pass: 0, fail: 1, unchecked: 2 }[result]);
