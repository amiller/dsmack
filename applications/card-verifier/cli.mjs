// The one-file verifier (build.sh bundles this with verify.mjs, attest.mjs, bundle.mjs and review.mjs into dist/dsmack-verify.mjs):
//   node cli.mjs <https://site/c/<id>> [--challenge <phrase> --sig <signature>] [--report]
//   node cli.mjs sign <private.pem> <phrase>          the holder of a review card's key signs a reader's challenge
// It fetches the card bundle /cards/<id>.tar and expectation /c/<id>.expect.json from the page's site, checks the card
// against Base Sepolia, and for a review card the signature too. The last line is the result and ends with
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
const [, site, id] = cmd?.match(/^(https?:\/\/[^/]+)\/c\/([\w.-]+?)(?:\.json|\.html)?\/?$/) ?? [];
must(site, "usage: <card page, e.g. https://dsmack-verify.socrates1024.workers.dev/c/<id>> [--challenge <phrase> --sig <signature>] [--report] | sign <private.pem> <phrase>");
const challenge = flag("--challenge"), sig = flag("--sig");
must(!challenge === !sig, "--challenge and --sig go together");
const get = async (u) => { const r = await fetch(u); must(r.ok, `${u}: HTTP ${r.status}`); return r; };
const summary = await (await get(`${site}/c/${id}.json`)).json(), siteExpect = await (await get(`${site}/c/${id}.expect.json`)).json();
const files = unpack(new Uint8Array(await (await get(`${site}/cards/${id}.tar`)).arrayBuffer()));
const request = JSON.parse(new TextDecoder().decode(files.get("request.json")));
// The last line's sentence comes from the attested question and answer (a review card's names its item and key), so a site
// cannot put other words after VERIFIED; the page's headline is quoted as the site's.
const review = reviewOf(request.prompt ?? "");
must(!challenge || review, "this card names no key, so there is nothing to sign");
const expect = review ? { ...siteExpect, prompt: question(review.item, review.key), answer: "yes", origin: "https://www.amazon.com" } : siteExpect;
const r = await verifyCard(async (n) => { must(files.has(n), `the bundle has no ${n}`); return files.get(n); }, { expect });
const signedOk = challenge ? holds(review.key, challenge, sig) : null;

if (rest.includes("--report")) console.log(text(r), "\n");
console.log(`Card: ${site}/c/${id}`);
if (request.answers) console.log(`Question the model was asked: ${request.prompt}`, `\nIts answer: ${r.verdict.answer} (${r.verdict.run_answers?.filter((a) => a === r.verdict.answer).length} of ${request.runs} runs)`);
console.log(`Card check: ${r.result === "pass" ? `all ${r.counts.passed} checks passed` : headline(r)}.`);
if (review && !challenge) console.log(`Not shown: that whoever sent you this link holds the key. Anyone with the link can show this card. To check that they hold it, send them a phrase you choose, have them sign it (the card page shows the command), and rerun this command with --challenge "<phrase>" --sig <signature>.`);
if (challenge) console.log(signedOk ? `Signature: the key ed25519:${review.key} signed "${challenge}".` : `Signature: INVALID. The signature does not match the card's key ed25519:${review.key} and the phrase "${challenge}".`);

const said = review ? `the holder of key ed25519:${review.key.slice(0, 8)}… bought "${review.item}" on Amazon and has not reviewed it yet${signedOk ? `, and the presenter holds that key (signed "${challenge}")` : ""}.`
  : `${request.answers ? `the model answered "${r.verdict.answer}" to the question printed above` : `the recording of ${r.verdict.recording.snapshots.length} page(s) from ${[...new Set(r.verdict.recording.snapshots.map((x) => x.origin))].join(", ")} was sealed after block ${request.bound_block?.number}`} (the card's page sums it up as "${String(summary.statement).replace(/\s+/g, " ")}").`;
const result = signedOk === false || r.result === "fail" ? "fail" : r.result;
const receipt = `receipt: block ${r.latest ?? "not read"}`;
console.log(result === "pass" ? `VERIFIED: ${said} ${receipt}`
  : result === "fail" ? `FAILED: ${signedOk === false ? "the signature does not match the card's key" : headline(r).replace(/^FAILED at/, "the card failed at")}. Do not accept this card. ${receipt}`
  : `NOT CHECKED: ${headline(r).replace(/^NOT VERIFIED: /, "")}; run the command again. ${receipt}`);
process.exit({ pass: 0, fail: 1, unchecked: 2 }[result]);
