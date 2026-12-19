// node test.mjs [card]: the card (default bounty-payee) verifies against Base Sepolia, and each tampered copy
// fails at exactly the layers that check what was changed.
import { readFile } from "node:fs/promises";
import { verifyCard } from "./verify.mjs";
const dir = new URL(`./cards/${process.argv[2] ?? "bounty-payee"}/`, import.meta.url);
const load = async (n) => new Uint8Array(await readFile(new URL(n, dir)));
const enc = new TextEncoder(), dec = new TextDecoder();
const failed = (r) => r.layers.filter((l) => l.ok === false).map((l) => l.layer);

const good = await verifyCard(load);
for (const l of good.layers) console.log(l.ok === true ? "pass" : l.ok === false ? "FAIL" : "fact", l.layer, l.error ?? "");
if (failed(good).length) process.exit(1);

const request = JSON.parse(dec.decode(await load("request.json"))), record = "record" in request, view = "recording" in request;
const editJson = (n, fn) => async (m) => m === n ? enc.encode(JSON.stringify(fn(JSON.parse(dec.decode(await load(m)))))) : load(m);
const card = JSON.parse(dec.decode(await load("card.json")));
// A second record card for the view to be paired with: another recording of the same fixture.
const OTHER_RECORD = "record-fixture-2";
const firstInput = dec.decode(await load("inputs.txt")).trim().split("\n")[0];
const other = new URL(`../${dir.pathname.includes("bounty-payee") ? "browser-fixture" : "bounty-payee"}/compose-manifest.bin`, dir);
const cases = {
  "card names another registry": [editJson("card.json", (c) => ({ ...c, chain: { ...c.chain, attest: "0x" + "11".repeat(20) } })), ["Trust roots"]],
  "card names a block hash the chain does not have": [editJson("card.json", (c) => ({ ...c, evidence_block: { ...c.evidence_block, hash: "0x" + "22".repeat(32) } })), ["Trust roots"]],
  "wrong runner_cdhash pin": [editJson("card.json", (c) => ({ ...c, pins: { ...c.pins, runner_cdhash: "00".repeat(32) } })), ["Runner build"]],
  ...view ? {} : firstInput ? { "edited input file": [async (m) => m === firstInput ? enc.encode(dec.decode(await load(m)) + " ") : load(m), ["Inputs"]] }
    : { "added input file": [async (m) => m === "inputs.txt" ? enc.encode("inputs/x\n") : m === "inputs/x" ? enc.encode("x") : load(m), ["Inputs"]] },
  "edited verdict": [editJson("verdict", (v) => ({ ...v, answer: "tampered" })), [record ? "Recording" : "Runs", "Report binding"]],
  ...record ? {
    "record verdict names another C": [editJson("verdict", (v) => ({ ...v, recording: { ...v.recording, C: "00".repeat(32) } })), ["Report binding"]],
  } : {},
  ...view ? {
    "view over a different recording (request names another C)": [editJson("request.json", (q) => ({ ...q, recording: { ...q.recording, C: "00".repeat(32) } })), ["Recording", "Report binding"]],
    "view naming another record attestation": [editJson("request.json", (q) => ({ ...q, recording: { ...q.recording, record_attestation: "00".repeat(32) } })), ["Recording", "Report binding"]],
    "view paired with another record card": [editJson("card.json", (c) => ({ ...c, record: OTHER_RECORD })), ["Recording"]],
    "record card's C edited": [async (m) => m === `../${card.record}/verdict` ? enc.encode(JSON.stringify({ ...JSON.parse(dec.decode(await load(m))), recording: { C: "00".repeat(32) } })) : load(m), ["Recording"]],
  } : {},
  ...record ? {} : { "edited transcript rationale": [async (m) => {
    if (m !== "run-1-transcript") return load(m);
    const lines = dec.decode(await load(m)).trim().split("\n"), last = JSON.parse(lines.at(-1));
    last.result = last.result.replace("rationale\": \"", "rationale\": \"(edited) ");
    return enc.encode([...lines.slice(0, -1), JSON.stringify(last)].join("\n") + "\n");
  }, ["Report binding"]] },
  "request with a forged bound_block": [async (m) => m === "request.json"
    ? enc.encode(JSON.stringify({ ...JSON.parse(dec.decode(await load(m))), bound_block: { number: 73000000, hash: "0x" + "00".repeat(32) } })) : load(m),
    view ? ["Freshness", "Recording", "Report binding"] : ["Freshness", "Report binding"]],
  "other workload's manifest": [async (m) => m === "compose-manifest.bin" ? new Uint8Array(await readFile(other)) : load(m), ["Guest"]],
};
let bad = 0;
for (const [name, [loader, want]] of Object.entries(cases)) {
  const got = failed(await verifyCard(loader));
  const ok = got.join() === want.join();
  bad += !ok;
  console.log(ok ? "rejected" : "WRONG   ", name, "at", got.join(", ") || "no layer", ok ? "" : `(want ${want.join(", ")})`);
}
process.exit(bad ? 1 : 0);
