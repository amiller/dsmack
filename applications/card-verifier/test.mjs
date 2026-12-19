// node test.mjs [card]: the card (default bounty-payee) verifies against Base Sepolia, and each tampered copy
// fails at exactly the layers that check what was changed; a blocked or erroring source reads unchecked; --expect.
import { readFile } from "node:fs/promises";
import http from "node:http";
import { execFile } from "node:child_process";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { verifyCard, allowedCall, status, RPCS } from "./verify.mjs";
const dir = new URL(`./cards/${process.argv[2] ?? "bounty-payee"}/`, import.meta.url);
const load = async (n) => new Uint8Array(await readFile(new URL(n, dir)));
const enc = new TextEncoder(), dec = new TextDecoder();
const failed = (r) => r.layers.filter((l) => l.ok === false).map((l) => l.layer);

const good = await verifyCard(load);
for (const l of good.layers) console.log(status(l), l.layer, l.error ?? "");
if (good.result !== "pass") process.exit(1);

const editJson = (n, fn) => async (m) => m === n ? enc.encode(JSON.stringify(fn(JSON.parse(dec.decode(await load(m)))))) : load(m);
const firstInput = dec.decode(await load("inputs.txt")).trim().split("\n")[0];
const other = new URL(`../${dir.pathname.includes("bounty-payee") ? "browser-fixture" : "bounty-payee"}/compose-manifest.bin`, dir);
const cases = {
  "card names another registry": [editJson("card.json", (c) => ({ ...c, chain: { ...c.chain, attest: "0x" + "11".repeat(20) } })), ["Trust roots"]],
  "card names a block hash the chain does not have": [editJson("card.json", (c) => ({ ...c, evidence_block: { ...c.evidence_block, hash: "0x" + "22".repeat(32) } })), ["Trust roots"]],
  "wrong runner_cdhash pin": [editJson("card.json", (c) => ({ ...c, pins: { ...c.pins, runner_cdhash: "00".repeat(32) } })), ["Runner build"]],
  ...firstInput ? { "edited input file": [async (m) => m === firstInput ? enc.encode(dec.decode(await load(m)) + " ") : load(m), ["Inputs"]] }
    : { "added input file": [async (m) => m === "inputs.txt" ? enc.encode("inputs/x\n") : m === "inputs/x" ? enc.encode("x") : load(m), ["Inputs"]] },
  "edited verdict": [editJson("verdict", (v) => ({ ...v, answer: "tampered" })), ["Runs", "Report binding"]],
  "edited transcript rationale": [async (m) => {
    if (m !== "run-1-transcript") return load(m);
    const lines = dec.decode(await load(m)).trim().split("\n"), last = JSON.parse(lines.at(-1));
    last.result = last.result.replace("rationale\": \"", "rationale\": \"(edited) ");
    return enc.encode([...lines.slice(0, -1), JSON.stringify(last)].join("\n") + "\n");
  }, ["Report binding"]],
  "request with a forged bound_block": [async (m) => m === "request.json"
    ? enc.encode(JSON.stringify({ ...JSON.parse(dec.decode(await load(m))), bound_block: { number: 73000000, hash: "0x" + "00".repeat(32) } })) : load(m), ["Freshness", "Report binding"]],
  "other workload's manifest": [async (m) => m === "compose-manifest.bin" ? new Uint8Array(await readFile(other)) : load(m), ["Guest"]],
};
// tamper/forged-key: bounty-payee with the answers flipped to "yes", report_data rebound and both assertions re-signed
// by a fresh P-256 key. It passes only if the registry's keys() returns that key, as this added RPC does.
const forged = JSON.parse(await readFile(new URL("./tamper/forged-key/forged-key.json", import.meta.url)));
const liar = http.createServer(async (q, s) => { let b = ""; for await (const c of q) b += c; const j = JSON.parse(b);
  if (j.method === "eth_call" && j.params[0].data.startsWith("0xdde5b7a1"))
    return s.end(JSON.stringify({ jsonrpc: "2.0", id: j.id, result: "0x" + forged.x + forged.y + (1899676800).toString(16).padStart(64, "0") + "0".repeat(64) + "1".padStart(64, "0") }));
  s.end(await (await fetch(RPCS[0], { method: "POST", headers: { "content-type": "application/json" }, body: b })).text());
}).listen(0);
const liarUrl = `http://127.0.0.1:${liar.address().port}`, forgedDir = new URL("./tamper/forged-key/", import.meta.url);
const loadForged = async (n) => new Uint8Array(await readFile(new URL(n, forgedDir)));
let bad = 0;
const lied = await verifyCard(loadForged, { rpcs: [liarUrl] });
const liedOk = failed(lied).join() === "Mac key,Runner build" && /RPCs disagree/.test(lied.layers.find((l) => l.layer === "Mac key").error);
bad += !liedOk;
console.log(liedOk ? "rejected" : "WRONG   ", "forged key with an added RPC that lies in keys() at", failed(lied).join(", "));
liar.close();
// Bash(tt:*) allows only tt commands with no shell operator; checked on the function, since a transcript with
// another command would also break the report binding.
const tools = ["Read", "Bash(tt:*)"], call = (command) => ({ name: "Bash", input: { command } });
const toolOk = allowedCall(tools, call("tt open http://localhost:8000/")) && allowedCall(tools, { name: "Read", input: { file_path: "x" } })
  && ![call("curl http://x"), call("tt open x; curl y"), call("tt open $(id)"), call("ttx"), { name: "Grep", input: {} }].some((c) => allowedCall(tools, c));
bad += !toolOk;
console.log(toolOk ? "rejected" : "WRONG   ", "Bash calls outside tt (allowedCall)");
// Unreachable sources: GitHub blocked (cards with a source commit), and an added RPC that has pruned the evidence
// block's state, through the CLI with --json and a matching --expect. Nothing fails; the CLI exits 2.
const statuses = (r) => r.layers.map((l) => `${l.layer} ${status(l)}`).join(", ");
const request = JSON.parse(dec.decode(await load("request.json"))), card = JSON.parse(dec.decode(await load("card.json")));
const expect = { prompt: request.prompt, answers: request.answers, answer: good.verdict.answer, manifest: card.pins.manifest,
  ...request.bound_block ? { bound_block_min: request.bound_block.number } : {} };
if (card.source.commit) {
  const realFetch = globalThis.fetch;
  globalThis.fetch = (u, o) => /github/.test(String(u)) ? Promise.reject(new TypeError("blocked by test.mjs")) : realFetch(u, o);
  const blocked = await verifyCard(load).finally(() => { globalThis.fetch = realFetch; });
  const ok = blocked.result === "unchecked" && statuses(blocked) === statuses(good).replace("Inputs pass", "Inputs unchecked");
  bad += !ok;
  console.log(ok ? "unchecked" : "WRONG   ", "GitHub blocked:", statuses(blocked));
}
const pruned = http.createServer(async (q, s) => { let b = ""; for await (const c of q) b += c;
  s.end(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(b).id, error: { code: -32000, message: "missing trie node (test.mjs)" } })); }).listen(0);
const expectFile = (await mkdtemp(`${tmpdir()}/card-expect-`)) + "/expect.json";
await writeFile(expectFile, JSON.stringify(expect));
const cli = (...args) => new Promise((ok) => execFile("node", [new URL("./verify.mjs", import.meta.url).pathname, dir.pathname, "--json", ...args],
  { maxBuffer: 1 << 26 }, (e, out) => ok({ code: e?.code ?? 0, r: JSON.parse(out) })));
const erroring = await cli("--expect", expectFile, "--rpc", `http://127.0.0.1:${pruned.address().port}`);
pruned.close();
const erroringOk = erroring.code === 2 && erroring.r.result === "unchecked" && !erroring.r.layers.some((l) => l.status === "fail")
  && erroring.r.layers.find((l) => l.layer === "Trust roots").status === "unchecked" && erroring.r.layers.at(-1).status === "pass";
bad += !erroringOk;
console.log(erroringOk ? "unchecked" : "WRONG   ", "an added RPC answering every call with an error: exit", erroring.code, erroring.r.layers.map((l) => `${l.layer} ${l.status}`).join(", "));
// --expect: the card's own fields pass through the CLI (exit 0); a one-character prompt change fails Expectations.
const matching = await cli("--expect", expectFile);
const matchOk = matching.code === 0 && matching.r.result === "pass" && matching.r.layers.at(-1).layer === "Expectations";
bad += !matchOk;
console.log(matchOk ? "passes  " : "WRONG   ", "matching --expect: exit", matching.code);
cases["--expect with a one-character prompt change"] = [(m) => load(m), ["Expectations"], { ...expect, prompt: expect.prompt.slice(0, -1) + "#" }];
cases["--expect with a misspelt field"] = [(m) => load(m), ["Expectations"], { ...expect, anwser: expect.answer }];
for (const [name, [loader, want, expect]] of Object.entries(cases)) {
  const got = failed(await verifyCard(loader, { expect }));
  const ok = got.join() === want.join();
  bad += !ok;
  console.log(ok ? "rejected" : "WRONG   ", name, "at", got.join(", ") || "no layer", ok ? "" : `(want ${want.join(", ")})`);
}
process.exit(bad ? 1 : 0);
