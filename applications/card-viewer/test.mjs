// node test.mjs [card]: the bundled card (default bounty-payee) verifies against Base Sepolia, and a changed verdict does not.
import { readFile } from "node:fs/promises";
import { verifyCard } from "./verify.mjs";
const dir = new URL(`./cards/${process.argv[2] ?? "bounty-payee"}/`, import.meta.url);
const load = async (n) => new Uint8Array(await readFile(new URL(n, dir)));
const good = await verifyCard(load);
for (const l of good.layers) console.log(l.ok ? "ok  " : "FAIL", l.layer, "-", l.detail);
if (!good.layers.every((l) => l.ok)) process.exit(1);
const tamper = (raw) => new TextEncoder().encode(JSON.stringify({ ...JSON.parse(new TextDecoder().decode(raw)), answer: "tampered" }));
const bad = await verifyCard(async (n) => n === "verdict" ? tamper(await load(n)) : load(n));
if (bad.layers.find((l) => l.layer === "Report").ok) { console.log("tampered verdict passed"); process.exit(1); }
console.log("tampered verdict rejected at Report");
