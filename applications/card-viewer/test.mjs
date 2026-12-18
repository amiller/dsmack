// node test.mjs: the bundled card verifies against Base Sepolia, and a changed verdict does not.
import { readFile } from "node:fs/promises";
import { verifyCard } from "./verify.mjs";
const dir = new URL("./cards/bounty-payee/", import.meta.url);
const load = async (n) => new Uint8Array(await readFile(new URL(n, dir)));
const good = await verifyCard(load);
for (const l of good.layers) console.log(l.ok ? "ok  " : "FAIL", l.layer, "-", l.detail);
if (!good.layers.every((l) => l.ok)) process.exit(1);
const bad = await verifyCard(async (n) => n === "verdict" ? new TextEncoder().encode(new TextDecoder().decode(await load(n)).replace('"answer":"no"', '"answer":"yes"').replace(/"no"/g, '"yes"')) : load(n));
if (bad.layers.find((l) => l.layer === "Report").ok) { console.log("tampered verdict passed"); process.exit(1); }
console.log("tampered verdict rejected at Report");
