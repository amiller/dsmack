// ./test.sh runs this: test.mjs for each bundled card, one at a time (sepolia.base.org answers 429 above 25 requests a second).
import { test } from "node:test";
import { execFileSync } from "node:child_process";
import { readdirSync } from "node:fs";
const here = new URL(".", import.meta.url).pathname;
for (const card of readdirSync(here + "cards")) test(card, () => { execFileSync("node", [here + "test.mjs", card], { stdio: "inherit" }); });
