// node --test cards.test.mjs runs this: test.mjs for each bundled card, one at a time (sepolia.base.org answers 429 above 25 requests a second),
// and for a card with an expect.json, the CLI with it exits 0, and 1 with the prompt, answer, bound_block_min or
// record_bound_block_min changed, or with record_bound_block_min left out (a view's bound_block_min alone is its own block).
import { test } from "node:test";
import assert from "node:assert";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
const here = new URL(".", import.meta.url).pathname, tmp = mkdtempSync(`${tmpdir()}/card-expect-`);
const cli = (card, expect) => { writeFileSync(`${tmp}/e.json`, JSON.stringify(expect));
  return spawnSync("node", [here + "verify.mjs", here + "cards/" + card, "--json", "--expect", `${tmp}/e.json`], { maxBuffer: 1 << 26 }).status; };
for (const card of readdirSync(here + "cards")) test(card, () => {
  execFileSync("node", [here + "test.mjs", card], { stdio: "inherit" });
  if (!existsSync(`${here}cards/${card}/expect.json`)) return;
  const expect = JSON.parse(readFileSync(`${here}cards/${card}/expect.json`, "utf8"));
  assert.equal(cli(card, expect), 0);
  for (const change of [{ prompt: expect.prompt + "?" }, { answer: expect.answer === "yes" ? "no" : "yes" }, { bound_block_min: expect.bound_block_min + 1 },
    ...expect.record_bound_block_min ? [{ record_bound_block_min: expect.record_bound_block_min + 1 }, { record_bound_block_min: undefined }] : []])
    assert.equal(cli(card, { ...expect, ...change }), 1, JSON.stringify(change));
});
