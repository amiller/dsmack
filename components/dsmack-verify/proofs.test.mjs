// node --test proofs.test.mjs runs this: test.mjs for each bundled proof, one at a time (sepolia.base.org answers 429 above 25 requests a second),
// and for a proof with an expect.json, the CLI with it exits 0, and 1 with the prompt, answer, bound_block_min or
// record_bound_block_min changed, or with record_bound_block_min left out (a view's bound_block_min alone is its own block).
import { test } from "node:test";
import assert from "node:assert";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
const here = new URL(".", import.meta.url).pathname, tmp = mkdtempSync(`${tmpdir()}/card-expect-`);
const cli = (proof, expect) => { writeFileSync(`${tmp}/e.json`, JSON.stringify(expect));
  return spawnSync("node", [here + "verify.mjs", here + "proofs/" + proof, "--json", "--expect", `${tmp}/e.json`], { maxBuffer: 1 << 26 }).status; };
for (const proof of readdirSync(here + "proofs")) test(proof, () => {
  execFileSync("node", [here + "test.mjs", proof], { stdio: "inherit" });
  if (!existsSync(`${here}proofs/${proof}/expect.json`)) return;
  const expect = JSON.parse(readFileSync(`${here}proofs/${proof}/expect.json`, "utf8"));
  assert.equal(cli(proof, expect), 0);
  for (const change of [{ prompt: expect.prompt + "?" }, { answer: expect.answer === "yes" ? "no" : "yes" }, { bound_block_min: expect.bound_block_min + 1 },
    ...expect.record_bound_block_min ? [{ record_bound_block_min: expect.record_bound_block_min + 1 }, { record_bound_block_min: undefined }] : []])
    assert.equal(cli(proof, { ...expect, ...change }), 1, JSON.stringify(change));
});
