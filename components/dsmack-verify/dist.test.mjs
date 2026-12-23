// node --test dist.test.mjs: dist/dsmack-verify.mjs is what build.sh makes from the sources now, and, piped into node as the
// proof pages' command does, it verifies the review proof from a local copy of the site, rejects a signature that is not the
// proof key's, and its last line is the result with a receipt block.
import { test } from "node:test";
import assert from "node:assert";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { generateKeyPairSync } from "node:crypto";
import { packDir } from "./bundle.mjs";
import { reviewOf, sign, holds } from "./review.mjs";

const here = new URL(".", import.meta.url).pathname, dist = here + "dist/dsmack-verify.mjs";

test("dist is up to date", () => {
  const out = mkdtempSync(`${tmpdir()}/dist-`) + "/d.mjs";
  execFileSync(here + "build.sh", [out]);
  assert.ok(readFileSync(out).equals(readFileSync(dist)), "run ./build.sh and commit dist/dsmack-verify.mjs");
});

test("holder signatures", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519"), key = publicKey.export({ format: "jwk" }).x;
  const sig = sign(privateKey.export({ format: "pem", type: "pkcs8" }), "a phrase");
  assert.ok(holds(key, "a phrase", sig));
  assert.ok(!holds(key, "another phrase", sig));
  const { prompt } = JSON.parse(readFileSync(here + "proofs/amazon-review-key/request.json"));
  assert.deepEqual(reviewOf(prompt), { item: "SVLING 178Pcs M6 Screws Assortment Kit", key: "ggvwqaKRoVD0lRAy31wliq4KQ_C6JYmbbafFCJkwiU0" });
  assert.equal(reviewOf(prompt.replace("Is ", "Was ")), null);
});

test("the one-liner on the review proof", async () => {
  const tar = Buffer.from(await (await packDir(here + "proofs/amazon-review-key")).arrayBuffer());
  const server = createServer((q, r) => r.end(q.url.endsWith(".tar") ? tar : "{}"));
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  const page = `http://127.0.0.1:${server.address().port}/p/amazon-review-key`;
  const run = (...args) => new Promise((ok) => {
    const p = spawn("node", ["--input-type=module", "-", page, ...args]), out = [];
    p.stdout.on("data", (d) => out.push(d));
    p.on("close", (code) => ok({ code, last: Buffer.concat(out).toString().trim().split("\n").at(-1) }));
    p.stdin.end(readFileSync(dist));
  });
  const good = await run();
  assert.equal(good.code, 0, good.last);
  assert.match(good.last, /^VERIFIED: the holder of key ed25519:ggvwqaKR… bought "SVLING 178Pcs M6 Screws Assortment Kit" on Amazon and has not reviewed it yet\. receipt: block \d+$/);
  const forged = await run("--challenge", "a phrase", "--sig", sign(generateKeyPairSync("ed25519").privateKey.export({ format: "pem", type: "pkcs8" }), "a phrase"));
  assert.equal(forged.code, 1);
  assert.match(forged.last, /^FAILED: the signature does not match the proof's key\. Do not accept this proof\. receipt: block \d+$/);
  server.close();
});
