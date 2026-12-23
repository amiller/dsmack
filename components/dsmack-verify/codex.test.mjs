// The Codex readers on fixtures: `codex exec --json` transcripts of codex-cli 0.177.4 against a local mock, and dashcam
// chains the sentinel wrote with --models-only (served: three calls of the e2e mock run; reroute: dashcam testdata).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { readCodexTranscript, modelCalls } from "./verify.mjs";
const at = (p) => new URL(p, import.meta.url);
const bytes = async (p) => new Uint8Array(await readFile(at(p)));

test("a Codex transcript gives its last answer and its reroute notices", async () => {
  const ok = readCodexTranscript(await bytes("../../applications/agent-turns/testdata/codex/codex-exec.jsonl"));
  assert.deepEqual([ok.completed, JSON.parse(ok.answer).answer, ok.reroutes, ok.calls], [true, "yes", [], []]);
  const rr = readCodexTranscript(await bytes("../../applications/agent-turns/testdata/codex/codex-exec-reroute.jsonl"));
  assert.deepEqual([rr.completed, JSON.parse(rr.answer).answer, rr.reroutes], [true, "yes", ["model rerouted: gpt-6.2-sol -> gpt-5.2 (HighRiskCyberActivity)"]]);
});

for (const name of ["served", "reroute"]) test(`the ${name} chain's model calls are dashcam.py models'`, async () => {
  const head = (await readFile(at(`testdata/codex/${name}-head`), "utf8")).trim();
  const python = execFileSync("python3", [at("../../applications/agent-turns/dashcam/dashcam.py").pathname, "models", at(`testdata/codex/${name}-chain`).pathname], { encoding: "utf8" })
    .trim().split("\n").map((l) => JSON.parse(l));
  assert.deepEqual(await modelCalls(await bytes(`testdata/codex/${name}-chain`), head), python);
});

test("an edited chain or another head fails", async () => {
  const raw = await bytes("testdata/codex/reroute-chain"), head = (await readFile(at("testdata/codex/reroute-head"), "utf8")).trim();
  await assert.rejects(modelCalls(raw, "0".repeat(64)), /does not hash to the declared head/);
  const edited = new TextEncoder().encode(new TextDecoder().decode(raw).replace("gpt-5.2", "gpt-6.2"));
  await assert.rejects(modelCalls(edited, head), /chain breaks at entry/);
});
