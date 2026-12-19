import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sentinel } from "./sentinel.mjs";
import { checkComposeBinding, checkOs } from "../../relay-broker/near-policy.mjs";

const MODEL = "z-ai/glm-5.3-flash", TOKEN = "t".repeat(32);
const requestBytes = Buffer.from(JSON.stringify({ agent: { model: MODEL, max_calls: 2 } }));
const gateway = JSON.parse(readFileSync(new URL("./testdata/near-gateway-20261218.json", import.meta.url))).gateway_attestation;
const quote = gateway.intel_quote, appCompose = gateway.info.tcb_info.app_compose;
const sse = 'data: {"choices":[{"delta":{"content":"ok"}}]}\n\n' +
  'data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":3}}\n\ndata: [DONE]\n\n';

// The two anonymous report reads NearProvider.attest makes; any other fetch would be the sentinel bypassing the check.
function reports(urls) {
  return async (url) => {
    urls.push(String(url));
    assert.match(String(url), /^https:\/\/cloud-api\.near\.ai\/v1\/attestation\/report\?/);
    return Response.json(new URL(url).searchParams.has("model") ? { model_attestations: [{}] } : { gateway_attestation: {} });
  };
}
const checked = (calls) => ({
  modelPublicKey: "k",
  evidence: { report: { recorded: true }, tls: { spki_sha256: "s" },
    gateway: { compose_hash: "g", os_image_hash: "o", tcb_status: "UpToDate" },
    models: [{ signing_address: "0xa", compose_hash: "m", os_image_hash: "o", tcb_status: "UpToDate", gpu_evidence: "verified" }] },
  transport: { fetch: async (url, init) => { calls.push({ url, init }); return new Response(sse, { headers: { "content-type": "text/event-stream" } }); } },
});

async function call(handler, path, body, token = TOKEN) {
  const req = Object.assign((async function* () { yield Buffer.from(body ?? ""); })(),
    { method: "POST", url: path, headers: { authorization: "Bearer " + token } });
  let status, out = "";
  const res = { writeHead(s) { status = s; return this; }, end(b) { out = String(b); }, destroy() { status = "destroyed"; } };
  await handler(req, res);
  return { status, body: out };
}
const chat = JSON.stringify({ model: MODEL, stream: true, messages: [{ role: "user", content: "hi" }] });
const chainEntries = (path) => readFileSync(path, "utf8").trim().split("\n").map((l) => JSON.parse(l));
const pythonVerify = (path, head) => execFileSync("python3", ["-c",
  "import sys; sys.path.insert(0, sys.argv[1]); import dashcam; print(len(dashcam.verify(sys.argv[2], sys.argv[3])))",
  new URL("../dashcam", import.meta.url).pathname, path, head]).toString().trim();

test("a failed attestation check refuses the call, records why, and sends nothing to the model", async () => {
  const chainPath = join(mkdtempSync(join(tmpdir(), "sentinel-")), "chain.jsonl"), urls = [];
  const handler = sentinel({ token: TOKEN, key: "near-key", requestBytes, chainPath, fetcher: reports(urls),
    verify: async () => { throw new Error("refused", { cause: new Error("NEAR policy: unknown gateway mrtd 20038376") }); } });
  const r = await call(handler, "/v1/chat/completions", chat);
  assert.equal(r.status, 502);
  assert.deepEqual(JSON.parse(r.body), { error: { code: "ATTESTATION_INVALID" } });
  assert.equal(urls.length, 2);
  const refused = chainEntries(chainPath).find((e) => e.kind === "attestation-refused");
  assert.equal(refused.meta.code, "ATTESTATION_INVALID");
  assert.equal(refused.meta.reason, "NEAR policy: unknown gateway mrtd 20038376");
  assert.ok(!chainEntries(chainPath).some((e) => e.kind === "request"));
});

test("a recorded NEAR report answering another nonce is refused by the real check before any collateral fetch", async () => {
  const chainPath = join(mkdtempSync(join(tmpdir(), "sentinel-")), "chain.jsonl"), urls = [];
  const recorded = JSON.parse(readFileSync(new URL("../../relay-broker/fixtures/near-report-20261207.json", import.meta.url)));
  const fetcher = async (url) => {
    urls.push(String(url));
    return Response.json(new URL(url).searchParams.has("model")
      ? { model_attestations: recorded.model_attestations } : { gateway_attestation: recorded.gateway_attestation });
  };
  const network = globalThis.fetch;
  globalThis.fetch = async (url) => { throw new Error("network: " + url); };
  try {
    const r = await call(sentinel({ token: TOKEN, key: "near-key", requestBytes, chainPath, fetcher }), "/v1/chat/completions", chat);
    assert.equal(r.status, 502);
  } finally {
    globalThis.fetch = network;
  }
  assert.equal(urls.length, 2);
  const refused = chainEntries(chainPath).find((e) => e.kind === "attestation-refused");
  assert.match(refused.meta.reason, /binding\.nonce_mismatch/);
  assert.ok(!chainEntries(chainPath).some((e) => e.kind === "request"));
});

test("an attested call is encrypted through the transport, counted and chained; the chain verifies in dashcam.py", async () => {
  const chainPath = join(mkdtempSync(join(tmpdir(), "sentinel-")), "chain.jsonl"), calls = [];
  const handler = sentinel({ token: TOKEN, key: "near-key", requestBytes, chainPath, fetcher: reports([]), verify: async () => checked(calls) });
  assert.equal((await call(handler, "/v1/chat/completions", chat)).status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init.headers.authorization, "Bearer near-key");
  assert.deepEqual(JSON.parse(calls[0].init.body).stream_options, { include_usage: true });
  assert.equal((await call(handler, "/v1/chat/completions", chat, "wrong")).status, 401);
  assert.equal((await call(handler, "/v1/chat/completions", chat.replace(MODEL, "openai/gpt-5.5"))).status, 403);
  assert.equal((await call(handler, "/v1/models", "")).status, 404);
  assert.equal((await call(handler, "/v1/chat/completions", chat)).status, 200);
  assert.equal((await call(handler, "/v1/chat/completions", chat)).status, 429);
  assert.equal(calls.length, 2);
  const closed = JSON.parse((await call(handler, "/close", "")).body);
  assert.deepEqual([closed.usage.calls, closed.usage.prompt_tokens, closed.usage.completion_tokens], [2, 22, 6]);
  assert.equal((await call(handler, "/v1/chat/completions", chat)).status, 409);
  const log = chainEntries(chainPath);
  assert.ok(!readFileSync(chainPath, "utf8").includes("near-key"));
  assert.deepEqual(log.map((e) => e.kind).slice(0, 4), ["start", "attestation", "request", "response"]);
  assert.equal(pythonVerify(chainPath, closed.head), String(log.length));
});

test("NEAR's dstack-0.5.15 gateway quote passes the OS and compose checks, and a changed measurement does not", async () => {
  checkOs("gateway", quote);
  await checkComposeBinding(appCompose, quote);
  const flipped = quote.slice(0, 2 * (48 + 136)) + (quote[2 * (48 + 136)] === "0" ? "1" : "0") + quote.slice(2 * (48 + 136) + 1);
  assert.throws(() => checkOs("gateway", flipped), /unknown TDX module|unknown gateway mrtd/);
  assert.throws(() => checkOs("model", quote), /unknown model mrtd 20038376/);
  await assert.rejects(checkComposeBinding(appCompose + " ", quote), /MRCONFIGID does not bind app_compose/);
});
