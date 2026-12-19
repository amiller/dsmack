// The audit turn's model sentinel (README.md). It forwards the agent's chat calls to NEAR AI Cloud only after
// relay-broker's NEAR check accepts the gateway's and the model's attestation, encrypts each call to the attested
// model key, injects the NEAR key, and appends every request, response, attestation and refusal to the chain.
import { createServer } from "node:http";
import { appendFileSync, readFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { registerHooks } from "node:module";

// relay-broker's modules import the SDK as Deno's `npm:@nearai/inference-sdk@0.2.0/node`; this package's lockfile pins 0.2.0.
registerHooks({ resolve: (specifier, context, next) => specifier === "npm:@nearai/inference-sdk@0.2.0/node"
  ? next("@nearai/inference-sdk/node", { ...context, parentURL: import.meta.url }) : next(specifier, context) });
const { NearProvider } = await import("../../relay-broker/near.mjs");
const { verifyNearAttestation } = await import("../../relay-broker/near-attestation.mjs");

export const BASE = "https://cloud-api.near.ai";
const GENESIS = "0".repeat(64);
const sorted = (v) => Array.isArray(v) ? v.map(sorted)
  : v && typeof v === "object" ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v;
// dashcam.py's canonical form: Python json.dumps(sort_keys=True, separators=(',', ':')) with ASCII escapes.
export const canonical = (v) => JSON.stringify(sorted(v))
  .replace(/[\u0080-\uffff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));

// The dashcam chain format (../dashcam/dashcam.py), with this process as its only writer.
export function chain(path) {
  let seq = 0, prev = GENESIS, closed = false;
  return {
    append(src, kind, data = Buffer.alloc(0), meta = {}) {
      if (closed) throw new Error("chain is closed");
      const entry = { seq, t: Date.now() / 1000, src, kind, meta, data: Buffer.from(data).toString("base64"), prev };
      appendFileSync(path, canonical(entry) + "\n");
      prev = createHash("sha256").update(canonical(entry)).digest("hex");
      seq += 1;
      closed = kind === "close";
      return prev;
    },
  };
}

export function usageOf(body, type) {
  const events = type?.startsWith("text/event-stream")
    ? body.toString().split("\n").filter((l) => l.startsWith("data: {")).map((l) => JSON.parse(l.slice(6)))
    : [JSON.parse(body)];
  const usage = events.map((e) => e.usage).filter(Boolean).pop();
  if (!usage) throw new Error("response carries no usage");
  return { prompt_tokens: usage.prompt_tokens, completion_tokens: usage.completion_tokens };
}

const summary = ({ evidence }) => ({
  gateway: { compose_hash: evidence.gateway.compose_hash, os_image_hash: evidence.gateway.os_image_hash,
    tcb_status: evidence.gateway.tcb_status, tls_spki_sha256: evidence.tls.spki_sha256 },
  models: evidence.models.map((m) => ({ signing_address: m.signing_address, compose_hash: m.compose_hash,
    os_image_hash: m.os_image_hash, tcb_status: m.tcb_status, gpu_evidence: m.gpu_evidence })),
});

// requestBytes: the audit request (TURN). verify and fetcher are relay-broker's NEAR check and fetch unless a test injects them.
export function sentinel({ token, key, requestBytes, chainPath, verify = verifyNearAttestation, fetcher = fetch }) {
  const request = JSON.parse(requestBytes);
  let reason;
  const provider = new NearProvider({ baseUrl: BASE, fetcher, verifyAttestation: async (a) => {
    try { return await verify(a); } catch (e) { reason = String(e.cause?.message ?? e.message); throw e; }
  } });
  const log = chain(chainPath), model = request.agent.model, maxCalls = request.agent.max_calls;
  const totals = { calls: 0, prompt_tokens: 0, completion_tokens: 0 };
  let attested, closed = false;
  log.append("sentinel", "start", Buffer.alloc(0), { request_sha256: createHash("sha256").update(requestBytes).digest("hex"), model });
  const reply = (res, status, body) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
  const refuse = (res, status, code, meta = {}) => {
    log.append("sentinel", "refused", Buffer.alloc(0), { code, ...meta });
    reply(res, status, { error: { code } });
  };
  async function attest() {
    const nonce = randomBytes(32).toString("hex");
    try {
      reason = undefined;
      attested = await provider.attest({ model, nonce });
    } catch (e) {
      log.append("sentinel", "attestation-refused", Buffer.alloc(0), { model, nonce, code: e.code, reason: reason ?? null });
      throw e;
    }
    attested.summary = summary(attested);
    log.append("sentinel", "attestation", Buffer.from(JSON.stringify(attested.evidence.report)), { model, nonce, ...attested.summary });
  }
  const handle = async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks);
    if (req.headers.authorization !== "Bearer " + token) return refuse(res, 401, "TOKEN");
    if (closed) return reply(res, 409, { error: { code: "CLOSED" } });
    if (req.method === "POST" && req.url === "/close") {
      closed = true;
      const usage = { model, ...totals, attestation: attested?.summary ?? null };
      return reply(res, 200, { head: log.append("sentinel", "close", Buffer.alloc(0), usage), usage });
    }
    if (req.method !== "POST" || req.url !== "/v1/chat/completions") return refuse(res, 404, "PATH", { method: req.method, path: req.url });
    const body = JSON.parse(raw);
    if (body.model !== model) return refuse(res, 403, "MODEL", { model: String(body.model) });
    if (totals.calls >= maxCalls) return refuse(res, 429, "CALL_BUDGET");
    if (body.stream) body.stream_options = { ...body.stream_options, include_usage: true };
    try {
      if (!attested) await attest();
    } catch {
      return reply(res, 502, { error: { code: "ATTESTATION_INVALID" } });
    }
    req.call = totals.calls += 1;
    const sent = JSON.stringify(body);
    log.append("agent", "request", Buffer.from(sent), { call: totals.calls, model });
    const response = await attested.transport.fetch(BASE + "/v1/chat/completions", {
      method: "POST", body: sent, signal: AbortSignal.timeout(300000),
      headers: { authorization: "Bearer " + key, "content-type": "application/json", "accept-encoding": "identity" } });
    const out = Buffer.from(await response.arrayBuffer()), type = response.headers.get("content-type");
    const usage = response.ok ? usageOf(out, type) : null;
    if (usage) { totals.prompt_tokens += usage.prompt_tokens; totals.completion_tokens += usage.completion_tokens; }
    log.append("near", "response", out, { call: totals.calls, status: response.status, usage });
    res.writeHead(response.status, { "content-type": type ?? "application/json" }).end(out);
  };
  // Errors go to the chain, which is encrypted; stderr is captured in the clear (ADR 0004).
  return (req, res) => handle(req, res).catch((e) => {
    log.append("sentinel", "error", Buffer.alloc(0), { call: req.call ?? null, error: String(e.message) });
    console.error("sentinel: error recorded in the chain");
    res.destroy();
  });
}

if (import.meta.main) {
  const arg = (name) => process.argv[process.argv.indexOf(name) + 1];
  const key = readFileSync(Number(arg("--credential-fd")), "utf8").trim();
  const requestBytes = Buffer.from(process.env.TURN, "base64");
  createServer(sentinel({ token: arg("--token"), key, requestBytes, chainPath: arg("--chain") })).listen(Number(arg("--port")), "0.0.0.0");
}
