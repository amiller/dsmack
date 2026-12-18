// Checks an agent-check card layer by layer; shared by index.html and test.mjs.
import { decodeAttestation, checkAssertion, rpcChain, sha256, hex, cat } from "../../dstack-compat/secret-release/policy.mjs";

const enc = new TextEncoder();
// Python's json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=False), as turn.canonical.
const canonical = (v) => v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canonical).join(",") + "]"
  : "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

export async function verifyCard(load, now = Date.now()) {
  const card = JSON.parse(new TextDecoder().decode(await load("card.json")));
  const f = Object.fromEntries(await Promise.all(["request.json", "verdict", "attestation", "compose-manifest.bin",
    "launch-client-data.bin", "launch-assertion.cbor", "run-1-transcript", "run-2-transcript", "run-3-transcript"]
    .map(async (n) => [n, await load(n)])));
  const request = JSON.parse(new TextDecoder().decode(f["request.json"])), verdict = JSON.parse(new TextDecoder().decode(f.verdict));
  const compose = JSON.parse(new TextDecoder().decode(f["compose-manifest.bin"]));
  const layers = [], step = async (layer, what, fn) => {
    try { layers.push({ layer, what, ok: true, detail: await fn() }); } catch (e) { layers.push({ layer, what, ok: false, detail: String(e.message || e) }); }
  };
  const must = (ok, m) => { if (!ok) throw new Error(m); };
  const a = await decodeAttestation(f.attestation);
  const chain = rpcChain(card.chain.rpc, card.chain.attest, card.chain.canary);
  const transcripts = await Promise.all([1, 2, 3].map((i) => sha256(f[`run-${i}-transcript`])));

  await step("Answer", "The verdict is the unanimous answer of the runs and in the allowed set", () => {
    must(request.answers.includes(verdict.answer), "answer outside the request's enum");
    must(verdict.run_answers.length === request.runs && verdict.run_answers.every((x) => x === verdict.answer), "runs disagree");
    return `${verdict.answer}: runs ${verdict.run_answers.join(", ")}`;
  });
  await step("Agent", "The model that replied is the one the request pinned", () => {
    must(verdict.observed_models.length === 1 && verdict.observed_models[0] === request.agent.model, "observed model differs");
    return `${request.agent.model}, Claude Code ${request.agent.cli_version} (sha256 ${request.agent.cli_sha256.slice(0, 12)}…), tools ${request.agent.tools.join(", ")}`;
  });
  await step("Report", "report_data commits to the request, the three transcripts and the verdict", async () => {
    const report = await sha256(enc.encode(canonical({ schema: "dsmack-agent-turn-report/1", request: hex(await sha256(f["request.json"])),
      patch: null, transcripts: transcripts.map(hex), verdict: hex(await sha256(f.verdict)), dashcam: null, state_out: null })));
    must(eq(a.report_data, cat(report, new Uint8Array(32))), "report_data does not bind these files");
    return hex(report);
  });
  await step("Guest", "The attestation is for the pinned image and manifest, this launch and the agent service", async () => {
    must(hex(a.os_image_hash) === card.pins.os_image, "OS image differs from the card");
    must(hex(a.manifest_sha256) === card.pins.manifest && hex(await sha256(f["compose-manifest.bin"])) === card.pins.manifest, "manifest differs");
    must(eq(a.run, await sha256(f["launch-client-data.bin"])), "attestation is not from this launch");
    const [service] = Object.keys(JSON.parse(compose.docker_compose_file).services);
    must(eq(a.caller, await sha256(enc.encode(service))), "caller is not the workload service");
    return `image ${card.pins.os_image.slice(0, 12)}…, manifest ${card.pins.manifest.slice(0, 12)}…, service "${service}", event log head ${hex(a.head).slice(0, 12)}…`;
  });
  await step("Mac key", `The App Attest key is enrolled in AppleAttestRegistryV1 on ${card.chain.name}`, async () => {
    const k = await chain.key(a.key_id);
    must(k.enrolled && now / 1000 <= k.expires, "key not enrolled or expired");
    return `key ${hex(a.key_id).slice(0, 12)}…, enrolled until ${new Date(k.expires * 1000).toISOString().slice(0, 10)}`;
  });
  await step("Runner", "The assertion's CDHash is the registered runner build; its signature covers this attestation; the canary has not burned it", async () => {
    await checkAssertion(a, chain, now);
    return "the assertion's CDHash resolves to an approved build in CDRegistry; the P-256 signature over the guest statement verifies; counter above the on-chain counter";
  });
  await step("Launch", "The same key signed the launch that this attestation names", async () => {
    await checkAssertion({ ...a, assertion: f["launch-assertion.cbor"], client_data_hash: await sha256(f["launch-client-data.bin"]) }, chain, now);
    return `launch client data ${hex(a.run).slice(0, 12)}…`;
  });
  return { card, request, verdict, layers, files: f };
}
