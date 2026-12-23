// The dsmack guest Attest and App Attest assertion checks, vendored from dsmack
// dstack-compat/secret-release/policy.mjs at d399e790c9d11d9acda07ff7cb162d538027e0bb.
// Changes from there:
// - checkAssertion takes the key, validation category and an rpIdHash reader as arguments (verify.mjs reads them from
//   several RPCs at the proof's evidence block) and returns the CDHash and counter. The enrollment and expiry check
//   (now with the root's ROOT_NOT_AFTER) is verify.mjs's Mac key layer; the canary check is its Canary layer.
// - decodeAttestation returns the event names (`events`) in place of system_events.
// - must() errors carry no "refused: " prefix.
// - Removed: requestBinding, check, seal, open, p256Key, release, rpcChain and the secret-key constants; unpack,
//   cbor and authData are no longer exported.
const enc = new TextEncoder(), subtle = crypto.subtle;
export const ATTEST_DOMAIN = "dsmack.appattest.guest-attest/1", SYSTEM_READY = "system-ready";
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (s) => {
  if (!/^([0-9a-f]{2})*$/.test(s)) throw new Error("not lowercase hex");
  return Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
};
export const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
export const sha256 = async (b) => new Uint8Array(await subtle.digest("SHA-256", b));
export const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const be32 = (n) => Uint8Array.of(n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255);
export const must = (c, m) => { if (!c) throw new Error(m); };

// MessagePack, the subset guest_attest.pack writes.
function unpack(b, i = 0) {
  const t = b[i], dv = new DataView(b.buffer, b.byteOffset);
  if (t < 0x80) return [t, i + 1];
  if (t === 0xcc) return [b[i + 1], i + 2];
  if ((t >= 0xa0 && t <= 0xbf) || t === 0xd9 || t === 0xda) {
    const [n, s] = t === 0xd9 ? [b[i + 1], i + 2] : t === 0xda ? [dv.getUint16(i + 1), i + 3] : [t & 31, i + 1];
    return [new TextDecoder("utf-8", { fatal: true }).decode(b.subarray(s, s + n)), s + n];
  }
  if ((t >= 0x80 && t <= 0x9f) || t === 0xdc || t === 0xde) {
    const map = t < 0x90 || t === 0xde, [n, s] = t < 0xa0 ? [t & 15, i + 1] : [dv.getUint16(i + 1), i + 3];
    const out = [];
    let p = s;
    for (let k = 0; k < (map ? 2 * n : n); k++) { const [x, q] = unpack(b, p); out.push(x); p = q; }
    return [map ? Object.fromEntries(out.flatMap((x, k) => k % 2 ? [] : [[x, out[k + 1]]])) : out, p];
  }
  throw new Error("unsupported MessagePack type " + t);
}

// CBOR, the definite-length subset App Attest uses (uint, bytes, text, array, map).
function cbor(b, i = 0) {
  const major = b[i] >> 5, ai = b[i] & 31, dv = new DataView(b.buffer, b.byteOffset);
  must(ai < 27, "CBOR length");
  let [n, p] = ai < 24 ? [ai, i + 1] : ai === 24 ? [b[i + 1], i + 2] : ai === 25 ? [dv.getUint16(i + 1), i + 3] : [dv.getUint32(i + 1), i + 5];
  if (major === 0) return [n, p];
  if (major === 2) return [b.slice(p, p + n), p + n];
  if (major === 3) return [new TextDecoder("utf-8", { fatal: true }).decode(b.subarray(p, p + n)), p + n];
  must(major === 4 || major === 5, "CBOR type");
  const out = major === 5 ? new Map() : [];
  for (let k = 0; k < n; k++) {
    const [x, q] = cbor(b, p);
    if (major === 4) { out.push(x); p = q; continue; }
    const [v, r] = cbor(b, q);
    must(!out.has(x), "CBOR duplicate key");
    out.set(x, v); p = r;
  }
  return [out, p];
}
const whole = (f, b) => { const [v, p] = f(b); must(p === b.length, "trailing bytes"); return v; };

// guest_attest.verify: decode, replay the event head, rebuild the client data hash.
export async function decodeAttestation(blob) {
  const a = whole(unpack, blob), s = a.stack.data, pd = a.platform.data;
  must(a.version === 1 && a.platform.kind === "apple-app-attest" && a.stack.kind === "dsmack", "not a dsmack apple-app-attest v1 attestation");
  const events = s.events.map((e) => [e.event, Uint8Array.from(atob(e.payload), (c) => c.charCodeAt(0))]);
  must(events.filter(([n]) => n === SYSTEM_READY).length === 1 && events.at(-1)[0] === SYSTEM_READY && !events.at(-1)[1].length,
    "event log must end in its only system-ready");
  let head = new Uint8Array(32);
  for (const [n, p] of events) head = await sha256(cat(head, await sha256(cat(be32(n.length), enc.encode(n), be32(p.length), p))));
  const f = Object.fromEntries(["os_image_hash", "manifest_sha256", "run", "caller", "report_data"].map((k) => [k, Uint8Array.from(s[k])]));
  must(["os_image_hash", "manifest_sha256", "run", "caller"].every((k) => f[k].length === 32) && f.report_data.length === 64, "field lengths");
  const cd = cat(enc.encode(ATTEST_DOMAIN), f.os_image_hash, f.manifest_sha256, f.run, head, f.caller, f.report_data);
  return { ...f, head, events: events.map(([n]) => n), key_id: Uint8Array.from(pd.key_id),
    assertion: Uint8Array.from(pd.assertion), client_data_hash: await sha256(cd) };
}

// AppleAuthData.check for an assertion: rpIdHash, flags, counter and the three Apple extensions.
function authData(auth, category) {
  must(auth.length >= 37 && auth.length <= 1024, "auth size");
  must((auth[32] & 0x3e) === 0 && auth[32] & 0x80, "auth flags");
  const ext = whole(cbor, auth.subarray(37)), le = (v) => v[0] | v[1] << 8 | v[2] << 16 | v[3] << 24;
  must(ext instanceof Map && [...ext.keys()].every((k) => ["apple_cd_hash_hash_01", "apple_cd_hash_type_01",
    "apple_validation_category_01", "apple_bundle_version_01"].includes(k)), "unknown extension");
  const cdhash = ext.get("apple_cd_hash_hash_01"), type = ext.get("apple_cd_hash_type_01"), cat_ = ext.get("apple_validation_category_01");
  must(cdhash?.length === 32 && type?.length === 1 && type[0] === 2, "CDHash");
  must(cat_?.length === 4 && (le(cat_) === category || [3, 6].includes(category) && [3, 6].includes(le(cat_))), "validation category");
  return { rp: auth.slice(0, 32), counter: new DataView(auth.buffer, auth.byteOffset).getUint32(33), cdhash };
}

function derToRaw(d) {
  must(d[0] === 0x30 && d[1] === d.length - 2 && d[2] === 2, "DER signature");
  const int = (i) => { const n = d[i + 1], v = d.subarray(i + 2, i + 2 + n); must(d[i] === 2 && n <= 33, "DER integer"); return [v.subarray(Math.max(0, n - 32)), i + 2 + n]; };
  const [r, i] = int(2), [s, j] = int(i);
  must(j === d.length, "DER trailing");
  return cat(new Uint8Array(32 - r.length), r, new Uint8Array(32 - s.length), s);
}

// The assertion over clientDataHash by key `k` (AppleAttestRegistryV1.keys): App Attest category, the CDHash's
// rpIdHash in CDRegistry, the counter above the registry's, the P-256 signature. `rpIdHash` reads CDRegistry.
export async function checkAssertion(assertion, clientDataHash, k, category, rpIdHash) {
  const m = whole(cbor, assertion), auth = m.get("authenticatorData");
  const ad = authData(auth, category);
  must(!eq(ad.rp, new Uint8Array(32)) && eq(await rpIdHash(ad.cdhash), ad.rp), `CDHash ${hex(ad.cdhash)} is not the approved CDRegistry build`);
  must(ad.counter > k.counter, `assertion counter ${ad.counter} is not above the registry's ${k.counter}`);
  const pub = await subtle.importKey("raw", cat(Uint8Array.of(4), k.x, k.y), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  must(await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, derToRaw(m.get("signature")), await sha256(cat(auth, clientDataHash))),
    "assertion signature does not verify");
  return { cdhash: hex(ad.cdhash), counter: ad.counter };
}
