// A card that ties an ed25519 public key to an unreviewed Amazon purchase, and the holder's signature that presents it.
//   node review.mjs sign <private.pem> <message>                      the holder signs a challenge or a review text
//   node review.mjs check <card.tar URL> --message <m> --sig <s>       exit 0: the card verifies, its question is question()
//                                                                     for the key and item it names, the answer is yes, and
//                                                                     the key signed the message
// The card's question is question(item, key) exactly, so the attestation binds the item and the key. Without a signature
// the card is a bearer document: anyone with the link can show it. A signature on a fresh challenge shows the presenter
// holds the key.
import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { readFile } from "node:fs/promises";
import { verifyCard, headline } from "./verify.mjs";
import { unpack } from "./bundle.mjs";

export const question = (item, key) => `These lines are from Amazon's "Review your purchases" page, which lists items bought on the signed-in account that it has not reviewed yet. Is "${item}" listed there? If yes, this card authorizes the public key ed25519:${key} to review "${item}" as its buyer.`;
const PARSE = /^These lines are from Amazon's "Review your purchases" page, .* Is "(.+)" listed there\? If yes, this card authorizes the public key ed25519:([A-Za-z0-9_-]{43}) to review /;
const signed = (m) => Buffer.from("dsmack.holder/1\n" + m);

export async function check(bundle, message, sig) {
  const files = unpack(bundle), request = JSON.parse(new TextDecoder().decode(files.get("request.json")));
  const [, item, key] = request.prompt.match(PARSE) ?? [];
  if (!item || request.prompt !== question(item, key)) throw new Error("the card's question is not a review-eligibility question for a key");
  const ok = verify(null, signed(message), createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key }, format: "jwk" }), Buffer.from(sig, "base64url"));
  const r = await verifyCard(async (n) => { if (!files.has(n)) throw new Error(`the bundle has no ${n}`); return files.get(n); },
    { expect: { prompt: question(item, key), answer: "yes", origin: "https://www.amazon.com" } });
  return { item, key, ok, r };
}

if (process.argv[1] && import.meta.url === (await import("node:url")).pathToFileURL(process.argv[1]).href) {
  const [cmd, ...a] = process.argv.slice(2), flag = (k) => a[a.indexOf(k) + 1];
  if (cmd === "sign") {
    console.log(sign(null, signed(a[1]), createPrivateKey(await readFile(a[0]))).toString("base64url"));
  } else if (cmd === "check") {
    const res = await fetch(a[0]);
    if (!res.ok) throw new Error(`${a[0]}: HTTP ${res.status}`);
    const { item, key, ok, r } = await check(new Uint8Array(await res.arrayBuffer()), flag("--message"), flag("--sig"));
    const pass = r.result === "pass" && ok;
    console.log(pass ? `VERIFIED: the holder of key ed25519:${key} can review "${item}" on Amazon (an attested run found it in the account's purchases, not yet reviewed). Signed message: "${flag("--message")}".`
      : `NOT VERIFIED: card ${headline(r)}; holder signature ${ok ? "valid" : "INVALID"}.`);
    console.log("Not shown: whose Amazon account it is, or that one purchase was tied to only this key.");
    process.exit(pass ? 0 : r.result === "unchecked" && ok ? 2 : 1);
  } else throw new Error("usage: node review.mjs sign <private.pem> <message> | check <card.tar URL> --message <m> --sig <s>");
}
