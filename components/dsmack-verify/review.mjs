// A proof that ties an ed25519 public key to an unreviewed Amazon purchase, and the holder's signature that presents it.
// The proof's question is question(item, key) exactly, so the attestation binds the item and the key. Without a signature
// the proof is a bearer document: anyone with the link can show it. A signature on a fresh challenge shows the presenter
// holds the key. cli.mjs uses these: `sign <private.pem> <phrase>` and `<proof page> --challenge <phrase> --sig <sig>`.
import { createPrivateKey, createPublicKey, sign as edSign, verify } from "node:crypto";

// "this card authorizes" is the attested wording of existing questions and must stay byte for byte.
export const question = (item, key) => `These lines are from Amazon's "Review your purchases" page, which lists items bought on the signed-in account that it has not reviewed yet. Is "${item}" listed there? If yes, this card authorizes the public key ed25519:${key} to review "${item}" as its buyer.`;
const PARSE = /^These lines are from Amazon's "Review your purchases" page, .* Is "(.+)" listed there\? If yes, this card authorizes the public key ed25519:([A-Za-z0-9_-]{43}) to review /;
const signed = (m) => Buffer.from("dsmack.holder/1\n" + m);

// The item and key a proof's question names, or null when it is not a review question.
export function reviewOf(prompt) {
  const [, item, key] = prompt.match(PARSE) ?? [];
  return item && prompt === question(item, key) ? { item, key } : null;
}
export const holds = (key, message, sig) =>
  verify(null, signed(message), createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key }, format: "jwk" }), Buffer.from(sig, "base64url"));
export const sign = (pem, message) => edSign(null, signed(message), createPrivateKey(pem)).toString("base64url");
