# Show that you bought an item on Amazon, in a review posted anywhere

Amazon marks a review "Verified Purchase" only on Amazon. A review of the same item on a forum or a blog carries
nothing a reader can check, and the only evidence its writer has is the Amazon account itself, which shows their name,
address and every other order. This example turns one purchase into a link that shows that the holder of a key made
for that purchase bought the item and has not reviewed it yet, and nothing else about the account. The writer signs
the review with that key.

Andrew made [this proof](https://dsmack-verify.socrates1024.workers.dev/p/amazon-review-key) for an M6 screw kit
on 21 December 2026. [`signed-review.json`](signed-review.json) is his review, signed with its key.

## Check it

The command only reads: the verifier from GitHub at a fixed tag, the proof, and Base Sepolia.

```sh
curl -fsSL https://raw.githubusercontent.com/amiller/dsmack/dsmack-verify-v1.2.0/components/dsmack-verify/dist/dsmack-verify.mjs \
  | node --input-type=module - https://dsmack-verify.socrates1024.workers.dev/p/amazon-review-key \
    --challenge "$(jq -r .message signed-review.json)" --sig "$(jq -r .sig signed-review.json)"
```

Its last line starts `VERIFIED: the holder of key ed25519:ggvwqaKR… bought "SVLING 178Pcs M6 Screws Assortment Kit" on
Amazon and has not reviewed it yet, and the presenter holds that key`. With one character of the signature changed it
prints FAILED.

## Make one

The steps are the record-then-view flow in [the application README](../../README.md#record-once-present-later),
with Amazon's "Review your purchases" page as the start URL and a key in the question.

1. Make a key for this purchase alone: `openssl genpkey -algorithm ed25519 -out private.pem`.
2. Send the signed-in Amazon tab to the Mac. The sender checks the guest's attestation before it reads any cookie.

   ```sh
   python3 components/tab-teleport/sender/teleport.py --browser chrome --domain amazon.com --url <review page> --emit \
     | ssh <mac> 'umask 077; cat > ~/.dsmack/private-inputs/tab-amazon.json'
   ```

3. Record the page: `dsmack-agent run --record amazon --tools 'Bash(tt:*)' --prompt '<brief>' --out amazon-record`.
   The recording stays encrypted to your key. The public record proof holds amazon.com, the time and the hash `C`.
4. Reveal the lines that list the item, under a question that names the key, and check that nothing else leaked:

   ```sh
   dsmack-agent run --view amazon-record --stage 001/text.txt:145-148 \
     --prompt '<question naming the item and the key>' --answers yes,no,unclear --runs 3 --out amazon-review-key
   dsmack-agent leak amazon-review-key/card.tar --against amazon-record
   ```

5. Sign the review and post it with the proof link:

   ```sh
   curl -fsSL <verifier URL as above> | node --input-type=module - sign private.pem '<review text>'
   ```

## What it does not settle

- The attestation covers the origin, amazon.com, and the start URL is a private input. Lines that read like the
  purchases page, placed on another amazon.com page, would pass.
- One purchase can make any number of proofs with fresh keys.
- The proof is a snapshot of 21 December 2026. The item can be returned or reviewed after.
