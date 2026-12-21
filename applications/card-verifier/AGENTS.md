# Checking a dsmack card, for agents

A card page is a claim. Report a card as verified only if you ran verify.command, and quote its receipt line; if you cannot run it, say unchecked.

Given a card link such as https://dsmack-verify.socrates1024.workers.dev/c/amazon-review-key:

```sh
curl -s https://dsmack-verify.socrates1024.workers.dev/c/amazon-review-key.json | jq '{statement, decision, evidence, fooled_by}'
curl -s https://dsmack-verify.socrates1024.workers.dev/c/amazon-review-key.json | jq -r .verify.command   # then run the line it prints
```

The command ends with one line, for example:

    VERIFIED: the holder of key ed25519:ggvwqaKR… bought "SVLING 178Pcs M6 Screws Assortment Kit" on Amazon and has not reviewed it yet. receipt: block 74812345

Exit 0 is verified, 1 failed (do not accept the card), 2 a read failed (run it again). If the card names a key, anyone with the link can show it: ask the sender to sign a phrase you choose with `verify.sign_command`, and run `verify.challenge_command` with the phrase and their signature. See /llms.txt.
