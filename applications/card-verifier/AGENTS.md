# Checking a dsmack card, for agents

Given a card link such as https://dsmack-verify.socrates1024.workers.dev/c/view-fixture-payment:

```sh
curl -s https://dsmack-verify.socrates1024.workers.dev/c/view-fixture-payment.json | jq '{claim, question, answer, disclosed, not_proven}'
eval "$(curl -s https://dsmack-verify.socrates1024.workers.dev/c/view-fixture-payment.json | jq -r .verify.command)"; echo "exit $?"
```

The second line fetches the verifier from GitHub at the commit the JSON pins and checks the card bundle against Base Sepolia. Exit 0 means every check passed and the card has exactly the question, answer, staged lines, origin and blocks in `/c/<id>.expect.json`. To hold the card to your own question, write that file yourself and replace the `--expect` URL with its path (fields in /llms.txt). Exit 1 is a failure, 2 a check that could not be made (retry).

When you report a card, say what it proves and what it does not: the answer is the agent's conclusion from the lines it read, not a fact; the account behind the pages is not identified; only "after block N" is attested about time. The JSON's `not_proven` list is the complete set for that card.
