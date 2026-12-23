# Applications

There is one bounty application, a separate read-only dashboard, browser proofs and agent turns.

- [bounties/](bounties/README.md): task requests, attempts, evidence submission and
  escrow integration. The current task is [Arcade Board search](bounties/examples/arcade/);
  its checker and task construction live with that example.
- [bounty-dashboard/](bounty-dashboard/README.md): contract state, attempts and
  withdrawals from the configured deployments.
- [browser-proofs/](browser-proofs/README.md): proofs of what a signed-in account showed, made by
  moving a browser tab into an attested guest and checked with one command. Example: [one Amazon purchase](browser-proofs/examples/amazon-purchase/).
- [agent-turns/](agent-turns/README.md): one format for agent turns, from a pinned
  agent answering a question about read-only inputs to chained turns of a long-lived
  agent, with a verifier that reads turns from receipts and checks the chain.
- [pilot-client/](pilot-client/README.md): shared Mac installation, workload
  preparation, VM launch, evidence verification and cleanup tools.

Start at the bounty application's README to request or perform work. Start at the
client README to integrate another application with the VM runtime.
