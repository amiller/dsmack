---
status: proposed
date: 2026-12-18
builds-on: 0004, 0008
issue: https://github.com/amiller/dsmack/issues/197
---

# A turn that reads another party's material declares where everything it touches may go

## Context

Many uses of a dsmack turn have the same shape. One party holds something private: proprietary code, a database, an unreleased report. Another party brings an agent and a workflow, and wants answers, or to find bugs, or to negotiate. The holder will let the agent read the material if it can say in advance where anything derived from it may go, and check afterwards that nothing went anywhere else.

Examples so far:

- an outside researcher's agent auditing a model provider's serving code;
- a funded audit of public code, where the code is not secret but the findings must reach only the maintainers;
- the data room, where one side's agent queries the other side's database under a scope and a mediator.

A turn already commits its request, runs a pinned agent on committed inputs, and has the receipt sign every declared output. The dashcam records every terminal byte and every model exchange. What a turn does not yet state is the material's disclosure policy: which model endpoints may see prompts after the material is read, what the agent may fetch, who may steer it and what they see, and who can read the outputs. Today each application decides these in its own code.

## Decision

The turn request carries a `disclosure` object, so the receipt commits to it and the holder reads the whole policy before releasing anything. The runtime enforces each field; none of them is advice to the agent.

```json
"disclosure": {
  "material": {"sha256": "<ciphertext digest>", "release": "<key-release app>", "max_bytes": 50000000},
  "models": ["attested", "owner"],
  "egress": "offline",
  "steering": "gated",
  "outputs": {"recipient_key": "<holder's public key>", "public": ["hash", "grade", "time"]}
}
```

1. **Material is released only to an attested run.** The holder encrypts it to a key-release app, a dstack-webhost handler in attested mode or a Lit action, which releases the key only to a run whose App Attest assertion, runner build, compose hash and request digest match. The policy caps what one run receives. A Mac runner is not assumed secure: root cannot read the runner's memory through software (0008 is a standing test of that), but kernel exploits and physical probing are outside that protection. The cap bounds what a compromised runner loses, and the chain records exactly what that was. Public material has no key, and this field is absent.

2. **Every model endpoint has a class, and the policy lists the classes allowed after the material is read.** `attested`: a model in a TEE whose attestation the turn's sentinel checks before forwarding. `owner`: the holder's own endpoint. `hosted`: an ordinary API whose operator can read prompts. Any prompt after the agent reads the material may carry some of it, so the rule applies to the run after release, not to single calls, and the sentinel refuses calls outside it. The agent harness does not matter: any pinned harness whose calls go through the sentinel (Claude Code, pi) runs under the same rule.

3. **Egress is one of the measured profiles of #197.** `offline` (committed inputs and staged mirrors), `reference-hosts` (exact-path fetches from listed documentation hosts) or `budgeted-search` (one search API, with a query budget and every query disclosed to the holder). The chain records every read.

4. **Steering is `sealed`, `gated` or `raw`.** `sealed`: the prompt and workflow are committed before release, and the requester sees only the outputs. `gated`: the requester sends messages through the dashcam relay while the turn runs, and the agent's replies pass the holder's mediator before the requester sees them, with both the raw and the released text on the chain. `raw`: the requester sees the terminal, for a requester the holder would show the material to anyway. A client such as Paseo is only a terminal on the relay, and nothing trusts it.

5. **Outputs are encrypted to named recipients.** Declared outputs are encrypted to `recipient_key`. The holder also receives the full chain. Anyone else gets the receipt, the chain head, and for each output only the fields listed in `public`, for example a finding's hash, grade and time, which settle priority during an embargo.

## Consequences

- **Each application becomes a choice of settings.**
  - Auditing proprietary code: material with a key, `attested` and `owner` models, `gated` or `sealed` steering, findings to the provider.
  - A funded audit of public code: no key, `hosted` models allowed, `sealed` steering, findings to the maintainers, and the sentinel's signed usage receipt as evidence for repaying tokens.
  - The data room: the owner's query service as the material, with its scope as the cap.
- **The holder reviews one object instead of an application's code.** A policy that the runtime cannot enforce cannot be written down.
- **The sentinel must verify more than one provider's attestation.** A wrong check silently turns `attested` into `hosted`, so each provider's check is code in the app's compose, reviewed like the rest of it (#103).
- **Gated steering is a disclosure channel.** The mediator is all that stands between the material and the requester. In the data room's repeated runs, the mediators removed every forbidden item a keyword list could find, and a keyword list can miss a paraphrase.
- **What this rules out:** fetching arbitrary URLs after release, outputs in the clear to anyone but the named recipients, and steering clients that see raw output under `sealed` or `gated`.
