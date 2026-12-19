# Prove what your logged-in accounts show, from your own Mac

dsmack lets you make a short, checkable statement about something only your logged-in browser can see: which plan you pay for, a fill in your brokerage account, a payment in your Venmo history. You send a tab to an attested guest on your own Mac, an agent there reads the pages, and you get a card. Anyone can check that card with a verifier that runs in a static web page or in node. Nobody you show it to needs your password, your cookies or your trust.

The same kit covers each of the uses below. Only the tab, the question and who checks the answer change.

## The kit has four pieces

```
 your Chrome ──tab──▶ attested guest on your Mac ──card──▶ verifier (web page / node / contract)
                      ├ browser  (your tab, Proton exit)
                      ├ agent    (Claude Code or Codex, on your subscription)
                      └ sentinel (holds the model login)
```

- **Send a tab** (`applications/tab-teleport/sender/teleport.py`). Reads the cookies, local storage and browser traits for one site from your Chrome profile and pipes them to the Mac. Nothing is written on the laptop. Sending straight to a running guest checks its attestation against the pinned runner, image and manifest first; `--emit` instead pipes the tab to a private folder on your own Mac, and the card attests the run that reads it.
- **The guest** (`applications/agent-turns`, `applications/tab-teleport/browser`). One VM on the Mac with three services. The browser gets your tab and reaches the web only through your Proton WireGuard exit. The agent can only `Read` and run `tt` (open, text, screenshot, click, type, key, scroll), and it cannot see the browser's profile. The sentinel holds the Claude or ChatGPT login, and is the only service that can reach the model's API. The guest powers off once it has written the answer.
- **The card** is the request (question, allowed answers, number of runs, a recent Base Sepolia block), the answer from each run, the transcripts and an App Attest attestation that binds all of them. The Mac's attestation key is enrolled in a registry contract on Base Sepolia, and the runner's code-signing hash is approved there.
- **The verifier** (`applications/card-verifier`). `node verify.mjs <card>` and `index.html` share one module. It recomputes every hash and reads the chain from two RPC operators that must agree. Each layer is printed with what it checks, the values, and the readable thing each value points to. The report ends with what the card trusts and what it does not check. The page is static and can be hosted anywhere. It also builds a bundle you can hand to your own agent to discuss the card.

## Andrew proves which Claude plan he pays for

This journey ran on 18 December 2026.

1. Andrew has claude.ai open in Chrome. He sends the tab:

   ```
   python3 applications/tab-teleport/sender/teleport.py --browser chrome --domain claude.ai \
     --url https://claude.ai/settings/billing --emit \
     | ssh mini-mesh 'umask 077; cat > ~/.dsmack/private-inputs/tab-claude.json'
   ```

   The sender reports 35 cookies and 417 local-storage keys. On the Mac the bundle sits in a private-input folder that only the next run reads.

2. He asks the question:

   ```
   dsmack-agent run --tab-secret claude --runs 3 --tools 'Read,Bash(tt:*)' \
     --prompt 'Which Claude plan is this account currently subscribed to and paying for?' \
     --answers 'Free,Pro,Max,Ultra,Team,Enterprise,unclear'
   ```

   The Mac boots one guest. The tab goes onto the guest's private-input disk, the browser loads it, and opens the billing page through the Proton exit in New York. Each of the three runs reads the page with `tt text` and `tt screenshot` and replies with one answer from the list.

3. The verdict comes back unanimous: `Ultra`, 3 of 3, from `claude-opus-4-8`. The Mac has already deleted the tab and the disk it travelled on.

4. A checker opens the card in the verifier page. The headline is the question and the answer. Below it are the checks:
   - the request asked this question with this answer list and was made after block N;
   - three runs of Claude Code 2.1.187 with only `Read` and `tt` gave the same answer;
   - the guest ran manifest `9bb8e2c5…` on base image `8783a3be…`, and its services, images and egress are listed;
   - the attestation key was enrolled in AppleAttestRegistryV1, and runner `0c3d3c90…` was approved in CDRegistry at that block;
   - the attestation binds the request, the transcripts and the verdict.

   The page then lists what the card trusts (Apple's App Attest root, the CDRegistry owner, Anthropic's API for the model name) and what it does not check, for example which pages the agent opened beyond what its transcripts show.

In this journey the card's transcripts hold the whole billing page, the chat titles in the sidebar included. That is fine for a card Andrew keeps, but not for one he shows to a souk or an employer. The next section separates the two.

## Record once, present later

A recording run browses the session and snapshots each page it visits. The browser side writes the snapshots, not the agent. The recording, including the agent's transcripts, is encrypted to a key on Andrew's laptop. The public record card shows only the list of URLs and times, the recording's hash `C` and the block it was made after.

Later, as often as he likes, Andrew decrypts the recording and gives it to a separate attested view run with one question. The view run checks that the recording hashes to `C`, answers, and quotes only what the answer needs. The verifier checks that the view's `C` equals the record card's `C`.

So Andrew can record billing, invoices and account settings today, and decide next month to present only "Ultra" to one reader and "paid every month since January" to another. A view can only use what the recording captured, which is a reason to record generously.

Status: a spike, with a fixture recording and two views, then a real claude.ai recording. The record and view commands go here when it lands.

## Eight uses of the same kit

Each use names who makes the card, what the guest reads, the question, and who checks the answer.

**1. Which plan an account pays for.** Andrew, claude.ai billing, "Which plan is this account subscribed to?" → Ultra. Checked by anyone deciding whether he can run a subscription-backed agent. *Ran on 18 Dec, on a real account.*

**2. A fill in a member's brokerage account.** A souk member, their IBKR paper account (Hyperliquid testnet later), "Is there a fill of symbol S, size N, after block B?" → yes. B is the block bound into the request, so the fill cannot predate the souk's release to that member. The amin checks it to score when each member traded. *The souk demo's one ask; untested whether an IBKR session survives the Proton exit.*

**3. The fiat side of a P2P deal.** A guest buying a couch, their Venmo history, "Did I pay @host $40 with memo `souk-7f3a` after block N?" → yes. The memo is a nonce from the deal, so one payment cannot settle two deals. The host's escrow contract releases on the card. *Designed.*

**4. A post stayed up.** A contributor, their LinkedIn post, "Is the post with this text live?" at t0, and again at t0 + 7 days. Two recordings, and the second request names the first card. A sponsor checks both before paying. *Designed.*

**5. A purchase.** A buyer, their Amazon order history, "Was a G.Skill DDR5 kit delivered to this account after block N?" → yes. A seller or warranty desk checks it without seeing the rest of the order history. *Designed.*

**6. An inbox at zero.** Andrew, Gmail, "How many messages are in the inbox?" → 0. A habit tracker or an accountability partner checks it daily. Each day's request binds a fresh block. *Designed.*

**7. A holding over a threshold.** A member, their Robinhood or exchange account, "Is the account's value above $X?" → yes. The threshold alone is disclosed, not the balance. A gated group checks it at the door. *Designed.*

**8. A model refused a task.** A researcher, their ChatGPT or Claude subscription, a fixed task run N times. "How many runs refused or were rerouted to another model?" → 3 of 3. Codex reports reroutes (`model rerouted: … -> …`), and the card fails if the served model differs from the one requested. Readers of a public complaint about refusals check it. *Designed; per task, subscription first.*

The kit's first card was not a browser card: an agent read `Bounty.sol` and answered whether any call can send an entry's ETH anywhere but the attested payee ("no", 3 of 3). That card is checked the same way, and `Bounty.sol` itself verifies such attestations on chain.

## What a checker relies on

Every card rests on the same four things:
- Apple's App Attest root, hardcoded in the registry contract;
- the CDRegistry owner, a single account that approves runner builds. Cards are checked at the block they were made, so a later approval does not undo them;
- the model provider's API, for the name of the model that answered;
- the RPC operators the verifier asks, two by default, plus any the checker adds.

The images that ran are public on Docker Hub by digest (`docs/agent-image-provenance.md`), so a checker can pull them and read the `find.py`, `tt` and browser bridge that produced the card.
