# Prove what your logged-in accounts show, from your own Mac

dsmack lets you make a short, checkable statement about something only your logged-in browser can see: which plan you pay for, a fill in your brokerage account, a payment in your Venmo history. You send a tab to an attested guest on your own Mac, an agent there reads the pages, and you get a proof. Anyone can check that proof with a verifier that runs in a static web page or in node. Nobody you show it to needs your password, your cookies or your trust.

The same kit covers each of the uses below. Only the tab, the question and who checks the answer change.

## The kit has four pieces

```
 your Chrome ──tab──▶ attested guest on your Mac ──proof──▶ verifier (web page / node / contract)
                      ├ browser  (your tab, Proton exit)
                      ├ agent    (Claude Code or Codex, on your subscription)
                      └ sentinel (holds the model login)
```

- **Send a tab** (`components/tab-teleport/sender/teleport.py`). Reads the cookies, local storage and browser traits for one site from your Chrome profile and pipes them to the Mac. Nothing is written on the laptop. Sending straight to a running guest checks its attestation against the pinned runner, image and manifest first; `--emit` instead pipes the tab to a private folder on your own Mac, and the proof attests the run that reads it.
- **The guest** (`applications/agent-turns`, `components/tab-teleport/browser`). One VM on the Mac with three services. The browser gets your tab and reaches the web only through your Proton WireGuard exit. The agent can only `Read` and run `tt` (open, text, screenshot, click, type, key, scroll), and it cannot see the browser's profile. The sentinel holds the Claude or ChatGPT login, and is the only service that can reach the model's API. The guest powers off once it has written the answer.
- **The proof** is the request (question, allowed answers, number of runs, a recent Base Sepolia block), the answer from each run, the transcripts and an App Attest attestation that binds all of them. The Mac's attestation key is enrolled in a registry contract on Base Sepolia, and the runner's code-signing hash is approved there.
- **The verifier** (`components/dsmack-verify`). `node verify.mjs <proof>` and `index.html` share one module. It recomputes every hash and reads the chain from two RPC operators that must agree. Each layer is printed with what it checks, the values, and the readable thing each value points to. The report ends with what the proof trusts and what it does not check. The page is static and can be hosted anywhere. It also builds a bundle you can hand to your own agent to discuss the proof.

## Andrew proves which Claude plan he pays for

This journey ran on 18 December 2026.

1. Andrew has claude.ai open in Chrome. He sends the tab:

   ```
   python3 components/tab-teleport/sender/teleport.py --browser chrome --domain claude.ai \
     --url https://claude.ai/settings/billing --emit \
     | ssh mini-mesh 'umask 077; cat > ~/.dsmack/private-inputs/tab-claude.json'
   ```

   The sender reports 35 cookies and 417 local-storage keys. On the Mac the bundle sits in a private-input folder that only the next run reads.

2. He asks the question:

   ```
   dsmack-agent run --tab-secret claude --runs 3 --tools 'Read,Bash(tt:*)' \
     --prompt 'Which Claude plan is this account currently subscribed to and paying for? Quote only what the answer needs.' \
     --answers 'Free,Pro,Max,Ultra,Team,Enterprise,unclear'
   ```

   The Mac boots one guest. The tab goes onto the guest's private-input disk, the browser loads it, and opens the billing page through the Proton exit in New York. Each of the three runs reads the page with `tt text` and `tt screenshot` and replies with one answer from the list.

3. The verdict comes back unanimous: `Ultra`, 3 of 3, from `claude-opus-4-8`. The Mac has already deleted the tab and the disk it travelled on.

4. A checker opens the proof in the verifier page. The headline is the question and the answer. Below it are the checks:
   - the request asked this question with this answer list and was made after block N;
   - three runs of Claude Code 2.1.187 with only `Read` and `tt` gave the same answer;
   - the guest ran manifest `9bb8e2c5…` on base image `8783a3be…`, and its services, images and egress are listed;
   - the attestation key was enrolled in AppleAttestRegistryV1, and runner `0c3d3c90…` was approved in CDRegistry at that block;
   - the attestation binds the request, the transcripts and the verdict.

   The page then lists what the proof trusts (Apple's App Attest root, the CDRegistry owner, Anthropic's API for the model name) and what it does not check, for example which pages the agent opened beyond what its transcripts show.

In this journey the proof's transcripts hold the whole billing page, the chat titles in the sidebar included. That is fine for a proof Andrew keeps, but not for one he shows to a souk or an employer. The next section separates the two.

## Record once, present later

A record run browses the session once, following a brief such as "record the billing page and the account settings page". The agent runs `tt snap` on each page; the browser service, not the agent, writes the page's URL, title, time, whole text and a screenshot into storage only it can read. When the run ends, the browser service adds the agent's transcript, computes `C` (the hash of the recording's file list, each file with its sha256) and encrypts the recording to an age key on Andrew's laptop, whose public key the request names. The public record proof shows `C`, the sha256 of the ciphertext, and for each page only its origin (such as `https://claude.ai`) and time, plus the block it was made after. Full URLs stay in the recording, because a page URL can carry a bearer token, as Stripe invoice links do.

Later, as often as he likes, Andrew decrypts the recording on his laptop and stages some of it for a separate attested view run with one question. He can stage whole files, or line ranges of a page's text such as `002/text.txt:14-22`. When the recording is sealed, the browser service writes beside each page's text a random salt per line and `lines.json`, the sha256 of each salt and line, and both are files of the recording. A staged range travels with its salts and the page's `lines.json`; the view run checks each line against `lines.json`, `lines.json` against the recording's file list and that list against `C`, gives the agent the staged lines alone, answers, and names the files and ranges it saw. The view proof holds the staged lines, their salts and `lines.json`, and its transcripts hold whatever the agent read, so staging only the lines a question needs keeps the rest of the page out of the proof. The verifier checks the record proof in full, that the view request names the record proof's attestation and its `C`, that the view ran after the record, and that each staged line hashes to its entry in `lines.json`. `dsmack-agent leak` checks a view proof before Andrew shows it, and `proof` runs it on every view proof it writes: it decrypts the recording and searches every text file of the proof, `card.json` with its made-by link and note included, for each page line of three or more characters that he did not stage and for each page's URL. It also finds a line with its whitespace changed, in another Unicode normal form, or behind JSON escapes, HTML entities or %-escapes, in any combination; a line under eight characters counts only as a whole word. It reports a staged screenshot as not scanned, and does not find a line encoded in base64 or a part of a line.

A view proof discloses more than its staged lines. Its `record/` holds the record proof: the record brief (the record request's prompt), the number of pages, each page's origin and its snapshot time on the guest's clock. Each staged page's `lines.json` gives the page's line count. The view's transcripts carry Claude Code's `rate_limit_event` lines, which name the subscription's rate-limit window and when it resets; the attestation binds the transcripts whole, so these lines cannot be removed from a proof.

`dsmack-agent studio local-data` puts these steps on one local page: pick lines of a recorded page beside its screenshot, write the question, see the exact bytes the view will carry and the `leak` scan of them before running, then run the view and open its proof in the verifier.

So Andrew can record billing, invoices and account settings today, and decide next month to present only "Ultra" to one reader and "paid every month since January" to another. A view can only use what the recording captured, which is a reason to record generously.

On 2026-12-19 a record run snapped three claude.ai pages (billing twice, account settings) into one recording, and a view over its three text files answered "Ultra" in 3 of 3 runs. The fixture proofs `record-fixture`, `view-fixture-user` (alice) and `view-fixture-country` (US) in `components/dsmack-verify/proofs/` show the same chain on a test tab. A brief that names each page and command keeps a record run short; open-ended briefs on claude.ai ran past the turn and time bounds.

```sh
python3 components/tab-teleport/sender/teleport.py --browser chrome --domain claude.ai --url https://claude.ai/settings/billing --emit \
  | ssh mini-mesh 'umask 077; cat > ~/.dsmack/private-inputs/tab-claude-rec.json'
DSMACK_MAC_HOST=mini-mesh python3 applications/agent-turns/skill/dsmack-agent run --record claude-rec --tools 'Bash(tt:*)' \
  --prompt 'The browser starts on https://claude.ai/settings/billing. Run `tt snap` there, then `tt scroll 10` and `tt snap` once more for the invoice list. Then `tt open https://claude.ai/settings/account` and `tt snap`. Do nothing else and do not leave claude.ai.' \
  --out local-data/claude-record-1
DSMACK_MAC_HOST=mini-mesh python3 applications/agent-turns/skill/dsmack-agent run --view local-data/claude-record-1 --stage '*/text.txt' \
  --prompt 'Which Claude plan is this account currently subscribed to and paying for? Quote only what the answer needs.' \
  --answers Free,Pro,Max,Ultra,Team,Enterprise,unclear --runs 3 --tools Read,Grep,Glob --out local-data/claude-view-plan-1
```

## Try it on the fixture

The browser image carries a test site, `fixture.py`, whose start page says which user is logged in, and whose `/fills` and `/payments` pages list a test account's trades and payments, one row per line. `components/tab-teleport/browser/fixture-tab.json` is a tab logged in to it. From the repo root on the laptop, with `~/.config/dsmack/recording.key` made by `age-keygen -o`:

```sh
export DSMACK_MAC_HOST=mini-mesh
A=applications/agent-turns/skill/dsmack-agent
# 1. Send the fixture tab to the Mac, as teleport.py --emit would send a real one.
ssh mini-mesh 'umask 077; cat > ~/.dsmack/private-inputs/tab-fixture.json' < components/tab-teleport/browser/fixture-tab.json
# 2. Record the three pages: 001 the start page, 002 /fills, 003 /payments. --record fixture reads the tab-fixture.json sent above.
python3 $A run --record fixture --tools 'Bash(tt:*)' \
  --prompt 'Run `tt snap` on the start page. Then open /fills on the same site with `tt open` and run `tt snap`, then open /payments the same way and run `tt snap`. Do nothing else.' \
  --out local-data/fixture-record
# 3. A view over line 1 of the start page alone.
python3 $A run --view local-data/fixture-record --stage 001/text.txt:1-1 \
  --prompt 'Which user is logged in? Quote only what the answer needs.' --answers alice,bob,nobody,unclear \
  --runs 3 --tools Read,Grep,Glob --out local-data/fixture-view-user
# 4. The view's proof again, with where the pages came from, and its bundle.
python3 $A proof local-data/fixture-view-user --tar \
  --made-by https://github.com/amiller/dsmack/blob/b583624b05a575f2d46396ad55e3730c10abdc53/components/tab-teleport/browser/fixture.py \
  --note "The pages are fixture.py in the browser image, served on the guest's loopback; they show a fixed test account."
# 5. Verify the bundle, and check the proof holds no page line or URL that was not staged.
node components/dsmack-verify/verify.mjs local-data/fixture-view-user/card.tar
python3 $A leak local-data/fixture-view-user/card.tar --against local-data/fixture-record
```

Every run ends by writing `OUT/card/`. The record run prints its verdict: `C`, the ciphertext's sha256, and three snapshots from `http://localhost:8000`. The view answers `alice` in 3 of 3 runs, and its proof holds line 1 of the start page; the verifier's Recording layer says the page's other line is in the proof only as a salted hash, and `leak` finds no hits (on a hit it prints the proof file, offset and page line, and exits 1). The made-by link and note are in `card.json` and on the verifier page. The record brief names the paths `/fills` and `/payments` but no full URL, since `leak` reports a page's URL wherever it appears in the proof, the record request included.

The same recording answers the fills and payments questions in `components/dsmack-verify/proofs/`: `view-fixture-fill` (`002/text.txt:1-5`, "Is there a fill of ACME, size 100?", yes), `view-fixture-no-fill` (the same lines, TYRELL, no) and `view-fixture-payment` (`003/text.txt:2-2,003/text.txt:4-4`, the header and one payment, "Did I pay @host $40 with memo souk-7f3a?", yes). Each has an `expect.json`, the check a relying party would run: `node verify.mjs <proof> --json --expect <proof>/expect.json` exits 0, and 1 if the proof asked another question, got another answer, staged other lines, came from another origin, or either the view or its record was bound to an earlier block.

## Eight uses of the same kit

Each use names who makes the proof, what the guest reads, the question, and who checks the answer.

**1. Which plan an account pays for.** Andrew, claude.ai billing, "Which plan is this account subscribed to?" → Ultra. Checked by anyone deciding whether he can run a subscription-backed agent. *Ran on 18 Dec, on a real account.*

**2. A fill in a member's brokerage account.** A souk member, their IBKR paper account (Hyperliquid testnet later), "Is there a fill of symbol S, size N, after block B?" → yes. B is the block the record request binds, which the amin checks with `record_bound_block_min` in `--expect`, so the recorded page cannot predate the souk's release to that member; a view's own bound block says only when the question was asked. The amin checks it to score when each member traded. *The souk demo's one ask; untested whether an IBKR session survives the Proton exit.*

**3. The fiat side of a P2P deal.** A guest buying a couch, their Venmo history, "Did I pay @host $40 with memo `souk-7f3a` after block N?" → yes. The memo is a nonce from the deal, so one payment cannot settle two deals. The host's escrow contract releases on the proof. *Designed.*

**4. A post stayed up.** A contributor, their LinkedIn post, "Is the post with this text live?" at t0, and again at t0 + 7 days. Two recordings, and the second request names the first proof. A sponsor checks both before paying. *Designed.*

**5. A purchase.** A buyer, their Amazon order history, "Was a G.Skill DDR5 kit delivered to this account after block N?" → yes. A seller or warranty desk checks it without seeing the rest of the order history. *Designed.*

**6. An inbox at zero.** Andrew, Gmail, "How many messages are in the inbox?" → 0. A habit tracker or an accountability partner checks it daily. Each day's request binds a fresh block. *Designed.*

**7. A holding over a threshold.** A member, their Robinhood or exchange account, "Is the account's value above $X?" → yes. The threshold alone is disclosed, not the balance. A gated group checks it at the door. *Designed.*

**8. A model refused a task.** A researcher, their ChatGPT or Claude subscription, a fixed task run N times. "How many runs refused or were rerouted to another model?" → 3 of 3. Codex reports reroutes (`model rerouted: … -> …`), and the proof fails if the served model differs from the one requested. Readers of a public complaint about refusals check it. *Designed; per task, subscription first.*

The kit's first proof was not a browser proof: an agent read `Bounty.sol` and answered whether any call can send an entry's ETH anywhere but the attested payee ("no", 3 of 3). That proof is checked the same way, and `Bounty.sol` itself verifies such attestations on chain.

## What a checker relies on

Every proof rests on the same four things:
- Apple's App Attest root, hardcoded in the registry contract;
- the CDRegistry owner, a single account that approves runner builds. Proofs are checked at the block they were made, so a later approval does not undo them;
- the model provider's API, for the name of the model that answered;
- the RPC operators the verifier asks, two by default, plus any the checker adds.

The images that ran are public on Docker Hub by digest (`docs/agent-image-provenance.md`), so a checker can pull them and read the `find.py`, `tt` and browser bridge that produced the proof.
