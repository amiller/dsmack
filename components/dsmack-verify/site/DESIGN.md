# Proof verifier site

## The page is static and needs no build
Run `python3 -m http.server` from `components/dsmack-verify` and open
`http://localhost:8000/site/`. The page needs no build or install.
The deployed copy is built by `../deploy.sh`, which also serves
`proofs/<name>.tar` bundles and a `_headers` file allowing cross-origin use of
`verify.mjs`, `attest.mjs`, `bundle.mjs`, `embed.mjs` and `proofs/*`.

## A report reads from the result down to the raw files
The library offers six example proofs and controls for opening another proof.
Opening a proof hides the library and moves those controls below the report.
The report starts with the proof kind and source, then the verification headline,
question, reported answer and agent line. Counts and the verifier's claim follow,
then the maker-selected Base Sepolia evidence block used to read registry state.
Navigation leads to the expanded Not checked and Trusted lists.

Each check layer has expandable details describing what is checked and showing
values read and source links. Results are pass, fail, fact or could not check.
Failed and unchecked layers start expanded. A network error or refused read
shows a layer as could not check, never pass or fail. Facts have a separate count.

Readable evidence follows with the prompt and run details, including rationales,
citations and tool results. Guest configuration and input hashes precede full
contents of every loaded file, shown as text or hex with original-byte downloads.
Before sharing addresses the maker: everything in the proof travels with it and
nothing is redacted. Proofs are not published by default; the maker chooses recipients.
Record and view proofs then show Record and view, followed by download buttons.
The layout wraps long values, uses native expandable sections and visible keyboard
focus, and follows the system light or dark preference.

## The three proof kinds differ in eyebrow, agent line and one section
The eyebrow identifies an Agent-check proof, Record proof or View proof.
The agent line shows the model and pinned Claude Code or Codex version, with the
aggregation rule when present. An agent-check proof reports the verdict from N
runs over a prompt and input files or a browser tab in an attested dsmack guest VM
on an App Attest Mac. It has no Record and view section.

A record proof describes a run given a brief and a private browser tab absent from
the proof. The browser service seals snapped pages and the transcript into a
recording encrypted to a recipient key. Record and view shows the recipient,
index hash C, ciphertext SHA-256, snapshots and run details. Page origins and
guest-clock times are visible; page contents are absent.

A view proof answers one question over files staged by the recording's key holder.
It includes its record proof in `record/`. Record and view repeats the question and
answer and shows the Recording layer result and values. The verifier verifies the
record proof in full, checks its attestation SHA-256 and C against the view request,
and checks that the view ran after the record using the blocks bound by each request.
The verdict names the staged files. View transcripts expose what the agent read
from those files; unstaged files remain outside the view proof.
Proofs report agent conclusions without establishing their truth or identifying a
person, account or Mac. The Mac key is enrolled in a registry without a tie to a
person or place. Run timing is established only as after a bound block.

## Evidence loads from an example, a URL, a folder or a bundle
The page uses `../verify.mjs`, the same module as the node CLI. It reads Base
Sepolia through two RPC operators that must agree, and GitHub for named source
commits. `?proof=` selects a bundled example; `?url=` accepts a folder, `card.json`
or `.tar` URL, and `&expect=` takes the JSON object `--expect` takes, adding an Expectations layer. A folder or bundle can also be chosen or dropped. Local files stay
in browser memory. URL reads omit credentials and require browser access through
CORS. Links accept only HTTP or HTTPS. Evidence content is shown as text.

## Downloads carry the files, the report and the verifier
Each loaded file can be downloaded as original bytes. Download text report saves
`report.txt`. Download proof bundle saves a `.tar` containing loaded evidence,
`BUNDLE_FORMAT`, `report.txt`, `DISCUSS.md` and the verifier modules `verify.mjs`,
`attest.mjs` and `bundle.mjs`. Loading a bundle runs verification again.
