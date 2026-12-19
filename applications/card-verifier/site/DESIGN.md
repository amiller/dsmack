# Card verifier site

Serve the repository root with `python3 -m http.server 8123`, then open
`http://localhost:8123/applications/card-verifier/site/`. No build or install is needed.

## Pages and readers

The index lists the supplied examples and offers a URL field, folder chooser,
folder drop, and bundle upload. `?card=bounty-payee` opens a report directly;
`?url=<encoded URL>` opens a remote card folder, card.json, or tar bundle.
The report is a route in the same HTML page, so static hosting needs no rewrites.
The Proton example is listed with its absence stated: this checkout contains only
bounty-payee and browser-fixture. Its link will load it when supplied.

A checker arriving at a report sees the question, answer and agreement count,
model and CLI version, then passed/failed/fact counts. These are separate claims:
a reported answer is not a statement that the answer is true. The evidence block
and its maker-selected status follow. No overall grade is assigned.

A skeptic can jump to layers and expand the exact values and source links. The
prompt, each run's model, rationale, citations, full tool results, input hashes,
and guest services are readable below. Every loaded evidence file has a full
text or hex view and a byte-preserving download. The report and tagged bundle
can be downloaded for an independent agent. HTML and other input content is
shown as text, never executed. External links accept HTTP(S) only.

A maker jumps to “Before sharing” and then the complete file views. The view
names what travels with the card: requests, answers, transcripts, tool results,
input files, manifest, identifiers, launch evidence, and attestation. It calls
out browser state, account details, chat titles and encoded screenshots as
things to inspect. It does not infer absence of secrets from private environment
names or offer redaction: changing evidence can break its binding.

## Information order

1. Question; reported answer and run agreement; model and version.
2. Passed, failed and fact-layer counts; full verifier claim; evidence block.
3. Navigation and the complete Not checked and Trusted lists, both expanded.
4. Layer details: result, what is checked, values, readable links, error.
   Failed layers start expanded. Facts are never styled or counted as passes.
5. Prompt, runs, input hashes, guest configuration and all original files.
6. Maker disclosure review, chain status, bundle and text-report downloads.

Trusted and Not checked are the module's words, including source links. They are
not collapsed into a badge or shortened to a reassuring summary. Network errors
remain failed checks; unsupported or incomplete cards produce a visible error
without a stale report. The page uses system fonts, a single-column reading
order, native details elements, visible keyboard focus, wrapping hashes, and
system light/dark preference.

## Loading evidence

The site imports `../verify.mjs` unchanged and supplies its byte loader. Built-in
RPC selection and verification remain entirely in that module. URL evidence is
fetched without credentials, with CORS enforced by the browser. File paths are
relative to the chosen folder. Network URL loads time out after 20 seconds;
RPC calls follow the module's own behavior. Local files remain in memory; the
module still makes its RPC and, for source-backed cards, GitHub reads.

Folder selection strips the one containing directory and requires exactly one
card.json. Folder drop walks all directory batches, including nested inputs.
Nothing is stored in browser storage. Reloading a local report requires loading
its files again. There is no tracking or third-party UI dependency.

The site's bundle format is an uncompressed ustar archive of regular files,
with a root `BUNDLE_FORMAT` containing `dsmack.card-bundle/1`. Evidence paths are
identical to the card folder. Export adds report.txt, DISCUSS.md, and the two
verifier modules. Import ignores saved reports and recomputes from evidence.
The reader checks tar header checksums, entry bounds, duplicate paths and path
traversal to avoid ambiguous evidence loads; it does not extract files to disk.
The writer supports paths up to 100 UTF-8 bytes and reports longer paths as an
error. The reader also supports ustar prefix fields. ZIP, compressed tar and the
old untagged discussion archive are not this format. The tag is a proposed
shared container, not a new card schema or a provenance manifest.

## Record → views

The current module accepts agent-check cards only. The report therefore states
that no record/view relationship has been checked. It never reads an arbitrary
card field and displays it as a verified connection.

Once supported, a record report starts with captured URLs and times, encrypted
recording commitment C, freshness and check counts. Below it, an accessible list
shows `Record → View: question → answer` for each supplied view. A view report
starts with its question and answer and immediately links back to its record.
Each edge shows its own result: record reference matches, C matches, or missing
record / failed check. A record's passing checks do not propagate to a view.
Unknown views cannot be discovered by a static site without a supplied index;
only supplied relationships will be listed. The maker sees precisely the
public URLs, times, commitment and answer excerpts; encrypted recordings are
not included automatically in public bundles.

## Needs from verify.mjs

- The browser-proton-fixture evidence and its supported workload entry. Neither
  is in this checkout; copying or fabricating a different card would not test it.
- Record and view schemas, workload support, normalized type and public fields,
  record identifier, recording commitment C, and independently checked chain
  relationships. Specify whether C commits to ciphertext or decrypted recording
  bytes and how a view establishes the correspondence.
- A loader contract for referenced record cards and explicit missing-reference
  results, rather than a site-level check outside the shared verifier.
- Digest-to-content references for values currently returned without links:
  image bytes, receipt evidence and decoded attestation fields. The site exposes
  the existing values and all supplied bytes but cannot invent missing bodies.
- Structured incomplete results when parsing fails, and cancellation/timeouts
  for RPC requests. Currently a rejected verification yields an error rather
  than per-layer counts.
- A shared bundle reader in the CLI if the sprint requires direct CLI bundle
  input. The current CLI takes a directory; the site container can be extracted
  to one without changing the evidence bytes.
