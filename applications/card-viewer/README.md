# Card viewer

A static page that checks an agent-check card in the browser, layer by layer, reading Base Sepolia live: the
answer and runs, the model, the report binding, the guest image and manifest, the Mac's App Attest key, the runner
build in CDRegistry, and the launch. It also builds a tar to discuss the card critically with your private agent.

    python3 -m http.server -d ../.. 8000    # serve the repo root
    open http://127.0.0.1:8000/applications/card-viewer/#bounty-payee
    node test.mjs                            # same checks in node, plus a tampered verdict

Cards live in `cards/<name>/`: `card.json` (the line, pins and chain), the turn's `request.json`, `verdict`,
`attestation`, transcripts, and the launch files from the run's `out/`.
