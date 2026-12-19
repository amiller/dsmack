#!/usr/bin/env python3
"""The audit turn's `sentinel` service: hand the NEAR key to sentinel.mjs on a pipe, out of the environment."""
import os

credential = os.environ.pop('SENTINEL_CREDENTIAL').encode()
token = os.environ.pop('SENTINEL_TOKEN')
r, w = os.pipe()
os.write(w, credential)
os.close(w)
os.set_inheritable(r, True)
os.execv('/usr/local/bin/node', ['node', '/opt/dsmack/applications/agent-turns/audit/sentinel.mjs', '--token', token,
                                 '--port', '8100', '--chain', '/workspace/state/chain.jsonl', '--credential-fd', str(r)])
