#!/usr/bin/env python3
"""The turn's `sentinel` service: the credential sentinel (base-vm/.../guest/sentinel) for the agent's model calls.

usage: sentinel_env.py [codex]

The credential and the per-run token arrive as private env values that only this service receives. The credential
goes to sentinel.py on a pipe and leaves this process's environment before the exec. With no argument it takes a Claude setup
token to api.anthropic.com. `codex` takes a Codex auth.json to chatgpt.com and records each model call's requested and
served models in the dashcam chain (dashcam/sentinel_rec.py --models-only), which the card publishes. Every service's root is read-only and the workspace directories are
shared with the agent, so the chain lives in this container's own /dev/shm; the agent reads it through the sentinel's
GET /<token>/dashcam.
"""
import os
import sys

assert sys.argv[1:] in ([], ['codex']), sys.argv
credential = os.environ.pop('SENTINEL_CREDENTIAL').encode()
token = os.environ.pop('SENTINEL_TOKEN')
r, w = os.pipe()
os.write(w, credential)
os.close(w)
os.set_inheritable(r, True)
common = ['--run-id', 'turn', '--token', token, '--listen-port', '8100', '--ca-bundle', '/etc/ssl/certs/ca-certificates.crt',
          '--credential-fd', str(r)]
if not sys.argv[1:]:
    os.execv(sys.executable, [sys.executable, '-I', '-B', '/opt/sentinel/harness/sentinel/sentinel.py', *common,
                              '--provider-route', 'https://api.anthropic.com', '--auth-mode', 'claude-subscription'])
os.mkdir('/dev/shm/dashcam')
# sentinel_rec imports dashcam from its own directory, which -I would leave off sys.path.
os.execv(sys.executable, [sys.executable, '-B', '-E', '-s', '/opt/agent-turns/dashcam/sentinel_rec.py',
                          '--dashcam', '/dev/shm/dashcam', '--sentinel-source', '/opt/sentinel', '--models-only', *common,
                          '--provider-route', 'https://chatgpt.com', '--auth-mode', 'chatgpt-subscription'])
