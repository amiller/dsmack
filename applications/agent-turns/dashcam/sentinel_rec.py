"""Run the guest sentinel unchanged, appending every request and response it handles to the chain.

usage: sentinel_rec.py --dashcam DIR --sentinel-source DIR [--models-only] <sentinel arguments>

--models-only records of each call only what dashcam.model_calls reads (dashcam.model_fields), so the chain can be
published without the account's headers, prompts or output.

GET /<token>/dashcam returns the chain so far, {chain: chain.jsonl text, head: head state}, and is not recorded.
"""
import argparse
import fcntl
import json
import sys

from dashcam import Chain, model_fields

parser = argparse.ArgumentParser()
parser.add_argument('--dashcam', required=True)
parser.add_argument('--sentinel-source', required=True)
parser.add_argument('--models-only', action='store_true')
args, rest = parser.parse_known_args()
sys.path.insert(0, args.sentinel_source)
from harness.sentinel import sentinel  # noqa: E402

chain = Chain(args.dashcam)
handle = sentinel.RunSentinel.handle


def recorded(self, method, raw_path, headers, body):
    if method == 'GET' and raw_path == '/%s/dashcam' % self.token.decode():
        with open(chain.path, 'a+') as log:
            fcntl.flock(log, fcntl.LOCK_EX)
            log.seek(0)
            recording = {'chain': log.read(), 'head': chain.state.read_text() if chain.state.exists() else ''}
        return 200, {'content-type': 'application/json'}, json.dumps(recording).encode()
    path = sentinel._redact_path(raw_path, self.token.decode())
    keep = (lambda kind, data, hdrs: model_fields(path, kind, data, hdrs)) if args.models_only else (lambda kind, data, hdrs: (data, hdrs))
    data, kept = keep('request', body or b'', {k: v for k, v in headers.items() if k.lower() not in sentinel.CREDENTIAL_HEADERS})
    chain.append('sentinel', 'request', data, {'method': method, 'path': path, 'headers': kept})
    status, hdrs, payload = handle(self, method, raw_path, headers, body)
    data, kept = keep('response', payload, dict(hdrs))
    chain.append('sentinel', 'response', data, {'path': path, 'status': status, 'headers': kept})
    return status, hdrs, payload


sentinel.RunSentinel.handle = recorded
sys.exit(sentinel.main(rest))
