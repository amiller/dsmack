"""Run the guest sentinel unchanged, appending every request and response it handles to the chain.

usage: sentinel_rec.py --dashcam DIR --sentinel-source DIR <sentinel arguments>

GET /<token>/dashcam returns the chain so far, {chain: chain.jsonl text, head: head state}, and is not recorded.
"""
import argparse
import fcntl
import json
import sys

from dashcam import Chain

parser = argparse.ArgumentParser()
parser.add_argument('--dashcam', required=True)
parser.add_argument('--sentinel-source', required=True)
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
    kept = {k: v for k, v in headers.items() if k.lower() not in sentinel.CREDENTIAL_HEADERS}
    chain.append('sentinel', 'request', body or b'', {'method': method, 'path': path, 'headers': kept})
    status, hdrs, payload = handle(self, method, raw_path, headers, body)
    chain.append('sentinel', 'response', payload, {'path': path, 'status': status, 'headers': dict(hdrs)})
    return status, hdrs, payload


sentinel.RunSentinel.handle = recorded
sys.exit(sentinel.main(rest))
