"""Check an attested receiver before a tab goes to it: the guest's /v1/Attest answer is signed by an App Attest key
enrolled in AppleAttestRegistryV1, from the pinned runner build, for the pinned image, manifest and browser service,
and carries the sender's fresh nonce. The pins and chain addresses are in guest-pins.json."""
import base64, hashlib, json, os, sys, urllib.request
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT/'dstack-compat')]
import guest_attest
from verifier.core import require, verify_assertion
from verifier.macos_policy import policy

def call(rpc, to, data):
    r = json.load(urllib.request.urlopen(urllib.request.Request(rpc, json.dumps(
        {'jsonrpc': '2.0', 'id': 1, 'method': 'eth_call', 'params': [{'to': to, 'data': data}, 'latest']}).encode(),
        {'content-type': 'application/json'}), timeout=30))
    require('result' in r, f'eth_call: {r.get("error")}')
    return bytes.fromhex(r['result'][2:])

def check(pins, post):
    nonce = os.urandom(32)
    g = guest_attest.verify(bytes.fromhex(post('/attest', {'report_data': (nonce + bytes(32)).hex()})['attestation']))
    c = pins['chain']
    k = call(c['rpc'], c['attest'], '0xdde5b7a1' + g['key_id'].hex())
    w = [k[i:i + 32] for i in range(0, len(k), 32)]
    require(int.from_bytes(w[4], 'big') == 1, 'App Attest key is not enrolled')
    import time; require(time.time() <= int.from_bytes(w[2], 'big'), 'App Attest key enrollment expired')
    key = base64.b64encode(b'\x04' + w[0] + w[1]).decode()
    signed = verify_assertion(g['assertion'], guest_attest.client_data(g['os_image_hash'], g['manifest_sha256'], g['run'],
                              g['head'], g['caller'], g['report_data']), key, 0, policy(bytes.fromhex(pins['runner_cdhash'])))
    require(g['os_image_hash'].hex() == pins['os_image'], 'guest is not the pinned image')
    require(g['manifest_sha256'].hex() == pins['manifest'], 'guest is not the pinned manifest')
    require(g['caller'] == hashlib.sha256(b'browser').digest(), 'attestation is not from the browser service')
    require(g['report_data'] == nonce + bytes(32), 'attestation does not carry this nonce')
    return {'key_id': g['key_id'].hex(), 'run': g['run'].hex(), 'counter': signed['counter']}
