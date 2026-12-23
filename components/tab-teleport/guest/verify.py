#!/usr/bin/env python3
"""Check a guest /v1/Attest answer: the enrolled runner key signed it, for this image, compose and browser service,
with the report_data the caller sent. Exits nonzero on any mismatch.

verify.py --enrollment DIR --cdhash HEX --os-image HEX --manifest FILE <attest.json> <report_data hex>"""
import argparse, hashlib, json, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT/'dstack-compat')]
import guest_attest
from verifier.core import require, unb64, verify_assertion, verify_key
from verifier.macos_policy import policy, root

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--enrollment', type=Path, required=True); p.add_argument('--manifest', type=Path, required=True)
p.add_argument('--cdhash', required=True); p.add_argument('--os-image', required=True)
p.add_argument('attest', type=Path); p.add_argument('report_data')
a = p.parse_args()
e, manifest = a.enrollment, a.manifest.read_bytes()
g = guest_attest.verify(bytes.fromhex(json.loads(a.attest.read_bytes())['attestation']))
rule, key_id = policy(bytes.fromhex(a.cdhash)), (e/'keyId.txt').read_text().strip()
key = verify_key((e/'attestation.cbor').read_bytes(), key_id, (e/'clientData.bin').read_bytes(), rule, root(), time.time())['public_key']
require(g['key_id'] == unb64(key_id), 'Attest key is not the enrolled key')
signed = verify_assertion(g['assertion'], guest_attest.client_data(g['os_image_hash'], g['manifest_sha256'], g['run'], g['head'],
                          g['caller'], g['report_data']), key, 0, rule)
require(g['os_image_hash'].hex() == a.os_image, 'Attest is not for this image')
require(g['manifest_sha256'] == hashlib.sha256(manifest).digest(), 'Attest is not for this compose')
require(g['caller'] == hashlib.sha256(b'browser').digest(), 'Attest caller is not the browser service')
require(g['report_data'].hex() == a.report_data, 'Attest does not carry this report_data')
print(json.dumps({'ok': True, 'counter': signed['counter'], 'run': g['run'].hex(), 'head': g['head'].hex()}))
