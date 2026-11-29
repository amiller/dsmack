#!/usr/bin/env python3
"""Check a sources-reviewer run: the guest Attest binds the report and summary artifacts to the measured compose. Exits nonzero on any mismatch.

verify.py --enrollment DIR --cdhash HEX --os-image HEX --manifest FILE --run DIR --artifacts DIR

enrollment holds the runner key's attestation.cbor, clientData.bin and keyId.txt; manifest is the compose manifest
pack.py wrote; run is the runner's output directory (launch-client-data.bin, launch-assertion.cbor, compose-manifest.bin);
artifacts holds the run's artifacts: report (JSON), summary (text), attestation and the files the report lists under `artifacts`.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT/'dstack-compat')]
import guest_attest
from verifier.core import require, unb64, verify_assertion, verify_key
from verifier.macos_policy import policy, root


def sha(b):
    return hashlib.sha256(b).hexdigest()


def check(enrollment, cdhash, os_image_hash, manifest, run, artifacts):
    a = guest_attest.verify((artifacts/'attestation').read_bytes())
    rule = policy(bytes.fromhex(cdhash))
    key_id = (enrollment/'keyId.txt').read_text().strip()
    key = verify_key((enrollment/'attestation.cbor').read_bytes(), key_id, (enrollment/'clientData.bin').read_bytes(),
                     rule, root(), time.time())['public_key']
    require(a['key_id'] == unb64(key_id), 'Attest key is not the enrolled key')
    signed = verify_assertion(a['assertion'], guest_attest.client_data(a['os_image_hash'], a['manifest_sha256'], a['run'],
                              a['head'], a['caller'], a['report_data']), key, 0, rule)
    launch_data = (run/'launch-client-data.bin').read_bytes()
    launch = verify_assertion((run/'launch-assertion.cbor').read_bytes(), launch_data, key, signed['counter'], rule)
    require(a['run'] == hashlib.sha256(launch_data).digest(), 'Attest is not from this launch')
    require((run/'compose-manifest.bin').read_bytes() == manifest, 'the run booted another compose manifest')
    require(a['manifest_sha256'] == hashlib.sha256(manifest).digest(), 'Attest is not for this compose')
    require(a['os_image_hash'].hex() == os_image_hash, 'Attest is not for this image')
    require(a['caller'] == hashlib.sha256(b'reviewer').digest(), 'Attest caller is not the reviewer service')
    report, summary = (artifacts/'report').read_bytes(), (artifacts/'summary').read_bytes()
    require(a['report_data'] == hashlib.sha256(report).digest() + hashlib.sha256(summary).digest(),
            'report_data does not bind this report and summary')
    listed = json.loads(report)['artifacts']
    for name, digest in listed.items():
        require(sha((artifacts/name).read_bytes()) == digest, 'artifact does not match the report: ' + name)
    service = json.loads(json.loads(manifest)['docker_compose_file'])['services']['reviewer']
    return {'evidence_valid': True, 'manifest_sha256': sha(manifest), 'image': service['image'],
            'os_image_hash': os_image_hash, 'cdhash': cdhash, 'key_id': key_id,
            'report_sha256': sha(report), 'summary_sha256': sha(summary), 'artifacts': listed,
            'attest_counter': signed['counter'], 'launch_counter': launch['counter'], 'event_head': a['head'].hex(),
            'system_events': [[n, p.hex()] for n, p in a['system_events']]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('enrollment', 'manifest', 'run', 'artifacts'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--cdhash', required=True)
    p.add_argument('--os-image', required=True)
    a = p.parse_args()
    print(json.dumps(check(a.enrollment, a.cdhash, a.os_image, a.manifest.read_bytes(), a.run, a.artifacts), indent=1))


if __name__ == '__main__':
    main()
