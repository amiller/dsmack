#!/usr/bin/env python3
"""Operator side, once per image: build the audit image and pack it with the audit compose manifest into the measured
workload disk the Mac boots for every audit turn (README.md). Per-turn values travel on the private input disk.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

AUDIT = Path(__file__).resolve().parent
sys.path[:0] = [str(AUDIT), str(AUDIT.parent)]
import mac
from mac import ROOT, canonical
from run import ARTIFACTS

SELECTOR = 'agent-turns-audit-v1'
REPO = 'agent-turns-audit'
ENVS = {'TURN': ['agent', 'sentinel'], **{f'TREE_{i}': ['agent'] for i in range(mac.TREE_PARTS)},
        'SENTINEL_ENDPOINT': ['agent'], 'SENTINEL_TOKEN': ['sentinel'], 'SENTINEL_CREDENTIAL': ['sentinel']}
PYTHON = '/usr/bin/python3.11'
# The hosts the sentinel's NEAR check and calls reach, as resolved on 2026-12-18 (README.md, Egress): cloud-api.near.ai,
# api.trustedservices.intel.com, nras.attestation.nvidia.com, rekor.sigstore.dev, and AWS's published CloudFront
# prefixes that served certificates.trustedservices.intel.com. A changed address fails the call.
HOSTS = ['40.160.77.67/32', '40.160.65.237/32', '4.255.75.174/32', '34.120.45.54/32', '34.36.47.134/32',
         '3.168.0.0/14', '3.166.0.0/15']
SENTINEL_EGRESS = [{'destination': h, 'protocol': 'tcp', 'port': 443} for h in HOSTS] + mac.SENTINEL_EGRESS[1:]


def image(args):
    """Build the image for --platform and write it as an OCI layout; print its digest and the harness sha256."""
    out = args.out
    out.mkdir()
    subprocess.run(['docker', 'buildx', 'build', '--builder', args.builder, '--platform', args.platform,
                    '--provenance=false', '--sbom=false', '--output', f'type=oci,dest={out/"image.tar"},rewrite-timestamp=true',
                    '-f', str(AUDIT/'Dockerfile'), str(ROOT)], env=os.environ | {'SOURCE_DATE_EPOCH': '0'}, check=True)
    with tarfile.open(out/'image.tar') as tar:
        tar.extractall(out/'oci-layout', filter='data')
    (out/'image.tar').unlink()
    index = json.loads((out/'oci-layout/index.json').read_bytes())
    entry, = index['manifests']
    entry['annotations'] = {'org.opencontainers.image.ref.name': REPO}
    (out/'oci-layout/index.json').write_bytes(canonical(index))
    print(entry['digest'])


def manifest(digest, base, python_sha256):
    image = f'127.0.0.1:5005/{REPO}@{digest}'
    python = [PYTHON, '-B']
    audit = '/opt/dsmack/applications/agent-turns/audit/'
    services = {
        'agent': {'image': image, 'read_only': True, 'entrypoint': python + [audit + 'run.py'],
                  'command': ['--spec', '/workspace/state/turn', '--inputs', '/workspace/state/tree.tar',
                              '--output', '/workspace/artifacts', '--attest', '--from-env'],
                  'environment': {'TMPDIR': '/workspace/state'},
                  'volumes': ['state:/workspace/state:rw', 'artifacts:/workspace/artifacts:rw', '/var/run/dstack.sock:/var/run/dstack.sock:ro']},
        'sentinel': {'image': image, 'read_only': True, 'entrypoint': python + [audit + 'sentinel_env.py'],
                     'volumes': ['state:/workspace/state:rw']}}
    return canonical({
        'manifest_version': 4, 'name': SELECTOR, 'runner': mac.RUNNER, 'base_vm': mac.base_vm(base),
        'harness': {'name': 'python-application', 'path': PYTHON, 'sha256': python_sha256, 'version': 'agent-turns-audit-1'},
        'image_platform': {'architecture': 'arm64', 'os': 'linux'},
        'docker_compose_file': canonical({'services': services}).decode(),
        'allowed_envs': [{'name': n, 'audience': 'workload', 'services': s} for n, s in ENVS.items()],
        'required_envs': mac.REQUIRED,
        'allowed_files': [],
        'runtime_inputs': {'env': {'mode': 'inject'}, 'stdin': {'max_bytes': 0, 'mode': 'none'},
                           'user_config': {'max_bytes': 0, 'mode': 'none'}},
        'network': {'mode': 'nat', 'listen_ports': [], 'egress': [], 'service_egress': {'sentinel': SENTINEL_EGRESS}},
        'limits': {'output_max_bytes': 16 << 20, 'timeout_s': 840, 'workspace_max_bytes': 256 << 20},
        'outputs': {'completion_service': 'agent', 'capture': ['stdout', 'stderr'],
                    'artifacts': [{'name': n, 'path': '/workspace/artifacts/' + n} for n in ARTIFACTS]}})


def workload(args):
    """The compose manifest for the image on --base, packed with the image into OUT/workload.img."""
    digest = json.loads((args.image/'oci-layout/index.json').read_bytes())['manifests'][0]['digest']
    raw = manifest(digest, args.base, args.python_sha256)
    args.out.mkdir()
    (args.out/'compose-manifest.json').write_bytes(raw)
    sys.path.insert(0, str(ROOT/'dstack-compat'))
    import canary_workload
    canary_workload.pack(ROOT, args.base, args.image, args.out/'disk', SELECTOR, raw)
    shutil.move(args.out/'disk/workload.img', args.out/'workload.img')
    shutil.rmtree(args.out/'disk')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True)
    p = sub.add_parser('image')
    p.add_argument('--builder', required=True, help='a docker-container buildx builder')
    p.add_argument('--platform', default='linux/arm64')
    p.add_argument('--out', type=Path, required=True)
    p.set_defaults(func=image)
    p = sub.add_parser('workload')
    p.add_argument('--image', type=Path, required=True, help='the `image` output')
    p.add_argument('--base', type=Path, required=True, help='guest image bundle (mac.py workload --base)')
    p.add_argument('--python-sha256', required=True, help=f'sha256 of {PYTHON} in the image')
    p.add_argument('--out', type=Path, required=True)
    p.set_defaults(func=workload)
    args = parser.parse_args()
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    args.func(args)


if __name__ == '__main__':
    main()
