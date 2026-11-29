#!/usr/bin/env python3
"""Build the sources-reviewer image and pack it with its compose manifest into the measured workload disk.

pack.py image --builder BUILDER --out DIR       linux/arm64 OCI layout, timestamps rewritten to 0
pack.py workload --image DIR --base BASE --out DIR

BASE is a guest image bundle (Image, initramfs.cpio.gz, rootfs.squashfs.verity, metadata.json, sha256sum.txt).
The image holds review.py, roughtime.py, claims.json, published.json, roughtime-servers.json, dsmack's ed25519.py and the
pinned pypdf wheel, so the manifest's image digest commits to all of them.
One service, `reviewer`, may reach public IPv4 on TCP 443 and UDP 2002/2003 (Roughtime), and gvproxy's resolver.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NAME = 'sources-reviewer-v1'
REPO = 'sources-reviewer'
PYTHON = '/usr/local/bin/python3.13'
ARTIFACTS = ['report', 'summary', 'bodies', 'live-daily', 'attestation']
RUNNER = {'compose_tool': {'name': 'docker-compose', 'version': '2.26.1-4'}, 'container_runtime': 'runc', 'kind': 'oci-compose',
          'runtime_closure': {'components': [{'name': 'runc', 'path': '/usr/bin/runc', 'registration_args': [],
                                              'sha256': '6a8bd8a019e7b10a8d30a9fa85656f795d5957ab7269e5579f438a065b753332'}]},
          'runtime_name': 'runc', 'runtime_version': '1.1.15+ds1'}
NOT_PUBLIC = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
              '192.0.0.0/24', '192.168.0.0/16', '198.18.0.0/15', '224.0.0.0/3']
GVPROXY_DNS = '192.168.127.1/32'
ROUGHTIME_PORTS = [2002, 2003]  # the UDP ports of the pinned servers in roughtime-servers.json
CONTRACT = ROOT/'base-vm/browser-sandbox-v1/source/runner-content/lib/dsmack_compose_contract'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def file_sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def public_ipv4():
    nets = [ipaddress.ip_network('0.0.0.0/0')]
    for x in map(ipaddress.ip_network, NOT_PUBLIC):
        nets = [r for n in nets for r in (n.address_exclude(x) if x.subnet_of(n) else [n])]
    return sorted(nets)


def image(args):
    args.out.mkdir()
    subprocess.run(['docker', 'buildx', 'build', '--builder', args.builder, '--platform', 'linux/arm64',
                    '--provenance=false', '--sbom=false', '--build-context', f'contract={CONTRACT}',
                    '--output', f'type=oci,dest={args.out/"image.tar"},rewrite-timestamp=true', str(HERE)],
                   env=os.environ | {'SOURCE_DATE_EPOCH': '0'}, check=True)
    with tarfile.open(args.out/'image.tar') as tar:
        tar.extractall(args.out/'oci-layout', filter='data')
    (args.out/'image.tar').unlink()
    index = json.loads((args.out/'oci-layout/index.json').read_bytes())
    entry, = index['manifests']
    entry['annotations'] = {'org.opencontainers.image.ref.name': REPO}
    (args.out/'oci-layout/index.json').write_bytes(canonical(index))
    print(entry['digest'])


def harness_sha256(layout, digest):
    """SHA-256 of PYTHON in the image: the topmost layer that has it as a regular file."""
    blobs = layout/'blobs/sha256'
    manifest = json.loads((blobs/digest.split(':')[1]).read_bytes())
    for layer in reversed(manifest['layers']):
        with tarfile.open(blobs/layer['digest'].split(':')[1]) as t:
            for m in t:
                if m.name == PYTHON.lstrip('/') and m.isfile():
                    return hashlib.sha256(t.extractfile(m).read()).hexdigest()
    raise ValueError(PYTHON + ' is not a regular file in the image')


def base_vm(base):
    meta = json.loads((base/'metadata.json').read_bytes())
    root = dict(t.split('=', 1) for t in meta['cmdline'].split() if '=' in t)['dstack.rootfs_hash']
    return dict(architecture='aarch64', memory_mb=4096, vcpus=1, cmdline=meta['cmdline'],
                initrd_sha256=file_sha(base/'initramfs.cpio.gz'), kernel_sha256=file_sha(base/'Image'),
                metadata_sha256=file_sha(base/'metadata.json'), os_image_hash=file_sha(base/'sha256sum.txt'),
                rootfs_sha256=file_sha(base/'rootfs.squashfs.verity'), verity_root_hash=root)


def manifest(digest, python_sha256, base):
    service = {'image': f'127.0.0.1:5005/{REPO}@{digest}', 'read_only': True,
               'entrypoint': [PYTHON, '-I', '-B'],
               'command': ['/opt/reviewer/review.py', '--out', '/workspace/artifacts', '--work', '/workspace/state', '--attest'],
               'volumes': ['state:/workspace/state:rw', 'artifacts:/workspace/artifacts:rw',
                           '/var/run/dstack.sock:/var/run/dstack.sock:ro']}
    egress = ([{'destination': str(n), 'protocol': 'tcp', 'port': 443} for n in public_ipv4()] +
              [{'destination': str(n), 'protocol': 'udp', 'port': p} for p in ROUGHTIME_PORTS for n in public_ipv4()] +
              [{'destination': GVPROXY_DNS, 'protocol': p, 'port': 53} for p in ('udp', 'tcp')])
    return canonical({
        'manifest_version': 4, 'name': NAME, 'runner': RUNNER, 'base_vm': base_vm(base),
        'harness': {'name': 'python-application', 'path': PYTHON, 'sha256': python_sha256, 'version': 'sources-reviewer-1'},
        'image_platform': {'architecture': 'arm64', 'os': 'linux'},
        'docker_compose_file': canonical({'services': {'reviewer': service}}).decode(),
        'allowed_envs': [], 'required_envs': [], 'allowed_files': [],
        'runtime_inputs': {'env': {'mode': 'inject'}, 'stdin': {'max_bytes': 0, 'mode': 'none'},
                           'user_config': {'max_bytes': 0, 'mode': 'none'}},
        'network': {'mode': 'nat', 'listen_ports': [], 'egress': egress},
        'limits': {'output_max_bytes': 64 << 20, 'timeout_s': 2400, 'workspace_max_bytes': 256 << 20},
        'outputs': {'completion_service': 'reviewer', 'capture': ['stdout', 'stderr'],
                    'artifacts': [{'name': n, 'path': '/workspace/artifacts/' + n} for n in ARTIFACTS]}})


def workload(args):
    layout = args.image/'oci-layout'
    digest = json.loads((layout/'index.json').read_bytes())['manifests'][0]['digest']
    raw = manifest(digest, harness_sha256(layout, digest), args.base)
    args.out.mkdir()
    (args.out/'compose-manifest.json').write_bytes(raw)
    sys.path.insert(0, str(ROOT/'dstack-compat'))
    import canary_workload
    canary_workload.pack(ROOT, args.base, args.image, args.out/'disk', NAME, raw)
    (args.out/'disk/workload.img').rename(args.out/'workload.img')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(required=True)
    s = sub.add_parser('image')
    s.add_argument('--builder', required=True, help='a docker-container buildx builder')
    s.add_argument('--out', type=Path, required=True)
    s.set_defaults(func=image)
    s = sub.add_parser('workload')
    s.add_argument('--image', type=Path, required=True)
    s.add_argument('--base', type=Path, required=True)
    s.add_argument('--out', type=Path, required=True)
    s.set_defaults(func=workload)
    a = p.parse_args()
    for k, v in vars(a).items():
        if isinstance(v, Path):
            setattr(a, k, v.resolve())
    a.func(a)


if __name__ == '__main__':
    main()
