#!/usr/bin/env python3
"""Operator side of the Mac transport, run once per image on the operator host: build the agent-turns image and pack
it with the turn's compose manifest into the measured workload disk the Mac boots for every turn.

The manifest has two services on one image. `agent` runs find.py with no network beyond the guest's service bridge;
`sentinel` (sentinel_env.py) holds the credential and alone reaches the provider: api.anthropic.com for a Claude Code
agent, chatgpt.com for a Codex agent. Per-turn values (the request, the snapshot, the credential and a fresh sentinel
token) travel on the private input disk the Mac writes, so nothing per turn is built or admitted here.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

TURNS = Path(__file__).resolve().parent
ROOT = TURNS.parents[1]
REPO = 'agent-turns'
# Every workload's guest limit only catches a hung guest: each run bounds itself by the request's wall_seconds.
TIMEOUT_S = 7200
# The request and the gzipped snapshot travel as env values: file slots crash the 8783a3be runner (KeyError 'slot'
# in lifecycle.parser_validate). Linux caps one env string at 128 KiB, so the snapshot is split over TREE_0..TREE_7;
# the guest caps all env values at 1 MiB in total.
TREE_PARTS = 8
ENVS = {'TURN': 'agent', **{f'TREE_{i}': 'agent' for i in range(TREE_PARTS)},
        'SENTINEL_ENDPOINT': 'agent', 'SENTINEL_TOKEN': 'sentinel', 'SENTINEL_CREDENTIAL': 'sentinel'}
REQUIRED = ['TURN', 'TREE_0', 'SENTINEL_ENDPOINT', 'SENTINEL_TOKEN', 'SENTINEL_CREDENTIAL']
# A browser turn's tab and WireGuard profile reach only the browser service; the tab is split like the snapshot.
TAB_PARTS = 8
BROWSER_ENVS = {'WG_PROFILE': 'browser', **{f'TAB_{i}': 'browser' for i in range(TAB_PARTS)}}
PARENT = 'sha256:dedc08251681f537d3c4fc8d3e9a3bc70f666bf979946e6daadee35178f0c418'  # qualified Claude Code 2.1.187
AGENT_TURNS = 'sha256:d4fcf41e60510335d109f3ec843da6dab8a813ef8ba4dc854c44423d8f075bed'  # the installed image, parent of --browser
PYTHON = '304aa87a76ebb13fd22d253ac157f14980ff2cdb23e6274f3b045571405e07dc'  # /usr/bin/python3.11 in PARENT
# The runner block of the browser-sandbox-v1 bases (runc in the verity root).
RUNNER = {'compose_tool': {'name': 'docker-compose', 'version': '2.26.1-4'}, 'container_runtime': 'runc', 'kind': 'oci-compose',
          'runtime_closure': {'components': [{'name': 'runc', 'path': '/usr/bin/runc', 'registration_args': [],
                                              'sha256': '6a8bd8a019e7b10a8d30a9fa85656f795d5957ab7269e5579f438a065b753332'}]},
          'runtime_name': 'runc', 'runtime_version': '1.1.15+ds1'}
# gvproxy's resolver.
RESOLVER = [{'destination': '192.168.127.1/32', 'protocol': 'udp', 'port': 53},
            {'destination': '192.168.127.1/32', 'protocol': 'tcp', 'port': 53}]
CODEX_RUNS = 3
# claude: an edit turn, or a question (--question-runs), reaching api.anthropic.com (Anthropic's published
# 160.79.104.0/23). codex: a question turn of CODEX_RUNS runs, whose sentinel records the dashcam chain. chatgpt.com
# and auth.openai.com resolve into Cloudflare's published 104.16.0.0/13 and 172.64.0.0/13 (cloudflare.com/ips-v4).
AGENTS = {
    'claude': {'selector': 'agent-turns-edit-v1', 'args': [], 'sentinel_args': [],
               'egress': [{'destination': '160.79.104.0/23', 'protocol': 'tcp', 'port': 443}], 'output_max_bytes': 16 << 20},
    'codex': {'selector': 'agent-turns-codex-v1', 'args': ['--cli', '/usr/local/bin/codex'], 'sentinel_args': ['codex'],
              'artifacts': ['verdict', 'attestation', 'dashcam-head', 'dashcam-chain',
                            *[f'run-{n}-{k}' for n in range(1, CODEX_RUNS + 1) for k in ('transcript', 'verdict', 'stderr')]],
              'egress': [{'destination': c, 'protocol': 'tcp', 'port': 443} for c in ('104.16.0.0/13', '172.64.0.0/13')],
              'output_max_bytes': 64 << 20}}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def file_sha(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def image(args):
    """Build the image on its parent (an OCI layout) and write it as an OCI layout: Dockerfile on the qualified Claude
    Code parent, or with --browser browser.Dockerfile on the installed agent-turns image."""
    out = args.out
    out.mkdir()
    dockerfile, parent = ('browser.Dockerfile', AGENT_TURNS) if args.browser else ('Dockerfile', PARENT)
    subprocess.run(['docker', 'buildx', 'build', '--builder', args.builder, '--platform', 'linux/arm64',
                    '--provenance=false', '--sbom=false', '--build-arg', 'PARENT_REPOSITORY=parent',
                    '--build-context', f'parent@{parent}=oci-layout://{args.parent}@{parent}',
                    '--output', f'type=oci,dest={out/"image.tar"},rewrite-timestamp=true', '-f', str(TURNS/dockerfile), str(ROOT)],
                   env=os.environ | {'SOURCE_DATE_EPOCH': '0'}, check=True)
    with tarfile.open(out/'image.tar') as tar:
        tar.extractall(out/'oci-layout', filter='data')
    (out/'image.tar').unlink()
    index = json.loads((out/'oci-layout/index.json').read_bytes())
    entry, = index['manifests']
    entry['annotations'] = {'org.opencontainers.image.ref.name': REPO}
    (out/'oci-layout/index.json').write_bytes(canonical(index))
    print(entry['digest'])


def base_vm(base):
    """The compose manifest's base_vm fields for a guest image bundle (derive.py output or a release's base/)."""
    meta = json.loads((base/'metadata.json').read_bytes())
    root = dict(t.split('=', 1) for t in meta['cmdline'].split() if '=' in t)['dstack.rootfs_hash']
    return dict(architecture='aarch64', memory_mb=4096, vcpus=1, cmdline=meta['cmdline'],
                initrd_sha256=file_sha(base/'initramfs.cpio.gz'), kernel_sha256=file_sha(base/'Image'),
                metadata_sha256=file_sha(base/'metadata.json'), os_image_hash=file_sha(base/'sha256sum.txt'),
                rootfs_sha256=file_sha(base/'rootfs.squashfs.verity'), verity_root_hash=root)


def manifest(digest, base, agent, artifacts, browser=None, wg_endpoint=None):
    image = f'127.0.0.1:5005/{REPO}@{digest}'
    python = ['/usr/bin/python3.11', '-B']
    kind = AGENTS[agent]
    services = {
        'agent': {'image': image, 'read_only': True, 'entrypoint': python + ['/opt/agent-turns/find.py'],
                  'command': ['--spec', '/workspace/state/turn', '--inputs', '/workspace/state/tree.tar',
                              '--output', '/workspace/artifacts', '--attest', '--from-env', *kind['args']],
                  'environment': {'TMPDIR': '/workspace/state'},
                  'volumes': ['state:/workspace/state:rw', 'artifacts:/workspace/artifacts:rw', '/var/run/dstack.sock:/var/run/dstack.sock:ro']},
        'sentinel': {'image': image, 'read_only': True, 'entrypoint': python + ['/opt/agent-turns/sentinel_env.py', *kind['sentinel_args']]}}
    envs, required, egress = ENVS, REQUIRED, {'sentinel': kind['egress'] + RESOLVER}
    if browser:
        # The tab-teleport guest image (built with PRIVATE=/run/dsmack) with no host link: the agent reaches its bridge on
        # browser:7900. Its profile and the tab live in /run/dsmack, which no other service mounts, and it reaches the web
        # only through WireGuard to wg_endpoint, or with wg_endpoint "home" straight out of the Mac's own line on tcp 80 and 443.
        sys.path.insert(0, str(ROOT/'applications/tab-teleport/guest'))
        from workload import CHROMIUM
        services['browser'] = {'image': f'127.0.0.1:5005/tab-teleport@{browser}', 'read_only': True, 'entrypoint': ['/opt/guest.sh'],
                               'environment': {'VIEW': 'none', 'CHROMIUM_ARGS': json.dumps(['--no-sandbox'] if wg_endpoint == 'home' else CHROMIUM)},
                               'volumes': ['/run/dsmack:/run/dsmack:rw']}
        envs, required = ENVS | BROWSER_ENVS, REQUIRED + ['WG_PROFILE', 'TAB_0']
        if wg_endpoint == 'home':
            egress['browser'] = [{'destination': '0.0.0.0/0', 'protocol': 'tcp', 'port': p} for p in (80, 443)] + RESOLVER
        else:
            host, port = wg_endpoint.rsplit(':', 1)
            egress['browser'] = [{'destination': f'{host}/32', 'protocol': 'udp', 'port': int(port)}]
    return canonical({
        'manifest_version': 4, 'name': kind['selector'], 'runner': RUNNER, 'base_vm': base_vm(base),
        'harness': {'name': 'python-application', 'path': '/usr/bin/python3.11', 'sha256': PYTHON, 'version': 'agent-turns-2',
                    **({'auxiliary_services': ['browser']} if browser else {})},
        'image_platform': {'architecture': 'arm64', 'os': 'linux'},
        'docker_compose_file': canonical({'services': services}).decode(),
        'allowed_envs': [{'name': n, 'audience': 'workload', 'services': [s]} for n, s in envs.items()],
        'required_envs': required,
        'allowed_files': [],
        'runtime_inputs': {'env': {'mode': 'inject'}, 'stdin': {'max_bytes': 0, 'mode': 'none'},
                           'user_config': {'max_bytes': 0, 'mode': 'none'}},
        'network': {'mode': 'nat', 'listen_ports': [], 'egress': [], 'service_egress': egress},
        'limits': {'output_max_bytes': kind['output_max_bytes'], 'timeout_s': TIMEOUT_S,
                   'workspace_max_bytes': 1 << 30 if browser else 256 << 20},
        'outputs': {'completion_service': 'agent', 'capture': ['stdout', 'stderr'],
                    'artifacts': [{'name': n, 'path': '/workspace/artifacts/' + n} for n in artifacts]}})


def merge(image, browser, out):
    """One OCI layout with the agent image and the browser image (tab-teleport guest/workload.py oci_layout)."""
    shutil.copytree(image/'oci-layout', out/'oci-layout')
    shutil.copytree(browser/'oci-layout/blobs', out/'oci-layout/blobs', dirs_exist_ok=True)
    index = json.loads((out/'oci-layout/index.json').read_bytes())
    entry, = json.loads((browser/'oci-layout/index.json').read_bytes())['manifests']
    index['manifests'].append(entry)
    (out/'oci-layout/index.json').write_bytes(canonical(index))
    return entry['digest']


def workload(args):
    """The compose manifest for the image on --base, packed with the image into OUT/workload.img."""
    digest = json.loads((args.image/'oci-layout/index.json').read_bytes())['manifests'][0]['digest']
    args.out.mkdir()
    image, browser = args.image, None
    if args.browser:
        image = args.out/'image'
        browser = merge(args.image, args.browser, image)
    if args.agent == 'codex':
        artifacts = AGENTS['codex']['artifacts']
    elif args.record:
        artifacts = ['recording-enc', 'verdict', 'attestation']
    elif args.question_runs:
        artifacts = [f'run-{i}-transcript' for i in range(1, args.question_runs + 1)] + ['verdict', 'attestation']
    else:
        artifacts = ['patch', 'run-1-transcript', 'verdict', 'attestation']
    raw = manifest(digest, args.base, args.agent, artifacts, browser, args.wg_endpoint)
    (args.out/'compose-manifest.json').write_bytes(raw)
    sys.path.insert(0, str(ROOT/'dstack-compat'))
    import canary_workload
    canary_workload.pack(ROOT, args.base, image, args.out/'disk', AGENTS[args.agent]['selector'], raw)
    shutil.move(args.out/'disk/workload.img', args.out/'workload.img')
    shutil.rmtree(args.out/'disk')
    if args.browser:
        shutil.rmtree(image)
    print(file_sha(args.out/'compose-manifest.json'), file_sha(args.out/'workload.img'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True)
    p = sub.add_parser('image')
    p.add_argument('--parent', type=Path, required=True, help=f'OCI layout holding the parent: {PARENT}, or {AGENT_TURNS} with --browser')
    p.add_argument('--browser', action='store_true', help='the agent image of a browser turn (browser.Dockerfile)')
    p.add_argument('--builder', required=True, help='a docker-container buildx builder that can build linux/arm64')
    p.add_argument('--out', type=Path, required=True)
    p.set_defaults(func=image)
    p = sub.add_parser('workload')
    p.add_argument('--image', type=Path, required=True, help='the `image` output')
    p.add_argument('--base', type=Path, required=True,
                   help='guest image bundle: Image, initramfs.cpio.gz, rootfs.squashfs.verity, metadata.json, sha256sum.txt')
    p.add_argument('--agent', choices=AGENTS, required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--question-runs', type=int, help='a read-only question workload for requests with this many runs')
    p.add_argument('--browser', type=Path, help='with --question-runs or --record: OCI layout of the tab-teleport guest image, run as the browser service')
    p.add_argument('--wg-endpoint', help='with --browser: IP:PORT of the WireGuard endpoint, the browser service\'s only egress, or "home" for tcp 80 and 443 anywhere through the Mac\'s own line')
    p.add_argument('--record', action='store_true', help='with --browser: a record workload, whose artifacts are recording-enc, verdict and attestation')
    p.set_defaults(func=workload)
    args = parser.parse_args()
    for name, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, name, value.resolve())
    args.func(args)


if __name__ == '__main__':
    main()
