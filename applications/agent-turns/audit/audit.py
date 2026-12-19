#!/usr/bin/env python3
"""audit.py run: audit paths of a pinned public commit in the attested guest on the Mac (README.md), then check it.
audit.py verify: check a run's directory and decrypt its sealed outputs with the recipient's age identity.
"""
import argparse
import base64
import gzip
from importlib.machinery import SourceFileLoader
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile

AUDIT = Path(__file__).resolve().parent
TURNS = AUDIT.parent
sys.path[:0] = [str(AUDIT), str(TURNS)]
import run as guest
import turn
from find import canonical, file_sha, require, sha, tree_digest
import dashcam

agent_skill = SourceFileLoader('dsmack_agent', str(TURNS/'skill/dsmack-agent')).load_module()
SELECTOR = 'agent-turns-audit-v1'
# ~/MAC_DIR/WORKLOAD on the Mac holds workload.img and compose-manifest.json from workload.py workload of image
# sha256:bbab977b…, beside the dsmack-agent workload; the runner and base image are the same.
WORKLOAD = 'workload-audit'
MANIFEST = '1df0dc06a0884f70db6438253cb0be5587f8cdb2b34e509a71c2db5cdfdfc5fd'
PI_TARBALL_SHA256 = 'a8b6f0e05aa30d86a01151faea1a5571b894783fb4c2aefc181005a119f2a7f4'  # pi-coding-agent-1.10.0.tgz
# private_inputs.py splits the gzipped snapshot into 96 KiB base64 env values; the manifest declares TREE_0..TREE_7.
MAX_TREE = 8*(96 << 10)
HELPERS = {'private_inputs.py': TURNS/'private_inputs.py', 'credential.sh': b'exec cat "$HOME/.config/near-key"\n'}


def snapshot(repo, commit, paths, inputs):
    require(subprocess.run(['git', '-C', str(repo), 'rev-parse', 'HEAD'], capture_output=True, text=True, check=True)
            .stdout.strip() == commit, 'target checkout is not at the pinned commit')
    archive = subprocess.run(['git', '-C', str(repo), 'archive', commit, '--', *paths], capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        require(all(m.isfile() or m.isdir() for m in tar.getmembers()), 'target paths hold only regular files')
        tar.extractall(inputs, filter='data')
    tree = io.BytesIO()
    with tarfile.open(fileobj=tree, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(p for p in inputs.rglob('*') if p.is_file()):
            tar.add(path, str(path.relative_to(inputs)))
    packed = len(base64.b64encode(gzip.compress(tree.getvalue(), mtime=0)))
    require(packed <= MAX_TREE, f'gzipped snapshot is {packed} bytes in base64; the limit is {MAX_TREE}')
    return tree_digest(inputs)


def request(args, inputs_sha256):
    agent = {'harness': 'pi', 'version': guest.PI_VERSION, 'tarball_sha256': PI_TARBALL_SHA256,
             'package_lock_sha256': file_sha(AUDIT/'package-lock.json'),
             'models_json': json.loads((AUDIT/'models.json').read_bytes()), 'model': args.model, 'tools': guest.TOOLS,
             'wall_seconds': args.wall_seconds, 'max_calls': args.max_calls}
    return canonical({'schema': 'dsmack-agent-turn/1', 'agent': agent, 'prompt': args.prompt,
                      'target': {'repo': args.target_url, 'commit': args.commit, 'paths': args.paths},
                      'inputs_sha256': inputs_sha256, 'state_in': None,
                      'disclosure': {'models': ['attested'], 'egress': 'offline', 'steering': 'sealed',
                                     'outputs': {'recipient_key': args.recipient, 'public': ['sha256', 'time']}}})


def verify(out, identity):
    """Check the guest Attest over the request and every artifact, decrypt the sealed outputs into out/sealed, and
    check the chain and the public findings index and usage against them. Returns the turn record."""
    request_bytes, arts = (out/'request.json').read_bytes(), out/'artifacts'
    a, signed, launch, compose = turn.check_guest_attest((arts/'attestation').read_bytes(), guest.report(request_bytes, arts),
                                                         out/'out', out/'runner/enrollment', agent_skill.CDHASH,
                                                         agent_skill.OS_IMAGE, MANIFEST)
    (out/'sealed').mkdir(exist_ok=True)
    for name in guest.SEALED:
        opened = subprocess.run(['age', '--decrypt', '--identity', str(identity), str(arts/('sealed-' + name))],
                                capture_output=True, check=True).stdout
        (out/'sealed'/name).write_bytes(gzip.decompress(opened))
    head = (arts/'chain-head').read_text().strip()
    log = dashcam.verify(out/'sealed/chain', head)
    usage = json.loads((arts/'usage').read_bytes())
    require(log[0]['kind'] == 'start' and log[0]['meta']['request_sha256'] == sha(request_bytes), 'chain is not for this request')
    require(log[-1]['meta'] == usage, 'usage is not the chain close')
    kinds = [e['kind'] for e in log]
    require(kinds.index('attestation') < kinds.index('request'), 'a call before the attestation check')
    sealed = json.loads((out/'sealed/findings').read_bytes())
    index = [{'sha256': sha(canonical(f)), 'time': sealed['time']} for f in sealed['findings']]
    require(json.loads((arts/'findings-index').read_bytes()) == index, 'findings index does not match the findings')
    request = json.loads(request_bytes)
    return {'request_sha256': sha(request_bytes), 'manifest_sha256': sha(compose), 'model': request['agent']['model'],
            'target': request['target'], 'inputs_sha256': request['inputs_sha256'], 'chain_head': head, 'usage': usage,
            'findings': len(index), 'outputs': {p.name: file_sha(p) for p in sorted(arts.iterdir())},
            'attest': {'head': a['head'].hex(), 'events': [[n, p.hex()] for n, p in a['system_events']],
                       'counter': signed['counter'], 'launch_counter': launch['counter']}}


def run(args):
    require(agent_skill.MAC, 'set DSMACK_MAC_HOST (../README.md, Dispatch to the Mac)')
    out = args.out.resolve()
    out.mkdir(parents=True)
    (out/'inputs').mkdir()
    raw = request(args, snapshot(args.target_repo.resolve(), args.commit, args.paths, out/'inputs'))
    guest.check(json.loads(raw))
    (out/'request.json').write_bytes(raw)
    print('out:', out, file=sys.stderr)
    agent_skill.launch(raw, out/'inputs', out, WORKLOAD, SELECTOR, HELPERS)
    record = verify(out, args.identity)
    (out/'turn.json').write_text(json.dumps(record, indent=2))
    print(json.dumps({k: record[k] for k in ('request_sha256', 'chain_head', 'usage', 'findings')}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True)
    p = sub.add_parser('run')
    p.add_argument('--target-repo', type=Path, required=True, help='a git checkout of the target at --commit')
    p.add_argument('--target-url', required=True)
    p.add_argument('--commit', required=True)
    p.add_argument('--paths', nargs='+', required=True)
    p.add_argument('--prompt', required=True)
    p.add_argument('--recipient', required=True, help='age X25519 recipient for the sealed outputs')
    p.add_argument('--identity', type=Path, required=True, help="the recipient's age identity, to check the run")
    p.add_argument('--model', required=True)
    p.add_argument('--wall-seconds', type=int, default=720)
    p.add_argument('--max-calls', type=int, default=60)
    p.add_argument('--out', type=Path, required=True)
    p.set_defaults(func=run)
    p = sub.add_parser('verify')
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--identity', type=Path, required=True)
    p.set_defaults(func=lambda a: print(json.dumps(verify(a.out.resolve(), a.identity), indent=2)))
    args = parser.parse_args()
    args.func(args)


if __name__ == '__main__':
    main()
