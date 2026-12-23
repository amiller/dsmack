#!/usr/bin/env python3
"""Build the arm64 guest image and pack it as a networked dsmack workload. Run on a Linux Docker host with arm64 emulation:

python3 workload.py <repo> <base files> <dsmack-egress-arm64> <out> --seconds N [--wg-endpoint IP:PORT]

<base files> is the guest image bundle the Mac runner boots (Image, initramfs.cpio.gz, rootfs.squashfs.verity, metadata.json,
sha256sum.txt). The measured egress is the host link (192.168.127.254:18795, the Mac's loopback through gvproxy) and, with
--wg-endpoint, the Proton WireGuard endpoint over UDP. The profile itself arrives as the private input WG_PROFILE."""
import argparse, gzip, hashlib, ipaddress, json, shutil, subprocess, sys, tarfile
from pathlib import Path

NAME, LINK_PORT = 'tab-teleport-v1', 18795
HERE = Path(__file__).resolve().parent
CHROMIUM = ['--no-sandbox', '--proxy-server=socks5://127.0.0.1:1080',
            '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1']
canon = lambda v: json.dumps(v, sort_keys=True, separators=(',', ':')).encode()

def fsha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''): h.update(c)
    return h.hexdigest()

def build(egress_bin, work):
    shutil.copyfile(egress_bin, HERE/'dsmack-egress-arm64')
    try:
        b = ['docker', 'buildx', 'build', '--builder', 'default', '--platform', 'linux/arm64', '--load', '-q']
        subprocess.run(b + ['-t', 'tab-teleport-browser:arm64', '-f', str(HERE.parent/'browser/Dockerfile'), str(HERE.parent)], check=True)
        subprocess.run(b + ['--build-arg', 'BROWSER=tab-teleport-browser:arm64', '-t', 'tab-teleport-guest:arm64', str(HERE)], check=True)
    finally: (HERE/'dsmack-egress-arm64').unlink()
    with open(work/'image.tar', 'wb') as f: subprocess.run(['docker', 'save', 'tab-teleport-guest:arm64'], stdout=f, check=True)

def oci_layout(work):
    """docker save output as a gzip OCI layout; returns the manifest digest."""
    blobs = work/'image/oci-layout/blobs/sha256'; blobs.mkdir(parents=True)
    def blob(raw):
        d = hashlib.sha256(raw).hexdigest(); (blobs/d).write_bytes(raw); return {'digest': 'sha256:' + d, 'size': len(raw)}
    layers = []
    with tarfile.open(work/'image.tar') as tar:
        entry, = json.load(tar.extractfile('manifest.json'))
        config = blob(tar.extractfile(entry['Config']).read())
        for name in entry['Layers']:
            tmp = work/'layer.tmp'
            with tar.extractfile(name) as src, gzip.GzipFile(tmp, 'wb', compresslevel=6, mtime=0) as gz: shutil.copyfileobj(src, gz, 1 << 20)
            d = fsha(tmp); layers.append({'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip', 'digest': 'sha256:' + d, 'size': tmp.stat().st_size})
            tmp.rename(blobs/d)
    (work/'image.tar').unlink()
    m = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
         'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', **config}, 'layers': layers}
    top = blob(canon(m))
    (work/'image/oci-layout/index.json').write_bytes(canon({'schemaVersion': 2, 'manifests': [{'mediaType': m['mediaType'], **top,
        'platform': {'architecture': 'arm64', 'os': 'linux'}, 'annotations': {'org.opencontainers.image.ref.name': 'tab-teleport'}}]}))
    (work/'image/oci-layout/oci-layout').write_text('{"imageLayoutVersion":"1.0.0"}')
    return top['digest']

def manifest(repo, base, digest, wg, seconds):
    m = json.loads((repo/'applications/compute-node/testdata/key-free-manifest.json').read_bytes())
    meta = json.loads((base/'metadata.json').read_bytes())
    m['base_vm'].update(cmdline=meta['cmdline'], initrd_sha256=fsha(base/'initramfs.cpio.gz'), kernel_sha256=fsha(base/'Image'),
                        metadata_sha256=fsha(base/'metadata.json'), os_image_hash=fsha(base/'sha256sum.txt'),
                        rootfs_sha256=fsha(base/'rootfs.squashfs.verity'),
                        verity_root_hash=dict(t.split('=', 1) for t in meta['cmdline'].split() if '=' in t)['dstack.rootfs_hash'])
    egress = [{'destination': '192.168.127.254/32', 'protocol': 'tcp', 'port': LINK_PORT}]
    if wg:
        host, port = wg.rsplit(':', 1)
        egress.append({'destination': str(ipaddress.ip_network(host.strip('[]'))), 'protocol': 'udp', 'port': int(port)})
    service = {'image': '127.0.0.1:5005/tab-teleport@' + digest, 'entrypoint': ['/opt/guest.sh'], 'read_only': True,
               'environment': {'VIEW': 'none', 'HOST_LINK': f'http://192.168.127.254:{LINK_PORT}', 'CHROMIUM_ARGS': json.dumps(CHROMIUM)},
               'volumes': ['state:/workspace/state:rw', '/var/run/dstack.sock:/var/run/dstack.sock:ro']}
    m.update(name=NAME, network={'mode': 'nat', 'listen_ports': [], 'egress': egress},
             allowed_envs=[{'audience': 'workload', 'name': 'WG_PROFILE', 'services': ['browser']}], required_envs=[],
             harness={'name': 'tab-teleport', 'path': '/opt/guest.sh', 'sha256': fsha(HERE/'guest.sh'), 'version': 'tab-teleport-1'},
             docker_compose_file=canon({'services': {'browser': service}}).decode(),
             limits=dict(m['limits'], timeout_s=seconds, workspace_max_bytes=1 << 30), outputs={'artifacts': [], 'capture': ['stdout', 'stderr']})
    return canon(m)

def main():
    p = argparse.ArgumentParser()
    p.add_argument('repo', type=Path); p.add_argument('base', type=Path); p.add_argument('egress_bin', type=Path); p.add_argument('out', type=Path)
    p.add_argument('--wg-endpoint'); p.add_argument('--seconds', type=int, required=True)
    a = p.parse_args()
    a.repo, a.base, a.out = a.repo.resolve(), a.base.resolve(), a.out.resolve()
    a.out.mkdir(mode=0o700)
    build(a.egress_bin, a.out)
    digest = oci_layout(a.out)
    mb = manifest(a.repo, a.base, digest, a.wg_endpoint, a.seconds)
    (a.out/'compose-manifest.json').write_bytes(mb)
    sys.path.insert(0, str(a.repo/'dstack-compat'))
    import canary_workload
    canary_workload.pack(a.repo, a.base, a.out/'image', a.out/'disk', NAME, mb)

if __name__ == '__main__': main()
