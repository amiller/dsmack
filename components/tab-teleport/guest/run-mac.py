#!/usr/bin/env python3
"""One hvf-v3 launch of the tab-teleport workload on the Mac, with NAT through gvproxy:

python3 run-mac.py <runner dir> <run dir> [WireGuard profile]

The runner dir holds DsmackRunner.app, base/ (the image files), enrollment/keyId.txt and runtime/ (helper/gvproxy-darwin,
base/*-template.ext4). The run dir holds workload.img and compose-manifest.json and receives out/, stdout.txt, stderr.txt
and gvproxy.log. A profile is written into inputs.img as the private input WG_PROFILE; it is read here and never copied off the Mac."""
import hashlib, io, json, os, secrets, subprocess, sys, tarfile, time
from pathlib import Path

d, t = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
b, rt = d/'base', d/'runtime'
mb = (t/'compose-manifest.json').read_bytes()
m = json.loads(mb)
canon = lambda v: json.dumps(v, sort_keys=True, separators=(',', ':')).encode()

def fsha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''): h.update(c)
    return h.hexdigest()

desc = lambda p: {'path': str(p), 'sha256': fsha(p), 'bytes': p.stat().st_size}

def private_input(env):
    """The private-input disk: one runtime-input envelope for this manifest in a ustar stream padded to 512 bytes."""
    raw = canon({'runtime_input_version': 4, 'manifest_sha256': hashlib.sha256(mb).hexdigest(), 'env': env})
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for name, data in (('envelopes', None), (f'envelopes/{m["name"]}.envelope.json', raw)):
            ti = tarfile.TarInfo(name)
            ti.type, ti.mtime, ti.mode = (tarfile.DIRTYPE, 1784592000, 0o700) if data is None else (tarfile.REGTYPE, 1784592000, 0o600)
            ti.size = len(data or b'')
            tar.addfile(ti, data and io.BytesIO(data))
    out = buf.getvalue()
    fd = os.open(t/'inputs.img', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f: f.write(out + b'\0' * (-len(out) % 512))
    return str(t/'inputs.img')

meta = json.loads((b/'metadata.json').read_bytes())
osh = fsha(b/'sha256sum.txt')
args = dict(x.split('=', 1) for x in meta['cmdline'].split() if '=' in x)
seconds = m['limits']['timeout_s']
image = {'schema': 'dsmack-general-launcher/image-manifest/1', 'arch': 'aarch64', 'description': 'tab teleport', 'image_id': osh,
         'cmdline': meta['cmdline'], 'guest': {'console': 'hvc0', 'scratch_device': 'vdb', 'workload_device': 'vdc', 'supervisor_markers': 'DSMACK_RESULT_CLOSED_V1'},
         'kernel': desc(b/'Image'), 'initrd': desc(b/'initramfs.cpio.gz'),
         'system_disk': dict(desc(b/'rootfs.squashfs.verity'), format='raw', verity_root_hash=args['dstack.rootfs_hash']),
         'resource_profiles': {'mini-4096': {'mem_mib': 4096, 'vcpus': 1, 'basis': 'tab teleport:4096MiB/1vCPU'}},
         'provenance': {'profile_id': 'tab-teleport-v1', 'release_inventory_sha256': '0'*64}}
ir = canon(image)
(t/'image-manifest.json').write_bytes(ir)
(t/'policy.json').write_bytes(canon({'schema': 'dsmack-general-launcher/admission-policy/1', 'policy_id': f'tab-teleport-4096-1-{seconds}',
    'notes': 'tab teleport', 'admitted_images': [{'image_id': osh, 'manifest_sha256': hashlib.sha256(ir).hexdigest(), 'admitted_by': 'local:tab-teleport'}],
    'resource_limits': {'max_mem_mib': 4096, 'max_vcpus': 1, 'max_runtime_seconds': seconds},
    'device_contract': {'system': 'vda', 'scratch': 'vdb', 'workload': 'vdc'}}))
(t/'admission.json').write_bytes(canon({'admission_version': 1, 'allowed_os_image_hashes': [osh]}))
(t/'challenge.bin').write_bytes(secrets.token_bytes(32))
tpl = lambda n: {n + '_template_path': str(rt/'base'/(n + '-template.ext4')), n + '_template_sha256': args[f'dstack.{n}_template_sha256'],
                 n + '_template_bytes': (rt/'base'/(n + '-template.ext4')).stat().st_size}
private = private_input({'WG_PROFILE': Path(sys.argv[3]).read_text()}) if len(sys.argv) > 3 else ''
(t/'session.json').write_bytes(canon({'schema': 'dsmack-general-launcher/session/3', 'policy_path': str(t/'policy.json'),
    'image_manifest_path': str(t/'image-manifest.json'), 'checksum_manifest_path': str(b/'sha256sum.txt'), 'metadata_path': str(b/'metadata.json'),
    'admission_path': str(t/'admission.json'), 'compose_manifest_path': str(t/'compose-manifest.json'), 'profile': 'mini-4096',
    'workload_disk_path': str(t/'workload.img'), 'workload_sha256': fsha(t/'workload.img'), 'workload_id': m['name'], 'runtime_seconds': seconds,
    'private_input_path': private, 'net_socket_path': str(t/'net.sock'), **tpl('scratch'), **tpl('result')}))
net = subprocess.Popen([str(rt/'helper/gvproxy-darwin'), '-listen-qemu', f'unix://{t/"net.sock"}', '-ssh-port', '-1', '-log-file', str(t/'gvproxy.log')])
while not (t/'net.sock').exists():
    assert net.poll() is None, 'gvproxy exited'
    time.sleep(0.1)
try:
    subprocess.run(['/usr/bin/open', '-n', '-W', '--stdout', str(t/'stdout.txt'), '--stderr', str(t/'stderr.txt'), str(d/'DsmackRunner.app'),
                    '--args', 'hvf-v3', str(t/'out'), str(t/'session.json'), str(t/'challenge.bin'), str(d/'enrollment/keyId.txt')],
                   check=True, timeout=seconds + 720)
finally:
    net.terminate(); net.wait()
    if private: os.unlink(private)
