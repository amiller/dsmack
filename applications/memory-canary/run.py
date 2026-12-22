"""One memory-canary run on an Apple silicon Mac (the shape of the canary release's run-canary.py).

python3 run.py <image dir> <templates dir> <workload dir> <DsmackRunner.app> <keyId.txt> <gvproxy> <run dir>

<image dir> holds Image, initramfs.cpio.gz, rootfs.squashfs.verity, metadata.json, sha256sum.txt;
<templates dir> scratch-template.ext4 and result-template.ext4; <workload dir> is workload.py's <out>.
"""
import hashlib, json, secrets, subprocess, sys, time
from pathlib import Path

NAME = "memory-canary-v1"


def canon(v): return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def fsha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()


def desc(p): return {"path": str(p), "sha256": fsha(p), "bytes": p.stat().st_size}


b, t, w = (Path(x).absolute() for x in sys.argv[1:4])
app, key_id, gvproxy, run = sys.argv[4], Path(sys.argv[5]).read_text().strip(), sys.argv[6], Path(sys.argv[7]).absolute()
run.mkdir(mode=0o700)
meta = json.loads((b / "metadata.json").read_bytes()); osh = fsha(b / "sha256sum.txt")
args = dict(x.split("=", 1) for x in meta["cmdline"].split() if "=" in x)
image = {"schema": "dsmack-general-launcher/image-manifest/1", "arch": "aarch64", "description": "memory canary image", "image_id": osh, "cmdline": meta["cmdline"],
         "guest": {"console": "hvc0", "scratch_device": "vdb", "workload_device": "vdc", "supervisor_markers": "DSMACK_RESULT_CLOSED_V1"},
         "kernel": desc(b / "Image"), "initrd": desc(b / "initramfs.cpio.gz"),
         "system_disk": dict(desc(b / "rootfs.squashfs.verity"), format="raw", verity_root_hash=args["dstack.rootfs_hash"]),
         "resource_profiles": {"mini-4096": {"mem_mib": 4096, "vcpus": 1, "basis": "memory-canary:4096MiB/1vCPU"}},
         "provenance": {"profile_id": NAME, "release_inventory_sha256": "0" * 64}}
ir = canon(image); (run / "image-manifest.json").write_bytes(ir)
policy = {"schema": "dsmack-general-launcher/admission-policy/1", "policy_id": "memory-canary-4096-1-600", "notes": "memory canary",
          "admitted_images": [{"image_id": osh, "manifest_sha256": hashlib.sha256(ir).hexdigest(), "admitted_by": "local:memory-canary"}],
          "resource_limits": {"max_mem_mib": 4096, "max_vcpus": 1, "max_runtime_seconds": 600},
          "device_contract": {"system": "vda", "scratch": "vdb", "workload": "vdc"}}
(run / "policy.json").write_bytes(canon(policy))
(run / "admission.json").write_bytes(canon({"admission_version": 1, "allowed_os_image_hashes": [osh]}))
(run / "challenge.bin").write_bytes(secrets.token_bytes(32)); (run / "keyId.txt").write_text(key_id)


def template(n):
    p = t / (n + "-template.ext4")
    return {n + "_template_path": str(p), n + "_template_sha256": args["dstack.%s_template_sha256" % n], n + "_template_bytes": p.stat().st_size}


session = {"schema": "dsmack-general-launcher/session/3", "policy_path": str(run / "policy.json"), "image_manifest_path": str(run / "image-manifest.json"),
           "checksum_manifest_path": str(b / "sha256sum.txt"), "metadata_path": str(b / "metadata.json"), "admission_path": str(run / "admission.json"),
           "compose_manifest_path": str(w / "public-tree/manifests" / (NAME + ".app-compose.json")), "profile": "mini-4096",
           "workload_disk_path": str(w / "workload.img"), "workload_sha256": fsha(w / "workload.img"), "workload_id": NAME, "runtime_seconds": 600,
           "private_input_path": "", "net_socket_path": str(run / "net.sock"), **template("scratch"), **template("result")}
(run / "session.json").write_bytes(canon(session))
net = subprocess.Popen([gvproxy, "-listen-qemu", "unix://%s" % (run / "net.sock"), "-ssh-port", "-1", "-log-file", str(run / "gvproxy.log")])
while not (run / "net.sock").exists():
    if net.poll() is not None: raise SystemExit("gvproxy exited: %d" % net.returncode)
    time.sleep(0.1)
try:
    subprocess.run(["/usr/bin/open", "-n", "-W", "--stdout", str(run / "stdout.txt"), "--stderr", str(run / "stderr.txt"), app,
                    "--args", "hvf-v3", str(run / "out"), str(run / "session.json"), str(run / "challenge.bin"), str(run / "keyId.txt")], check=True, timeout=1320)
finally:
    net.terminate(); net.wait()
print(run / "out")
