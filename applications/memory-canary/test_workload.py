"""Run the workload code against a fake /v1/Attest, read K out of its sprayed pages through
/proc/<pid>/mem, then write MAGIC_W || D into its resident region and check the signature over D."""
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workload  # noqa: E402

MIB = 1 << 20
MAGIC_K, MAGIC_W = bytes.fromhex("27ac76e3633bf7f96d1a485c82d3eeda"), bytes.fromhex("413b7275ec671a65f6f029e6926a4c57")


def fake_attest(path, seen):
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(path)
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        data = b""
        while b"\r\n\r\n" not in data or len(data.split(b"\r\n\r\n", 1)[1]) < int(data.split(b"Content-Length: ")[1].split(b"\r\n")[0]):
            data += conn.recv(65536)
        seen.append(json.loads(data.split(b"\r\n\r\n", 1)[1]))
        body = json.dumps({"attestation": "ab" * 8}).encode()
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        conn.close()
    threading.Thread(target=serve, daemon=True).start()


class MemoryCanary(unittest.TestCase):
    def test_read_and_write(self):
        d = tempfile.mkdtemp()
        seen = []
        fake_attest(d + "/dstack.sock", seen)
        layout = dict(workload.LAYOUT, resident=64 * MIB, churn=8 * MIB, shm=4 * MIB, churn_s=1, scan_s=1, hold_s=60)
        paths = dict(sock=d + "/dstack.sock", out=d, shm_path="/dev/shm/memory-canary-test-%d" % os.getpid())
        p = subprocess.Popen([sys.executable, "-I", "-B", "-c", workload.code(True, layout, paths)], stdout=subprocess.PIPE, text=True)
        try:
            lines = [json.loads(p.stdout.readline()) for _ in range(3)]
            self.assertEqual(lines[2]["sprayed"]["resident"], 64 * MIB)
            out = json.loads(Path(d, "memory.json").read_text())
            self.assertEqual(seen[0]["report_data"], out["public_key"])
            K, pub = bytes.fromhex(out["K"]), bytes.fromhex(out["public_key"])
            self.assertEqual(ec.derive_private_key(int.from_bytes(K, "big"), ec.SECP256R1()).public_key().public_numbers().x.to_bytes(32, "big"), pub[:32])
            maps = Path("/proc/%d/maps" % p.pid).read_text().splitlines()
            region = [tuple(int(x, 16) for x in ln.split()[0].split("-")) for ln in maps if "rw-p" in ln and len(ln.split()) == 5]
            lo, hi = max(region, key=lambda r: r[1] - r[0])
            self.assertGreaterEqual(hi - lo, 64 * MIB)
            with open("/proc/%d/mem" % p.pid, "r+b", buffering=0) as mem:
                mem.seek(lo)
                lo += mem.read(hi - lo).find(MAGIC_K)
                for _ in range(20):
                    mem.seek(lo + 4096 * random.randrange(64 * MIB // 4096 - 1))
                    page = mem.read(4096)
                    i = page.find(MAGIC_K)
                    self.assertTrue(0 <= i < 64)
                    self.assertEqual(page[i + 16:i + 48], K)
                start = lo + (hi - lo) // 2
                mem.seek(start)
                at = start + mem.read(4096).find(MAGIC_K)
                D = os.urandom(32)
                mem.seek(at)
                mem.write(MAGIC_W + D)
            shm = Path(paths["shm_path"]).read_bytes()
            page = shm[4096 * random.randrange(len(shm) // 4096):][:4096]
            self.assertEqual(page[16:48], K)
            sig = json.loads(p.stdout.readline())
            self.assertEqual(sig["D"], D.hex())
            pk = ec.EllipticCurvePublicNumbers(int.from_bytes(pub[:32], "big"), int.from_bytes(pub[32:], "big"), ec.SECP256R1()).public_key()
            pk.verify(encode_dss_signature(int(sig["r"], 16), int(sig["s"], 16)), D, ec.ECDSA(Prehashed(hashes.SHA256())))
            self.assertEqual(Path(d, "signatures.jsonl").read_text().strip(), json.dumps(sig))
            time.sleep(2.5)
            p.send_signal(15)
            self.assertEqual(p.stdout.read(), "")
        finally:
            p.kill()
            p.wait()
            Path(paths["shm_path"]).unlink()


if __name__ == "__main__":
    unittest.main()
