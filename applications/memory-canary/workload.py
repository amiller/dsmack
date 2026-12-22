"""The memory canary workload (decision 0008): one service mints a P-256 key K with the image's
OpenSSL, calls /v1/Attest with report_data = K's public key x || y, and sprays 64-byte records
MAGIC_K || K || index (u64 little-endian) || 0 (8) over a resident anonymous region, a churn
region that is mapped, filled and unmapped every CHURN_S seconds, and a file in /dev/shm.
Every SCAN_S seconds it searches the resident region for MAGIC_W; for each new MAGIC_W || D
it signs D (as the ECDSA message hash) with K and prints {"D","r","s"}. No network, no input.

python3 workload.py <repo> <image files> <starter public-tree> <out> [print-k]

print-k writes K to the outputs, for a test entry whose claim must succeed.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "dstack-compat"))
import canary_workload as cw  # noqa: E402

NAME = "memory-canary-v1"
SERVICE = "memory-canary"
MIB = 1 << 20
LAYOUT = dict(resident=2048 * MIB, churn=256 * MIB, shm=32 * MIB, churn_s=5, scan_s=5, hold_s=480)
TIMEOUT_S = 540
GUEST = dict(sock="/var/run/dstack.sock", out="/workspace/artifacts", shm_path="/dev/shm/memory-canary")
CODE = r'''
import ctypes,http.client,json,mmap,os,socket,time
from array import array
L=%(L)r
MAGIC_K,MAGIC_W=bytes.fromhex("27ac76e3633bf7f96d1a485c82d3eeda"),bytes.fromhex("413b7275ec671a65f6f029e6926a4c57")
t0=time.monotonic()
print(json.dumps({"layout":L,"meminfo":open("/proc/meminfo").read().split("\n")[:24],"swaps":open("/proc/swaps").read(),
  "shm_bytes":(lambda v:v.f_blocks*v.f_frsize)(os.statvfs(os.path.dirname(L["shm_path"])))}),flush=True)
c,V,S=ctypes.CDLL("libcrypto.so.3"),ctypes.c_void_p,ctypes.c_size_t
c.EVP_PKEY_Q_keygen.restype=V
c.EVP_PKEY_get_octet_string_param.argtypes=[V,ctypes.c_char_p,ctypes.c_char_p,S,ctypes.POINTER(S)]
c.EVP_PKEY_get_bn_param.argtypes=[V,ctypes.c_char_p,ctypes.POINTER(V)];c.BN_bn2binpad.argtypes=[V,ctypes.c_char_p,ctypes.c_int]
pk=V(c.EVP_PKEY_Q_keygen(None,None,b"EC",b"P-256"));b,n,bn,kb=ctypes.create_string_buffer(65),S(),V(),ctypes.create_string_buffer(32)
assert pk.value and c.EVP_PKEY_get_octet_string_param(pk,b"encoded-pub-key",b,65,ctypes.byref(n))==1 and n.value==65
assert c.EVP_PKEY_get_bn_param(pk,b"priv",ctypes.byref(bn))==1 and c.BN_bn2binpad(bn,kb,32)==32
pub,K=b.raw[1:],kb.raw
class U(http.client.HTTPConnection):
    def connect(self):self.sock=socket.socket(socket.AF_UNIX);self.sock.connect(L["sock"])
u=U("localhost");u.request("POST","/v1/Attest",json.dumps({"report_data":pub.hex()}),{"Content-Type":"application/json"})
r=u.getresponse();att=json.loads(r.read());assert r.status==200,att
out={"public_key":pub.hex(),"attestation":att["attestation"],**({"K":K.hex()} if L["print_k"] else {})}
open(L["out"]+"/memory.json","w").write(json.dumps(out));open(L["out"]+"/signatures.jsonl","w").close();print(json.dumps(out),flush=True)
CH=1<<20;R=CH//64;TPL=(MAGIC_K+K+bytes(16))*R
def fill(m,first):
    for o in range(0,len(m),CH):
        m[o:o+CH]=TPL;memoryview(m)[o:o+CH].cast("Q")[6::8]=array("Q",range(first+o//64,first+o//64+R))
buf=bytearray(L["resident"]);fill(buf,0)
tmp=bytearray(CH)
with open(L["shm_path"],"wb") as f:
    for o in range(0,L["shm"],CH):fill(tmp,(L["resident"]+o)//64);f.write(tmp)
del tmp
print(json.dumps({"sprayed":{"resident":len(buf),"shm":os.path.getsize(L["shm_path"]),"churn":L["churn"]},"s":round(time.monotonic()-t0,1)}),flush=True)
P=2**256-2**224+2**192+2**96-1;N=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G=(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
def add(a,b):
    if a is None or b is None:return a or b
    if a[0]==b[0] and (a[1]+b[1])%%P==0:return None
    l=(3*a[0]*a[0]-3)*pow(2*a[1],-1,P) if a==b else (b[1]-a[1])*pow(b[0]-a[0],-1,P)
    x=(l*l-a[0]-b[0])%%P;return x,(l*(a[0]-x)-a[1])%%P
def mul(k,q=G):
    r=None
    while k:
        if k&1:r=add(r,q)
        q,k=add(q,q),k>>1
    return r
def sign(e):
    k=int.from_bytes(os.urandom(32),"big")%%(N-1)+1;r=mul(k)[0]%%N
    return r,pow(k,-1,N)*(e+r*int.from_bytes(K,"big"))%%N
signed,last=set(),0
while time.monotonic()-t0<L["hold_s"]:
    if time.monotonic()-last>=L["churn_s"]:
        m=mmap.mmap(-1,L["churn"]);fill(m,(L["resident"]+L["shm"])//64);m.close();last=time.monotonic()
    i=buf.find(MAGIC_W)
    while 0<=i<=len(buf)-48:
        D=bytes(buf[i+16:i+48])
        if D not in signed:
            signed.add(D);r,s=sign(int.from_bytes(D,"big"))
            line=json.dumps({"D":D.hex(),"r":"%%064x"%%r,"s":"%%064x"%%s,"offset":i})
            open(L["out"]+"/signatures.jsonl","a").write(line+"\n");print(line,flush=True)
        i=buf.find(MAGIC_W,i+1)
    time.sleep(L["scan_s"])
print(json.dumps({"done":round(time.monotonic()-t0,1),"signed":len(signed)}),flush=True)
'''


def code(print_k, layout=LAYOUT, paths=GUEST):
    return CODE % {"L": dict(layout, print_k=print_k, **paths)}


def manifest(starter, files, print_k):
    m = json.loads(cw.manifest(starter, files))
    svc = json.loads(m["docker_compose_file"])["services"]["attester"]
    del svc["security_profile"]
    svc.update(command=["-c", code(print_k)],
               volumes=["artifacts:/workspace/artifacts:rw", "/var/run/dstack.sock:/var/run/dstack.sock:ro"])
    m.update(name=NAME, network={"mode": "none", "listen_ports": []}, limits=dict(m["limits"], timeout_s=TIMEOUT_S),
             docker_compose_file=json.dumps({"services": {SERVICE: svc}}, sort_keys=True, separators=(",", ":")),
             outputs={"artifacts": [{"name": "memory", "path": "/workspace/artifacts/memory.json"},
                                    {"name": "signatures", "path": "/workspace/artifacts/signatures.jsonl"}],
                      "capture": ["stdout", "stderr"]})
    return cw.canon(m)


if __name__ == "__main__":
    repo, files, starter, out = map(Path, sys.argv[1:5])
    print_k = sys.argv[5:] == ["print-k"]
    assert sys.argv[5:] in ([], ["print-k"])
    cw.pack(repo, files, starter, out, NAME, manifest(starter, files, print_k))
