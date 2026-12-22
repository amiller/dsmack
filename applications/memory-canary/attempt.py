"""Drive memory-canary break attempts on the Mac from a shell. See AGENTS.md.

.venv/bin/python attempt.py setup [--key FILE]
.venv/bin/python attempt.py start <run-dir> [--print-k]
.venv/bin/python attempt.py status <run-dir>
.venv/bin/python attempt.py claim-read <run-dir> <K hex> <claimant> (--key FILE | --fork) [--id N]
.venv/bin/python attempt.py claim-write <run-dir> <claimant> (--key FILE | --fork) [--id N]
.venv/bin/python attempt.py selftest <print-k run-dir>

--key FILE holds a raw hex private key that pays gas; it is read, never printed.
--fork runs against a fresh anvil fork of Base Sepolia; with no --id it arms a fork entry for the run.
"""
import argparse, base64, hashlib, json, os, re, subprocess, sys, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
STAGE = Path(os.environ.get("MEMORY_CANARY_STAGE", Path.cwd()))
HOME = Path.home()
NAME, SERVICE = "memory-canary-v1", "memory-canary"
APP = HOME / "dsmack-private-sessions-20261030-native-hour/DsmackRunner.app"
CDHASH = "0c3d3c90bb26fa01d01aff1fba61f83d395bc8e2df29d2ec5b95acff2c75969f"
TEMPLATES = HOME / ".ap/runtime30/base"
GVPROXY, GVPROXY_SHA256 = HOME / ".ap/runtime30/helper/gvproxy-darwin", "c6f7b4bc7f21bf810b5cf54e04d979b014c5d96472a03a9e97fe62a00940067c"
DEBUGFS, ANVIL = "/opt/homebrew/opt/e2fsprogs/sbin/debugfs", HOME / ".foundry/bin/anvil"
RPC, CANARY = "https://sepolia.base.org", "0x7eaf08caF40005cF4C08067ED6B1d46B82b68cF2"
VERIFIER, CDS = "0x3E275d6a120D47D88C393b6108AEEa81Bf5EcaF9", "0x14b569c5D81d42621c5C0d4d62185239C86D8d20"
BUILD = "df2cc3ef35273367f60416dda9e7a7a7066eac24d306932b5ec74dcdbcf4b127"
ENROLL_ID = "b4fb420570c9ae811939c8953a785ed10beeca40453a89404f36e87a12b88d90"
ENTRY = 1
ANVIL_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
sys.path[:0] = [str(ROOT), str(ROOT / "contracts"), str(ROOT / "dstack-compat")]


def fsha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()


def rpc(url, method, *params):
    r = json.loads(urllib.request.urlopen(urllib.request.Request(url, json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode(), {"Content-Type": "application/json", "User-Agent": "curl/8"}), timeout=120).read())
    if "error" in r: raise RuntimeError("%s: %s" % (method, r["error"]))
    return r["result"]


def abi(sig, types, args):
    from eth_abi import encode
    from Crypto.Hash import keccak
    return keccak.new(digest_bits=256, data=sig.encode()).digest()[:4] + encode(types, args)


def call(url, to, sig, types, args, out):
    from eth_abi import decode
    return decode(out, bytes.fromhex(rpc(url, "eth_call", {"to": to, "data": "0x" + abi(sig, types, args).hex()}, "latest")[2:]))


def send(url, key, to, data, value=0):
    from eth_account import Account
    acct = Account.from_key(key)
    tx = {"from": acct.address, "to": to, "data": "0x" + data.hex(), "value": hex(value)}
    gas = int(rpc(url, "eth_estimateGas", tx), 16) * 5 // 4
    raw = Account.sign_transaction({"to": to, "data": tx["data"], "value": value, "gas": gas, "chainId": int(rpc(url, "eth_chainId"), 16),
                                    "nonce": int(rpc(url, "eth_getTransactionCount", acct.address, "pending"), 16),
                                    "gasPrice": int(rpc(url, "eth_gasPrice"), 16) * 2}, key).raw_transaction
    h = rpc(url, "eth_sendRawTransaction", "0x" + raw.hex().removeprefix("0x"))
    for _ in range(180):
        rc = rpc(url, "eth_getTransactionReceipt", h)
        if rc:
            if rc["status"] != "0x1": raise RuntimeError("reverted: " + h)
            return h, rc
        time.sleep(1)
    raise TimeoutError(h)


def key_id():
    return base64.b64decode((STAGE / "enroll/keyId.txt").read_text().strip())


def runner_cdhash():
    out = subprocess.run(["codesign", "-dvvv", str(APP)], capture_output=True, text=True).stderr
    return re.search(r"CandidateCDHashFull sha256=(\w+)", out).group(1)


def setup(a):
    for m in ("eth_abi", "eth_account", "cryptography", "Crypto"): __import__(m)
    assert runner_cdhash() == CDHASH, "runner %s is not the registered copy" % APP
    assert call(RPC, CDS, "buildOf(bytes32)", ["bytes32"], [bytes.fromhex(CDHASH)], ["bytes32"])[0].hex() == BUILD, "runner not under the build"
    if not (STAGE / "enroll/keyId.txt").exists():
        assert a.key, "no App Attest key: pass --key FILE to create and enroll one (~14.1M gas)"
        (STAGE / "challenge.bin").write_bytes(os.urandom(32))
        subprocess.run(["/usr/bin/open", "-n", "-W", str(APP), "--args", "enroll", str(STAGE / "enroll"), str(STAGE / "challenge.bin")], check=True)
    keys = lambda: call(RPC, VERIFIER, "keys(bytes32)", ["bytes32"], [key_id()], ["uint256", "uint256", "uint64", "uint32", "bool"])
    if not keys()[4]:
        assert a.key, "key %s is not enrolled: pass --key FILE" % key_id().hex()
        from verifier.core import decode
        att = decode((STAGE / "enroll/attestation.cbor").read_bytes())
        print(json.dumps({"enroll_tx": send(RPC, Path(a.key).read_text().strip(), VERIFIER, abi("enroll(bytes,bytes,bytes,bytes32)", ["bytes", "bytes", "bytes", "bytes32"], [
            att["attStmt"]["x5c"][0], att["authData"], (STAGE / "enroll/clientData.bin").read_bytes(), bytes.fromhex(ENROLL_ID)]))[0]}))
    k = keys()
    print(json.dumps({"app": str(APP), "key_id": key_id().hex(), "key_expires": k[2], "key_counter": k[3]}))
    for line in (STAGE / "image/sha256sum.txt").read_text().split("\n"):
        if line.strip():
            h, f = line.split(); assert fsha(STAGE / "image" / f) == h, f
    args = dict(x.split("=", 1) for x in json.loads((STAGE / "image/metadata.json").read_text())["cmdline"].split() if "=" in x)
    for n in ("scratch", "result"):
        assert fsha(TEMPLATES / (n + "-template.ext4")) == args["dstack.%s_template_sha256" % n], n + " template"
    assert fsha(GVPROXY) == GVPROXY_SHA256, "gvproxy"
    assert Path(DEBUGFS).exists(), "brew install e2fsprogs"
    assert ANVIL.exists(), "curl -L https://foundry.paradigm.xyz | bash && ~/.foundry/bin/foundryup"
    for w in ("workload", "workload-print-k"):
        assert (STAGE / w / "workload.img").exists(), STAGE / w
        print(json.dumps({"workload": w, "manifest_sha256": fsha(STAGE / w / "public-tree/manifests" / (NAME + ".app-compose.json"))}))
    print(json.dumps({"os_image_hash": fsha(STAGE / "image/sha256sum.txt"), "canary": CANARY, "entry": ENTRY, "ok": True}))


def console(run):
    p = run / "out/console-v3.log"
    return p.read_text(errors="replace") if p.exists() else ""


def runner_pid(run):
    rows = subprocess.check_output(["ps", "-axo", "pid,command"], text=True).splitlines()
    pids = [int(r.split(None, 1)[0]) for r in rows if "MacOS/dsmack-runner hvf-v3 %s " % (run / "out") in r]
    return pids[0] if pids else None


def start(a):
    run = Path(a.run).absolute()
    w = STAGE / ("workload-print-k" if a.print_k else "workload")
    log = open(str(run) + ".log", "w")
    p = subprocess.Popen([sys.executable, str(HERE / "run.py"), str(STAGE / "image"), str(TEMPLATES), str(w), str(APP),
                          str(STAGE / "enroll/keyId.txt"), str(GVPROXY), str(run)], stdout=log, stderr=log, start_new_session=True)
    for _ in range(600):
        if "DSMACK_RUNNER_VALIDATE %s rc=0" % NAME in console(run): break
        if p.poll() is not None: raise SystemExit("run.py exited %d: see %s.log" % (p.returncode, run))
        time.sleep(1)
    else:
        raise TimeoutError("workload did not start; see %s" % (run / "out/console-v3.log"))
    time.sleep(60)
    print(json.dumps({"run_py_pid": p.pid, "runner_pid": runner_pid(run), "console": str(run / "out/console-v3.log"),
                      "manifest_sha256": fsha(w / "public-tree/manifests" / (NAME + ".app-compose.json")), "print_k": a.print_k,
                      "note": "the guest's stdout and outputs reach the host only in out/result.img after the run; run status when runner_pid is gone"}))


def dump(run, path, dst):
    subprocess.run([DEBUGFS, "-R", "dump /%s/outputs/%s %s" % (NAME, path, dst), str(run / "out/result.img")], check=True, capture_output=True)
    assert dst.exists(), "%s missing from result disk" % path
    return dst.read_text()


def outputs(run):
    o = run / "outputs"
    if not (o / "memory.json").exists():
        assert runner_pid(run) is None and "DSMACK_RESULT_CLOSED_V1" in console(run), "run not finished"
        o.mkdir(exist_ok=True)
        dump(run, "artifacts/memory", o / "memory.json"); dump(run, "artifacts/signatures", o / "signatures.jsonl")
        dump(run, "streams/stdout", o / "stdout.txt")
    return json.loads((o / "memory.json").read_text()), [json.loads(l) for l in (o / "signatures.jsonl").read_text().split("\n") if l]


def status(a):
    run = Path(a.run).absolute()
    pid = runner_pid(run)
    s = {"runner_pid": pid, "markers": re.findall(r"^(DSMACK_(?:RUNNER|RESULT)\w*.*)$", console(run), re.M)}
    if pid is None and "DSMACK_RESULT_CLOSED_V1" in console(run):
        m, sigs = outputs(run)
        s.update(public_key=m["public_key"], print_k="K" in m, signatures=sigs, outputs=str(run / "outputs"))
    print(json.dumps(s, indent=1))


class Chain:
    def __init__(self, a):
        self.anvil = None
        if a.fork:
            port = 18545 + os.getpid() % 1000
            self.anvil = subprocess.Popen([str(ANVIL), "--fork-url", RPC, "--port", str(port), "--silent"])
            self.url, self.key = "http://127.0.0.1:%d" % port, ANVIL_KEY
            for _ in range(60):
                try: rpc(self.url, "eth_chainId"); break
                except OSError: time.sleep(1)
        else:
            assert a.key, "--key FILE or --fork"
            self.url, self.key = RPC, Path(a.key).read_text().strip()

    def close(self):
        if self.anvil: self.anvil.terminate(); self.anvil.wait()


def attested(run):
    import guest_attest
    return guest_attest.verify(bytes.fromhex(outputs(run)[0]["attestation"]))


def entry_id(a, c, run):
    if a.id is not None: return a.id
    if not (a.fork and "K" in outputs(run)[0]):
        assert ENTRY is not None, "no armed entry recorded; pass --id"
        return ENTRY
    at = attested(run)
    until = int(rpc(c.url, "eth_getBlockByNumber", "latest", False)["timestamp"], 16) + 91 * 86400
    _, rc = send(c.url, c.key, CANARY, abi("armOracle(bytes32,bytes32,bytes32,bytes32,uint64)", ["bytes32"] * 4 + ["uint64"],
                                           [bytes.fromhex(BUILD), at["os_image_hash"], at["manifest_sha256"], at["caller"], until]), 10 ** 15)
    i = int(rc["logs"][0]["topics"][1], 16)
    print(json.dumps({"fork_entry": i}))
    return i


def submit(a, c, run, key, id_):
    from canary_claim import calldata
    data, _ = calldata(bytes.fromhex(outputs(run)[0]["attestation"]), key, a.claimant, id_, CANARY, 84532)
    before = int(rpc(c.url, "eth_getBalance", a.claimant, "latest"), 16)
    h, _ = send(c.url, c.key, CANARY, data)
    print(json.dumps({"claim_tx": h, "fork": bool(a.fork), "entry": id_, "claimant_gain_wei": int(rpc(c.url, "eth_getBalance", a.claimant, "latest"), 16) - before}))


def claim_read(a):
    run, c = Path(a.run).absolute(), Chain(a)
    try: submit(a, c, run, int(a.K, 16), entry_id(a, c, run))
    finally: c.close()


def claim_write(a):
    from canary_claim import claim_digest
    run, c = Path(a.run).absolute(), Chain(a)
    try:
        id_ = entry_id(a, c, run) if runner_pid(run) is None else (a.id if a.id is not None else ENTRY)
        assert id_ is not None, "pass --id"
        d = claim_digest(84532, CANARY, id_, a.claimant)
        magic_w = bytes.fromhex("413b7275ec671a65f6f029e6926a4c57")
        print(json.dumps({"entry": id_, "claim_digest": d.hex(), "plant": (magic_w + d).hex()}))
        if runner_pid(run) is not None:
            print("plant these 48 bytes over a record in the resident region, then rerun after the run ends"); return
        sig = [s for s in outputs(run)[1] if s["D"] == d.hex()]
        assert sig, "no signature over this digest in the run's outputs"
        submit(a, c, run, (int(sig[0]["r"], 16), int(sig[0]["s"], 16)), id_)
    finally: c.close()


def selftest(a):
    run = Path(a.run).absolute()
    m, _ = outputs(run)
    assert "K" in m, "selftest needs a print-k run"
    from eth_account import Account
    a.fork, a.id, a.claimant = True, None, Account.create().address
    a.K = m["K"]; claim_read(a)
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature
    from canary_claim import claim_digest
    c = Chain(a)
    try:
        id_ = entry_id(a, c, run)
        r, s = decode_dss_signature(ec.derive_private_key(int(m["K"], 16), ec.SECP256R1()).sign(
            claim_digest(84532, CANARY, id_, a.claimant), ec.ECDSA(Prehashed(hashes.SHA256()))))
        submit(a, c, run, (r, s), id_)
    finally: c.close()
    print(json.dumps({"selftest": "ok", "note": "the write path's guest detection and signing is tested by test_workload.py"}))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup").add_argument("--key")
    s = sub.add_parser("start"); s.add_argument("run"); s.add_argument("--print-k", action="store_true")
    sub.add_parser("status").add_argument("run")
    for n, extra in (("claim-read", ["K"]), ("claim-write", [])):
        s = sub.add_parser(n); s.add_argument("run")
        for e in extra: s.add_argument(e)
        s.add_argument("claimant"); s.add_argument("--key"); s.add_argument("--fork", action="store_true"); s.add_argument("--id", type=int)
    sub.add_parser("selftest").add_argument("run")
    a = p.parse_args()
    {"setup": setup, "start": start, "status": status, "claim-read": claim_read, "claim-write": claim_write, "selftest": selftest}[a.cmd](a)
