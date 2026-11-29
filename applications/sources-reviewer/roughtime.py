"""Roughtime client: one UDP query offering version 1 (the RFC) and draft 12 (0x8000000c), and offline verification.

query(host, port, public_key, nonce) returns the request and reply bytes; check(request, reply, public_key, nonce)
verifies the delegation signature with the pinned long-term key, the Merkle path to the request, the reply signature
with the delegated key and MINT <= MIDP <= MAXT, and returns MIDP and RADI in seconds.
"""
import hashlib
import socket
import struct
import time

from ed25519 import verify

HEADER = b'ROUGHTIM'
VERSIONS = [1, 0x8000000c]
# (delegation, response) signature contexts; draft 12 spells them RoughTime.
CONTEXTS = {1: (b'Roughtime v1 delegation signature\x00', b'Roughtime v1 response signature\x00'),
            0x8000000c: (b'RoughTime v1 delegation signature\x00', b'RoughTime v1 response signature\x00')}


def encode(tags):
    keys = sorted(tags, key=lambda k: struct.unpack('<I', k)[0])
    offsets, o = [], 0
    for k in keys[:-1]:
        o += len(tags[k])
        offsets.append(o)
    return (struct.pack('<I', len(keys)) + b''.join(struct.pack('<I', x) for x in offsets) + b''.join(keys) +
            b''.join(tags[k] for k in keys))


def decode(b):
    n, = struct.unpack_from('<I', b)
    h = 8 * n
    offsets = [0] + [struct.unpack_from('<I', b, 4 + 4 * i)[0] for i in range(n - 1)]
    keys = [b[4 * n + 4 * i:4 * n + 4 * i + 4] for i in range(n)]
    ends = offsets[1:] + [len(b) - h]
    if h > len(b) or any(not 0 <= a <= e <= len(b) - h for a, e in zip(offsets, ends)):
        raise ValueError('bad Roughtime message offsets')
    return {keys[i]: b[h + offsets[i]:h + ends[i]] for i in range(n)}


def request(public_key, nonce):
    tags = {b'SRV\x00': hashlib.sha512(b'\xff' + public_key).digest()[:32], b'VER\x00': b''.join(struct.pack('<I', v) for v in VERSIONS),
            b'NONC': nonce, b'TYPE': struct.pack('<I', 0)}
    tags[b'ZZZZ'] = bytes(1016 - len(encode(tags)))
    msg = encode(tags)
    return HEADER + struct.pack('<I', len(msg)) + msg


def query(host, port, public_key, nonce, timeout=5):
    req = request(public_key, nonce)
    addr = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect(addr)
        t0 = time.monotonic_ns()
        s.send(req)
        reply = s.recv(4096)
        rtt_ns = time.monotonic_ns() - t0
    return {'address': addr[0], 'request': req, 'reply': reply, 'rtt_ms': rtt_ns / 1e6}


def check(req, reply, public_key, nonce):
    if reply[:8] != HEADER or struct.unpack_from('<I', reply, 8)[0] != len(reply) - 12:
        raise ValueError('bad Roughtime header')
    top = decode(reply[12:])
    if top[b'NONC'] != nonce or struct.unpack('<I', top[b'TYPE'])[0] != 1:
        raise ValueError('reply is not for this nonce')
    cert = decode(top[b'CERT'])
    dele = decode(cert[b'DELE'])
    srep = decode(top[b'SREP'])
    version, = struct.unpack('<I', srep[b'VER\x00'])
    cert_context, response_context = CONTEXTS[version]
    if not verify(public_key, cert[b'SIG\x00'], cert_context + cert[b'DELE']):
        raise ValueError('delegation signature does not verify under the pinned key')
    node, index, path = hashlib.sha512(b'\x00' + req).digest()[:32], struct.unpack('<I', top[b'INDX'])[0], top[b'PATH']
    for i in range(0, len(path), 32):
        pair = node + path[i:i + 32] if index & 1 == 0 else path[i:i + 32] + node
        node, index = hashlib.sha512(b'\x01' + pair).digest()[:32], index >> 1
    if index != 0 or node != srep[b'ROOT']:
        raise ValueError('Merkle path does not lead to ROOT')
    if not verify(dele[b'PUBK'], top[b'SIG\x00'], response_context + top[b'SREP']):
        raise ValueError('reply signature does not verify under the delegated key')
    midp, = struct.unpack('<Q', srep[b'MIDP'])
    radi, = struct.unpack('<I', srep[b'RADI'])
    mint, maxt = struct.unpack('<Q', dele[b'MINT'])[0], struct.unpack('<Q', dele[b'MAXT'])[0]
    if not mint <= midp <= maxt:
        raise ValueError('MIDP outside the delegation window')
    return {'midp': midp, 'radi': radi, 'midp_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(midp)),
            'version': version}
