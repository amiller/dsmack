#!/usr/bin/env python3
"""Read Chrome (Linux) Local Storage for an origin, no external deps.
Parses the LevelDB write-ahead .log (where recent session values live) and a raw
scan of the .ldb tables. Returns {key: value} for the origin.
Local Storage key format: b'_' + origin + b'\\x00' + b'\\x01' + <utf8 key>
Value format: first byte 0x00 => utf-16-le, 0x01 => latin-1/utf-8, then the data.
"""
import glob, os, struct


def _varint(buf, i):
    shift = 0; result = 0
    while True:
        b = buf[i]; i += 1
        result |= (b & 0x7f) << shift
        if not (b & 0x80): break
        shift += 7
    return result, i

def _wal_batches(data):
    """Yield reassembled logical records from a leveldb .log file."""
    BLOCK = 32768; pos = 0; pending = b""
    while pos + 7 <= len(data):
        block_off = pos % BLOCK
        if BLOCK - block_off < 7:               # trailer padding
            pos += (BLOCK - block_off); continue
        crc, length, rtype = struct.unpack_from("<IHB", data, pos)
        pos += 7
        chunk = data[pos:pos+length]; pos += length
        if rtype in (1, 2):                     # FULL / FIRST
            pending = chunk if rtype == 2 else b""
            if rtype == 1: yield chunk; pending = b""
            else: pending = chunk
        elif rtype == 3: pending += chunk       # MIDDLE
        elif rtype == 4:                        # LAST
            pending += chunk; yield pending; pending = b""

def _parse_batch(rec, origin_key, out):
    if len(rec) < 12: return
    i = 12                                       # skip seq(8)+count(4)
    while i < len(rec):
        rtype = rec[i]; i += 1
        if rtype == 1:                           # PUT
            klen, i = _varint(rec, i); key = rec[i:i+klen]; i += klen
            vlen, i = _varint(rec, i); val = rec[i:i+vlen]; i += vlen
            if key.startswith(origin_key):
                sk = key[len(origin_key):]
                if sk[:1] == b'\x01': sk = sk[1:]
                name = _dec(sk); value = _dec_val(val)
                if name is not None: out[name] = value
        elif rtype == 0:                         # DELETE
            klen, i = _varint(rec, i); key = rec[i:i+klen]; i += klen
            if key.startswith(origin_key):
                sk = key[len(origin_key):]
                if sk[:1] == b'\x01': sk = sk[1:]
                out.pop(_dec(sk), None)
        else: break

def _dec(b):
    for enc in ("utf-8", "utf-16-le"):
        try: return b.decode(enc)
        except Exception: pass
    return None

def _dec_val(b):
    if not b: return ""
    tag, body = b[0], b[1:]
    if tag == 0:  return body.decode("utf-16-le", "replace")
    if tag == 1:  return body.decode("latin-1", "replace")
    return b.decode("utf-8", "replace")

def _block_entries(block):
    """Yield (key, value) from an uncompressed leveldb data/index block."""
    if len(block) < 4: return
    num_restarts = struct.unpack_from("<I", block, len(block) - 4)[0]
    body_end = len(block) - 4 - num_restarts * 4
    i = 0; last = b""
    while i < body_end:
        shared, i = _varint(block, i)
        nonshared, i = _varint(block, i)
        vlen, i = _varint(block, i)
        key = last[:shared] + block[i:i+nonshared]; i += nonshared
        val = block[i:i+vlen]; i += vlen
        last = key
        yield key, val

def _snappy(data):
    length, i = _varint(data, 0)
    out = bytearray()
    while i < len(data):
        tag = data[i]; i += 1; t = tag & 3
        if t == 0:                               # literal
            l = tag >> 2
            if l >= 60:
                nb = l - 59; l = int.from_bytes(data[i:i+nb], "little"); i += nb
            ln = l + 1
            out += data[i:i+ln]; i += ln
        else:
            if t == 1:
                ln = 4 + ((tag >> 2) & 7); off = ((tag >> 5) << 8) | data[i]; i += 1
            elif t == 2:
                ln = 1 + (tag >> 2); off = int.from_bytes(data[i:i+2], "little"); i += 2
            else:
                ln = 1 + (tag >> 2); off = int.from_bytes(data[i:i+4], "little"); i += 4
            s = len(out) - off
            for k in range(ln): out.append(out[s+k])
    return bytes(out)

def _read_block(data, handle):
    off, j = _varint(handle, 0); size, j = _varint(handle, j)
    raw = data[off:off+size]
    btype = data[off+size]                        # 0 = uncompressed, 1 = snappy
    return raw if btype == 0 else _snappy(raw)

def _ldb_entries(data):
    """Yield (user_key, seq, vtype, value) from an uncompressed .ldb SSTable."""
    footer = data[-48:]
    _, j = _varint(footer, 0); _, j = _varint(footer, j)     # metaindex handle
    ioff, j = _varint(footer, j); isize, j = _varint(footer, j)  # index handle
    index = _read_block(data, _enc_handle(ioff, isize))
    if index is None: return
    for _k, handle in _block_entries(index):
        blk = _read_block(data, handle)
        if blk is None: continue
        for ikey, val in _block_entries(blk):
            if len(ikey) < 8: continue
            ukey, trailer = ikey[:-8], ikey[-8:]
            packed = struct.unpack("<Q", trailer)[0]
            yield ukey, packed >> 8, packed & 0xff, val

def _enc_handle(off, size):
    def _put(n):
        out = b""
        while True:
            b = n & 0x7f; n >>= 7
            out += bytes([b | (0x80 if n else 0)])
            if not n: break
        return out
    return _put(off) + _put(size)

def read_localstorage(ls_dir, origin):
    origin_key = b'_' + origin.encode() + b'\x00'
    best = {}                                    # user_key -> (seq, vtype, value)
    # .log (newest, uncompressed WAL)
    for f in sorted(glob.glob(os.path.join(ls_dir, "*.log"))):
        try:
            for rec in _wal_batches(open(f, "rb").read()):
                tmp = {}; _parse_batch(rec, origin_key, tmp)
                for k, v in tmp.items(): best[("log", k)] = v  # handled below
        except Exception: pass
    out = {}
    # .ldb SSTables, keep highest seq per key
    seqbest = {}
    for f in sorted(glob.glob(os.path.join(ls_dir, "*.ldb"))):
        try:
            for ukey, seq, vtype, val in _ldb_entries(open(f, "rb").read()):
                if not ukey.startswith(origin_key): continue
                sk = ukey[len(origin_key):]
                if sk[:1] == b'\x01': sk = sk[1:]
                name = _dec(sk)
                if name is None: continue
                if name not in seqbest or seq > seqbest[name][0]:
                    seqbest[name] = (seq, vtype, val)
        except Exception: pass
    for name, (seq, vtype, val) in seqbest.items():
        if vtype == 1: out[name] = _dec_val(val)
    return out

if __name__ == "__main__":
    import sys
    ls = read_localstorage(sys.argv[1] if len(sys.argv) > 1 else "https://discord.com")
    for k, v in ls.items():
        print(f"  {k!r}: len={len(v)}  {(v[:3]+'…'+v[-3:]) if len(v)>10 else v!r}")
    print(f"{len(ls)} localStorage keys")
