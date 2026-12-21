#!/usr/bin/env python3
"""
FSEC v1 reference implementation in Python.

Written from docs/FORMAT_SPEC.md only, NOT from the JavaScript code.
Its job is to prove that the format is standard AES-GCM + PBKDF2/HKDF that
any other language can read and write.

Usage:
  fsec_ref.py encrypt IN OUT --alg 128|256 (--password PW | --key KEYTEXT) [--chunk-log2 22] [--iterations N]
  fsec_ref.py decrypt IN OUT (--password PW | --key KEYTEXT)
Needs:  pip install cryptography
"""
import argparse, hashlib, json, math, os, struct, sys, unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"FSEC"
HEADER_LEN = 28
TAG = 16
MIN_ITER, MAX_ITER = 600_000, 10_000_000
MAX_META_BLOCK = 8192


class FsecError(Exception):
    pass


def key_len(alg):
    return {1: 16, 2: 32}[alg]


def build_header(alg, mode, iters, chunk_log2, salt):
    assert len(salt) == 16
    return MAGIC + bytes([1, alg, mode]) + struct.pack(">I", iters) + bytes([chunk_log2]) + salt


def parse_header(b):
    if len(b) < HEADER_LEN:
        raise FsecError("too short")
    if b[:4] != MAGIC:
        raise FsecError("not an FSEC file")
    if b[4] != 1:
        raise FsecError("unsupported version")
    alg, mode = b[5], b[6]
    iters = struct.unpack(">I", b[7:11])[0]
    log2 = b[11]
    if alg not in (1, 2) or mode not in (1, 2) or not 16 <= log2 <= 26:
        raise FsecError("bad header field")
    if mode == 1 and not MIN_ITER <= iters <= MAX_ITER:
        raise FsecError("bad iteration count")
    if mode == 2 and iters != 0:
        raise FsecError("iterations must be 0 in key mode")
    return dict(alg=alg, mode=mode, iters=iters, log2=log2, salt=bytes(b[12:28]), raw=bytes(b[:28]))


def derive(h, secret):
    n = key_len(h["alg"])
    if h["mode"] == 1:
        pw = unicodedata.normalize("NFKC", secret).encode("utf-8")
        return PBKDF2HMAC(algorithm=hashes.SHA256(), length=n, salt=h["salt"], iterations=h["iters"]).derive(pw)
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=h["salt"], info=b"FSEC v1 file key").derive(secret)


def nonce(i):
    return b"\x00" * 4 + struct.pack(">Q", i)


# ---- key text:  hex groups of 8 joined by "-", then 4 hex check chars ----
def format_key(master):
    hx = master.hex()
    groups = [hx[i:i + 8] for i in range(0, len(hx), 8)]
    groups.append(hashlib.sha256(master).digest()[:2].hex())
    return "-".join(groups)


def parse_key(text):
    c = "".join(text.split()).replace("-", "").lower()
    if len(c) not in (36, 68) or any(ch not in "0123456789abcdef" for ch in c):
        raise FsecError("bad key text")
    n = (len(c) - 4) // 2
    master = bytes.fromhex(c[: n * 2])
    if hashlib.sha256(master).digest()[:2].hex() != c[n * 2:]:
        raise FsecError("key check characters do not match")
    return master


def encrypt(plain, alg, mode, secret, chunk_log2=22, iters=600_000, salt=None,
            name="file", mtype="", modified=None):
    salt = salt if salt is not None else os.urandom(16)
    iters = iters if mode == 1 else 0
    header = build_header(alg, mode, iters, chunk_log2, salt)
    h = parse_header(header)
    aes = AESGCM(derive(h, secret))
    meta = {"v": 1, "name": name, "type": mtype, "size": len(plain)}
    if modified is not None:
        meta["modified"] = modified
    meta_bytes = json.dumps(meta, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    mct = aes.encrypt(nonce(0), meta_bytes, header + b"\x00")
    out = [header, struct.pack(">I", len(mct)), mct]
    cs = 1 << chunk_log2
    n = max(1, math.ceil(len(plain) / cs))
    for i in range(n):
        last = i == n - 1
        piece = plain[i * cs:(i + 1) * cs]
        out.append(aes.encrypt(nonce(i + 1), piece, header + bytes([2 if last else 1])))
    return b"".join(out)


def decrypt(data, secret):
    h = parse_header(data[:HEADER_LEN])
    aes = AESGCM(derive(h, secret))
    if len(data) < HEADER_LEN + 4:
        raise FsecError("truncated")
    mlen = struct.unpack(">I", data[28:32])[0]
    if not TAG <= mlen <= MAX_META_BLOCK:
        raise FsecError("bad metadata length")
    pos = 32 + mlen
    if len(data) < pos:
        raise FsecError("truncated")
    try:
        meta = json.loads(aes.decrypt(nonce(0), data[32:pos], h["raw"] + b"\x00"))
    except InvalidTag:
        raise FsecError("wrong password or key, or the file was changed")
    if pos >= len(data):
        raise FsecError("truncated: no data chunk")
    step = (1 << h["log2"]) + TAG
    out, idx = [], 1
    while pos < len(data):
        end = min(pos + step, len(data))
        last = end == len(data)
        try:
            out.append(aes.decrypt(nonce(idx), data[pos:end], h["raw"] + bytes([2 if last else 1])))
        except InvalidTag:
            raise FsecError("chunk %d failed authentication" % idx)
        pos, idx = end, idx + 1
    plain = b"".join(out)
    if len(plain) != meta["size"]:
        raise FsecError("size does not match metadata")
    return plain, meta


def _secret(args):
    if args.password is not None:
        return 1, args.password
    return 2, parse_key(args.key)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name)
        p.add_argument("infile")
        p.add_argument("outfile")
        g = p.add_mutually_exclusive_group(required=True)
        g.add_argument("--password")
        g.add_argument("--key")
        if name == "encrypt":
            p.add_argument("--alg", type=int, choices=(128, 256), required=True)
            p.add_argument("--chunk-log2", type=int, default=22)
            p.add_argument("--iterations", type=int, default=600_000)
    a = ap.parse_args()
    data = open(a.infile, "rb").read()
    try:
        mode, secret = _secret(a)
        if a.cmd == "encrypt":
            out = encrypt(data, 1 if a.alg == 128 else 2, mode, secret, a.chunk_log2, a.iterations,
                          name=os.path.basename(a.infile))
        else:
            out, meta = decrypt(data, secret)
            print(json.dumps(meta))
    except FsecError as e:
        print("ERROR:", e, file=sys.stderr)
        sys.exit(2)
    open(a.outfile, "wb").write(out)


if __name__ == "__main__":
    main()
