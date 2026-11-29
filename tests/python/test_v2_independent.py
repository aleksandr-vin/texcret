"""Freeze the v2 format independently of texcret's own code.

The other vector tests use texcret.utils, the same code that generates v2.json.
If a later PR changed a v2 constant (PBKDF2 iterations, HKDF info, header
layout) in both JS and Python and regenerated the vectors, those tests would
still pass. Existing v2 texcrets would silently stop decrypting. This file
catches that:

* v2.json is pinned by SHA-256, so regenerating it means editing this file on purpose.
* Every vector is decrypted with a from-scratch v2 reader: stdlib PBKDF2/HKDF,
  hand-parsed header, constants written out here. Only AES-GCM comes from
  `cryptography`.
"""

import base64
import hashlib
import hmac
import struct

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from conftest import VECTORS_DIR

V2_JSON_SHA256 = "20bfd42f8ec15bf87268a7a3e44e6f109e2983a1c9768d4e80cd306307d8a57f"

# The v2 format, spelled out (do not import these from texcret)
MAGIC = b"YKLB2\x00"
PBKDF2_ITERATIONS = 200_000
HKDF_INFO = b"YK-largeBlob-text"


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def read_v2(blob: bytes):
    if blob[:6] != MAGIC:
        raise ValueError("bad magic")
    off = 6
    data_iv = blob[off : off + 12]
    off += 12
    (name_len,) = struct.unpack_from(">H", blob, off)
    off += 2
    name = blob[off : off + name_len].decode()
    off += name_len
    (count,) = struct.unpack_from(">H", blob, off)
    off += 2
    recips = []
    for _ in range(count):
        salt, wrap_iv = blob[off : off + 16], blob[off + 16 : off + 28]
        (wlen,) = struct.unpack_from(">H", blob, off + 28)
        recips.append((salt, wrap_iv, blob[off + 30 : off + 30 + wlen]))
        off += 30 + wlen
    return data_iv, name, recips, blob[off:]


def decrypt_v2(blob: bytes, cred: dict) -> tuple[str, bytes]:
    data_iv, name, recips, ct = read_v2(blob)
    for salt, wrap_iv, wrapped in recips:
        if cred["type"] == "secret":
            kek = hkdf_sha256(base64.b64decode(cred["secret_b64"]), salt, HKDF_INFO)
        else:
            kek = hashlib.pbkdf2_hmac("sha256", cred["password"].encode(), salt, PBKDF2_ITERATIONS, 32)
        try:
            data_key = AESGCM(kek).decrypt(wrap_iv, wrapped, None)
        except InvalidTag:
            continue
        return name, AESGCM(data_key).decrypt(data_iv, ct, None)
    raise LookupError("no recipient matched")


def test_hkdf_matches_rfc5869_case_1():
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    assert hkdf_sha256(ikm, salt, info, 42).hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_v2_json_is_pinned():
    digest = hashlib.sha256((VECTORS_DIR / "v2.json").read_bytes()).hexdigest()
    assert digest == V2_JSON_SHA256, (
        "tests/vectors/v2.json changed. v2 vectors are frozen: they guard texcrets already "
        "published. If the change is intentional (new cases, same format), update V2_JSON_SHA256."
    )


def test_independent_reader_decrypts_every_vector(v2):
    for v in v2["vectors"]:
        blob = base64.b64decode(v["blob_b64"])
        for cred in v["recipients"]:
            assert decrypt_v2(blob, cred) == (v["name"], base64.b64decode(v["plaintext_b64"])), v["id"]


@pytest.mark.parametrize("case", range(6))
def test_independent_reader_negative_cases(v2, case):
    n = v2["negative"][case]
    blob = base64.b64decode(n["blob_b64"])
    if n["expect"] == "fail":
        with pytest.raises((ValueError, LookupError, InvalidTag)):
            decrypt_v2(blob, n["use"])
    else:
        assert decrypt_v2(blob, n["use"])[0] == n["expect_name"]
