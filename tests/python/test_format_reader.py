"""A second reader, written from FORMAT.md alone, on the shared vectors: it shares no code with texcret, so
the document and the implementations can't drift apart unnoticed."""

import base64
import hashlib
import hmac
import json
import struct

import pytest
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from conftest import ROOT, VECTORS_DIR

V2 = json.loads((VECTORS_DIR / "v2.json").read_text(encoding="utf-8"))["vectors"]
V3 = json.loads((VECTORS_DIR / "v3.json").read_text(encoding="utf-8"))["vectors"]
B = base64.b64decode
FORMAT = (ROOT / "FORMAT.md").read_text(encoding="utf-8")


def said(text):
    """What the reader relies on has to be in the document."""
    assert text in FORMAT, text
    return text


def info(text):
    said(f'"{text}"')
    return text.encode()


def hkdf(ikm, salt, i):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=i).derive(ikm)


def decapsulate(ct, seed):  # draft-connolly-cfrg-xwing-kem
    e = hashlib.shake_256(seed).digest(96)
    m, x = MLKEM768PrivateKey.from_seed_bytes(e[:64]), X25519PrivateKey.from_private_bytes(e[64:])
    pk_x = x.public_key().public_bytes_raw()
    ss = m.decapsulate(ct[:1088]) + x.exchange(X25519PublicKey.from_public_bytes(ct[1088:])) + ct[1088:] + pk_x
    return hashlib.sha3_256(ss + b"\\.//^\\").digest(), m.public_key().public_bytes_raw() + pk_x


def recipients(b, o):
    said("recipCount (2) | recipient*")
    said("recipient = type (1) | len (2) | body (len)")
    (n,), out = struct.unpack_from(">H", b, o), []
    o += 2
    for i in range(n):
        size, = struct.unpack_from(">H", b, o + 1)
        out.append((i, b[o], b[o + 3 : o + 3 + size]))
        o += 3 + size
    return out, o


def wrap_key(t, b, c):
    if t == 0 and c["type"] == "secret":
        said("| 0x00 | largeBlob secret: `salt (16) | wrapIv (12) | wrappedKey (48)`")
        return hkdf(B(c["secret_b64"]), b[:16], info("YK-largeBlob-text"))
    if t == 1 and c["type"] == "password":
        said("| 0x01 | password: `kdf (1) | kdf params | salt (16) | wrapIv (12) | wrappedKey (48)`")
        pw = c["password"].encode()
        if b[0] == 1:
            said("| 0x01 | `iterations (4)` ")
            said("PBKDF2-HMAC-SHA256(password UTF-8, salt, iterations, 32)")
            return hashlib.pbkdf2_hmac("sha256", pw, b[5:21], int.from_bytes(b[1:5], "big"), 32)
        if b[0] == 2:
            said("| 0x02 | `memoryKiB (4) \\| iterations (4) \\| parallelism (1)`")
            m, k, p = struct.unpack(">IIB", b[1:10])
            return hash_secret_raw(pw, b[10:26], time_cost=k, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=0x13)
    if t == 2 and c["type"] == "prf":
        said("| 0x02 | WebAuthn PRF: `credHash (8) | epoch (4) | salt (16) | wrapIv (12) | wrappedKey (48)`")
        return hkdf(B(c["key_b64"]), b[12:28], info("texcret/v3/prf-wrap"))
    if t == 3 and c["type"] == "xwing":
        said("| 0x03 | X-Wing public key: `keyId (8) | ct (1120) | wrapIv (12) | wrappedKey (48)`")
        ss, pk = decapsulate(b[8:1128], B(c["seed_b64"]))
        said("keyId    = SHA-256(publicKey)[0..8]")
        key_id = hashlib.sha256(pk).digest()[:8]
        said('wrapKey  = HKDF(ikm = ss, salt = SHA-256(ct), info = "texcret/v3/xwing-wrap" | keyId, 32)')
        if key_id == b[:8]:
            return hkdf(ss, hashlib.sha256(b[8:1128]).digest(), b"texcret/v3/xwing-wrap" + key_id)
    return None


def unwrap(found, prefix, context, cred):
    said("wrapAAD = prefix (9) | context | recipientIndex (2) | recipientType (1)")
    for i, t, b in found:
        key = wrap_key(t, b, cred)
        if key:
            try:
                return AESGCM(key).decrypt(b[-60:-48], b[-48:], prefix + context + struct.pack(">HB", i, t))
            except InvalidTag:
                pass
    raise AssertionError("no recipient opens")


def magic(b, kind):
    said('MAGIC "TXC3\\0\\0" (6) | version (1) = 0x03 | kind (1) | flags (1) = 0x00')
    assert b[:9] == b"TXC3\0\0\x03" + bytes([kind, 0])


def each(vectors):
    return [pytest.param(v, c, id=f"{v['id']}-{i}") for v in vectors for i, c in enumerate(v["credentials"])]


@pytest.mark.parametrize("v,cred", each([v for v in V3 if v["kind"] == "sealed"]))
def test_sealed(v, cred):
    b = B(v["blob_b64"])
    said("| 0x01 | sealed ")
    magic(b, 1)
    said("prefix (9) | dataIv (12) | nameLen (2) | name (UTF-8) | recipients | ciphertext")
    iv, n = b[9:21], int.from_bytes(b[21:23], "big")
    assert b[23 : 23 + n].decode() == v["name"]
    found, o = recipients(b, 23 + n)
    said("(`context = dataIv`)")
    key = unwrap(found, b[:9], iv, cred)
    said("ciphertext = AES-GCM(dataKey, dataIv, plaintext, AAD = every byte before the ciphertext)")
    assert AESGCM(key).decrypt(iv, b[o:], b[:o]) == B(v["plaintext_b64"])


@pytest.mark.parametrize("v,cred", each([v for v in V3 if v["kind"] == "document"]))
def test_document(v, cred):
    h = B(v["header_b64"])
    said("| 0x02 | document header ")
    magic(h, 2)
    said("prefix (9) | docId (16) | recipients | blockCount (2) | blockId (16) * blockCount | tag (32)")
    doc = h[9:25]
    found, o = recipients(h, 25)
    count = int.from_bytes(h[o : o + 2], "big")
    ids = [h[o + 2 + 16 * i : o + 18 + 16 * i] for i in range(count)]
    o += 2 + 16 * count
    said("(`context = docId`)")
    key = unwrap(found, h[:9], doc, cred)
    said("macKey = HKDF(ikm = docKey, salt = docId, info = \"texcret/v3/header-mac\", 32)")
    said("tag = HMAC(macKey, every byte before the tag)")
    assert hmac.digest(hkdf(key, doc, b"texcret/v3/header-mac"), h[:o], "sha256") == h[o:]
    said("| 0x03 | document block ")
    said("prefix (9) | docId (16) | blockId (16) | dataIv (12) | ciphertext")
    said("blockKey = HKDF(ikm = docKey, salt = docId, info = \"texcret/v3/block-key\" | blockId, 32)")
    said("ciphertext = AES-GCM(blockKey, dataIv, plaintext, AAD = every byte before the ciphertext)")
    assert len(ids) == len(v["blocks"])
    for want, i in zip(v["blocks"], ids):
        b = B(want["blob_b64"])
        magic(b, 3)
        assert b[9:25] == doc and b[25:41] == i
        key_b = hkdf(key, doc, b"texcret/v3/block-key" + i)
        assert AESGCM(key_b).decrypt(b[41:53], b[53:], b[:53]) == B(want["plaintext_b64"])


@pytest.mark.parametrize("v", V2, ids=lambda v: v["id"])
def test_v2(v):
    b = B(v["blob_b64"])
    said('MAGIC "YKLB2\\0" (6) | dataIv (12) | nameLen (2) | name | recipCount (2) |')
    said("{ salt (16) | wrapIv (12) | wrapLen (2) | wrappedKey }* | ciphertext")
    said("200,000 iterations")
    assert b[:6] == b"YKLB2\0"
    o = 20 + int.from_bytes(b[18:20], "big")
    count = int.from_bytes(b[o : o + 2], "big")
    o += 2
    wraps = []
    for _ in range(count):
        size = int.from_bytes(b[o + 28 : o + 30], "big")
        wraps.append((b[o : o + 16], b[o + 16 : o + 28], b[o + 30 : o + 30 + size]))
        o += 30 + size
    for cred in v["recipients"]:
        opened = []
        for salt, iv, wrapped in wraps:
            key = (hkdf(B(cred["secret_b64"]), salt, b"YK-largeBlob-text") if "secret_b64" in cred
                   else hashlib.pbkdf2_hmac("sha256", cred["password"].encode(), salt, 200_000, 32))
            try:
                opened.append(AESGCM(key).decrypt(iv, wrapped, None))
            except InvalidTag:
                pass
        assert AESGCM(opened[0]).decrypt(b[6:18], b[o:], None) == B(v["plaintext_b64"])
