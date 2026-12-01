"""texcret.v3 against the committed v3 vectors (tests/vectors/v3.json)."""

import base64
import json
import subprocess
import sys

import pytest

from conftest import ROOT, VECTORS_DIR, kdf_of, secrets_of
from texcret import v3
from texcret.utils import open_blob

V3 = json.loads((VECTORS_DIR / "v3.json").read_text(encoding="utf-8"))
SEALED = [v for v in V3["vectors"] if v["kind"] == "sealed"]
DOCS = [v for v in V3["vectors"] if v["kind"] == "document"]
b64d = base64.b64decode


def split(creds):
    return (
        secrets_of(creds),
        [c["password"] for c in creds if c["type"] == "password"],
    )


def replay(v):
    queue = [bytes.fromhex(h) for h in v["random_hex"]]

    def rand(n):
        nxt = queue.pop(0)
        assert len(nxt) == n, f"unexpected rand({n})"
        return nxt

    return rand, queue


def ids(items):
    return [i["id"] for i in items]


def test_committed_vectors_match_generator():
    out = subprocess.run(
        [sys.executable, str(VECTORS_DIR / "generate_v3.py"), "--stdout"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    assert out == (VECTORS_DIR / "v3.json").read_text(encoding="utf-8")


@pytest.mark.parametrize("v", SEALED, ids=ids(SEALED))
def test_sealed_opens_with_every_credential(v):
    blob = b64d(v["blob_b64"])
    obj = v3.parse(blob)
    assert isinstance(obj, v3.Sealed) and obj.name == v["name"]
    for c in v["credentials"]:
        assert v3.open_sealed(obj, *split([c])) == b64d(v["plaintext_b64"])
        assert open_blob(blob, *split([c])) == (v["name"], b64d(v["plaintext_b64"]))


@pytest.mark.parametrize("v", [v for v in SEALED if "encoder" not in v], ids=ids([v for v in SEALED if "encoder" not in v]))
def test_seal_reproduces_vector_bytes(v):
    rand, left = replay(v)
    blob = v3.seal(b64d(v["plaintext_b64"]), v["name"], *split(v["credentials"]), rand, kdf_of(v))
    assert blob == b64d(v["blob_b64"])
    assert left == []


@pytest.mark.parametrize("v", DOCS, ids=ids(DOCS))
def test_document_opens_with_every_credential(v):
    hdr = v3.parse(b64d(v["header_b64"]))
    assert isinstance(hdr, v3.DocHeader) and hdr.doc_id.hex() == v["doc_id_hex"]
    assert [b.hex() for b in hdr.block_ids] == [b["block_id_hex"] for b in v["blocks"]]
    for c in v["credentials"]:
        doc = v3.unlock_doc(hdr, *split([c]))
        for b in v["blocks"]:
            assert doc.open_block(v3.parse(b64d(b["blob_b64"]))) == b64d(b["plaintext_b64"])


REPRODUCIBLE = [v for v in DOCS if "encoder" not in v]


@pytest.mark.parametrize("v", REPRODUCIBLE, ids=ids(REPRODUCIBLE))
def test_document_reproduces_vector_bytes(v):
    rand, left = replay(v)
    doc = v3.Doc.new(*split(v["credentials"]), rand, kdf_of(v))
    blocks = [doc.seal_block(b64d(b["plaintext_b64"]), rand) for b in v["blocks"]]
    assert left == []
    assert [b64d(b["blob_b64"]) for b in v["blocks"]] == [blob for _, blob in blocks]
    assert doc.header([bid for bid, _ in blocks]) == b64d(v["header_b64"])


def test_unknown_recipient_type_is_skipped():
    v = next(v for v in SEALED if v["id"] == "sealed-unknown-recipient-type")
    obj = v3.parse(b64d(v["blob_b64"]))
    assert [(r.type, r.supported) for r in obj.recipients] == [(0x7F, False), (v3.R_PASSWORD, True)]


def outcome(n):
    secrets, passwords = split(n["use"])
    try:
        if "header_b64" in n:
            doc = v3.unlock_doc(v3.parse(b64d(n["header_b64"])), secrets, passwords)
            if doc is None:
                return "no-key"
            block = v3.parse(b64d(n["blob_b64"]))
            if block.doc_id != doc.doc_id:
                return "no-header"
            doc.open_block(block)
            return "opened"
        return "no-key" if open_blob(b64d(n["blob_b64"]), secrets, passwords) is None else "opened"
    except v3.FormatError:
        return "error"


@pytest.mark.parametrize("n", V3["negative"], ids=ids(V3["negative"]))
def test_negative(n):
    assert outcome(n) == n["expect"]


# ---- every header byte is authenticated ----


def all_creds_fail(open_fn):
    try:
        return open_fn() is None
    except ValueError:  # v3.FormatError, or v2's bad magic once the magic is hit
        return True


def unlock(blob, secrets, passwords):
    hdr = v3.parse(blob)
    return v3.unlock_doc(hdr, secrets, passwords) if isinstance(hdr, v3.DocHeader) else None


# (the 64 MiB vector would make this loop slow; the cheap Argon2id ones take the same path)
FLIPPED = [v for v in SEALED if v["id"] != "sealed-argon2-default-params"]


@pytest.mark.parametrize("v", FLIPPED, ids=ids(FLIPPED))
def test_flipping_any_sealed_header_byte_fails(v):
    blob = b64d(v["blob_b64"])
    header_len = len(v3.parse(blob).header)
    secrets, passwords = split(v["credentials"])
    for off in [*range(header_len), len(blob) - 1]:
        bad = bytearray(blob)
        bad[off] ^= 0x01
        assert all_creds_fail(lambda bad=bytes(bad): open_blob(bad, secrets, passwords)), f"offset {off}"


def test_flipping_any_document_byte_fails():
    v = next(v for v in DOCS if v["id"] == "doc-3-blocks")
    secrets, passwords = split(v["credentials"])
    header = b64d(v["header_b64"])
    for off in range(len(header)):
        bad = bytearray(header)
        bad[off] ^= 0x01
        assert all_creds_fail(lambda bad=bytes(bad): unlock(bad, secrets, passwords)), f"header offset {off}"
    doc = v3.unlock_doc(v3.parse(header), secrets, passwords)
    block = b64d(v["blocks"][0]["blob_b64"])
    for off in range(len(block)):
        bad = bytearray(block)
        bad[off] ^= 0x01

        def open_bad(bad=bytes(bad)):
            b = v3.parse(bad)
            if not isinstance(b, v3.DocBlock) or b.doc_id != doc.doc_id:
                return None
            return doc.open_block(b)

        assert all_creds_fail(open_bad), f"block offset {off}"


def test_document_blocks_dont_open_alone():
    v = DOCS[0]
    with pytest.raises(v3.FormatError):
        open_blob(b64d(v["blocks"][0]["blob_b64"]), *split(v["credentials"]))
    with pytest.raises(v3.FormatError):
        open_blob(b64d(v["header_b64"]), *split(v["credentials"]))


def test_old_vectors_are_pbkdf2_and_new_ones_argon2id():
    kdfs = {v["id"]: v.get("password_kdf", {}).get("kdf") for v in V3["vectors"]}
    assert kdfs["sealed-password"] == kdfs["doc-3-blocks"] == "pbkdf2"
    assert kdfs["sealed-argon2-password"] == kdfs["doc-argon2"] == "argon2id"
    default = next(v for v in V3["vectors"] if v["id"] == "sealed-argon2-default-params")
    assert kdf_of(default) == v3.ARGON2_DEFAULT == v3.Argon2id(64 * 1024, 3, 1)


def test_writers_default_to_argon2id(monkeypatch):
    monkeypatch.setattr(v3, "password_kdf", v3.ARGON2_DEFAULT)
    (rec,) = v3.parse(v3.seal(b"x", "---", [], ["a password"])).recipients
    assert rec.kdf == v3.Argon2id(65536, 3, 1)


def test_v3_magic_base64_prefix():
    """Browser scanners look for this prefix (Texcret.base64Pattern)."""
    assert base64.b64encode(b"TXC3\x00\x00").decode() == "VFhDMwAA"
    assert all(v.get("blob_b64", v.get("header_b64", "")).startswith("VFhDMwAA") for v in V3["vectors"])
