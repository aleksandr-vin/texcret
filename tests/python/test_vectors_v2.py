import base64
import subprocess
import sys

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from conftest import ROOT, VECTORS_DIR
from texcret.utils import (
    Recipient,
    decrypt_with_passwords,
    derive_wrapkey_from_passkey,
    derive_wrapkey_from_password,
    make_header_v2,
    parse_header_v2,
)


def unwrap(blob: bytes, cred: dict) -> tuple[str, bytes]:
    """Try one credential against every recipient, like the CLI does."""
    hdr = parse_header_v2(blob)
    for r in hdr.recipients:
        if cred["type"] == "secret":
            wk = derive_wrapkey_from_passkey(base64.b64decode(cred["secret_b64"]), r.salt)
        else:
            wk = derive_wrapkey_from_password(cred["password"], r.salt)
        try:
            key = wk.decrypt(r.wrap_iv, r.wrapped_key, None)
        except Exception:
            continue
        return hdr.name, AESGCM(key).decrypt(hdr.data_iv, blob[hdr.body_off :], None)
    raise ValueError("no recipient matched")


def ids(items):
    return [i["id"] for i in items]


def test_committed_vectors_match_generator():
    """v2.json must be exactly what generate_v2.py produces (no hand edits, no drift)."""
    out = subprocess.run(
        [sys.executable, str(VECTORS_DIR / "generate_v2.py"), "--stdout"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert out == (VECTORS_DIR / "v2.json").read_text(encoding="utf-8")


def test_vector_set_covers_both_recipient_types(v2):
    types = {r["type"] for v in v2["vectors"] for r in v["recipients"]}
    assert types == {"secret", "password"}


@pytest.mark.parametrize("idx", range(6))
def test_parse_header(v2, idx):
    v = v2["vectors"][idx]
    hdr = parse_header_v2(base64.b64decode(v["blob_b64"]))
    assert hdr.name == v["name"]
    assert hdr.data_iv.hex() == v["data_iv_hex"]
    assert [(r.salt.hex(), r.wrap_iv.hex()) for r in hdr.recipients] == [
        (r["salt_hex"], r["wrap_iv_hex"]) for r in v["recipients"]
    ]
    assert all(len(r.wrapped_key) == 48 for r in hdr.recipients)


def test_every_recipient_decrypts_every_vector(v2):
    for v in v2["vectors"]:
        blob = base64.b64decode(v["blob_b64"])
        for cred in v["recipients"]:
            name, pt = unwrap(blob, cred)
            assert (name, pt) == (v["name"], base64.b64decode(v["plaintext_b64"])), (v["id"], cred["type"])


def test_pretty_form_is_same_blob(v2):
    for v in v2["vectors"]:
        assert base64.decodebytes(v["blob_b64_pretty"].encode()) == base64.b64decode(v["blob_b64"])


def test_reencrypt_with_fixed_randomness_is_byte_identical(v2):
    """Encoding with the vector's key/IVs/salts reproduces the committed blob."""
    for v in v2["vectors"]:
        data_key = bytes.fromhex(v["data_key_hex"])
        data_iv = bytes.fromhex(v["data_iv_hex"])
        recips = []
        for r in v["recipients"]:
            salt, wrap_iv = bytes.fromhex(r["salt_hex"]), bytes.fromhex(r["wrap_iv_hex"])
            if r["type"] == "secret":
                wk = derive_wrapkey_from_passkey(base64.b64decode(r["secret_b64"]), salt)
            else:
                wk = derive_wrapkey_from_password(r["password"], salt)
            recips.append(Recipient(salt, wrap_iv, wk.encrypt(wrap_iv, data_key, None)))
        ct = AESGCM(data_key).encrypt(data_iv, base64.b64decode(v["plaintext_b64"]), None)
        assert make_header_v2(data_iv, v["name"], recips) + ct == base64.b64decode(v["blob_b64"]), v["id"]


def test_decrypt_with_passwords_helper(v2):
    """utils.decrypt_with_passwords is what opens secrets.json."""
    v = next(v for v in v2["vectors"] if v["id"] == "text-mixed-4-recipients")
    blob = base64.b64decode(v["blob_b64"])
    pt = decrypt_with_passwords(blob, ["not it", "second-password-π"])
    assert pt == base64.b64decode(v["plaintext_b64"])
    assert decrypt_with_passwords(blob, ["not it"]) is None


@pytest.mark.parametrize("case", [0, 1, 2, 3, 4, 5], ids=lambda i: f"negative-{i}")
def test_negative_cases(v2, case):
    n = v2["negative"][case]
    blob = base64.b64decode(n["blob_b64"])
    if n["expect"] == "fail":
        with pytest.raises((ValueError, InvalidTag)):
            unwrap(blob, n["use"])
    else:
        name, pt = unwrap(blob, n["use"])
        ref = next(v for v in v2["vectors"] if v["id"] == n["vector"])
        assert name == n["expect_name"]
        assert pt == base64.b64decode(ref["plaintext_b64"])


def test_negative_case_count(v2):
    # keeps the parametrize range above honest if cases are added
    assert len(v2["negative"]) == 6 and len(v2["vectors"]) == 6
