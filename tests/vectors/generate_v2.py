"""Generate deterministic YKLB2 (format v2) test vectors.

Run from the repo root:

    uv run python tests/vectors/generate_v2.py

Writes tests/vectors/v2.json. The Python package is the reference encoder:
every vector is built with texcret.utils (make_header_v2 + the derive_* wrap
key functions), with all randomness (data key, IVs, salts) replaced by fixed
bytes so both the Python and the JS suites can check byte-for-byte output.

The file is committed. tests/python/test_vectors_v2.py fails if it drifts from
what this script produces, so regenerate it only on purpose.
"""

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # repo root, for `texcret`

from texcret.utils import (  # noqa: E402
    Recipient,
    derive_wrapkey_from_passkey,
    derive_wrapkey_from_password,
    make_header_v2,
)

OUT = Path(__file__).with_name("v2.json")


def fixed(label: str, n: int) -> bytes:
    """Deterministic pseudo-random bytes for a label (not secret, test-only)."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"texcret-test/{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


def build(vid: str, name: str, plaintext: bytes, recipients: list[dict]) -> dict:
    """Encrypt like the CLI/JS encoders do: secrets first, then passwords."""
    data_key = fixed(f"{vid}/data_key", 32)
    data_iv = fixed(f"{vid}/data_iv", 12)
    ct = AESGCM(data_key).encrypt(data_iv, plaintext, None)

    recips = []
    out_recips = []
    for i, r in enumerate(recipients):
        salt = fixed(f"{vid}/r{i}/salt", 16)
        wrap_iv = fixed(f"{vid}/r{i}/wrap_iv", 12)
        if r["type"] == "secret":
            secret = fixed(f"{vid}/r{i}/secret", 32)
            wk = derive_wrapkey_from_passkey(secret, salt)
            entry = {"type": "secret", "secret_b64": base64.b64encode(secret).decode()}
        else:
            wk = derive_wrapkey_from_password(r["password"], salt)
            entry = {"type": "password", "password": r["password"]}
        wrapped = wk.encrypt(wrap_iv, data_key, None)
        recips.append(Recipient(salt, wrap_iv, wrapped))
        entry |= {"salt_hex": salt.hex(), "wrap_iv_hex": wrap_iv.hex()}
        out_recips.append(entry)

    blob = make_header_v2(data_iv, name, recips) + ct
    return {
        "id": vid,
        "name": name,
        "plaintext_b64": base64.b64encode(plaintext).decode(),
        "data_key_hex": data_key.hex(),
        "data_iv_hex": data_iv.hex(),
        "recipients": out_recips,
        "blob_b64": base64.b64encode(blob).decode(),
        # what `texcret texcret --pretty` (the default) embeds in Markdown
        "blob_b64_pretty": base64.encodebytes(blob).decode().strip(),
    }


def tamper(blob_b64: str, offset: int) -> str:
    """Flip one bit at offset (negative offsets count from the end)."""
    b = bytearray(base64.b64decode(blob_b64))
    b[offset] ^= 0x01
    return base64.b64encode(bytes(b)).decode()


def main() -> None:
    S = {"type": "secret"}

    def P(pw: str) -> dict:
        return {"type": "password", "password": pw}

    vectors = [
        build("text-password", "---", b"This text must be secured\n", [P("correct horse battery")]),
        build("text-secret", "---", b"Hello from a largeBlob secret", [S]),
        build(
            "text-mixed-4-recipients",
            "---",
            "Multi-line 🔐\nсекрет\n  indented\n".encode(),
            [S, S, P("first password!"), P("second-password-π")],
        ),
        build("file-unicode-name", "отчёт 2025.bin", fixed("file-unicode-name/pt", 300), [P("file password 123")]),
        build("empty-plaintext", "---", b"", [S]),
        build("large-plaintext", "big.txt", fixed("large-plaintext/pt", 5000), [S, P("large file pass")]),
    ]

    by_id = {v["id"]: v for v in vectors}
    mixed = by_id["text-mixed-4-recipients"]
    mixed_blob = base64.b64decode(mixed["blob_b64"])
    # offset of recipient #0's wrappedKey: magic6 iv12 nameLen2 "---"3 count2 salt16 iv12 len2
    wrapped0_off = 6 + 12 + 2 + 3 + 2 + 16 + 12 + 2
    negatives = [
        {
            "id": "wrong-password",
            "vector": "text-password",
            "blob_b64": by_id["text-password"]["blob_b64"],
            "use": {"type": "password", "password": "wrong horse battery"},
            "expect": "fail",
        },
        {
            "id": "wrong-secret",
            "vector": "text-secret",
            "blob_b64": by_id["text-secret"]["blob_b64"],
            "use": {"type": "secret", "secret_b64": base64.b64encode(fixed("unrelated", 32)).decode()},
            "expect": "fail",
        },
        {
            "id": "ciphertext-bit-flip",
            "vector": "text-secret",
            "blob_b64": tamper(by_id["text-secret"]["blob_b64"], -1),
            "use": by_id["text-secret"]["recipients"][0],
            "expect": "fail",
        },
        {
            "id": "wrapped-key-bit-flip",
            "vector": "text-mixed-4-recipients",
            "blob_b64": tamper(mixed["blob_b64"], wrapped0_off),
            "use": mixed["recipients"][0],
            "expect": "fail",
        },
        {
            "id": "bad-magic",
            "vector": "text-secret",
            "blob_b64": tamper(by_id["text-secret"]["blob_b64"], 0),
            "use": by_id["text-secret"]["recipients"][0],
            "expect": "fail",
        },
        {
            # Characterisation of a known v2 weakness (fixed by format v3, PR 2):
            # the header is not authenticated, so changing the name still decrypts.
            "id": "v2-name-not-authenticated",
            "vector": "text-mixed-4-recipients",
            "blob_b64": tamper(mixed["blob_b64"], 6 + 12 + 2),
            "use": mixed["recipients"][2],
            "expect": "decrypts",
            "expect_name": ",--",
        },
    ]
    assert mixed_blob[6 + 12 + 2] == ord("-")

    doc = {
        "format": "YKLB2",
        "description": "Deterministic v2 vectors; see tests/vectors/generate_v2.py",
        "kdf": {"password": "PBKDF2-SHA256, 200000 iterations", "secret": "HKDF-SHA256, info 'YK-largeBlob-text'"},
        "vectors": vectors,
        "negative": negatives,
    }
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if "--stdout" in sys.argv:
        sys.stdout.write(text)
    else:
        OUT.write_text(text, encoding="utf-8")
        print(f"wrote {OUT} ({len(vectors)} vectors, {len(negatives)} negative cases)")


if __name__ == "__main__":
    main()
