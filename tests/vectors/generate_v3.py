"""Generate deterministic format v3 test vectors (see FORMAT.md).

Run from the repo root:

    uv run python tests/vectors/generate_v3.py

Writes tests/vectors/v3.json. texcret.v3 is the reference encoder. Every call
gets a `rand` that hands out fixed bytes, and each vector lists them in the
order they were drawn (`random_hex`), so the Python and JS suites can replay
them and compare output byte-for-byte.

tests/python/test_vectors_v3.py fails if the committed file drifts from what
this script produces, so regenerate it only on purpose.
"""

import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # repo root, for `texcret`

from texcret import recipients, v3, xwing  # noqa: E402
from texcret.blocks import to_markdown  # noqa: E402

OUT = Path(__file__).with_name("v3.json")


def fixed(label: str, n: int) -> bytes:
    """Deterministic pseudo-random bytes for a label (not secret, test-only)."""
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(f"texcret-test-v3/{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


class Rand:
    """A `rand` for texcret.v3 that records what it hands out."""

    def __init__(self, label: str):
        self.label, self.drawn = label, []

    def __call__(self, n: int) -> bytes:
        b = fixed(f"{self.label}/rand/{len(self.drawn)}", n)
        self.drawn.append(b)
        return b

    def hex(self) -> list:
        return [b.hex() for b in self.drawn]


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def derand_encapsulate(label: str, eseeds: list):
    """xwing.encapsulate with fixed randomness (EncapsulateDerand of the draft); kyber-py is a test-only
    dependency, because `cryptography` has no deterministic encapsulation."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from kyber_py.ml_kem import ML_KEM_768

    count = iter(range(1000))

    def encapsulate(pk: bytes):
        eseed = fixed(f"{label}/eseed/{next(count)}", 64)
        eseeds.append(eseed.hex())
        ss_m, ct_m = ML_KEM_768._encaps_internal(pk[:1184], eseed[:32])
        ek = X25519PrivateKey.from_private_bytes(eseed[32:])
        ct_x, pk_x = ek.public_key().public_bytes_raw(), pk[1184:]
        ss_x = ek.exchange(X25519PublicKey.from_public_bytes(pk_x))
        return xwing._combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x

    return encapsulate


def with_xwing(vid: str, make, *args):
    """Run make(vid, ...) for "X" credentials (public keys): not reproducible from random_hex alone."""
    eseeds: list = []
    real, xwing.encapsulate = xwing.encapsulate, derand_encapsulate(vid, eseeds)
    try:
        v = make(vid, *args)
    finally:
        xwing.encapsulate = real
    # before these, checking each public key encapsulated too
    used = eseeds[-sum(c["type"] == "xwing" for c in v["credentials"]):]
    return {**v, "encoder": "X-Wing encapsulation is random", "eseed_hex": used}


def prf_json(k: v3.PrfKey) -> dict:
    return {"type": "prf", "cred_hash_b64": b64(k.cred_hash), "epoch": k.epoch, "key_b64": b64(k.key)}


def creds(vid: str, spec: list) -> tuple[list, list, list]:
    """spec: "S" (largeBlob secret), "X" (X-Wing), an int (PRF key of that epoch) or a password. In encoder order."""
    secrets = [fixed(f"{vid}/secret/{i}", 32) for i, c in enumerate(spec) if c == "S"]
    prf = [v3.PrfKey(fixed(f"{vid}/cred/{i}", 8), c, fixed(f"{vid}/prf/{i}", 32))
           for i, c in enumerate(spec) if isinstance(c, int)]
    seeds = [fixed(f"{vid}/seed/{i}", 32) for i, c in enumerate(spec) if c == "X"]
    passwords = [c for c in spec if c not in ("S", "X") and not isinstance(c, int)]
    listed = [{"type": "secret", "secret_b64": b64(s)} for s in secrets]
    listed += [prf_json(k) for k in prf]
    listed += [{"type": "xwing", "seed_b64": b64(s), "public_key": recipients.to_text(xwing.public_key(s))}
               for s in seeds]
    secrets += prf + [v3.PublicKey(xwing.public_key(s)) for s in seeds]
    listed += [{"type": "password", "password": p} for p in passwords]
    return secrets, passwords, listed


PBKDF2 = v3.Pbkdf2()  # legacy: readers only; kept so the original vectors stay byte-identical
ARGON2_TEST = v3.Argon2id(memory_kib=1024, iterations=1, parallelism=1)  # cheap, for the test suites


def kdf_json(kdf) -> dict:
    if isinstance(kdf, v3.Argon2id):
        return {"kdf": "argon2id", "memory_kib": kdf.memory_kib, "iterations": kdf.iterations,
                "parallelism": kdf.parallelism}
    return {"kdf": "pbkdf2", "iterations": kdf.iterations}


def sealed(vid: str, name: str, pt: bytes, spec: list, kdf=PBKDF2) -> dict:
    secrets, passwords, listed = creds(vid, spec)
    rand = Rand(vid)
    blob = v3.seal(pt, name, secrets, passwords, rand, kdf)
    return {
        "id": vid,
        "kind": "sealed",
        "name": name,
        **({"password_kdf": kdf_json(kdf)} if passwords else {}),
        "plaintext_b64": b64(pt),
        "credentials": listed,
        "random_hex": rand.hex(),
        "blob_b64": b64(blob),
        "blob_b64_pretty": base64.encodebytes(blob).decode().strip(),
    }


def document(vid: str, pts: list, spec: list, kdf=PBKDF2) -> dict:
    secrets, passwords, listed = creds(vid, spec)
    rand = Rand(vid)
    doc = v3.Doc.new(secrets, passwords, rand, kdf)
    blocks = [doc.seal_block(pt, rand) for pt in pts]
    header = doc.header([bid for bid, _ in blocks])
    markdown = "# Title\n" + to_markdown(header)
    for i, (_, blob) in enumerate(blocks):
        markdown += to_markdown(blob) + f"\nText after block {i}.\n"
    return {
        "id": vid,
        "kind": "document",
        **({"password_kdf": kdf_json(kdf)} if passwords else {}),
        "credentials": listed,
        "random_hex": rand.hex(),
        "doc_id_hex": doc.doc_id.hex(),
        "header_b64": b64(header),
        "blocks": [
            {"block_id_hex": bid.hex(), "plaintext_b64": b64(pt), "blob_b64": b64(blob)}
            for (bid, blob), pt in zip(blocks, pts)
        ],
        "markdown": markdown,
    }


def flip(blob_b64: str, offset: int) -> str:
    b = bytearray(base64.b64decode(blob_b64))
    b[offset] ^= 0x01
    return b64(bytes(b))


def set_byte(blob_b64: str, offset: int, value: int) -> str:
    b = bytearray(base64.b64decode(blob_b64))
    b[offset] = value
    return b64(bytes(b))


def sealed_with_unknown_recipient(vid: str, future: bytes) -> dict:
    """A sealed blob whose first recipient (`future`) no reader understands (must be skipped)."""
    pw = "future-proof password"
    rand = Rand(vid)
    key, data_iv = rand(32), rand(12)
    pfx = v3.prefix(v3.KIND_SEALED)
    salt, wrap_iv = rand(16), rand(12)
    wrapped = AESGCM(v3.pbkdf2(pw, salt, v3.PBKDF2_ITERATIONS)).encrypt(
        wrap_iv, key, pfx + data_iv + struct.pack(">HB", 1, v3.R_PASSWORD)
    )
    body = bytes([v3.KDF_PBKDF2]) + struct.pack(">I", v3.PBKDF2_ITERATIONS) + salt + wrap_iv + wrapped
    known = bytes([v3.R_PASSWORD]) + struct.pack(">H", len(body)) + body
    header = pfx + data_iv + struct.pack(">H", 3) + b"---" + struct.pack(">H", 2) + future + known
    pt = b"Readers skip recipients they don't understand."
    return {
        "id": vid,
        "kind": "sealed",
        "name": "---",
        "plaintext_b64": b64(pt),
        "password_kdf": kdf_json(PBKDF2),
        "credentials": [{"type": "password", "password": pw}],
        "random_hex": rand.hex(),
        "blob_b64": b64(header + AESGCM(key).encrypt(data_iv, pt, header)),
        "encoder": "hand-built (not reproducible by seal())",
    }


def main() -> None:
    S = "S"
    vectors = [
        sealed("sealed-password", "---", b"This text must be secured\n", ["correct horse battery"]),
        sealed("sealed-secret", "---", b"Hello from a largeBlob secret", [S]),
        sealed(
            "sealed-mixed-4-recipients",
            "---",
            "Multi-line 🔐\nсекрет\n  indented\n".encode(),
            [S, S, "first password!", "second-password-π"],
        ),
        sealed("sealed-file-unicode-name", "отчёт 2025.bin", fixed("file/pt", 300), ["file password 123"]),
        sealed("sealed-empty", "---", b"", [S]),
        sealed("sealed-large", "big.txt", fixed("large/pt", 5000), [S, "large file pass"]),
        sealed_with_unknown_recipient(
            "sealed-unknown-recipient-type", bytes([0x7F]) + struct.pack(">H", 5) + b"later"
        ),
        sealed_with_unknown_recipient(  # a password recipient with a KDF from the future
            "sealed-unknown-kdf", bytes([v3.R_PASSWORD]) + struct.pack(">H", 6) + bytes([0x7F]) + b"later"
        ),
        document(
            "doc-3-blocks",
            ["First secret 🔐\n".encode(), b"second", "трети\nmulti\nline\n".encode()],
            [S, "document password"],
        ),
        document("doc-other", [b"from another document"], ["document password"]),
        # Argon2id (what writers produce since #4)
        sealed("sealed-argon2-password", "---", b"Argon2id-wrapped\n", ["correct horse battery staple"],
               ARGON2_TEST),
        sealed("sealed-argon2-mixed", "---", "Секрет 🔐 for three".encode(),
               [S, "first password, then several more words!", "second-password-π"], v3.Argon2id(2048, 2, 2)),
        sealed("sealed-argon2-default-params", "---", b"64 MiB, 3 passes, 1 lane", ["default parameters phrase"],
               v3.ARGON2_DEFAULT),
        document("doc-argon2", [b"argon block one", "two ✓".encode()], [S, "argon document passphrase 42"],
                 ARGON2_TEST),
        # WebAuthn PRF (#5)
        sealed("sealed-prf", "---", b"Opened by a WebAuthn PRF epoch key\n", [1]),
        sealed("sealed-prf-mixed", "---", "PRF 🔑, two credentials, two epochs".encode(),
               [1, 4294967295, "first password, then several more words!"], ARGON2_TEST),
        document("doc-prf", [b"prf block one", "two ✓".encode()], [1, 2, "argon document passphrase 42"], ARGON2_TEST),
        sealed("sealed-prf-and-largeblob", "---", b"migration: both", ["S", 1]),
        # X-Wing public keys (#6)
        with_xwing("sealed-xwing", sealed, "---", b"For one public key\n", ["X"]),
        with_xwing("sealed-xwing-mixed", sealed, "---", "Two keys 🔑, an epoch key and a password".encode(),
                   ["X", "X", 1, "first password, then several more words!"], ARGON2_TEST),
        with_xwing("doc-xwing", document, [b"xwing block one", "two ✓".encode()], ["X", "X"]),
    ]
    by_id = {v["id"]: v for v in vectors}

    mixed = by_id["sealed-mixed-4-recipients"]
    secret_v = by_id["sealed-secret"]
    doc, other = by_id["doc-3-blocks"], by_id["doc-other"]
    doc_pw = {"type": "password", "password": "document password"}

    # sealed-mixed-4-recipients header: prefix9 iv12 nameLen2 "---"3 count2, then records
    rec0 = 9 + 12 + 2 + 3 + 2
    rec_len = 3 + 16 + 12 + 48  # largeBlob record
    mb = base64.b64decode(mixed["blob_b64"])
    swapped = mb[:rec0] + mb[rec0 + rec_len : rec0 + 2 * rec_len] + mb[rec0 : rec0 + rec_len] + mb[rec0 + 2 * rec_len :]
    pw_rec = rec0 + 2 * rec_len  # first password record: type1 len2 kdf1 iterations4
    iterations_off = pw_rec + 4

    # A block encrypted with doc-3-blocks' key but never listed in its header
    # (e.g. a stale copy): rebuild the doc from its replayed randomness.
    replay = [bytes.fromhex(h) for h in doc["random_hex"]]
    seq = iter(replay + [fixed("unlisted/block_id", 16), fixed("unlisted/iv", 12)])
    secrets = [base64.b64decode(c["secret_b64"]) for c in doc["credentials"] if c["type"] == "secret"]
    d = v3.Doc.new(secrets, ["document password"], lambda n: next(seq))
    for b in doc["blocks"]:
        d.seal_block(base64.b64decode(b["plaintext_b64"]), lambda n: next(seq))
    _, unlisted = d.seal_block(b"unlisted block", lambda n: next(seq))

    hdr = base64.b64decode(doc["header_b64"])
    pw_v = by_id["sealed-password"]
    pwb = base64.b64decode(pw_v["blob_b64"])
    pw_name_off = 9 + 12 + 2
    pw_iter_off = 9 + 12 + 2 + 3 + 2 + 4  # count2, then type1 len2 kdf1
    # doc-3-blocks header: prefix9 docId16 count2, then [largeBlob record, password record]
    h_rec0, h_len0 = 9 + 16 + 2, 3 + 16 + 12 + 48
    h_swapped = (hdr[:h_rec0] + hdr[h_rec0 + h_len0 : h_rec0 + h_len0 + 3 + 81]
                 + hdr[h_rec0 : h_rec0 + h_len0] + hdr[h_rec0 + h_len0 + 3 + 81 :])
    sp = v3.prefix(v3.KIND_SEALED) + fixed("hand/iv", 12) + struct.pack(">H", 3) + b"---"
    heavy = b"".join(
        bytes([v3.R_PASSWORD]) + struct.pack(">HBI", 81, v3.KDF_PBKDF2, 7_000_000) + fixed(f"heavy/{i}", 76)
        for i in range(3)
    )
    xw_v = by_id["sealed-xwing"]
    xw_rec = 9 + 12 + 2 + 3 + 2  # type1 len2 keyId8 ct1120 wrapIv12 wrapped48
    xw_other = {"type": "xwing", "seed_b64": b64(fixed("unrelated seed", 32))}
    prf_v = by_id["sealed-prf"]
    prf_rec = 9 + 12 + 2 + 3 + 2  # type1 len2 credHash8 epoch4 ...
    a2 = by_id["sealed-argon2-password"]
    a2b = base64.b64decode(a2["blob_b64"])
    a2_rec = 9 + 12 + 2 + 3 + 2  # the only (password) record: type1 len2 kdf1 memory4 iterations4 parallelism1
    a2_mem, a2_it, a2_par = a2_rec + 4, a2_rec + 8, a2_rec + 12

    def a2_with(off: int, fmt: str, value) -> str:
        values = value if isinstance(value, tuple) else (value,)
        return b64(a2b[:off] + struct.pack(fmt, *values) + a2b[off + struct.calcsize(fmt):])

    heavy_a2 = b"".join(
        bytes([v3.R_PASSWORD]) + struct.pack(">HBIIB", 86, v3.KDF_ARGON2ID, v3.ARGON2_MAX_MEMORY_KIB, 16, 1)
        + fixed(f"heavy-a2/{i}", 76)
        for i in range(3)
    )
    negatives = [
        {"id": "wrong-password", "blob_b64": by_id["sealed-password"]["blob_b64"],
         "use": [{"type": "password", "password": "wrong horse battery"}], "expect": "no-key"},
        {"id": "wrong-secret", "blob_b64": secret_v["blob_b64"],
         "use": [{"type": "secret", "secret_b64": b64(fixed("unrelated", 32))}], "expect": "no-key"},
        {"id": "sealed-ciphertext-bit-flip", "blob_b64": flip(secret_v["blob_b64"], -1),
         "use": secret_v["credentials"], "expect": "error"},
        {"id": "sealed-name-bit-flip", "blob_b64": flip(mixed["blob_b64"], 9 + 12 + 2),
         "use": mixed["credentials"][2:3], "expect": "error"},
        {"id": "sealed-recipients-swapped", "blob_b64": b64(swapped),
         "use": mixed["credentials"][0:1], "expect": "no-key"},
        {"id": "sealed-recipient-retyped", "blob_b64": set_byte(mixed["blob_b64"], rec0, 0x01),
         "use": mixed["credentials"][1:2], "expect": "error"},
        {"id": "sealed-iterations-too-high", "blob_b64": b64(
            mb[:iterations_off] + struct.pack(">I", v3.PBKDF2_MAX_ITERATIONS + 1) + mb[iterations_off + 4 :]),
         "use": mixed["credentials"][2:3], "expect": "error"},
        {"id": "unknown-version", "blob_b64": set_byte(secret_v["blob_b64"], 6, 4),
         "use": secret_v["credentials"], "expect": "error"},
        {"id": "unknown-kind", "blob_b64": set_byte(secret_v["blob_b64"], 7, 9),
         "use": secret_v["credentials"], "expect": "error"},
        {"id": "nonzero-flags", "blob_b64": set_byte(secret_v["blob_b64"], 8, 1),
         "use": secret_v["credentials"], "expect": "error"},
        {"id": "truncated", "blob_b64": b64(base64.b64decode(secret_v["blob_b64"])[:40]),
         "use": secret_v["credentials"], "expect": "error"},
        {"id": "doc-header-tag-flip", "header_b64": flip(doc["header_b64"], -1),
         "blob_b64": doc["blocks"][0]["blob_b64"], "use": [doc_pw], "expect": "error"},
        {"id": "doc-header-manifest-flip", "header_b64": flip(doc["header_b64"], len(hdr) - 32 - 1),
         "blob_b64": doc["blocks"][0]["blob_b64"], "use": [doc_pw], "expect": "error"},
        {"id": "doc-block-bit-flip", "header_b64": doc["header_b64"],
         "blob_b64": flip(doc["blocks"][1]["blob_b64"], -1), "use": [doc_pw], "expect": "error"},
        {"id": "doc-block-from-other-document", "header_b64": doc["header_b64"],
         "blob_b64": other["blocks"][0]["blob_b64"], "use": [doc_pw], "expect": "no-header"},
        {"id": "doc-block-doc-id-rewritten", "header_b64": doc["header_b64"],
         "blob_b64": b64(base64.b64decode(other["blocks"][0]["blob_b64"])[:9] + bytes.fromhex(doc["doc_id_hex"])
                         + base64.b64decode(other["blocks"][0]["blob_b64"])[25:]),
         "use": [doc_pw], "expect": "error"},
        {"id": "doc-block-not-in-manifest", "header_b64": doc["header_b64"],
         "blob_b64": b64(unlisted), "use": [doc_pw], "expect": "error"},
        {"id": "sealed-iterations-zero", "blob_b64": b64(
            pwb[:pw_iter_off] + struct.pack(">I", 0) + pwb[pw_iter_off + 4 :]),
         "use": pw_v["credentials"], "expect": "error"},
        {"id": "sealed-name-not-utf8", "blob_b64": set_byte(pw_v["blob_b64"], pw_name_off, 0xFF),
         "use": pw_v["credentials"], "expect": "error"},
        {"id": "sealed-bad-record-length", "blob_b64": set_byte(pw_v["blob_b64"], 9 + 12 + 2 + 3 + 2 + 2, 84),
         "use": pw_v["credentials"], "expect": "error"},
        {"id": "sealed-zero-recipients", "blob_b64": b64(sp + struct.pack(">H", 0) + fixed("hand/ct", 32)),
         "use": pw_v["credentials"], "expect": "no-key"},
        {"id": "sealed-too-many-recipients", "blob_b64": b64(sp + struct.pack(">H", v3.MAX_RECIPIENTS + 1)
                                                             + fixed("hand/ct", 32)),
         "use": pw_v["credentials"], "expect": "error"},
        {"id": "sealed-too-much-pbkdf2-work", "blob_b64": b64(sp + struct.pack(">H", 3) + heavy + fixed("hand/ct", 32)),
         "use": pw_v["credentials"], "expect": "error"},
        {"id": "doc-header-trailing-byte", "header_b64": b64(hdr + b"\x00"),
         "blob_b64": doc["blocks"][0]["blob_b64"], "use": [doc_pw], "expect": "error"},
        {"id": "doc-header-recipients-swapped", "header_b64": b64(h_swapped),
         "blob_b64": doc["blocks"][0]["blob_b64"], "use": doc["credentials"], "expect": "no-key"},
        {"id": "doc-header-wrong-password", "header_b64": doc["header_b64"],
         "blob_b64": doc["blocks"][0]["blob_b64"],
         "use": [{"type": "password", "password": "not the document password"}], "expect": "no-key"},
        {"id": "prf-wrong-key", "blob_b64": prf_v["blob_b64"],
         "use": [{**prf_v["credentials"][0], "key_b64": b64(fixed("unrelated prf", 32))}], "expect": "no-key"},
        {"id": "prf-key-used-as-largeblob", "blob_b64": prf_v["blob_b64"],
         "use": [{"type": "secret", "secret_b64": prf_v["credentials"][0]["key_b64"]}], "expect": "no-key"},
        {"id": "largeblob-used-as-prf-key", "blob_b64": secret_v["blob_b64"],
         "use": [{"type": "prf", "cred_hash_b64": b64(bytes(8)), "epoch": 1,
                  "key_b64": secret_v["credentials"][0]["secret_b64"]}], "expect": "no-key"},
        {"id": "prf-epoch-changed", "blob_b64": set_byte(prf_v["blob_b64"], prf_rec + 3 + 8 + 3, 2),
         "use": prf_v["credentials"], "expect": "error"},
        {"id": "prf-credential-hint-changed", "blob_b64": flip(prf_v["blob_b64"], prf_rec + 3),
         "use": prf_v["credentials"], "expect": "error"},
        {"id": "prf-bad-record-length", "blob_b64": set_byte(prf_v["blob_b64"], prf_rec + 2, 87),
         "use": prf_v["credentials"], "expect": "error"},
        {"id": "xwing-wrong-key", "blob_b64": xw_v["blob_b64"], "use": [xw_other], "expect": "no-key"},
        {"id": "xwing-kem-ciphertext-flip", "blob_b64": flip(xw_v["blob_b64"], xw_rec + 3 + 8),
         "use": xw_v["credentials"], "expect": "no-key"},
        {"id": "xwing-x25519-share-zero", "blob_b64": b64(
            base64.b64decode(xw_v["blob_b64"])[: xw_rec + 3 + 8 + 1088] + bytes(32)
            + base64.b64decode(xw_v["blob_b64"])[xw_rec + 3 + 8 + 1120 :]),
         "use": xw_v["credentials"], "expect": "no-key"},
        {"id": "xwing-key-id-of-another-key", "blob_b64": b64(
            base64.b64decode(xw_v["blob_b64"])[: xw_rec + 3]
            + v3.key_id(xwing.public_key(fixed("unrelated seed", 32)))
            + base64.b64decode(xw_v["blob_b64"])[xw_rec + 3 + 8 :]),
         "use": [xw_other], "expect": "no-key"},
        {"id": "xwing-bad-record-length", "blob_b64": set_byte(xw_v["blob_b64"], xw_rec + 2, 0xA3),
         "use": xw_v["credentials"], "expect": "error"},
        {"id": "argon2-wrong-password", "blob_b64": a2["blob_b64"],
         "use": [{"type": "password", "password": "correct horse battery stapler"}], "expect": "no-key"},
        {"id": "argon2-params-changed", "blob_b64": a2_with(a2_mem, ">I", 2048),  # valid, but not what wrapped it
         "use": a2["credentials"], "expect": "no-key"},
        {"id": "argon2-memory-too-high", "blob_b64": a2_with(a2_mem, ">I", v3.ARGON2_MAX_MEMORY_KIB + 1),
         "use": a2["credentials"], "expect": "error"},
        {"id": "argon2-memory-below-8-per-lane", "blob_b64": a2_with(a2_mem, ">I", 7),
         "use": a2["credentials"], "expect": "error"},
        {"id": "argon2-iterations-zero", "blob_b64": a2_with(a2_it, ">I", 0),
         "use": a2["credentials"], "expect": "error"},
        {"id": "argon2-iterations-too-high", "blob_b64": a2_with(a2_it, ">I", v3.ARGON2_MAX_ITERATIONS + 1),
         "use": a2["credentials"], "expect": "error"},
        {"id": "argon2-parallelism-zero", "blob_b64": a2_with(a2_par, ">B", 0),
         "use": a2["credentials"], "expect": "error"},
        {"id": "argon2-parallelism-too-high", "blob_b64": a2_with(a2_par, ">B", v3.ARGON2_MAX_PARALLELISM + 1),
         "use": a2["credentials"], "expect": "error"},
        {"id": "argon2-memory-below-8-per-lane-p2", "blob_b64": a2_with(a2_mem, ">IIB", (15, 1, 2)),
         "use": a2["credentials"], "expect": "error"},
        {"id": "argon2-bad-record-length", "blob_b64": a2_with(a2_rec + 1, ">H", 85),
         "use": a2["credentials"], "expect": "error"},
        {"id": "argon2-too-much-work", "blob_b64": b64(sp + struct.pack(">H", 3) + heavy_a2 + fixed("hand/ct", 32)),
         "use": a2["credentials"], "expect": "error"},
    ]

    out = {
        "format": "TXC3",
        "description": "Deterministic v3 vectors; see FORMAT.md and tests/vectors/generate_v3.py",
        "expect": {
            "no-key": "no credential opens it (decrypt returns nothing)",
            "error": "rejected as malformed or modified",
            "no-header": "a document block whose header is not loaded",
        },
        "vectors": vectors,
        "negative": negatives,
    }
    text = json.dumps(out, indent=2, ensure_ascii=False) + "\n"
    if "--stdout" in sys.argv:
        sys.stdout.write(text)
    else:
        OUT.write_text(text, encoding="utf-8")
        print(f"wrote {OUT} ({len(vectors)} vectors, {len(negatives)} negative cases)")


if __name__ == "__main__":
    main()
