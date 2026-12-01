"""X-Wing: the ML-KEM-768 + X25519 hybrid KEM of draft-connolly-cfrg-xwing-kem-11 (#6).

Byte-identical to -10, which the browser's @noble/post-quantum implements; both pass the draft's test
vectors (tests/vectors/xwing.json). A secret key is a 32-byte seed. The draft is not an RFC yet: the
version is pinned here, and a changed KEM would need a new recipient type.
"""

import hashlib
import os
import typing as t

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

DRAFT = "draft-connolly-cfrg-xwing-kem-11"
NO_MLKEM = "this build of the cryptography package has no ML-KEM (it needs OpenSSL 3.5 or newer)"
SEED_LEN, PK_LEN, CT_LEN, SS_LEN = 32, 1216, 1120, 32
_PK_M, _CT_M = 1184, 1088
_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # \.//^\


def _expand(seed: bytes) -> t.Tuple[MLKEM768PrivateKey, X25519PrivateKey]:
    if len(seed) != SEED_LEN:
        raise ValueError("an X-Wing secret key is 32 bytes")
    e = hashlib.shake_256(seed).digest(96)
    try:
        return MLKEM768PrivateKey.from_seed_bytes(e[:64]), X25519PrivateKey.from_private_bytes(e[64:])
    except UnsupportedAlgorithm:
        raise ValueError(NO_MLKEM) from None


def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _LABEL).digest()


def public_key(seed: bytes) -> bytes:
    sk_m, sk_x = _expand(seed)
    return sk_m.public_key().public_bytes_raw() + sk_x.public_key().public_bytes_raw()


def check_public_key(pk: bytes) -> None:
    """Raise ValueError unless `pk` is usable (length, and the FIPS 203 encapsulation key check)."""
    if len(pk) != PK_LEN:
        raise ValueError("an X-Wing public key is 1216 bytes")
    encapsulate(pk)


def encapsulate(pk: bytes) -> t.Tuple[bytes, bytes]:
    """(shared secret, ciphertext) for a public key."""
    if len(pk) != PK_LEN:
        raise ValueError("an X-Wing public key is 1216 bytes")
    pk_m, pk_x = pk[:_PK_M], pk[_PK_M:]
    try:
        ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    except UnsupportedAlgorithm:
        raise ValueError(NO_MLKEM) from None
    ek = X25519PrivateKey.from_private_bytes(os.urandom(32))
    ct_x = ek.public_key().public_bytes_raw()
    ss_x = ek.exchange(X25519PublicKey.from_public_bytes(pk_x))
    return _combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def decapsulate(ct: bytes, seed: bytes) -> bytes:
    if len(ct) != CT_LEN:
        raise ValueError("an X-Wing ciphertext is 1120 bytes")
    sk_m, sk_x = _expand(seed)
    ct_m, ct_x = ct[:_CT_M], ct[_CT_M:]
    ss_m = sk_m.decapsulate(ct_m)
    ss_x = sk_x.exchange(X25519PublicKey.from_public_bytes(ct_x))
    return _combine(ss_m, ss_x, ct_x, sk_x.public_key().public_bytes_raw())
