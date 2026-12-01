"""X-Wing against the draft's own test vectors, and the failure cases."""

import json
import os

import pytest

from conftest import VECTORS_DIR
from texcret import xwing

KATS = json.loads((VECTORS_DIR / "xwing.json").read_text())["vectors"]


@pytest.mark.parametrize("v", KATS, ids=range(len(KATS)))
def test_draft_vectors(v):
    v = {k: bytes.fromhex(x) for k, x in v.items()}
    assert v["sk"] == v["seed"]
    assert xwing.public_key(v["seed"]) == v["pk"]
    assert xwing.decapsulate(v["ct"], v["sk"]) == v["ss"]


def test_there_are_vectors():
    assert len(KATS) == 3


def test_encapsulate_round_trips_and_is_fresh():
    seed = os.urandom(32)
    pk = xwing.public_key(seed)
    (a, ct_a), (b, ct_b) = xwing.encapsulate(pk), xwing.encapsulate(pk)
    assert xwing.decapsulate(ct_a, seed) == a != b == xwing.decapsulate(ct_b, seed)
    assert (len(a), len(ct_a), len(pk)) == (32, xwing.CT_LEN, xwing.PK_LEN) and ct_a != ct_b
    assert xwing.decapsulate(ct_a, os.urandom(32)) != a


@pytest.mark.parametrize("i", [0, 1087, 1088, 1118])
def test_a_changed_ciphertext_gives_another_secret(i):
    seed = os.urandom(32)
    ss, ct = xwing.encapsulate(xwing.public_key(seed))
    bad = bytearray(ct)
    bad[i] ^= 1
    assert xwing.decapsulate(bytes(bad), seed) != ss


def test_bad_inputs_are_value_errors():
    pk = xwing.public_key(bytes(32))
    xwing.check_public_key(pk)
    unreduced = b"\xff" * 1152 + pk[1152:]  # fails the FIPS 203 modulus check
    small_order = pk[:1184] + bytes(32)  # X25519 gives an all-zero secret
    for bad in (pk[:-1], pk + b"\0", unreduced, small_order):
        with pytest.raises(ValueError):
            xwing.check_public_key(bad)
    for args in ((bytes(1119), bytes(32)), (bytes(1120), bytes(31)), (bytes(1120), bytes(32))):
        with pytest.raises(ValueError):
            xwing.decapsulate(*args)
