import atexit
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# texcret.constants creates ~/.config/texcrets at import time. Point HOME at a
# throwaway directory before anything imports the package, so tests never
# touch the real state file.
os.environ["HOME"] = tempfile.mkdtemp(prefix="texcret-test-home-")
atexit.register(shutil.rmtree, os.environ["HOME"], ignore_errors=True)

ROOT = Path(__file__).resolve().parents[2]
VECTORS_DIR = ROOT / "tests" / "vectors"
sys.path.insert(0, str(VECTORS_DIR))


@pytest.fixture(scope="session")
def v2():
    return json.loads((VECTORS_DIR / "v2.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def fast_argon2(monkeypatch):
    """Writers default to Argon2id at 64 MiB x 3; tests that don't check bytes use cheap params."""
    from texcret import v3

    monkeypatch.setattr(v3, "password_kdf", v3.Argon2id(memory_kib=1024, iterations=1, parallelism=1))


def secrets_of(creds):
    """largeBlob secrets and PRF keys from a vector's `credentials` / `use`."""
    import base64

    from texcret import v3

    d = base64.b64decode
    return [d(c["secret_b64"]) for c in creds if c["type"] == "secret"] + [
        v3.PrfKey(d(c["cred_hash_b64"]), c["epoch"], d(c["key_b64"])) for c in creds if c["type"] == "prf"
    ] + [v3.KemKey(d(c["seed_b64"])) for c in creds if c["type"] == "xwing"]


def kdf_of(v):
    """The password KDF a vector was written with (tests/vectors/v3.json `password_kdf`)."""
    from texcret import v3

    k = v.get("password_kdf")
    if k is None:
        return None
    if k["kdf"] == "pbkdf2":
        return v3.Pbkdf2(k["iterations"])
    return v3.Argon2id(k["memory_kib"], k["iterations"], k["parallelism"])
