"""X-Wing public keys as text, and recipients files (#6)."""

import base64
import hashlib
import typing as t
from pathlib import Path

from . import v3, xwing

PREFIX = "texcret1pq"
CHECK_LEN = 4


def to_text(public_key: bytes) -> str:
    """texcret1pq + base64url(key | first 4 bytes of its SHA-256), unpadded."""
    raw = public_key + hashlib.sha256(public_key).digest()[:CHECK_LEN]
    return PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def parse(text: str, label: str = "") -> v3.PublicKey:
    if not text.startswith(PREFIX):
        raise ValueError(f"not a texcret public key (they start with {PREFIX})")
    body = text[len(PREFIX) :]
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True)
    except ValueError:
        raise ValueError("not valid base64url") from None
    key, check = raw[: xwing.PK_LEN], raw[xwing.PK_LEN :]
    if len(raw) != xwing.PK_LEN + CHECK_LEN or hashlib.sha256(key).digest()[:CHECK_LEN] != check:
        raise ValueError("the key is incomplete or has a typo (bad checksum)")
    if to_text(key) != text:
        raise ValueError("not valid base64url")
    return v3.PublicKey(key, label)


def load(path: Path) -> t.List[v3.PublicKey]:
    """One key per line, then an optional label; # starts a comment. ValueError names the line."""
    keys: t.Dict[v3.PublicKey, None] = {}
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        text, _, comment = line.partition("#")
        fields = text.split(None, 1)
        if not fields:
            continue
        label = (fields[1] if len(fields) > 1 else comment).strip()
        try:
            keys.setdefault(parse(fields[0], label))
        except ValueError as e:
            raise ValueError(f"{path}:{n}: {e}") from None
    if not keys:
        raise ValueError(f"{path}: no recipients")
    return list(keys)


def alone(recipients_file: t.Optional[Path], password, security_key: bool) -> bool:
    """--recipients without --password or --security-key: nothing secret is loaded at all."""
    return recipients_file is not None and not password and not security_key
