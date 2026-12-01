"""X-Wing public keys as text, and recipients files (#6)."""

import base64
import hashlib
import re
import sys
import typing as t
import unicodedata
from pathlib import Path

from . import v3, xwing
from .display import shown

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
    """One key per line, then an optional label; # starts a comment. ValueError names the line.

    Lines end with LF (or CRLF) only. Any other control or line-separator character is refused: some
    tools show it as a line break and some don't, so a key could hide in what looks like a comment.
    """
    try:
        content = path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        raise ValueError(f"{shown(path)}: can't be read ({type(e).__name__})") from None
    keys: t.Dict[v3.PublicKey, None] = {}
    for n, line in enumerate(content.split("\n"), start=1):
        line = line.removesuffix("\r")
        if any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") and c != "\t" for c in line):
            raise ValueError(f"{shown(path)}:{n}: control or invisible character")
        text, _, comment = line.partition("#")
        fields = text.split(None, 1)
        if not fields:
            continue
        label = (fields[1] if len(fields) > 1 else comment).strip()
        try:
            key = parse(fields[0], label)
            # `texcret public-key` and enroll.html end the line with the key ID: a key swapped under
            # its old ID must not pass a quick review
            for note in re.findall("(?<![0-9A-Za-z])[0-9a-fA-F]{16}(?![0-9A-Za-z])", f"{label} {comment}"):
                if note.lower() != key.id.hex():
                    raise ValueError(f"the key ID is {key.id.hex()}, not {note}")
        except ValueError as e:
            raise ValueError(f"{shown(path)}:{n}: {e}") from None
        keys.setdefault(key)
    if not keys:
        raise ValueError(f"{shown(path)}: no recipients")
    return list(keys)


def _shown(label: str) -> str:
    """A label for the terminal: short and quoted, so that it can't pass for another line of output."""
    encoding = sys.stdout.encoding or "utf-8"
    # escape before cutting: an escape is up to 10 characters
    label, more = (s.encode(encoding, "backslashreplace").decode(encoding) for s in (" ".join(label.replace('"', "'").split()), "…"))
    if len(label) > 40:
        label = label[: 40 - len(more)] + more
    return f'"{label}"' if label else ""


def fingerprint(keys: t.Iterable[v3.PublicKey]) -> str:
    """SHA-256 (hex) of the set of keys: order, labels, comments and repeated lines don't matter."""
    digests = sorted({hashlib.sha256(k.key).digest() for k in keys})
    return hashlib.sha256(b"texcret/recipients/v1" + b"".join(digests)).hexdigest()


def prepare(
    path: t.Optional[Path], expected: t.Optional[str], echo: t.Callable[[str], None]
) -> t.List[v3.PublicKey]:
    """Load a recipients file, say who is in it, and refuse (ValueError) if its fingerprint isn't `expected`."""
    if expected is not None and path is None:
        raise ValueError("--recipients-fingerprint needs --recipients")
    if path is None:
        return []
    keys = load(path)
    for k in keys:
        echo(f"Recipient {k.id.hex()} {_shown(k.label)}".rstrip())
    actual = fingerprint(keys)
    echo(f"Recipients fingerprint: {actual}")
    if expected is not None and expected.strip().lower() != actual:
        raise ValueError(f"{shown(path)}: the recipients fingerprint is not the expected {expected.strip()}; not encrypting")
    return keys


def alone(recipients_file: t.Optional[Path], password, security_key: bool) -> bool:
    """--recipients without --password or --security-key: nothing secret is loaded at all."""
    return recipients_file is not None and not password and not security_key
