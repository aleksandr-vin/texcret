"""Recipients files both implementations must read (or refuse) alike: recipients.json.

    uv run python tests/vectors/generate_recipients.py
"""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # repo root, for `texcret`

from texcret import recipients, v3, xwing  # noqa: E402

OUT = Path(__file__).with_name("recipients.json")


def key(i: int) -> bytes:
    return xwing.public_key(hashlib.sha256(f"texcret-test-recipients/{i}".encode()).digest())


K = [key(i) for i in range(3)]
A, B, C = map(recipients.to_text, K)
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
IDS = [v3.key_id(k).hex() for k in K]
a, b, c = IDS
# text -> [(key ID, label)], or a part of the error both give ("": any error)
FILES = {
    "one": (A, [(a, "")]),
    "labels": (f"{A} alice\n{B}\tbob  smith \n{C} # carol\n", [(a, "alice"), (b, "bob  smith"), (c, "carol")]),
    "comments": (f"# the team\n\n  {A} alice # phone\n\t\n", [(a, "alice")]),
    "key-id": (f"{A} alice # {a}\n{B} # {b.upper()}\n{C} bob{a} {c}", [(a, "alice"), (b, b.upper()), (c, f"bob{a} {c}")]),
    "order": (f"{C}\n{A}\n", [(c, ""), (a, "")]),
    "repeated": (f"{A} alice\n{B}\n{A} again\n", [(a, "alice"), (b, "")]),
    "bom-crlf": (f"\ufeff{A} alice\r\n{B}\r\n", [(a, "alice"), (b, "")]),
    "wide-spaces": (f"\u00a0{A}\u2003alice\u3000\n", [(a, "alice")]),
    "emoji": (f"{A} alice 🐬\n", [(a, "alice 🐬")]),
    "empty": ("", "no recipients"),
    "only-comments": (f"# {A}\n\n", "no recipients"),
    "wrong-id": (f"{A} # {b}\n", f"the key ID is {a}, not {b}"),
    "wrong-id-label": (f"{A}\n{B} {a}\n", f":2: the key ID is {b}, not {a}"),
    "wrong-id-after-label": (f"{A} alice # old {c}.\n", f"the key ID is {a}, not {c}"),
    "wrong-id-among-right": (f"{A} {a} # {b}\n", f"the key ID is {a}, not {b}"),
    "not-a-key": (f"{A}\nalice\n", ":2: not a texcret public key"),
    "age-key": ("age1qqqq\n", "not a texcret public key"),
    "prefix-only": ("texcret1pq\n", "bad checksum"),
    "cut": (A[:-3] + "\n", "bad checksum"),
    "typo": (A[:40] + ("A" if A[40] != "A" else "B") + A[41:] + "\n", "bad checksum"),
    "longer": (A + "AAAA\n", "bad checksum"),
    "plain-base64": (A[:20] + "+" + A[21:] + "\n", ""),
    "slash": (A[:20] + "/" + A[21:] + "\n", ""),
    "padded": (A + "=\n", "not valid base64url"),
    "one-more": (A + "A\n", "bad checksum"),
    "bad-length": (A + "AA\n", "not valid base64url"),
    # the last character has 2 unused bits: another spelling of the same key
    "non-canonical": (A[:-1] + B64[B64.index(A[-1]) ^ 1] + "\n", "not valid base64url"),
    "upper-prefix": (A.upper() + "\n", "not a texcret public key"),
    "not-ascii": (A[:20] + "é" + A[21:] + "\n", "not valid base64url"),
    "two-keys": (f"{A}{B}\n", "bad checksum"),
    "unusable": (recipients.to_text(b"\xff" * 1152 + K[0][1152:]) + "\n", ""),
    "small-order": (recipients.to_text(K[0][:1184] + bytes(32)) + "\n", ""),
    "second-bom": (f"\ufeff\ufeff{A}\n", "control or invisible"),
    **{
        f"hidden-{ord(sep):04x}": (f"# old{sep}{A}\n{B}\n", ":1: control or invisible")
        for sep in "\r\v\f\x1c\x1e\x85\u2028\u2029\x00\u200b\u202e\u00ad\u2066\U000e0041"
    },
    "late-control": (f"{A}\n{B} bob\x1b[2J\n", ":2: control or invisible"),
}
SETS = [[0], [0, 1], [2, 1, 0], [1, 1, 0]]


def build() -> dict:
    return {
        "files": [
            {"id": vid, "text": text, **({"error": want} if isinstance(want, str) else {"keys": [list(k) for k in want]})}
            for vid, (text, want) in FILES.items()
        ],
        "fingerprints": [
            {"keys": [recipients.to_text(K[i]) for i in s], "fingerprint": recipients.fingerprint([v3.PublicKey(K[i]) for i in s])}
            for s in SETS
        ],
    }


def render() -> str:
    return json.dumps(build(), indent=1) + "\n"  # ASCII: the control characters stay visible


if __name__ == "__main__":
    OUT.write_text(render(), encoding="utf-8")
