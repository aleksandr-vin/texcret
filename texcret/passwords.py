"""Password hardening (#4): strength gate, passphrase generator, opt-in breach check.

The gate only runs when encrypting. Decrypting old content never checks strength.
"""

import hashlib
import http.client
import re
import secrets
import typing as t
import urllib.request
from dataclasses import dataclass, field
from functools import lru_cache
from importlib.resources import files

from zxcvbn import zxcvbn

MIN_SCORE = 4  # zxcvbn score 0..4; 4 = "very unguessable" (more than 10^10 guesses)
DEFAULT_WORDS = 6  # EFF large wordlist: log2(7776) = 12.9 bits a word, so 6 words is about 77 bits
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
ZXCVBN_MAX_LEN = 128  # zxcvbn gets slow on long input; past this only the prefix is scored


@dataclass
class Strength:
    score: int
    warning: str = ""
    suggestions: t.List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.score >= MIN_SCORE

    def describe(self) -> str:
        parts = [f"strength {self.score}/4 (needs {MIN_SCORE})"]
        if self.warning:
            parts.append(self.warning)
        parts += self.suggestions
        return ". ".join(p.rstrip(".") for p in parts) + "."


def strength(password: str) -> Strength:
    if not password:  # the zxcvbn port crashes on ""
        return Strength(0, "The password is empty")
    r = zxcvbn(password[:ZXCVBN_MAX_LEN], max_length=ZXCVBN_MAX_LEN)
    fb = r.get("feedback") or {}
    return Strength(r["score"], fb.get("warning") or "", list(fb.get("suggestions") or []))


@lru_cache(maxsize=1)
def wordlist() -> t.Tuple[str, ...]:
    """The EFF large wordlist (7776 words, https://www.eff.org/dice)."""
    text = files("texcret").joinpath("data/eff_large_wordlist.txt").read_text(encoding="utf-8")
    words = tuple(line.split("\t")[1] for line in text.splitlines() if line.strip())
    if len(words) != 7776 or len(set(words)) != 7776:
        raise RuntimeError("corrupt wordlist")
    return words


def gen_passphrase(words: int = DEFAULT_WORDS, separator: str = "-") -> str:
    if words < 1:
        raise ValueError("at least one word")
    wl = wordlist()
    return separator.join(secrets.choice(wl) for _ in range(words))


class BreachCheckError(Exception):
    """The breach lookup didn't give a usable answer (never carries the password or its hash)."""


_RANGE_LINE = re.compile(r"([0-9A-F]{35}):(\d+)")


def pwned_count(password: str, opener: t.Callable = urllib.request.urlopen, timeout: float = 10) -> int:
    """Times `password` appears in Have I Been Pwned's Pwned Passwords (k-anonymity range query).

    Only the first 5 hex digits of the password's SHA-1 leave this machine. Padding is requested
    so the response size doesn't reveal the suffix count either.
    """
    try:
        raw = password.encode("utf-8")
    except UnicodeEncodeError:
        raise BreachCheckError("the password is not valid Unicode") from None
    digest = hashlib.sha1(raw).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    req = urllib.request.Request(
        HIBP_RANGE_URL + prefix, headers={"Add-Padding": "true", "User-Agent": "texcret"}
    )
    try:
        with opener(req, timeout=timeout) as resp:
            body = resp.read().decode("ascii")
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise BreachCheckError(f"{type(e).__name__}: {getattr(e, 'reason', '')}".rstrip(": ")) from None
    found, lines = 0, 0
    for line in filter(None, (x.strip() for x in body.splitlines())):
        m = _RANGE_LINE.fullmatch(line.upper())
        if not m:  # e.g. a captive portal's HTML: not an answer, so not "not breached"
            raise BreachCheckError("unexpected response")
        lines += 1
        if m[1] == suffix:
            found = int(m[2])
    if not lines:
        raise BreachCheckError("empty response")
    return found


def gate(passwords: t.Sequence[str], allow_weak: bool = False, hibp: bool = False, echo=print) -> bool:
    """The encryption-time check for every password about to become a recipient.

    Returns True if encryption may go ahead. Weak (or, with `hibp`, breached) passwords stop it
    unless `allow_weak`, which only downgrades the refusal to a loud warning. A failed breach
    lookup stops it too (asked for, not done).
    """
    problems = []
    for i, pw in enumerate(passwords, start=1):
        s = strength(pw)
        if not s.ok:
            problems.append(f"password #{i} is too weak: {s.describe()}")
        if hibp:
            try:
                n = pwned_count(pw)
            except BreachCheckError as e:
                echo(f"Breach check failed ({e}); not encrypting. Retry, or run without --hibp.")
                return False
            if n:
                problems.append(f"password #{i} appears {n} times in known breaches (Have I Been Pwned)")
    if not problems:
        return True
    for p in problems:
        echo(("WARNING: " if allow_weak else "Refusing to encrypt: ") + p)
    if allow_weak:
        echo(
            "WARNING: --allow-weak-password: encrypting anyway. Anyone who gets a copy can try "
            "passwords offline, forever. Use `texcret gen-passphrase` for a strong one."
        )
        return True
    echo("Use `texcret gen-passphrase` for a strong one, or --allow-weak-password (not recommended).")
    return False
