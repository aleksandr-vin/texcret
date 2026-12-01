"""Untrusted text for the terminal."""

import typing as t


def shown(path: t.Any) -> str:
    """A path for the terminal: no escape sequences, no broken characters."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape", "surrogatepass").decode() for c in str(path))
