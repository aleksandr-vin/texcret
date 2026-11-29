"""Texcreted Markdown blocks: `[Texcret start]: # <base64> [Texcret end]: #`."""

import base64
import re
import typing as t
from dataclasses import dataclass

from texcret import v3
from texcret.constants import TEXCRETED_BLOCK_RE


def to_markdown(blob: bytes, pretty: bool = True) -> str:
    b64 = base64.encodebytes(blob).decode().strip() if pretty else base64.b64encode(blob).decode()
    return "\n[Texcret start]: #\n\n" + b64 + "\n\n[Texcret end]: #\n"


@dataclass
class Found:
    match: re.Match
    blob: bytes = b""
    obj: t.Any = None  # v3.Sealed / v3.DocHeader / v3.DocBlock, "v2", or None if unreadable
    error: str = ""

    @property
    def is_header(self) -> bool:
        return isinstance(self.obj, v3.DocHeader)

    @property
    def is_doc_block(self) -> bool:
        return isinstance(self.obj, v3.DocBlock)


def scan(text: str) -> t.List[Found]:
    """Every texcreted block in `text`, decoded and parsed (errors recorded, not raised)."""
    out = []
    for m in TEXCRETED_BLOCK_RE.finditer(text):
        f = Found(m)
        try:
            # strict: one blob per block, nothing after its padding
            f.blob = base64.b64decode(re.sub(r"\s+", "", m.group(1)), validate=True)
            f.obj = v3.parse(f.blob) if v3.is_v3(f.blob) else "v2"
        except ValueError as e:  # binascii.Error and v3.FormatError are ValueErrors
            f.obj, f.error = None, str(e)
        out.append(f)
    return out
