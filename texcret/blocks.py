"""Texcreted Markdown blocks: `[Texcret start]: # <base64> [Texcret end]: #`."""

import base64
import re
import typing as t
from dataclasses import dataclass

from texcret import v3
from texcret.constants import TEXCRETED_BLOCK_RE
from texcret.utils import open_blob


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


Docs = t.Dict[bytes, t.Optional[v3.Doc]]  # document ID -> the unlocked document, None if it can't be opened


def unlock_headers(
    found: t.Sequence[Found], secrets: t.Sequence[v3.Secret], passwords: t.Sequence[str], warn: t.Callable[[str], None]
) -> Docs:
    """Unlock document headers; their blocks need the document key.

    Same rule as the browser: identical copies of a header are fine, two different headers for one
    document make all of its blocks fail.
    """
    docs: Docs = {}
    header_bytes: t.Dict[bytes, bytes] = {}
    for f in (f for f in found if f.is_header):
        doc_id = f.obj.doc_id
        if doc_id in header_bytes:
            if header_bytes[doc_id] != f.blob:
                warn("Conflicting document headers; their blocks are left as is.")
                docs[doc_id] = None
            continue
        header_bytes[doc_id] = f.blob
        try:
            docs[doc_id] = v3.unlock_doc(f.obj, secrets, passwords)
        except ValueError as e:
            warn(f"Document header rejected: {e}; its blocks are left as is.")
            docs[doc_id] = None
            continue
        if docs[doc_id] is None:
            warn("No loaded secret opens a document header; its blocks are left as is.")
    return docs


def open_block(f: Found, docs: Docs, secrets: t.Sequence[v3.Secret], passwords: t.Sequence[str]) -> bytes:
    """Plaintext of anything but a header. ValueError says why it can't be opened."""
    if f.obj is None:
        raise ValueError(f.error or "unreadable")
    if f.is_doc_block:
        doc = docs.get(f.obj.doc_id)
        if doc is None:
            if f.obj.doc_id not in docs:
                raise ValueError("its document header is missing")
            raise ValueError("its document header could not be opened")
        return doc.open_block(f.obj)
    res = open_blob(f.blob, secrets, passwords)
    if res is None:
        raise ValueError("no matching secret")
    return res[1]


def missing_blocks(found: t.Sequence[Found], docs: Docs) -> t.Dict[bytes, int]:
    """How many blocks listed in each opened document header are not in the file. Counted per document:
    a block of another document may reuse the ID of a deleted one."""
    present = {(f.obj.doc_id, f.obj.block_id) for f in found if f.is_doc_block}
    counts = {i: len({b for b in doc.block_ids if (i, b) not in present}) for i, doc in docs.items() if doc is not None}
    return {i: n for i, n in counts.items() if n}
