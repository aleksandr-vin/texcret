"""Texcret format v3 (see FORMAT.md): sealed blobs, document headers and document blocks."""

import hashlib
import hmac
import os
import struct
import typing as t
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .constants import MAGIC3, PASSKEY_INFO

VERSION = 3
KIND_SEALED, KIND_DOC_HEADER, KIND_DOC_BLOCK = 0x01, 0x02, 0x03
KINDS = (KIND_SEALED, KIND_DOC_HEADER, KIND_DOC_BLOCK)

R_SECRET, R_PASSWORD = 0x00, 0x01
KDF_PBKDF2 = 0x01
PBKDF2_ITERATIONS = 200_000  # raised / replaced by Argon2id in #4
PBKDF2_MAX_ITERATIONS = 10_000_000
# Denial-of-service limits for readers (a hostile file could otherwise ask for hours of PBKDF2):
MAX_RECIPIENTS = 256
MAX_PBKDF2_WORK = 20_000_000  # sum of iterations over an object's password recipients

PREFIX_LEN = len(MAGIC3) + 3
ID_LEN, KEY_LEN, IV_LEN, SALT_LEN, TAG_LEN = 16, 32, 12, 16, 32
WRAPPED_LEN = KEY_LEN + 16

INFO_HEADER_MAC = b"texcret/v3/header-mac"
INFO_BLOCK_KEY = b"texcret/v3/block-key"

Rand = t.Callable[[int], bytes]


class FormatError(ValueError):
    """Malformed, truncated, tampered or unsupported v3 data."""


def prefix(kind: int) -> bytes:
    return MAGIC3 + bytes([VERSION, kind, 0])


def is_v3(blob: bytes) -> bool:
    return blob[: len(MAGIC3)] == MAGIC3


def hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


class Reader:
    def __init__(self, data: bytes, off: int = 0):
        self.data, self.off = data, off

    def take(self, n: int) -> bytes:
        if self.off + n > len(self.data):
            raise FormatError("truncated")
        out = self.data[self.off : self.off + n]
        self.off += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]


# ---------- recipients ----------


@dataclass
class Recipient:
    """One recipient record. `raw` is the exact bytes as stored (type|len|body)."""

    type: int
    raw: bytes
    salt: bytes = b""
    wrap_iv: bytes = b""
    wrapped_key: bytes = b""
    iterations: int = 0  # password / PBKDF2 only
    supported: bool = False


def _parse_recipient(r: Reader) -> Recipient:
    start = r.off
    rtype, length = r.u8(), r.u16()
    body = Reader(r.take(length))
    raw = r.data[start : r.off]
    rec = Recipient(rtype, raw)
    if rtype == R_SECRET:
        if length != SALT_LEN + IV_LEN + WRAPPED_LEN:
            raise FormatError("bad largeBlob recipient length")
    elif rtype == R_PASSWORD:
        if length < 1:
            raise FormatError("bad password recipient length")
        kdf = body.u8()
        if kdf != KDF_PBKDF2:
            return rec  # unknown KDF: skip
        if length != 1 + 4 + SALT_LEN + IV_LEN + WRAPPED_LEN:
            raise FormatError("bad password recipient length")
        rec.iterations = body.u32()
        if not 1 <= rec.iterations <= PBKDF2_MAX_ITERATIONS:
            raise FormatError(f"PBKDF2 iterations {rec.iterations} out of range")
    else:
        return rec  # unknown type: skip
    rec.salt, rec.wrap_iv, rec.wrapped_key = body.take(SALT_LEN), body.take(IV_LEN), body.take(WRAPPED_LEN)
    rec.supported = True
    return rec


def _parse_recipients(r: Reader) -> t.List[Recipient]:
    count = r.u16()
    if count > MAX_RECIPIENTS:
        raise FormatError(f"{count} recipients (more than {MAX_RECIPIENTS})")
    recips = [_parse_recipient(r) for _ in range(count)]
    if sum(x.iterations for x in recips) > MAX_PBKDF2_WORK:
        raise FormatError("password recipients need too much PBKDF2 work")
    return recips


def _wrap_aad(pfx: bytes, context: bytes, index: int, rtype: int) -> bytes:
    return pfx + context + struct.pack(">HB", index, rtype)


def wrap_recipients(
    key: bytes, pfx: bytes, context: bytes, secrets: t.Sequence[bytes], passwords: t.Sequence[str], rand: Rand
) -> bytes:
    """Wrap `key` for every secret, then every password; return recipCount|records."""
    creds = [(R_SECRET, s) for s in secrets] + [(R_PASSWORD, p) for p in passwords]
    if not creds:
        raise ValueError("no secrets or passwords to encrypt for (the result could never be opened)")
    if len(creds) > MAX_RECIPIENTS:
        raise ValueError(f"at most {MAX_RECIPIENTS} recipients")
    out = [struct.pack(">H", len(creds))]
    for i, (rtype, cred) in enumerate(creds):
        salt, wrap_iv = rand(SALT_LEN), rand(IV_LEN)
        aad = _wrap_aad(pfx, context, i, rtype)
        if rtype == R_SECRET:
            wrapped = AESGCM(hkdf(cred, salt, PASSKEY_INFO)).encrypt(wrap_iv, key, aad)
            body = salt + wrap_iv + wrapped
        else:
            wk = pbkdf2(cred, salt, PBKDF2_ITERATIONS)
            wrapped = AESGCM(wk).encrypt(wrap_iv, key, aad)
            body = bytes([KDF_PBKDF2]) + struct.pack(">I", PBKDF2_ITERATIONS) + salt + wrap_iv + wrapped
        out.append(struct.pack(">BH", rtype, len(body)) + body)
    return b"".join(out)


def unwrap_key(
    recips: t.Sequence[Recipient],
    pfx: bytes,
    context: bytes,
    secrets: t.Sequence[bytes],
    passwords: t.Sequence[str],
) -> t.Optional[bytes]:
    """The key from the first recipient any secret/password opens (secrets first), else None."""
    attempts = [(R_SECRET, s) for s in secrets] + [(R_PASSWORD, p) for p in passwords]
    for rtype, cred in attempts:
        for i, r in enumerate(recips):
            if not r.supported or r.type != rtype:
                continue
            wk = hkdf(cred, r.salt, PASSKEY_INFO) if rtype == R_SECRET else pbkdf2(cred, r.salt, r.iterations)
            try:
                return AESGCM(wk).decrypt(r.wrap_iv, r.wrapped_key, _wrap_aad(pfx, context, i, rtype))
            except InvalidTag:
                continue
    return None


# ---------- sealed ----------


@dataclass
class Sealed:
    data_iv: bytes
    name: str
    recipients: t.List[Recipient]
    header: bytes  # every byte before the ciphertext (the data AAD)
    ciphertext: bytes


def seal(
    plaintext: bytes, name: str, secrets: t.Sequence[bytes], passwords: t.Sequence[str], rand: t.Optional[Rand] = None
) -> bytes:
    rand = rand or os.urandom
    key, data_iv = rand(KEY_LEN), rand(IV_LEN)
    pfx = prefix(KIND_SEALED)
    name_utf8 = name.encode("utf-8")
    header = (
        pfx
        + data_iv
        + struct.pack(">H", len(name_utf8))
        + name_utf8
        + wrap_recipients(key, pfx, data_iv, secrets, passwords, rand)
    )
    return header + AESGCM(key).encrypt(data_iv, plaintext, header)


def open_sealed(s: Sealed, secrets: t.Sequence[bytes], passwords: t.Sequence[str]) -> t.Optional[bytes]:
    """Plaintext, or None if no credential opens it. Raises FormatError if it was modified."""
    key = unwrap_key(s.recipients, prefix(KIND_SEALED), s.data_iv, secrets, passwords)
    if key is None:
        return None
    try:
        return AESGCM(key).decrypt(s.data_iv, s.ciphertext, s.header)
    except InvalidTag as e:
        raise FormatError("sealed texcret was modified (authentication failed)") from e


# ---------- documents ----------


@dataclass
class DocHeader:
    doc_id: bytes
    recipients: t.List[Recipient]
    block_ids: t.List[bytes]
    signed: bytes  # every byte before the tag
    tag: bytes

    @property
    def recipients_raw(self) -> bytes:
        return struct.pack(">H", len(self.recipients)) + b"".join(r.raw for r in self.recipients)


@dataclass
class DocBlock:
    doc_id: bytes
    block_id: bytes
    data_iv: bytes
    header: bytes
    ciphertext: bytes


def _mac_key(doc_key: bytes, doc_id: bytes) -> bytes:
    return hkdf(doc_key, doc_id, INFO_HEADER_MAC)


def _tag(doc_key: bytes, doc_id: bytes, signed: bytes) -> bytes:
    return hmac.new(_mac_key(doc_key, doc_id), signed, hashlib.sha256).digest()


@dataclass
class Doc:
    """An unlocked document: its key and the recipient records it was wrapped for."""

    doc_id: bytes
    key: bytes
    recipients_raw: bytes  # recipCount|records, kept byte-for-byte when the manifest changes
    block_ids: t.List[bytes] = field(default_factory=list)  # manifest of the header it came from

    @classmethod
    def new(cls, secrets: t.Sequence[bytes], passwords: t.Sequence[str], rand: t.Optional[Rand] = None) -> "Doc":
        rand = rand or os.urandom
        doc_id, key = rand(ID_LEN), rand(KEY_LEN)
        recips = wrap_recipients(key, prefix(KIND_DOC_HEADER), doc_id, secrets, passwords, rand)
        return cls(doc_id, key, recips)

    def header(self, block_ids: t.Sequence[bytes]) -> bytes:
        signed = (
            prefix(KIND_DOC_HEADER)
            + self.doc_id
            + self.recipients_raw
            + struct.pack(">H", len(block_ids))
            + b"".join(block_ids)
        )
        return signed + _tag(self.key, self.doc_id, signed)

    def _block_key(self, block_id: bytes) -> bytes:
        return hkdf(self.key, self.doc_id, INFO_BLOCK_KEY + block_id)

    def seal_block(self, plaintext: bytes, rand: t.Optional[Rand] = None) -> t.Tuple[bytes, bytes]:
        """Return (blockId, blob). The caller must list blockId in the next header()."""
        rand = rand or os.urandom
        block_id, data_iv = rand(ID_LEN), rand(IV_LEN)
        header = prefix(KIND_DOC_BLOCK) + self.doc_id + block_id + data_iv
        return block_id, header + AESGCM(self._block_key(block_id)).encrypt(data_iv, plaintext, header)

    def open_block(self, b: DocBlock) -> bytes:
        """Plaintext. Raises FormatError if the block is foreign, unlisted or modified."""
        if b.doc_id != self.doc_id:
            raise FormatError("block belongs to another document")
        if b.block_id not in self.block_ids:
            raise FormatError("block is not listed in its document header (stale or copied block)")
        try:
            return AESGCM(self._block_key(b.block_id)).decrypt(b.data_iv, b.ciphertext, b.header)
        except InvalidTag as e:
            raise FormatError("document block was modified (authentication failed)") from e


def unlock_doc(h: DocHeader, secrets: t.Sequence[bytes], passwords: t.Sequence[str]) -> t.Optional[Doc]:
    """Unwrap and verify a header. None if no credential opens it; FormatError if it was modified."""
    key = unwrap_key(h.recipients, prefix(KIND_DOC_HEADER), h.doc_id, secrets, passwords)
    if key is None:
        return None
    if not hmac.compare_digest(_tag(key, h.doc_id, h.signed), h.tag):
        raise FormatError("document header was modified (bad tag)")
    return Doc(h.doc_id, key, h.recipients_raw, list(h.block_ids))


# ---------- parsing ----------


def parse(blob: bytes) -> t.Union[Sealed, DocHeader, DocBlock]:
    r = Reader(blob)
    if r.take(len(MAGIC3)) != MAGIC3:
        raise FormatError("not a v3 texcret (bad magic)")
    version, kind, flags = r.u8(), r.u8(), r.u8()
    if version != VERSION:
        raise FormatError(f"unsupported version {version}")
    if kind not in KINDS:
        raise FormatError(f"unknown kind {kind}")
    if flags != 0:
        raise FormatError(f"unsupported flags {flags:#x}")

    if kind == KIND_SEALED:
        data_iv = r.take(IV_LEN)
        try:
            name = r.take(r.u16()).decode("utf-8")
        except UnicodeDecodeError as e:
            raise FormatError("name is not UTF-8") from e
        recips = _parse_recipients(r)
        if len(blob) - r.off < 16:
            raise FormatError("truncated")
        return Sealed(data_iv, name, recips, blob[: r.off], blob[r.off :])

    if kind == KIND_DOC_HEADER:
        doc_id = r.take(ID_LEN)
        recips = _parse_recipients(r)
        block_ids = [r.take(ID_LEN) for _ in range(r.u16())]
        signed = blob[: r.off]
        tag = r.take(TAG_LEN)
        if r.off != len(blob):
            raise FormatError("trailing bytes after document header")
        return DocHeader(doc_id, recips, block_ids, signed, tag)

    doc_id, block_id, data_iv = r.take(ID_LEN), r.take(ID_LEN), r.take(IV_LEN)
    if len(blob) - r.off < 16:
        raise FormatError("truncated")
    return DocBlock(doc_id, block_id, data_iv, blob[: r.off], blob[r.off :])
