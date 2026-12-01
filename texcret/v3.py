"""Texcret format v3 (see FORMAT.md): sealed blobs, document headers and document blocks."""

import hashlib
import hmac
import os
import struct
import typing as t
from dataclasses import dataclass, field

from argon2.exceptions import HashingError
from argon2.low_level import Type as Argon2Type
from argon2.low_level import hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from . import xwing
from .constants import MAGIC3, PASSKEY_INFO

VERSION = 3
KIND_SEALED, KIND_DOC_HEADER, KIND_DOC_BLOCK = 0x01, 0x02, 0x03
KINDS = (KIND_SEALED, KIND_DOC_HEADER, KIND_DOC_BLOCK)

R_SECRET, R_PASSWORD, R_PRF, R_XWING = 0x00, 0x01, 0x02, 0x03
KDF_PBKDF2, KDF_ARGON2ID = 0x01, 0x02
PBKDF2_ITERATIONS = 200_000  # legacy: readers only (and the test-vector generator)
PBKDF2_MAX_ITERATIONS = 10_000_000
# Denial-of-service limits for readers (a hostile file could otherwise ask for hours of KDF work):
MAX_RECIPIENTS = 256
MAX_PBKDF2_WORK = 20_000_000  # sum of iterations over an object's PBKDF2 recipients
ARGON2_MAX_MEMORY_KIB = 256 * 1024
ARGON2_MAX_ITERATIONS = 16
ARGON2_MAX_PARALLELISM = 8
MAX_ARGON2_WORK = 32 * 64 * 1024 * 3  # 32 recipients at the default cost; sum of memory KiB x iterations over an object's Argon2id recipients

PREFIX_LEN = len(MAGIC3) + 3
CRED_HASH_LEN = KEY_ID_LEN = 8
ID_LEN, KEY_LEN, IV_LEN, SALT_LEN, TAG_LEN = 16, 32, 12, 16, 32
WRAPPED_LEN = KEY_LEN + 16

INFO_PRF_WRAP = b"texcret/v3/prf-wrap"
INFO_XWING_WRAP = b"texcret/v3/xwing-wrap"
INFO_HEADER_MAC = b"texcret/v3/header-mac"
INFO_BLOCK_KEY = b"texcret/v3/block-key"

Rand = t.Callable[[int], bytes]


class FormatError(ValueError):
    """Malformed, truncated, tampered or unsupported v3 data."""


class KdfError(FormatError):
    """Nothing opened, and some recipient could not even be tried (its KDF failed)."""


@dataclass(frozen=True)
class Argon2id:
    """Argon2id (v1.3) parameters of a password recipient; 32-byte output, no secret or AD."""

    memory_kib: int = 64 * 1024
    iterations: int = 3
    parallelism: int = 1

    def check(self) -> None:
        if not 1 <= self.parallelism <= ARGON2_MAX_PARALLELISM:
            raise FormatError(f"Argon2id parallelism {self.parallelism} out of range")
        if not 8 * self.parallelism <= self.memory_kib <= ARGON2_MAX_MEMORY_KIB:
            raise FormatError(f"Argon2id memory {self.memory_kib} KiB out of range")
        if not 1 <= self.iterations <= ARGON2_MAX_ITERATIONS:
            raise FormatError(f"Argon2id iterations {self.iterations} out of range")

    @property
    def work(self) -> int:
        return self.memory_kib * self.iterations


@dataclass(frozen=True)
class Pbkdf2:
    """Legacy PBKDF2-HMAC-SHA256 parameters. Writers use Argon2id; this exists to read old
    blobs and to let the vector generator reproduce the committed PBKDF2 vectors."""

    iterations: int = PBKDF2_ITERATIONS


@dataclass(frozen=True)
class PrfKey:
    """An epoch key: the WebAuthn PRF of one credential for one epoch (see FORMAT.md)."""

    cred_hash: bytes  # first 8 bytes of SHA-256(credential ID), a hint only
    epoch: int
    key: bytes = field(repr=False)
    read_only: bool = False  # the twice-hashed key of FORMAT.md: opens what some browsers wrote, never writes

    def __post_init__(self) -> None:
        if len(self.cred_hash) != CRED_HASH_LEN or len(self.key) != KEY_LEN or not 0 <= self.epoch < 2**32:
            raise ValueError("bad PRF epoch key")


def key_id(public_key: bytes) -> bytes:
    return hashlib.sha256(public_key).digest()[:KEY_ID_LEN]


@dataclass(frozen=True)
class PublicKey:
    """An X-Wing public key to encrypt for; it can't open anything."""

    key: bytes = field(repr=False)
    label: str = field(default="", compare=False)

    def __post_init__(self) -> None:
        xwing.check_public_key(self.key)

    @property
    def id(self) -> bytes:
        return key_id(self.key)


@dataclass(frozen=True)
class KemKey:
    """An X-Wing secret key (32-byte seed, derived from a credential's PRF); it only opens."""

    seed: bytes = field(repr=False)
    read_only: bool = field(default=False, compare=False)  # twice-hashed, see PrfKey
    id: bytes = field(init=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", key_id(xwing.public_key(self.seed)))


# A largeBlob secret (legacy), a PRF epoch key, an X-Wing secret key, or (writing only) a public key
Secret = t.Union[bytes, PrfKey, KemKey, PublicKey]
PasswordKdf = t.Union[Argon2id, Pbkdf2]
ARGON2_DEFAULT = Argon2id()
password_kdf: PasswordKdf = ARGON2_DEFAULT  # what writers use when not told otherwise


def prefix(kind: int) -> bytes:
    return MAGIC3 + bytes([VERSION, kind, 0])


def is_v3(blob: bytes) -> bool:
    return blob[: len(MAGIC3)] == MAGIC3


def hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def argon2id(password: str, salt: bytes, p: Argon2id) -> bytes:
    return hash_secret_raw(
        password.encode("utf-8"), salt, time_cost=p.iterations, memory_cost=p.memory_kib,
        parallelism=p.parallelism, hash_len=KEY_LEN, type=Argon2Type.ID, version=19,
    )


def password_wrap_key(password: str, salt: bytes, kdf: PasswordKdf) -> bytes:
    if isinstance(kdf, Argon2id):
        return argon2id(password, salt, kdf)
    return pbkdf2(password, salt, kdf.iterations)


def _kdf_params(kdf: PasswordKdf) -> bytes:
    if isinstance(kdf, Argon2id):
        kdf.check()
        return struct.pack(">BIIB", KDF_ARGON2ID, kdf.memory_kib, kdf.iterations, kdf.parallelism)
    return struct.pack(">BI", KDF_PBKDF2, kdf.iterations)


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
    kdf: t.Optional[PasswordKdf] = None  # password recipients only
    cred_hash: bytes = b""  # PRF recipients only
    epoch: t.Optional[int] = None  # PRF recipients only
    key_id: bytes = b""  # X-Wing recipients only
    kem_ct: bytes = b""  # X-Wing recipients only
    supported: bool = False

    @property
    def pbkdf2_work(self) -> int:
        return self.kdf.iterations if isinstance(self.kdf, Pbkdf2) else 0

    @property
    def argon2_work(self) -> int:
        return self.kdf.work if isinstance(self.kdf, Argon2id) else 0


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
        keys = SALT_LEN + IV_LEN + WRAPPED_LEN
        if kdf == KDF_PBKDF2:
            if length != 1 + 4 + keys:
                raise FormatError("bad password recipient length")
            rec.kdf = Pbkdf2(body.u32())
            if not 1 <= rec.kdf.iterations <= PBKDF2_MAX_ITERATIONS:
                raise FormatError(f"PBKDF2 iterations {rec.kdf.iterations} out of range")
        elif kdf == KDF_ARGON2ID:
            if length != 1 + 9 + keys:
                raise FormatError("bad password recipient length")
            rec.kdf = Argon2id(body.u32(), body.u32(), body.u8())
            rec.kdf.check()
        else:
            return rec  # unknown KDF: skip
    elif rtype == R_PRF:
        if length != CRED_HASH_LEN + 4 + SALT_LEN + IV_LEN + WRAPPED_LEN:
            raise FormatError("bad PRF recipient length")
        rec.cred_hash, rec.epoch = body.take(CRED_HASH_LEN), body.u32()
    elif rtype == R_XWING:
        if length != KEY_ID_LEN + xwing.CT_LEN + IV_LEN + WRAPPED_LEN:
            raise FormatError("bad X-Wing recipient length")
        rec.key_id, rec.kem_ct = body.take(KEY_ID_LEN), body.take(xwing.CT_LEN)
        rec.wrap_iv, rec.wrapped_key, rec.supported = body.take(IV_LEN), body.take(WRAPPED_LEN), True
        return rec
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
    if sum(x.pbkdf2_work for x in recips) > MAX_PBKDF2_WORK:
        raise FormatError("password recipients need too much PBKDF2 work")
    if sum(x.argon2_work for x in recips) > MAX_ARGON2_WORK:
        raise FormatError("password recipients need too much Argon2id work")
    return recips


def _wrap_aad(pfx: bytes, context: bytes, index: int, rtype: int) -> bytes:
    return pfx + context + struct.pack(">HB", index, rtype)


def _typed_secrets(secrets: t.Iterable[Secret], kem_type: type) -> t.List[t.Tuple[int, Secret]]:
    """largeBlob secrets, PRF keys, then X-Wing keys of `kem_type`, without duplicates."""
    uniq = list(dict.fromkeys(secrets))
    return [
        (rtype, s)
        for rtype, cls in ((R_SECRET, bytes), (R_PRF, PrfKey), (R_XWING, kem_type))
        for s in uniq
        if isinstance(s, cls)
    ]


def _xwing_wrap_key(ss: bytes, ct: bytes, kid: bytes) -> bytes:
    return hkdf(ss, hashlib.sha256(ct).digest(), INFO_XWING_WRAP + kid)


def _secret_wrap_key(secret: Secret, salt: bytes) -> bytes:
    if isinstance(secret, PrfKey):
        return hkdf(secret.key, salt, INFO_PRF_WRAP)
    return hkdf(secret, salt, PASSKEY_INFO)


def wrap_recipients(
    key: bytes,
    pfx: bytes,
    context: bytes,
    secrets: t.Sequence[Secret],
    passwords: t.Sequence[str],
    rand: Rand,
    kdf: t.Optional[PasswordKdf] = None,
) -> bytes:
    """Wrap `key` for every secret, then every password; return recipCount|records."""
    kdf = kdf or password_kdf
    passwords = list(dict.fromkeys(passwords))
    creds = _typed_secrets(secrets, PublicKey) + [(R_PASSWORD, p) for p in passwords]
    if not creds:
        raise ValueError("no secrets or passwords to encrypt for (the result could never be opened)")
    if len(creds) > MAX_RECIPIENTS:
        raise ValueError(f"at most {MAX_RECIPIENTS} recipients")
    if "" in passwords:
        raise ValueError("a password is empty")
    # Never write what readers refuse to open: check the limits before any KDF work.
    if isinstance(kdf, Argon2id):
        kdf.check()
        work, limit = kdf.work, MAX_ARGON2_WORK
    else:
        work, limit = kdf.iterations, MAX_PBKDF2_WORK
    if work * len(passwords) > limit:
        raise ValueError(f"too many passwords ({len(passwords)}): at most {limit // work} with these KDF parameters")
    if any(isinstance(c, PrfKey) and c.read_only for _, c in creds):
        raise ValueError("a read-only PRF key can't be a recipient")
    out = [struct.pack(">H", len(creds))]
    for i, (rtype, cred) in enumerate(creds):
        aad = _wrap_aad(pfx, context, i, rtype)
        if rtype == R_XWING:
            wrap_iv = rand(IV_LEN)
            ss, ct = xwing.encapsulate(cred.key)
            wrapped = AESGCM(_xwing_wrap_key(ss, ct, cred.id)).encrypt(wrap_iv, key, aad)
            body = cred.id + ct + wrap_iv + wrapped
            out.append(struct.pack(">BH", rtype, len(body)) + body)
            continue
        salt, wrap_iv = rand(SALT_LEN), rand(IV_LEN)
        if rtype != R_PASSWORD:
            wrapped = AESGCM(_secret_wrap_key(cred, salt)).encrypt(wrap_iv, key, aad)
            hint = cred.cred_hash + struct.pack(">I", cred.epoch) if rtype == R_PRF else b""
            body = hint + salt + wrap_iv + wrapped
        else:
            wrapped = AESGCM(password_wrap_key(cred, salt, kdf)).encrypt(wrap_iv, key, aad)
            body = _kdf_params(kdf) + salt + wrap_iv + wrapped
        out.append(struct.pack(">BH", rtype, len(body)) + body)
    return b"".join(out)


def unwrap_key(
    recips: t.Sequence[Recipient],
    pfx: bytes,
    context: bytes,
    secrets: t.Sequence[Secret],
    passwords: t.Sequence[str],
) -> t.Optional[bytes]:
    """The key from the first recipient any secret/password opens (secrets first), else None.

    A recipient whose KDF fails (out of memory, say) doesn't stop the others from being tried;
    if nothing else opens, that failure is raised as KdfError.
    """
    failed: t.Optional[BaseException] = None
    attempts = _typed_secrets(secrets, KemKey) + [(R_PASSWORD, p) for p in passwords]
    for rtype, cred in attempts:
        for i, r in enumerate(recips):
            if not r.supported or r.type != rtype:
                continue
            try:
                if rtype == R_XWING:
                    if r.key_id != cred.id:
                        continue  # for another key; no need to decapsulate
                    wk = _xwing_wrap_key(xwing.decapsulate(r.kem_ct, cred.seed), r.kem_ct, r.key_id)
                elif rtype == R_PASSWORD:
                    wk = password_wrap_key(cred, r.salt, r.kdf)
                else:
                    wk = _secret_wrap_key(cred, r.salt)
            except (HashingError, MemoryError, UnicodeEncodeError) as e:
                failed = e
                continue
            except ValueError:  # a junk X-Wing ciphertext
                continue
            try:
                return AESGCM(wk).decrypt(r.wrap_iv, r.wrapped_key, _wrap_aad(pfx, context, i, rtype))
            except InvalidTag:
                continue
    if failed is not None:
        # the type name only: a UnicodeEncodeError's text would quote the password
        raise KdfError(f"a password recipient could not be tried ({type(failed).__name__})") from None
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
    plaintext: bytes,
    name: str,
    secrets: t.Sequence[Secret],
    passwords: t.Sequence[str],
    rand: t.Optional[Rand] = None,
    kdf: t.Optional[PasswordKdf] = None,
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
        + wrap_recipients(key, pfx, data_iv, secrets, passwords, rand, kdf)
    )
    return header + AESGCM(key).encrypt(data_iv, plaintext, header)


def open_sealed(s: Sealed, secrets: t.Sequence[Secret], passwords: t.Sequence[str]) -> t.Optional[bytes]:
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
    def new(
        cls,
        secrets: t.Sequence[Secret],
        passwords: t.Sequence[str],
        rand: t.Optional[Rand] = None,
        kdf: t.Optional[PasswordKdf] = None,
    ) -> "Doc":
        rand = rand or os.urandom
        doc_id, key = rand(ID_LEN), rand(KEY_LEN)
        recips = wrap_recipients(key, prefix(KIND_DOC_HEADER), doc_id, secrets, passwords, rand, kdf)
        return cls(doc_id, key, recips)

    def header(self, block_ids: t.Sequence[bytes]) -> bytes:
        if len(block_ids) > 0xFFFF:
            raise ValueError("more than 65535 blocks in a document")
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


def unlock_doc(h: DocHeader, secrets: t.Sequence[Secret], passwords: t.Sequence[str]) -> t.Optional[Doc]:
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
