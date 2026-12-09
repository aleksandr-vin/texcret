import base64
from getpass import getpass
import json
import os
import stat
import struct
import tempfile
import typing as t
from dataclasses import dataclass

import typer
from rich import print

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .constants import (
    STATE_DIR,
    STATE_FILE,
    MAGIC2,
    PASSKEY_INFO,
    DATA_IV_LEN,
    SALT_LEN,
    WRAP_IV_LEN,
)
from . import prf, v3
from .pinentry import call_pinentry_getpin, clear_pinentry_external_cache, PinentryError


def _warn_if_loose(path, max_mode: int) -> None:
    """Warn (don't fix) if path is group/other accessible beyond max_mode."""
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        return
    if mode & ~max_mode:
        typer.secho(
            f"Warning: {path} has permissions {mode:o}, expected {max_mode:o} or stricter "
            f"(run: chmod {max_mode:o} {path})",
            fg="yellow",
            err=True,
        )


def check_state_permissions() -> None:
    _warn_if_loose(STATE_DIR, 0o700)
    _warn_if_loose(STATE_FILE, 0o600)


def load_full_state() -> dict:
    check_state_permissions()
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text())
    return {}


def load_state(origin: str | None) -> dict:
    return load_full_state().get(origin, {}).copy()


def save_state(origin, d: dict):
    all = load_full_state()
    all[origin] = d
    # Atomic write: a crash never leaves a truncated secrets.json, and the file
    # is created 0600 (mkstemp) before any content is written.
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".secrets.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(all, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, STATE_FILE)
    except BaseException:
        os.unlink(tmp)
        raise


def ensure_state(origin):
    st = load_state(origin)
    if "secrets" not in st:
        st["secrets"] = []
    return st


# ---------- Derivation (wrap keys) ----------
def derive_wrapkey_from_passkey(secret32: bytes, salt16: bytes) -> AESGCM:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt16, info=PASSKEY_INFO)
    return AESGCM(hkdf.derive(secret32))


def derive_wrapkey_from_password(password: str, salt16: bytes) -> AESGCM:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt16, iterations=200_000
    )
    return AESGCM(kdf.derive(password.encode("utf-8")))


# ---------- Header v2 ----------
@dataclass
class Recipient:
    salt: bytes
    wrap_iv: bytes
    wrapped_key: bytes


def make_header_v2(data_iv: bytes, name: str, recips: t.List[Recipient]) -> bytes:
    name_utf8 = name.encode("utf-8")
    parts = [
        MAGIC2,
        data_iv,
        struct.pack(">H", len(name_utf8)),
        name_utf8,
        struct.pack(">H", len(recips)),
    ]
    for r in recips:
        parts.extend(
            [r.salt, r.wrap_iv, struct.pack(">H", len(r.wrapped_key)), r.wrapped_key]
        )
    return b"".join(parts)


@dataclass
class ParsedHeaderV2:
    data_iv: bytes
    name: str
    recipients: t.List[Recipient]
    body_off: int


def parse_header_v2(blob: bytes) -> ParsedHeaderV2:
    if len(blob) < 6 or blob[:6] != MAGIC2:
        raise ValueError("Not a YKLB2 file (bad magic).")
    r = v3.Reader(blob, 6)  # raises v3.FormatError (a ValueError) on truncation
    data_iv = r.take(DATA_IV_LEN)
    name = r.take(r.u16()).decode("utf-8")  # UnicodeDecodeError is a ValueError too
    recips: t.List[Recipient] = []
    for _ in range(r.u16()):
        salt, wrap_iv = r.take(SALT_LEN), r.take(WRAP_IV_LEN)
        recips.append(Recipient(salt, wrap_iv, r.take(r.u16())))
    return ParsedHeaderV2(data_iv, name, recips, r.off)


# ---------- State helpers ----------
def list_state_secrets(origin) -> str:
    return ensure_state(origin)["secrets"]


def unwrap_data_key(
    hdr: "ParsedHeaderV2", secrets: t.Sequence[bytes] = (), passwords: t.Sequence[str] = ()
) -> t.Optional[bytes]:
    """Return the data key from the first recipient any secret/password opens, else None.

    Secrets are tried before passwords (cheap HKDF before slow PBKDF2), and the
    search stops at the first success.
    """
    candidates = [lambda salt, s=s: derive_wrapkey_from_passkey(s, salt) for s in secrets if isinstance(s, bytes)]
    candidates += [lambda salt, p=p: derive_wrapkey_from_password(p, salt) for p in passwords]
    for wrapkey_for in candidates:
        for r in hdr.recipients:
            try:
                return wrapkey_for(r.salt).decrypt(r.wrap_iv, r.wrapped_key, None)
            except InvalidTag:
                continue
    return None


def open_blob(
    blob: bytes, secrets: t.Sequence[bytes] = (), passwords: t.Sequence[str] = ()
) -> t.Optional[t.Tuple[str, bytes]]:
    """(name, plaintext) of a v2 or v3 sealed blob, or None if no credential opens it.

    Raises ValueError for malformed or modified data, and for v3 document
    headers/blocks, which need their document (see texcret.commands.detexcret).
    """
    if v3.is_v3(blob):
        obj = v3.parse(blob)
        if not isinstance(obj, v3.Sealed):
            raise v3.FormatError("a document header/block can't be opened on its own")
        pt = v3.open_sealed(obj, secrets, passwords)
        return None if pt is None else (obj.name, pt)
    hdr = parse_header_v2(blob)
    key = unwrap_data_key(hdr, secrets, passwords)
    if key is None:
        return None
    try:
        return hdr.name, AESGCM(key).decrypt(hdr.data_iv, blob[hdr.body_off :], None)
    except InvalidTag as e:
        raise ValueError("v2 texcret was modified (authentication failed)") from e


def decrypt_with_passwords(blob: bytes, pwds: list[str]) -> bytes:
    """Decrypt a v2 or v3 sealed blob with passwords."""
    try:
        res = open_blob(blob, passwords=pwds)
    except ValueError as e:
        typer.secho(f"Decrypt failed: {e}", fg="red")
        return
    if res is None:
        typer.secho("Failed to unwrap key (no matching password).", fg="red")
        return
    name, pt = res
    print(f"[green]✓[/green] Decrypted with password: {name!r}")
    return pt


def open_storage(origin, pwds):
    secrets = list_state_secrets(origin)
    if not secrets:
        print(
            f"[yellow]No secrets stored for origin {origin}. Load secrets first.[/yellow]"
        )
        return {}
    blob = base64.decodebytes(secrets.encode(encoding="utf-8"))
    data = decrypt_with_passwords(blob, pwds)
    if data is None:
        typer.secho("No secrets opened", fg="red")
        return {}
    storage = json.loads(data)
    storage_secretsB64 = storage["secretsB64"]
    storage_passwords = storage["passwords"]
    print(f"{len(storage_secretsB64)} secrets decrypted")
    print(f"{len(storage.get('prf', []))} PRF epoch keys decrypted")
    print(f"{len(storage_passwords)} passwords decrypted")
    return storage


def ask_passwords(
    origin: str,
    password: list[str] | None,
    allow_external_password_cache: bool,
    reset_external_cache: bool,
    kind: str = "",
) -> t.List[str]:
    """The passwords given on the command line, asking for every '-'."""
    pwds: t.List[str] = []
    for i, p in enumerate(password or [], start=1):
        if p == "-":
            try:
                cache_key_info = f"texcrets-{origin}-{kind}{i}"
                if reset_external_cache:
                    clear_pinentry_external_cache(cache_key_info)
                pwd = call_pinentry_getpin(
                    f"Enter {kind}password:",
                    desc=f"{kind}password #{i}".capitalize(),
                    title="Texcret",
                    allow_external_password_cache=allow_external_password_cache,
                    cache_key_info=cache_key_info,
                )
            except FileNotFoundError:
                pwd = getpass(f"Enter {kind}password #{i}: ")
            except PinentryError as err:
                typer.secho(str(err), fg="red")
                raise typer.Abort(11) from err
            pwds.append(pwd)
        else:
            pwds.append(p)
    return pwds


RP_ID_OPTION = typer.Option(
    None, "--rp-id", help="RP ID of the security key's credentials: the origin's host name (default), or a domain above it"
)


def prep_secrets(
    origin: str,
    password: list[str] | None,
    use_arg_passwords: bool,
    force_secrets: bool,
    allow_external_password_cache: bool,
    reset_external_cache: bool,
    security_key: bool = False,
    epochs: prf.Epochs = {prf.DEFAULT_EPOCH: None},
    kem: bool = False,
    rp_id: str | None = None,
):
    pwds = ask_passwords(origin, password, allow_external_password_cache, reset_external_cache)

    storage = open_storage(origin, pwds)
    if storage == {} and allow_external_password_cache:
        print(
            "[blue](It could be that a password obtained from cache was wrong or outdated, "
            "try resetting the cache with [cyan bold]--reset-external-cache[/cyan bold])[/blue]"
        )
    # --security-key needs no storage, but storage that exists and doesn't open (a mistyped password)
    # still stops: its recipients would silently be left out.
    nothing_stored = not list_state_secrets(origin)
    if storage == {} and force_secrets and not (security_key and nothing_stored):
        typer.secho("Can't proceed without secrets.", fg="red")
        raise typer.Abort(11)
    storage_secrets = [
        base64.decodebytes(s.encode(encoding="utf-8"))
        for s in storage.get("secretsB64", [])
    ]
    try:
        storage_secrets += [
            v3.PrfKey(base64.b64decode(k["credHashB64"]), k["epoch"], base64.b64decode(k["keyB64"]), read_only)
            for name, read_only in (("prf", False), ("prfReadOnly", True))
            for k in storage.get(name, [])
        ]
    except (ValueError, TypeError, KeyError):
        typer.secho("The stored PRF keys are damaged; load the secrets again.", fg="red")
        raise typer.Exit(11) from None
    if security_key:
        try:
            storage_secrets += prf.read_security_key(origin, epochs, kem=kem, rp_id=rp_id)
        except prf.PrfError as e:
            typer.secho(str(e), fg="red")
            raise typer.Exit(11) from None
    storage_secrets = list(dict.fromkeys(storage_secrets))
    used_passwords = storage.get("passwords", [])

    if pwds and storage == {} and not use_arg_passwords:
        typer.secho(
            "WARNING: the given password(s) opened nothing and are not used as recipients "
            "(--arg-passwords makes them recipients).",
            fg="yellow",
        )
    if use_arg_passwords:
        used_passwords = list(dict.fromkeys(used_passwords + pwds))
    else:
        used_passwords = list(dict.fromkeys(p for p in used_passwords if p not in pwds))

    return (storage_secrets, used_passwords)


def has_blocks(regex, in_path):
    """Check if file has texcret or texcreted blocks."""
    # Read the file
    text = in_path.read_text(encoding="utf-8")
    return regex.search(text) is not None
