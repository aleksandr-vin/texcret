"""WebAuthn PRF epoch keys (#5): which epochs a file needs, and reading them from a security key.

KEK_N = PRF(credential, SHA-256("texcret/epoch/" || N)), N in decimal. The browser gets it through
navigator.credentials, the CLI straight from a security key (CTAP2 hmac-secret). Both ask for user
verification, and both apply the WebAuthn PRF prefix to the salt, so they get the same key.
"""

import hashlib
import os
import typing as t
from functools import lru_cache
from getpass import getpass
from urllib.parse import urlparse

from . import v3

DEFAULT_EPOCH = 1
MAX_EPOCHS = 8  # one per touch: a hostile file must not ask for dozens of touches


NO_PRF = "no PRF credential for this origin on the key; register one on the bridge page"


class PrfError(ValueError):
    """The security key could not give an epoch key."""


def epoch_salt(epoch: int) -> bytes:
    return hashlib.sha256(b"texcret/epoch/%d" % epoch).digest()


def twice_hashed_salt(epoch: int) -> bytes:
    """What gives a correct client the key of one that applies the WebAuthn PRF prefix and hash twice
    (Safari 26.4 and Orion on macOS, for security keys; see the README)."""
    return hashlib.sha256(b"WebAuthn PRF\0" + epoch_salt(epoch)).digest()


def kem_salts() -> t.Dict[str, bytes]:
    """PRF inputs for a credential's X-Wing seed, and for the one a double-hashing browser got."""
    salt = hashlib.sha256(b"texcret/kem/v1").digest()
    return {"first": salt, "second": hashlib.sha256(b"WebAuthn PRF\0" + salt).digest()}


def needs_kem(blobs: t.Iterable[bytes]) -> bool:
    """Whether some v3 object here has an X-Wing recipient."""
    for blob in blobs:
        try:
            obj = v3.parse(blob)
        except ValueError:
            continue
        if any(r.key_id for r in getattr(obj, "recipients", [])):
            return True
    return False


def cred_hash(credential_id: bytes) -> bytes:
    return hashlib.sha256(credential_id).digest()[: v3.CRED_HASH_LEN]


# Epoch -> hashes of the credentials that need it (None: wanted from any credential).
Epochs = t.Mapping[int, t.Optional[t.Set[bytes]]]


def epochs_in(blobs: t.Iterable[bytes]) -> t.Dict[int, t.Set[bytes]]:
    """The epochs of every PRF recipient in these v3 objects (anything else is ignored)."""
    out: t.Dict[int, t.Set[bytes]] = {}
    for blob in blobs:
        try:
            obj = v3.parse(blob)
        except ValueError:
            continue
        for r in getattr(obj, "recipients", []):
            if r.epoch is not None:
                out.setdefault(r.epoch, set()).add(r.cred_hash)
    return out


def writers(
    secrets: t.Sequence[v3.Secret], epoch: int, warn: t.Callable[[str], None] = lambda m: None
) -> t.List[v3.Secret]:
    """The secrets new content is encrypted for: PRF keys of the current epoch (public keys come from
    a recipients file, not from here).

    largeBlob secrets are read-only since #5, and PRF keys of other epochs are only for reading.
    """
    out = [s for s in secrets if isinstance(s, v3.PrfKey) and s.epoch == epoch and not s.read_only]
    legacy = sum(isinstance(s, bytes) for s in secrets)
    if legacy:
        warn(
            f"WARNING: {legacy} largeBlob secret(s) are read-only now and will NOT open what is encrypted here. "
            "Register a PRF credential for that key on the bridge page."
        )
    have = {s.cred_hash for s in out}
    stale = {s.cred_hash for s in secrets if isinstance(s, v3.PrfKey)} - have
    if stale:
        warn(
            f"WARNING: {len(stale)} loaded credential(s) have no key for epoch {epoch} "
            "and will NOT open what is encrypted here."
        )
    return out


# ---------- security keys ----------


def _explain(e: BaseException) -> str:
    """A CTAP or client error in words (ClientError's own text is a raw tuple)."""
    from fido2.ctap import CtapError

    cause = getattr(e, "cause", None)
    code = getattr(cause if isinstance(cause, CtapError) else e, "code", None)
    E = CtapError.ERR
    texts = {
        E.PIN_INVALID: "wrong PIN",
        E.PIN_BLOCKED: "the PIN is blocked",
        E.PIN_AUTH_BLOCKED: "too many wrong PINs; unplug the key and try again",
        E.PIN_NOT_SET: "the key has no PIN; set one first",
        E.NO_CREDENTIALS: "no credential for this origin on the key; register one on the bridge page",
        E.OPERATION_DENIED: "not confirmed on the key",
        E.USER_ACTION_TIMEOUT: "timed out waiting for a touch",
    }
    if isinstance(code, E):
        return texts.get(code, code.name)
    name = getattr(code, "name", None)
    if name == "DEVICE_INELIGIBLE":
        return texts[E.NO_CREDENTIALS]
    if name:
        return " ".join(filter(None, [name, str(cause or "")]))
    return f"{type(e).__name__}: {e}"


def _devices() -> t.List[t.Any]:
    from fido2.hid import CtapHidDevice

    return list(CtapHidDevice.list_devices())


def _client(device, origin: str, pin: t.Callable[[], str], say: t.Callable[[str], None]):
    from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
    from fido2.ctap2.extensions import HmacSecretExtension

    class Interaction(UserInteraction):
        def prompt_up(self):
            say("Touch your security key.")

        def request_pin(self, permissions, rp_id):
            return pin()

        def request_uv(self, permissions, rp_id):
            return True

    return Fido2Client(
        device,
        client_data_collector=DefaultClientDataCollector(origin),
        user_interaction=Interaction(),
        extensions=[HmacSecretExtension()],
    )


def _evaluate(client, rp_id: str, salts: t.Dict[str, bytes]) -> t.List[t.Tuple[bytes, bytes, bytes]]:
    """One touch: (credential ID, first, second result) of every PRF credential of this RP."""
    from fido2.webauthn import PublicKeyCredentialRequestOptions

    # No allow list, even for later touches: with one, CTAP answers for a single credential.
    selection = client.get_assertion(
        PublicKeyCredentialRequestOptions(
            challenge=os.urandom(32),
            rp_id=rp_id,
            user_verification="required",
            extensions={"prf": {"eval": salts}},
        )
    )
    found = []
    for n in range(len(selection.get_assertions())):
        resp = selection.get_response(n)
        # attributes, not mapping access: that one gives base64 text
        out = getattr(resp.client_extension_results, "prf", None)
        results = out and out.results
        if results:  # credentials without PRF (largeBlob era) give nothing
            found.append((resp.raw_id, bytes(results.first), bytes(results.second)))
    return found


def _epoch_keys(client, rp_id: str, epoch: int) -> t.List[v3.PrfKey]:
    """An epoch's key and its read-only twice-hashed one, for every credential."""
    salts = {"first": epoch_salt(epoch), "second": twice_hashed_salt(epoch)}
    keys = []
    for cid, key, twice in _evaluate(client, rp_id, salts):
        keys += [v3.PrfKey(cred_hash(cid), epoch, key), v3.PrfKey(cred_hash(cid), epoch, twice, read_only=True)]
    return keys


def read_security_key(
    origin: str,
    epochs: Epochs,
    say: t.Callable[[str], None] = print,
    kem: bool = False,
    rp_id: t.Optional[str] = None,
) -> t.List[v3.Secret]:
    """Epoch keys of this origin's PRF credentials on the plugged-in security key (PIN and touch), and
    with `kem` their X-Wing secret keys (one more touch). `rp_id`: the host name, or a domain above it
    (a page with data-texcret-rp-id)."""
    url = urlparse(origin)
    host = url.hostname
    if not host or (url.scheme != "https" and host != "localhost"):
        raise PrfError(f"not an https origin: {origin!r}")
    if rp_id is None:
        rp_id = host
    if rp_id != host and not host.endswith("." + rp_id):
        raise PrfError(f"RP ID {rp_id!r} is not {host} or a domain above it")
    ask_pin = lru_cache(maxsize=1)(lambda: getpass("Security key PIN: "))  # once for all touches
    keys: t.List[v3.PrfKey] = []
    kem_keys: t.List[v3.KemKey] = []
    devices: t.List[t.Any] = []
    try:
        devices = _devices()
        if len(devices) != 1:
            hint = " (on Windows, run as administrator)" if os.name == "nt" and not devices else ""
            raise PrfError(f"{len(devices)} security keys found; plug in exactly one{hint}")
        client = _client(devices[0], origin, ask_pin, say)
        # Epochs wanted from any credential first. After the first touch we know the credentials, so
        # epochs no file uses with them (junk in a hostile file, say) cost nothing.
        todo = sorted(epochs, key=lambda e: (epochs[e] is not None, e))
        while todo:
            keys += _epoch_keys(client, rp_id, todo.pop(0))
            mine = {k.cred_hash for k in keys}
            if not mine:
                raise PrfError(NO_PRF)
            todo = [e for e in todo if epochs[e] is None or epochs[e] & mine]
            room = MAX_EPOCHS - len({k.epoch for k in keys})
            if len(todo) > room:
                say(f"Warning: {len(todo) - room} epoch(s) skipped; at most {MAX_EPOCHS} are read at once.")
                todo = todo[:room]
        if kem:
            try:
                seeds = _evaluate(client, rp_id, kem_salts())
                kem_keys = [v3.KemKey(s, read_only=twice) for _, *pair in seeds for s, twice in zip(pair, (False, True))]
            except Exception as e:
                if not keys:
                    raise
                say(f"Warning: X-Wing key not read ({_explain(e)}); going on with the epoch keys.")
                seeds = []
            if not seeds and not keys:
                raise PrfError(NO_PRF)
    except PrfError:
        raise
    except Exception as e:  # fido2 and the OS raise many types, and none should end in a traceback
        raise PrfError(f"security key: {_explain(e)}") from None
    finally:
        for d in devices:
            if hasattr(d, "close"):
                d.close()
    return [*keys, *kem_keys]
