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
MAX_EPOCHS = 8  # two per touch: a hostile file must not ask for dozens of touches


class PrfError(ValueError):
    """The security key could not give an epoch key."""


def epoch_salt(epoch: int) -> bytes:
    return hashlib.sha256(b"texcret/epoch/%d" % epoch).digest()


def cred_hash(credential_id: bytes) -> bytes:
    return hashlib.sha256(credential_id).digest()[: v3.CRED_HASH_LEN]


def epochs_in(blobs: t.Iterable[bytes]) -> t.Set[int]:
    """The epochs of every PRF recipient in these v3 objects (anything else is ignored)."""
    out: t.Set[int] = set()
    for blob in blobs:
        try:
            obj = v3.parse(blob)
        except ValueError:
            continue
        out |= {r.epoch for r in getattr(obj, "recipients", []) if r.epoch is not None}
    return out


def writers(
    secrets: t.Sequence[v3.Secret], epoch: int, warn: t.Callable[[str], None] = lambda m: None
) -> t.List[v3.Secret]:
    """The secrets new content is encrypted for: PRF keys of the current epoch.

    largeBlob secrets are read-only since #5, and PRF keys of other epochs are only for reading.
    """
    out = [s for s in secrets if isinstance(s, v3.PrfKey) and s.epoch == epoch]
    legacy = sum(not isinstance(s, v3.PrfKey) for s in secrets)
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


def _connect(origin: str, pin: t.Callable[[], str], say: t.Callable[[str], None]):  # pragma: no cover (hardware)
    from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
    from fido2.ctap2.extensions import HmacSecretExtension
    from fido2.hid import CtapHidDevice

    class Interaction(UserInteraction):
        def prompt_up(self):
            say("Touch your security key.")

        def request_pin(self, permissions, rp_id):
            return pin()

        def request_uv(self, permissions, rp_id):
            return True

    devices = list(CtapHidDevice.list_devices())
    if len(devices) != 1:
        raise PrfError(f"{len(devices)} security keys found; plug in exactly one")
    return Fido2Client(
        devices[0],
        client_data_collector=DefaultClientDataCollector(origin),
        user_interaction=Interaction(),
        extensions=[HmacSecretExtension()],
    )


def read_security_key(
    origin: str,
    epochs: t.Iterable[int],
    client: t.Any = None,
    say: t.Callable[[str], None] = print,
) -> t.List[v3.PrfKey]:
    """Epoch keys of this origin's PRF credentials on the plugged-in security key (PIN and touch)."""
    from fido2.client import ClientError
    from fido2.ctap import CtapError
    from fido2.webauthn import PublicKeyCredentialDescriptor, PublicKeyCredentialRequestOptions

    epochs = sorted(set(epochs))
    if len(epochs) > MAX_EPOCHS:
        raise PrfError(f"{len(epochs)} epochs needed, at most {MAX_EPOCHS} at once")
    rp_id = urlparse(origin).hostname
    if not rp_id:
        raise PrfError(f"not an origin: {origin!r}")
    keys: t.List[v3.PrfKey] = []
    allow: t.Optional[t.List[t.Any]] = None
    try:
        ask_pin = lru_cache(maxsize=1)(lambda: getpass("Security key PIN: "))  # once for all touches
        client = client or _connect(origin, ask_pin, say)
        for i in range(0, len(epochs), 2):
            pair = epochs[i : i + 2]
            salts = dict(zip(("first", "second"), map(epoch_salt, pair)))
            selection = client.get_assertion(
                PublicKeyCredentialRequestOptions(
                    challenge=os.urandom(32),
                    rp_id=rp_id,
                    allow_credentials=allow,
                    user_verification="required",
                    extensions={"prf": {"eval": salts}},
                )
            )
            found = []
            # every credential of this origin on the key; ones without PRF (largeBlob era) give nothing
            for n in range(len(selection.get_assertions())):
                resp = selection.get_response(n)
                # attributes, not mapping access: that one gives base64 text
                out = getattr(resp.client_extension_results, "prf", None)
                results = out and out.results
                got = [getattr(results, name, None) for name in salts]
                if not all(got):
                    continue
                found.append(resp.raw_id)
                keys += [v3.PrfKey(cred_hash(resp.raw_id), e, bytes(k)) for e, k in zip(pair, got)]
            if not found:
                raise PrfError("no PRF credential for this origin on the key; register one on the bridge page")
            allow = [PublicKeyCredentialDescriptor(type="public-key", id=c) for c in found]
    except (ClientError, CtapError, OSError) as e:
        raise PrfError(f"security key: {e}") from None
    return keys
