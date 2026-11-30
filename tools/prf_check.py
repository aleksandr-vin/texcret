"""Fingerprints of a security key's hmac-secret for the test salts of public/prf-check.html."""
import hashlib, os, sys
from getpass import getpass
from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.ctap2.extensions import HmacSecretExtension
from fido2.hid import CtapHidDevice
from fido2.webauthn import PublicKeyCredentialRequestOptions

sha = lambda b: hashlib.sha256(b).digest()
fp = lambda k: sha(b"fp" + k)[:4].hex() if k else "none"
A, B = sha(b"texcret/diag/A"), sha(b"texcret/diag/B")


def main(origin, devices=None, pin=None, say=print):
    rp = origin.split("://")[1].split(":")[0]
    pins = []

    class UI(UserInteraction):
        def prompt_up(self): say("  touch the key")
        def request_pin(self, p, r):
            if not pins: pins.append(pin or getpass("PIN: "))
            return pins[0]

    devices = devices or list(CtapHidDevice.list_devices())
    if len(devices) != 1:
        sys.exit(f"{len(devices)} security keys found; plug in exactly one")
    c = Fido2Client(devices[0], client_data_collector=DefaultClientDataCollector(origin), user_interaction=UI(),
                    extensions=[HmacSecretExtension(allow_hmac_secret=True)])
    say(f"versions={c.info.versions} pin_protocols={c.info.pin_uv_protocols}")

    def get(label, ext, uv="required"):
        say(label)
        try:
            sel = c.get_assertion(PublicKeyCredentialRequestOptions(
                challenge=os.urandom(32), rp_id=rp, user_verification=uv, extensions=ext))
            for i in range(len(sel.get_assertions())):
                r = sel.get_response(i)
                x = r.client_extension_results
                p, h = getattr(x, "prf", None), getattr(x, "hmac_get_secret", None)
                o = (p.results.first, p.results.second) if p and p.results else (h.output1, h.output2) if h else (None, None)
                flags = int(r.response.authenticator_data.flags)
                say(f"  cred={sha(r.raw_id)[:8].hex()} flags={flags:#x} A={fp(o[0])} B={fp(o[1])}")
        except Exception as e:
            say(f"  {type(e).__name__}: {e}")

    get("correct (WebAuthn PRF):", {"prf": {"eval": {"first": A, "second": B}}})
    raw = lambda f: {"hmacGetSecret": {"salt1": f(A), "salt2": f(B)}}
    get("if the browser forgot the prefix and hash:", raw(lambda s: s))
    get("if it hashed without the zero byte:", raw(lambda s: sha(b"WebAuthn PRF" + s)))
    get("if it hashed without the prefix:", raw(sha))
    get("if it hashed twice:", raw(lambda s: sha(b"WebAuthn PRF\0" + sha(b"WebAuthn PRF\0" + s))))
    get("if it skipped user verification:", {"prf": {"eval": {"first": A, "second": B}}}, uv="discouraged")


if __name__ == "__main__":
    main(sys.argv[1])
