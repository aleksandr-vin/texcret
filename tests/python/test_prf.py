"""WebAuthn PRF recipients (#5): writers, epochs, storage, and reading a security key (mocked)."""

import base64
import hashlib
import importlib
import json
import os

import pytest
from fido2.client import ClientError
from fido2.ctap2 import extensions as fido_ext
from fido2.webauthn import AuthenticationExtensionsClientOutputs
from typer.testing import CliRunner

from texcret import blocks, prf, utils, v3
from texcret.cli import app

enc_cmd = importlib.import_module("texcret.commands.encrypt")
dec_cmd = importlib.import_module("texcret.commands.decrypt")
tx_cmd = importlib.import_module("texcret.commands.texcret")
detx_cmd = importlib.import_module("texcret.commands.detexcret")
runner = CliRunner()


def key(epoch=1, cred=b"cred-one"):
    return v3.PrfKey(cred, epoch, os.urandom(32))


def test_epoch_salt_is_the_documented_one():
    assert prf.epoch_salt(12) == hashlib.sha256(b"texcret/epoch/12").digest()


def test_fido2_applies_the_webauthn_prf_prefix():
    """What makes the CLI and the browser get the same key from the same credential."""
    salt = prf.epoch_salt(1)
    assert fido_ext._prf_salt(salt) == hashlib.sha256(b"WebAuthn PRF\0" + salt).digest()


def test_key_is_not_in_repr():
    k = key()
    assert k.key.hex() not in repr(k) and repr(k.key) not in repr(k)


@pytest.mark.parametrize("args", [(b"short", 1, b"k" * 32), (b"c" * 8, 1, b"k" * 31), (b"c" * 8, 2**32, b"k" * 32)])
def test_bad_keys_are_refused(args):
    with pytest.raises(ValueError):
        v3.PrfKey(*args)


# ---------- writers ----------


def test_writers_use_only_the_current_epoch_and_never_largeblob():
    said = []
    a1, a2, b1 = key(1), key(2), key(1, b"cred-two")
    assert prf.writers([b"s" * 32, a1, a2, b1], 2, said.append) == [a2]
    assert any("1 largeBlob secret(s) are read-only" in m for m in said)
    assert any("1 loaded credential(s) have no key for epoch 2" in m for m in said)
    said.clear()
    assert prf.writers([a1, b1], 1, said.append) == [a1, b1] and said == []


@pytest.mark.parametrize("mod,cmd,suffix", [(enc_cmd, "encrypt", ".enc"), (tx_cmd, "texcret", ".texcreted")])
def test_cli_refuses_to_write_for_largeblob_only(tmp_path, monkeypatch, mod, cmd, suffix):
    f = tmp_path / "a.md"
    f.write_text("{% texcret %}x{% endtexcret %}")
    monkeypatch.setattr(mod, "prep_secrets", lambda *a, **k: ([b"s" * 32], []))
    r = runner.invoke(app, [cmd, str(f)])
    assert r.exit_code in (11, 13), r.output
    assert "read-only now" in r.output
    assert not (tmp_path / f"a.md{suffix}").exists()


def test_cli_largeblob_still_opens_an_old_header_and_adds_to_it(tmp_path, monkeypatch):
    f, old = tmp_path / "a.md", os.urandom(32)
    f.write_text("{% texcret %}one{% endtexcret %}")
    tx_cmd.process_texcret_blocks(f, f, [old], [], pretty=True)
    f.write_text(f.read_text() + "{% texcret %}two{% endtexcret %}")
    for m in (tx_cmd, detx_cmd):
        monkeypatch.setattr(m, "prep_secrets", lambda *a, **k: ([old], []))
    assert runner.invoke(app, ["texcret", str(f), "--in-file"]).exit_code == 0
    assert runner.invoke(app, ["detexcret", str(f), "--in-file"]).exit_code == 0
    assert f.read_text() == "{% texcret %}one{% endtexcret %}{% texcret %}two{% endtexcret %}"


def test_cli_roundtrip_with_a_security_key(tmp_path, monkeypatch):
    """--security-key asks for the current epoch to write, and for the file's epochs to read."""
    asked, keys = [], {}

    def fake(origin, epochs, **kw):
        asked.append((origin, sorted(epochs)))
        return [keys.setdefault(e, key(e)) for e in sorted(epochs)]

    monkeypatch.setattr(prf, "read_security_key", fake)
    f = tmp_path / "a.md"
    src = "{% texcret %}secret{% endtexcret %}"
    f.write_text(src)
    common = ["--in-file", "--security-key", "--origin", "https://example.org"]
    r = runner.invoke(app, ["texcret", str(f), *common, "--epoch", "3"])
    assert r.exit_code == 0, r.output
    (rec,) = blocks.scan(f.read_text())[0].obj.recipients
    assert (rec.type, rec.epoch) == (v3.R_PRF, 3)
    # adding a block under a newer epoch still needs the header's own epoch to open it
    f.write_text(f.read_text() + "{% texcret %}more{% endtexcret %}")
    assert runner.invoke(app, ["texcret", str(f), *common, "--epoch", "4"]).exit_code == 0
    assert runner.invoke(app, ["detexcret", str(f), *common]).exit_code == 0
    assert f.read_text() == src + "{% texcret %}more{% endtexcret %}"
    assert asked == [("https://example.org", [3]), ("https://example.org", [3, 4]), ("https://example.org", [3])]

    g = tmp_path / "b.bin"
    g.write_bytes(b"payload")
    assert runner.invoke(app, ["encrypt", str(g), *common[1:], "--out-dir", str(tmp_path / "o")]).exit_code == 0
    r = runner.invoke(app, ["decrypt", str(tmp_path / "o" / "b.bin.enc"), *common[1:]])
    assert (tmp_path / "o" / "b.bin").read_bytes() == b"payload", r.output


def test_no_touch_when_nothing_to_read_needs_prf(tmp_path, monkeypatch):
    monkeypatch.setattr(prf, "read_security_key", lambda *a, **k: pytest.fail("touched the key"))
    f = tmp_path / "x.enc"
    f.write_bytes(v3.seal(b"x", "x", [], ["some password"]))
    runner.invoke(app, ["decrypt", str(f), "--security-key", "--no-force-secrets"])


def test_key_failure_is_a_clean_error(tmp_path, monkeypatch):
    def fail(*a, **k):
        raise prf.PrfError("0 security keys found; plug in exactly one")

    monkeypatch.setattr(prf, "read_security_key", fail)
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    r = runner.invoke(app, ["encrypt", str(f), "--security-key"])
    assert r.exit_code == 11 and "plug in exactly one" in r.output and "Traceback" not in r.output


def test_epochs_in_ignores_everything_else():
    doc = v3.Doc.new([key(5), b"s" * 32], ["pw"])
    bid, block = doc.seal_block(b"x")
    blobs = [v3.seal(b"x", "---", [key(1), key(9)], []), doc.header([bid]), block, b"junk", b"YKLB2\x00"]
    assert prf.epochs_in(blobs) == {1, 5, 9}


# ---------- storage sent by the bridge page ----------


@pytest.mark.parametrize("with_prf", [True, False])
def test_storage_prf_keys_are_loaded(monkeypatch, with_prf):
    k = key(2)
    st = {"secretsB64": [], "passwords": []}
    if with_prf:  # absent in storage sent by older pages
        st["prf"] = [{"credHashB64": base64.b64encode(k.cred_hash).decode(), "epoch": 2,
                      "keyB64": base64.b64encode(k.key).decode()}]
    blob = v3.seal(json.dumps(st).encode(), "secretsB64", [], ["storage password"])
    monkeypatch.setattr(utils, "list_state_secrets", lambda o: base64.b64encode(blob).decode())
    got = utils.prep_secrets("https://x", ["storage password"], False, True, False, False)
    assert got == ([k] if with_prf else [], [])


def test_v2_opens_with_prf_keys_loaded(v2):
    v = next(v for v in v2["vectors"] if v["id"] == "text-password")
    pw = v["recipients"][0]["password"]
    assert utils.open_blob(base64.b64decode(v["blob_b64"]), [key()], [pw])[1] == base64.b64decode(v["plaintext_b64"])


# ---------- the security key (fido2's real output types, no hardware) ----------


class FakeClient:
    """get_assertion() like Fido2Client's, for credentials {id: hmac-secret key or None (no PRF)}."""

    def __init__(self, creds):
        self.creds, self.calls = creds, []

    def get_assertion(self, options):
        self.calls.append(options)
        allow = [c.id for c in options.allow_credentials or []]
        ids = [c for c in self.creds if not allow or c in allow]
        if not ids:
            raise ClientError.ERR.DEVICE_INELIGIBLE()
        ev = options.extensions["prf"]["eval"]
        salts = [fido_ext._prf_salt(ev[n]) for n in ("first", "second") if n in ev]
        outer = self

        class Selection:
            def get_assertions(self):
                return ids

            def get_response(self, i):
                secret = outer.creds[ids[i]]
                raw = b"".join(hashlib.sha256(secret + s).digest() for s in salts) if secret else None
                out = fido_ext._hmac_format_outputs(None, raw, True) or {}

                class Resp:
                    raw_id = ids[i]
                    client_extension_results = AuthenticationExtensionsClientOutputs(out)

                return Resp()

        return Selection()


def expect(secret, epoch):
    return hashlib.sha256(secret + fido_ext._prf_salt(prf.epoch_salt(epoch))).digest()


def test_read_security_key_one_touch_per_two_epochs():
    c = FakeClient({b"cred-A": b"A", b"old-largeblob": None, b"cred-B": b"B"})
    keys = prf.read_security_key("https://example.org", [3, 1, 2, 1], client=c)
    assert {(k.cred_hash, k.epoch): k.key for k in keys} == {
        (prf.cred_hash(i), e): expect(s, e) for i, s in ((b"cred-A", b"A"), (b"cred-B", b"B")) for e in (1, 2, 3)
    }
    assert len(c.calls) == 2
    for o in c.calls:
        assert o.rp_id == "example.org" and o.user_verification == "required"
    assert not c.calls[0].allow_credentials
    assert [x.id for x in c.calls[1].allow_credentials] == [b"cred-A", b"cred-B"]


def test_read_security_key_errors():
    with pytest.raises(prf.PrfError, match="no PRF credential"):
        prf.read_security_key("https://x.org", [1], client=FakeClient({b"old": None}))
    with pytest.raises(prf.PrfError, match="security key:"):
        prf.read_security_key("https://x.org", [1], client=FakeClient({}))
    with pytest.raises(prf.PrfError, match="at most 8"):
        prf.read_security_key("https://x.org", range(9), client=FakeClient({b"a": b"A"}))
    with pytest.raises(prf.PrfError, match="not an origin"):
        prf.read_security_key("x.org", [1], client=FakeClient({b"a": b"A"}))
