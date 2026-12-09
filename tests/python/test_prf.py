"""WebAuthn PRF recipients (#5): writers, epochs, storage, and reading a security key (mocked)."""

import base64
import hashlib
import hmac
import importlib
import json
import os
import struct

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2 import extensions as fido_ext
from fido2.ctap2.pin import PinProtocolV2
from fido2.hid import CAPABILITY, ConnectionFailure
from fido2.utils import bytes2int, int2bytes, sha256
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
    r = runner.invoke(app, ["texcret", str(f), "--in-file"])
    assert r.exit_code == 0 and "will NOT open" not in r.output  # the header keeps its largeBlob recipient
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
    # a block can't quietly join a header of another epoch
    f.write_text(f.read_text() + "{% texcret %}more{% endtexcret %}")
    before = f.read_text()
    r = runner.invoke(app, ["texcret", str(f), *common, "--epoch", "4"])
    assert r.exit_code == 13 and "header is for epoch 3, not 4" in r.output.replace("\n", " ")
    assert f.read_text() == before
    assert runner.invoke(app, ["texcret", str(f), *common, "--epoch", "3"]).exit_code == 0
    assert runner.invoke(app, ["detexcret", str(f), *common]).exit_code == 0
    assert f.read_text() == src + "{% texcret %}more{% endtexcret %}"
    assert asked == [("https://example.org", [3]), ("https://example.org", [3, 4]), ("https://example.org", [3]), ("https://example.org", [3])]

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
    assert prf.epochs_in(blobs) == {e: {b"cred-one"} for e in (1, 5, 9)}


# ---------- storage sent by the bridge page ----------


@pytest.mark.parametrize("with_prf", [True, False])
def test_storage_prf_keys_are_loaded(monkeypatch, with_prf):
    k = key(2)
    st = {"secretsB64": [], "passwords": []}
    if with_prf:  # absent in storage sent by older pages
        st["prf"] = [{"credHashB64": base64.b64encode(k.cred_hash).decode(), "epoch": 2,
                      "keyB64": base64.b64encode(k.key).decode()}]
        st["prfReadOnly"] = st["prf"]
    blob = v3.seal(json.dumps(st).encode(), "secretsB64", [], ["storage password"])
    monkeypatch.setattr(utils, "list_state_secrets", lambda o: base64.b64encode(blob).decode())
    got = utils.prep_secrets("https://x", ["storage password"], False, True, False, False)
    ro = v3.PrfKey(k.cred_hash, 2, k.key, read_only=True)
    assert got == ([k, ro] if with_prf else [], [])


def test_v2_opens_with_prf_keys_loaded(v2):
    v = next(v for v in v2["vectors"] if v["id"] == "text-password")
    pw = v["recipients"][0]["password"]
    assert utils.open_blob(base64.b64decode(v["blob_b64"]), [key()], [pw])[1] == base64.b64decode(v["plaintext_b64"])


@pytest.mark.parametrize("loaded_password", [[], ["another password"]])
def test_asking_for_an_epoch_without_its_key_does_not_fall_back_to_the_headers(tmp_path, monkeypatch, loaded_password):
    f, a = tmp_path / "a.md", key(1)
    f.write_text("{% texcret %}one{% endtexcret %}")
    tx_cmd.process_texcret_blocks(f, f, [a], [], pretty=True)
    f.write_text(f.read_text() + "{% texcret %}two{% endtexcret %}")
    before = f.read_text()
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *x, **k: ([a], loaded_password))
    r = runner.invoke(app, ["texcret", str(f), "--in-file", "--epoch", "2"])
    assert r.exit_code == 13 and "epoch 1, not 2" in r.output.replace("\n", " ")
    assert f.read_text() == before


def test_adding_to_a_header_without_one_of_the_loaded_credentials_warns(tmp_path, monkeypatch):
    f, a, b = tmp_path / "a.md", key(1), key(1, b"cred-two")
    f.write_text("{% texcret %}one{% endtexcret %}")
    tx_cmd.process_texcret_blocks(f, f, [a], ["a password"], pretty=True)  # 2 recipients, like the 2 loaded below
    f.write_text(f.read_text() + "{% texcret %}two{% endtexcret %}")
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *x, **k: ([a, b], []))
    r = runner.invoke(app, ["texcret", str(f), "--in-file"])
    assert r.exit_code == 0 and "1 loaded credential(s) are not in" in r.output


@pytest.mark.parametrize("stored", [True, False])
def test_a_mistyped_password_stops_even_with_a_security_key(tmp_path, monkeypatch, stored):
    blob = v3.seal(b'{"secretsB64": [], "passwords": ["recovery"]}', "secretsB64", [], ["right"])
    monkeypatch.setattr(utils, "list_state_secrets", lambda o: base64.b64encode(blob).decode() if stored else "")
    monkeypatch.setattr(prf, "read_security_key", lambda *a, **k: [key()])
    f = tmp_path / "a.md"
    f.write_text("{% texcret %}x{% endtexcret %}")
    args = ["texcret", str(f), "--in-file", "--security-key", "--password", "wrong"]
    r = runner.invoke(app, args)
    assert (r.exit_code == 0) is not stored, r.output
    assert (f.read_text() == "{% texcret %}x{% endtexcret %}") is stored


def test_damaged_stored_prf_keys_are_a_clean_error(monkeypatch):
    st = {"secretsB64": [], "passwords": [], "prf": [{"credHashB64": "AAAA", "epoch": 2**40, "keyB64": ""}]}
    blob = v3.seal(json.dumps(st).encode(), "secretsB64", [], ["pw"])
    monkeypatch.setattr(utils, "list_state_secrets", lambda o: base64.b64encode(blob).decode())
    r = runner.invoke(app, ["list-secrets", "--password", "pw"])
    assert r.exit_code == 11 and "damaged" in r.output


# ---------- the security key: the real Fido2Client against a software CTAP2 device ----------


class SoftKey(CtapDevice):
    """creds: {credential id: hmac-secret key, or None for a credential without PRF}."""

    capabilities = CAPABILITY.CBOR

    def __init__(self, creds, pin_error=None, fail=None):
        self.creds, self.pin_error, self.fail = creds, pin_error, fail
        self.sk, self.token = ec.generate_private_key(ec.SECP256R1()), os.urandom(32)
        self.pins, self.touches, self.pending, self.closed, self.rp_ids = 0, 0, [], False, []

    @classmethod
    def list_devices(cls):
        return iter([])

    def close(self):
        self.closed = True

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        try:
            r = self.handle(data[0], cbor.decode(data[1:]) if len(data) > 1 else {})
        except CtapError as e:
            return bytes([int(e.code)])
        return b"\0" + (cbor.encode(r) if r else b"")

    def shared(self, cose):
        peer = ec.EllipticCurvePublicNumbers(bytes2int(cose[-2]), bytes2int(cose[-3]), ec.SECP256R1()).public_key()
        return PinProtocolV2().kdf(self.sk.exchange(ec.ECDH(), peer))

    def assertion(self, cid, salts, shared):
        ext = {}
        if salts and self.creds[cid]:
            out = b"".join(hmac.digest(self.creds[cid], s, "sha256") for s in salts)
            ext = {"hmac-secret": PinProtocolV2().encrypt(shared, out)}
        flags = bytes([0x05 | (0x80 if ext else 0)])
        auth = sha256(b"example.org") + flags + struct.pack(">I", 1) + (cbor.encode(ext) if ext else b"")
        return {1: {"id": cid, "type": "public-key"}, 2: auth, 3: b"sig", 4: {"id": b"u"}}

    def handle(self, cmd, d):
        if cmd == 4:  # getInfo
            return {1: ["FIDO_2_0", "FIDO_2_1"], 2: ["hmac-secret"], 3: bytes(16),
                    4: {"rk": True, "up": True, "clientPin": True, "pinUvAuthToken": True}, 6: [2]}
        if cmd == 6 and d[2] == 2:  # key agreement
            n = self.sk.public_key().public_numbers()
            return {1: {1: 2, 3: -25, -1: 1, -2: int2bytes(n.x, 32), -3: int2bytes(n.y, 32)}}
        if cmd == 6 and d[2] == 9:  # PIN token
            self.pins += 1
            if self.pin_error:
                raise CtapError(self.pin_error)
            return {2: PinProtocolV2().encrypt(self.shared(d[3]), self.token)}
        if cmd == 2:  # getAssertion
            self.rp_ids.append(d[1])
            if self.fail:
                raise self.fail
            allow = [c["id"] for c in d.get(3, [])]
            ids = [c for c in self.creds if not allow or c in allow]
            if not ids:
                raise CtapError(CtapError.ERR.NO_CREDENTIALS)
            self.touches += 1
            hs = d[4]["hmac-secret"]
            shared = self.shared(hs[1])
            p = PinProtocolV2().decrypt(shared, hs[2])
            salts = [p[i : i + 32] for i in range(0, len(p), 32)]
            first = self.assertion(ids[0], salts, shared)
            if allow:  # CTAP: one answer for an allow list
                return first
            self.pending = [(c, salts, shared) for c in ids[1:]]
            return {**first, **({5: len(ids)} if len(ids) > 1 else {})}
        if cmd == 8:  # getNextAssertion
            return self.assertion(*self.pending.pop(0))
        raise CtapError(CtapError.ERR.INVALID_COMMAND)


CRED_A, CRED_B, CRED_OLD = b"cred-A" * 3, b"cred-B" * 3, b"cred-old" * 3


def read(monkeypatch, dev, epochs, origin="https://example.org", pin="1234"):
    said = []
    monkeypatch.setattr(prf, "_devices", lambda: [dev])
    monkeypatch.setattr(prf, "getpass", lambda *a: pin)
    if not isinstance(epochs, dict):
        epochs = dict.fromkeys(epochs)
    try:
        return prf.read_security_key(origin, epochs, say=said.append), said
    finally:
        assert dev.closed


def kek(secret, epoch):
    return hmac.digest(secret, sha256(b"WebAuthn PRF\0" + prf.epoch_salt(epoch)), "sha256")


def test_every_credential_gets_every_epoch_one_pin_one_epoch_per_touch(monkeypatch):
    dev = SoftKey({CRED_A: b"A" * 32, CRED_OLD: None, CRED_B: b"B" * 32})
    keys, _ = read(monkeypatch, dev, [3, 1, 2])
    want = {}
    for c, s in ((CRED_A, b"A" * 32), (CRED_B, b"B" * 32)):
        for e in (1, 2, 3):
            want[prf.cred_hash(c), e, False] = kek(s, e)
            want[prf.cred_hash(c), e, True] = kek_twice(s, e)
    assert {(k.cred_hash, k.epoch, k.read_only): k.key for k in keys} == want
    assert dev.touches == 3


def kek_twice(secret, epoch):
    """The key a double-hashing browser gets (measured: Safari 26.4 and Orion 1.1.4 on macOS)."""
    h = sha256(b"WebAuthn PRF\0" + sha256(b"WebAuthn PRF\0" + prf.epoch_salt(epoch)))
    return hmac.digest(secret, h, "sha256")


def test_security_key_opens_what_a_double_hashing_browser_wrote_but_never_writes_like_it(monkeypatch):
    blob = v3.seal(b"from Safari", "---", [v3.PrfKey(prf.cred_hash(CRED_A), 1, kek_twice(b"A" * 32, 1))], [])
    keys, _ = read(monkeypatch, SoftKey({CRED_A: b"A" * 32}), [1])
    assert utils.open_blob(blob, keys)[1] == b"from Safari"
    assert [k.key for k in prf.writers(keys, 1)] == [kek(b"A" * 32, 1)]
    with pytest.raises(ValueError, match="read-only"):
        v3.seal(b"x", "---", keys, [])


def test_pin_is_asked_once(monkeypatch):
    asked = []
    dev = SoftKey({CRED_A: b"A" * 32})
    monkeypatch.setattr(prf, "_devices", lambda: [dev])
    monkeypatch.setattr(prf, "getpass", lambda *a: asked.append(1) or "1234")
    prf.read_security_key("https://example.org", dict.fromkeys(range(5)), say=lambda m: None)
    assert dev.touches == 5 and len(asked) == 1


def test_junk_epochs_of_other_credentials_cost_at_most_one_touch(monkeypatch):
    dev = SoftKey({CRED_A: b"A" * 32})
    junk = {e: {b"hostile!"} for e in range(50)}
    keys, _ = read(monkeypatch, dev, {**junk, 77: {prf.cred_hash(CRED_A)}})
    assert kek(b"A" * 32, 77) in [k.key for k in keys]
    assert dev.touches == 2


def test_too_many_real_epochs_are_capped_with_a_warning(monkeypatch):
    dev = SoftKey({CRED_A: b"A" * 32})
    keys, said = read(monkeypatch, dev, {e: {prf.cred_hash(CRED_A)} for e in range(20)})
    assert len(keys) == 2 * prf.MAX_EPOCHS and dev.touches == prf.MAX_EPOCHS
    assert any("12 epoch(s) skipped" in m for m in said)


@pytest.mark.parametrize("dev,kw,msg", [
    (SoftKey({CRED_OLD: None}), {}, "no PRF credential"),
    (SoftKey({}), {}, "no credential for this origin"),
    (SoftKey({CRED_A: b"A" * 32}, pin_error=CtapError.ERR.PIN_INVALID), {}, "wrong PIN"),
    (SoftKey({CRED_A: b"A" * 32}, fail=ConnectionFailure("Wrong channel")), {}, "security key: ConnectionFailure: Wrong channel"),
    (SoftKey({CRED_A: b"A" * 32}, fail=RuntimeError("boom")), {}, "security key: RuntimeError: boom"),
    (SoftKey({CRED_A: b"A" * 32}), {"pin": ""}, "security key: "),
])
def test_key_errors_are_prf_errors(monkeypatch, dev, kw, msg):
    with pytest.raises(prf.PrfError, match=msg) as e:
        read(monkeypatch, dev, [1], **kw)
    assert "<ERR" not in str(e.value) and "1234" not in str(e.value)


def test_device_count_and_origin(monkeypatch):
    monkeypatch.setattr(prf, "_devices", lambda: [])
    with pytest.raises(prf.PrfError, match="0 security keys"):
        prf.read_security_key("https://x.org", {1: None})
    with pytest.raises(prf.PrfError, match="not an https origin"):
        prf.read_security_key("x.org", {1: None})


def test_rp_id_can_be_a_domain_above_the_origin(monkeypatch):
    """Keys enrolled on aleksandr.vin, used from texcret.aleksandr.vin (#22)."""
    dev = SoftKey({CRED_A: b"A" * 32})
    monkeypatch.setattr(prf, "_devices", lambda: [dev])
    monkeypatch.setattr(prf, "getpass", lambda *a: "1234")
    keys = prf.read_security_key("https://texcret.example.org", {1: None}, say=lambda m: None, rp_id="example.org")
    assert kek(b"A" * 32, 1) in [k.key for k in keys]
    assert dev.rp_ids == ["example.org"]
    keys, _ = read(monkeypatch, SoftKey({CRED_A: b"A" * 32}), [1], origin="https://texcret.example.org")
    assert kek(b"A" * 32, 1) in [k.key for k in keys]  # the same key: it doesn't depend on the origin


@pytest.mark.parametrize("rp_id", ["other.org", "xample.org", "www.texcret.example.org", "texcret.example.org.evil", ""])
def test_rp_id_that_is_not_the_host_or_above_it_is_refused(monkeypatch, rp_id):
    monkeypatch.setattr(prf, "_devices", lambda: pytest.fail("looked for a key"))
    with pytest.raises(prf.PrfError, match="is not texcret.example.org or a domain above it"):
        prf.read_security_key("https://texcret.example.org", {1: None}, rp_id=rp_id)


def test_cli_passes_rp_id_on(tmp_path, monkeypatch):
    asked, keys = [], {}

    def fake(origin, epochs, **kw):
        asked.append((origin, kw.get("rp_id")))
        return [keys.setdefault(e, key(e)) for e in epochs]

    monkeypatch.setattr(prf, "read_security_key", fake)
    f = tmp_path / "a.md"
    f.write_text("{% texcret %}secret{% endtexcret %}")
    common = ["--security-key", "--origin", "https://texcret.example.org"]
    assert runner.invoke(app, ["texcret", str(f), "--in-file", *common, "--rp-id", "example.org"]).exit_code == 0
    assert runner.invoke(app, ["public-key", *common[1:], "--rp-id", "example.org"]).exit_code == 0
    assert runner.invoke(app, ["detexcret", str(f), "--in-file", *common]).exit_code == 0
    assert asked == [("https://texcret.example.org", "example.org")] * 2 + [("https://texcret.example.org", None)]


def test_prf_check_tool_tells_a_browser_that_hashes_twice(monkeypatch):
    import importlib.util

    from conftest import ROOT

    spec = importlib.util.spec_from_file_location("prf_check", ROOT / "tools" / "prf_check.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    said = []
    tool.main("https://example.org", [SoftKey({CRED_A: b"A" * 32})], pin="1234", say=said.append)

    def h(x):
        return sha256(b"WebAuthn PRF\0" + x)

    def line(label):
        return next(x for x in said[said.index(label) :] if x.startswith("  cred="))

    for label, salt in (("correct (WebAuthn PRF):", h), ("if it hashed twice:", lambda s: h(h(s)))):
        a, b = (tool.fp(hmac.digest(b"A" * 32, salt(s), "sha256")) for s in (tool.A, tool.B))
        assert f"A={a} B={b}" in line(label)
    page = (ROOT / "public" / "prf-check.js").read_text(encoding="utf-8")
    assert '"texcret/diag/" + n' in page and tool.A == sha256(b"texcret/diag/A")
