"""X-Wing public-key recipients (#6): key text, recipients files, CLI without secrets, batches."""

import importlib
import os

import pytest
from typer.testing import CliRunner

from texcret import blocks, prf, recipients, utils, v3, xwing
from texcret.cli import app
from texcret.commands.detexcret import process_texcreted_blocks

tx_cmd = importlib.import_module("texcret.commands.texcret")
enc_cmd = importlib.import_module("texcret.commands.encrypt")
runner = CliRunner()
SEEDS = [os.urandom(32) for _ in range(3)]
PKS = [xwing.public_key(s) for s in SEEDS]


def tb(s):
    return "{% texcret %}" + s + "{% endtexcret %}"


def rfile(tmp_path, *idx, name="recipients.txt"):
    f = tmp_path / name
    f.write_text("# readers\n\n" + "".join(f"{recipients.to_text(PKS[i])} reader {i}\n" for i in idx))
    return f


@pytest.fixture
def no_secrets(monkeypatch):
    """Fail if anything secret is loaded."""
    for m in (tx_cmd, enc_cmd):
        monkeypatch.setattr(m, "prep_secrets", lambda *a, **k: pytest.fail("secrets were loaded"))


def detexcret(tmp_path, text, secrets=(), passwords=()):
    src, dst = tmp_path / "in.md", tmp_path / "out.md"
    src.write_text(text)
    process_texcreted_blocks(src, dst, list(secrets), list(passwords))
    return dst.read_text()


# ---------- key text and files ----------


def test_key_text_round_trip():
    text = recipients.to_text(PKS[0])
    assert text.startswith("texcret1pq") and len(text) == 1637
    assert recipients.parse(text, "me") == v3.PublicKey(PKS[0])


@pytest.mark.parametrize("change,msg", [
    (lambda s: s[:-1], "base64url|checksum"),
    (lambda s: s[:500] + ("A" if s[500] != "A" else "B") + s[501:], "checksum"),
    (lambda s: s + "AAAA", "checksum"),
    (lambda s: s[:40] + "+" + s[41:], "base64url|checksum"),
    (lambda s: s + "=", "base64url|checksum"),
    (lambda s: "age1" + s, "not a texcret public key"),
])
def test_typos_are_caught(change, msg):
    with pytest.raises(ValueError, match=msg):
        recipients.parse(change(recipients.to_text(PKS[0])))


def test_recipients_file(tmp_path):
    f = tmp_path / "r.txt"
    a, b = recipients.to_text(PKS[0]), recipients.to_text(PKS[1])
    f.write_text(f"# team\n\n{a} Alice, laptop # 2026\n  {b}   # Bob\n{a} again\n")
    keys = recipients.load(f)
    assert [(k.key, k.label) for k in keys] == [(PKS[0], "Alice, laptop"), (PKS[1], "Bob")]
    f.write_text(f"{a}\n{b[:-2]}\n")
    with pytest.raises(ValueError, match="r.txt:2: "):
        recipients.load(f)
    f.write_text("# nobody\n")
    with pytest.raises(ValueError, match="no recipients"):
        recipients.load(f)


def test_seed_is_not_in_repr():
    k = v3.KemKey(SEEDS[0])
    assert SEEDS[0].hex() not in repr(k) and repr(SEEDS[0]) not in repr(k)


# ---------- writing with public keys only ----------


def test_encrypt_file_with_public_keys_only(tmp_path, no_secrets):
    f = tmp_path / "a.bin"
    f.write_bytes(b"payload")
    r = runner.invoke(app, ["encrypt", str(f), "--recipients", str(rfile(tmp_path, 0, 1))])
    assert r.exit_code == 0, r.output
    blob = (tmp_path / "a.bin.enc").read_bytes()
    for i in (0, 1):
        assert utils.open_blob(blob, [v3.KemKey(SEEDS[i])]) == ("a.bin", b"payload")
    assert utils.open_blob(blob, [v3.KemKey(SEEDS[2])]) is None
    assert utils.open_blob(blob, [v3.PublicKey(PKS[0])]) is None  # public keys open nothing


def test_bad_recipients_file_stops_before_anything(tmp_path, no_secrets):
    f, r = tmp_path / "a.md", tmp_path / "r.txt"
    f.write_text(tb("x"))
    r.write_text("texcret1pqAAAA\n")
    for cmd in ("encrypt", "texcret"):
        res = runner.invoke(app, [cmd, str(f), "--recipients", str(r)])
        assert res.exit_code == 11 and "r.txt:1" in res.output.replace("\n", "")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.md", "r.txt"]


@pytest.mark.parametrize("per_block", [False, True])
def test_texcret_with_public_keys_only(tmp_path, no_secrets, per_block):
    f, src = tmp_path / "a.md", f"a {tb('one')} b {tb('two')} c"
    f.write_text(src)
    args = ["texcret", str(f), "--in-file", "--recipients", str(rfile(tmp_path, 0))]
    r = runner.invoke(app, args + (["--per-block"] if per_block else []))
    assert r.exit_code == 0, r.output
    assert detexcret(tmp_path, f.read_text(), [v3.KemKey(SEEDS[0])]) == src


def test_adding_without_secrets_starts_a_new_batch(tmp_path, no_secrets):
    f, r = tmp_path / "a.md", rfile(tmp_path, 0)
    f.write_text(f"a {tb('one')} b")
    args = ["texcret", str(f), "--in-file", "--recipients", str(r)]
    assert runner.invoke(app, args).exit_code == 0
    first = f.read_text()
    old = blocks.scan(first)
    f.write_text(first + tb("two") + tb("three"))
    res = runner.invoke(app, args)
    assert res.exit_code == 0, res.output
    found = blocks.scan(f.read_text())
    assert [x.is_header for x in found] == [True, False, True, False, False]
    assert [x.blob for x in found[:2]] == [x.blob for x in old]  # the first batch is untouched
    f.write_text(f.read_text() + tb("four"))
    assert runner.invoke(app, args).exit_code == 0  # several headers are fine here
    out = detexcret(tmp_path, f.read_text(), [v3.KemKey(SEEDS[0])])
    assert out == f"a {tb('one')} b" + tb("two") + tb("three") + tb("four")


def test_batches_still_notice_moved_blocks(tmp_path, no_secrets, capsys):
    f, r = tmp_path / "a.md", rfile(tmp_path, 0)
    for text in ("one", "two"):
        f.write_text((f.read_text() if f.exists() else "") + tb(text))
        assert runner.invoke(app, ["texcret", str(f), "--in-file", "--recipients", str(r)]).exit_code == 0
    text, found = f.read_text(), blocks.scan(f.read_text())
    moved = text.replace(found[0].match.group(0), "")  # the first batch lost its header
    out = detexcret(tmp_path, moved, [v3.KemKey(SEEDS[0])])
    assert "two" in out and "one" not in out


def test_a_header_that_opens_is_reused_only_for_the_same_recipients(tmp_path, monkeypatch):
    f = tmp_path / "a.md"
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *a, **k: ([v3.KemKey(SEEDS[0])], []))
    args = ["texcret", str(f), "--in-file", "--security-key", "--recipients"]
    f.write_text(tb("one"))
    assert runner.invoke(app, [*args, str(rfile(tmp_path, 0, 1))]).exit_code == 0
    f.write_text(f.read_text() + tb("two"))
    assert runner.invoke(app, [*args, str(rfile(tmp_path, 1, 0))]).exit_code == 0  # same set: reused
    assert [x.is_header for x in blocks.scan(f.read_text())] == [True, False, False]
    f.write_text(f.read_text() + tb("three"))
    assert runner.invoke(app, [*args, str(rfile(tmp_path, 0))]).exit_code == 0  # reader 1 removed
    found = blocks.scan(f.read_text())
    assert [x.is_header for x in found] == [True, False, False, True, False]
    assert "three" not in detexcret(tmp_path, f.read_text(), [v3.KemKey(SEEDS[1])])
    assert detexcret(tmp_path, f.read_text(), [v3.KemKey(SEEDS[0])]) == tb("one") + tb("two") + tb("three")


def test_reusing_one_header_leaves_the_others_alone(tmp_path, monkeypatch, no_secrets):
    f, r0 = tmp_path / "a.md", rfile(tmp_path, 0)
    f.write_text(tb("one"))
    assert runner.invoke(app, ["texcret", str(f), "--in-file", "--recipients", str(r0)]).exit_code == 0
    f.write_text(f.read_text() + tb("two"))
    r1 = rfile(tmp_path, 1, name="r1.txt")
    assert runner.invoke(app, ["texcret", str(f), "--in-file", "--recipients", str(r1)]).exit_code == 0
    before = blocks.scan(f.read_text())
    f.write_text(f.read_text() + tb("three"))
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *a, **k: ([v3.KemKey(SEEDS[1])], []))
    args = ["texcret", str(f), "--in-file", "--security-key", "--recipients", str(r1)]
    assert runner.invoke(app, args).exit_code == 0
    after = blocks.scan(f.read_text())
    assert [x.is_header for x in after] == [True, False, True, False, False]
    assert after[0].blob == before[0].blob and after[2].blob != before[2].blob
    out = detexcret(tmp_path, f.read_text(), [v3.KemKey(s) for s in SEEDS[:2]])
    assert out == tb("one") + tb("two") + tb("three")


def test_recipients_add_to_loaded_credentials(tmp_path, monkeypatch):
    k = v3.PrfKey(b"c" * 8, 1, os.urandom(32))
    monkeypatch.setattr(enc_cmd, "prep_secrets", lambda *a, **kw: ([k, v3.KemKey(SEEDS[2])], []))
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    r = runner.invoke(app, ["encrypt", str(f), "--security-key", "--recipients", str(rfile(tmp_path, 0))])
    assert r.exit_code == 0 and "read-only now" not in r.output  # a KemKey isn't a largeBlob secret
    recs = v3.parse((tmp_path / "a.bin.enc").read_bytes()).recipients
    assert [x.type for x in recs] == [v3.R_PRF, v3.R_XWING] and recs[1].key_id == v3.key_id(PKS[0])


# ---------- the security key ----------


def test_security_key_gives_kem_keys_and_public_key(monkeypatch):
    import hmac

    from test_prf import CRED_A, CRED_B, SoftKey, sha256

    def seed(secret, times):
        s = sha256(b"texcret/kem/v1")
        for _ in range(times):
            s = sha256(b"WebAuthn PRF\0" + s)
        return hmac.digest(secret, s, "sha256")

    dev = SoftKey({CRED_A: b"A" * 32, CRED_B: b"B" * 32})
    monkeypatch.setattr(prf, "_devices", lambda: [dev])
    monkeypatch.setattr(prf, "getpass", lambda *a: "1234")
    keys = prf.read_security_key("https://example.org", {}, say=lambda m: None, kem=True)
    assert [k.seed for k in keys] == [seed(s * 32, n) for s in (b"A", b"B") for n in (1, 2)]
    assert dev.touches == 1
    r = runner.invoke(app, ["public-key", "--origin", "https://example.org"])
    got = [recipients.parse(x.split()[0]).key for x in r.stdout.splitlines() if x.startswith("texcret1pq")]
    assert got == [xwing.public_key(seed(s * 32, 1)) for s in (b"A", b"B")]
    # enrolled in a browser that hashes twice: a correct reader still opens it
    blob = v3.seal(b"x", "---", [v3.PublicKey(xwing.public_key(seed(b"A" * 32, 2)))], [])
    assert utils.open_blob(blob, keys) == ("---", b"x")


def test_security_key_is_asked_for_kem_only_when_needed(tmp_path, monkeypatch):
    asked = []

    def fake(origin, epochs, **kw):
        asked.append((sorted(epochs), kw["kem"]))
        return [v3.KemKey(SEEDS[0])]

    monkeypatch.setattr(prf, "read_security_key", fake)
    f = tmp_path / "a.enc"
    f.write_bytes(v3.seal(b"x", "x", [v3.PublicKey(PKS[0])], []))
    r = runner.invoke(app, ["decrypt", str(f), "--security-key"])
    assert r.exit_code == 0 and (tmp_path / "x").read_bytes() == b"x"
    f.write_bytes(v3.seal(b"x", "x", [v3.PrfKey(b"c" * 8, 4, bytes(32))], []))
    runner.invoke(app, ["decrypt", str(f), "--security-key"])
    assert asked == [([], True), ([4], False)]
