"""X-Wing public-key recipients (#6): key text, recipients files, CLI without secrets, batches."""

import importlib
import importlib.util
import json
import os
import re

import pytest
from typer.testing import CliRunner

from conftest import VECTORS_DIR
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
    assert tb("two") in out and tb("one") not in out


def planted_header(*idx, junk=()):
    """What anyone with the public keys can make: a header that opens, with a document key they know."""
    doc = v3.Doc.new([v3.PublicKey(PKS[i]) for i in idx], [])
    count = int.from_bytes(doc.recipients_raw[:2], "big") + len(junk)
    doc.recipients_raw = count.to_bytes(2, "big") + doc.recipients_raw[2:] + b"".join(junk)
    return doc, blocks.to_markdown(doc.header([]))


def readable_with(doc, text):
    out = []
    for f in blocks.scan(text):
        if f.is_doc_block and f.obj.doc_id == doc.doc_id:
            doc.block_ids = [f.obj.block_id]
            out.append(doc.open_block(f.obj))
    return out


@pytest.mark.parametrize("with_recipients", [True, False])
def test_a_planted_header_never_gets_new_secrets(tmp_path, monkeypatch, with_recipients):
    k = v3.PrfKey(b"c" * 8, 1, os.urandom(32))
    junk = b"\x02" + (88).to_bytes(2, "big") + k.cred_hash + (1).to_bytes(4, "big") + os.urandom(76)
    doc, md = planted_header(0, junk=[junk])
    f = tmp_path / "a.md"
    f.write_text(md + tb("TOP SECRET"))
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *a, **kw: ([k, v3.KemKey(SEEDS[0])], []))
    args = ["texcret", str(f), "--in-file", "--security-key"]
    r = runner.invoke(app, args + (["--recipients", str(rfile(tmp_path, 0))] if with_recipients else []))
    assert readable_with(doc, f.read_text()) == []
    if with_recipients:
        assert r.exit_code == 0
        assert "TOP SECRET" in detexcret(tmp_path, f.read_text(), [v3.KemKey(SEEDS[0])])
    else:
        assert r.exit_code == 13 and "TOP SECRET" in f.read_text()


def test_texcret_never_asks_for_the_xwing_key(tmp_path, monkeypatch):
    seen = {}

    def fake(*a, **kw):
        seen.update(kw)
        return [v3.PrfKey(b"c" * 8, 1, bytes(32))]

    monkeypatch.setattr(prf, "read_security_key", fake)
    f = tmp_path / "a.md"
    f.write_text(planted_header(0)[1] + tb("x"))
    runner.invoke(app, ["texcret", str(f), "--in-file", "--security-key"])
    assert seen["kem"] is False


def test_recipients_with_a_conflicting_header_pair_stay_readable(tmp_path, monkeypatch):
    """Two branches each updated one header, then merged: its blocks fail, new ones must not."""
    k, f = v3.PrfKey(b"c" * 8, 1, os.urandom(32)), tmp_path / "a.md"
    doc = v3.Doc.new([k], [])
    a, b = doc.seal_block(b"a"), doc.seal_block(b"b")
    f.write_text("".join(blocks.to_markdown(x) for x in (doc.header([a[0]]), doc.header([b[0]]), a[1], b[1])) + tb("new"))
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *x, **kw: ([k], []))
    r = runner.invoke(app, ["texcret", str(f), "--in-file", "--security-key", "--recipients", str(rfile(tmp_path, 0))])
    assert r.exit_code == 0 and tb("new") in detexcret(tmp_path, f.read_text(), [v3.KemKey(SEEDS[0])])


def test_a_swapped_password_is_not_silent(tmp_path, monkeypatch):
    f = tmp_path / "a.md"
    k = v3.PrfKey(b"c" * 8, 1, os.urandom(32))
    f.write_text(tb("one"))
    tx_cmd.process_texcret_blocks(f, f, [k], ["old password"], pretty=True)
    f.write_text(f.read_text() + tb("two"))
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *x, **kw: ([k], ["new password"]))  # same count
    r = runner.invoke(app, ["texcret", str(f), "--in-file"])
    assert "1 loaded password(s) are not in" in r.output


@pytest.mark.parametrize("sep", ["\r", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029", "\u200b", "\u202e"])
def test_a_key_cannot_hide_in_a_comment(tmp_path, sep):
    f = tmp_path / "r.txt"
    f.write_bytes(f"{recipients.to_text(PKS[0])} me\n# old key:{sep}{recipients.to_text(PKS[1])}\n".encode())
    with pytest.raises(ValueError, match="r.txt:2: control"):
        recipients.load(f)


def test_recipients_file_bom_crlf_and_bad_files(tmp_path):
    f = tmp_path / "r.txt"
    f.write_bytes(b"\xef\xbb\xbf" + f"{recipients.to_text(PKS[0])} Zo\u00eb \U0001f511\r\n\r\n".encode())
    assert [k.label for k in recipients.load(f)] == ["Zo\u00eb \U0001f511"]
    f.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="r.txt: can't be read"):
        recipients.load(f)
    r = runner.invoke(app, ["encrypt", str(f), "--recipients", str(tmp_path)])
    assert r.exit_code == 2 and "Traceback" not in r.output


def test_recipients_are_announced(tmp_path, no_secrets):
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    r = runner.invoke(app, ["encrypt", str(f), "--recipients", str(rfile(tmp_path, 0, 2))])
    for i in (0, 2):
        assert f"Recipient {v3.key_id(PKS[i]).hex()} \"reader {i}\"" in r.output


def test_a_password_that_does_nothing_is_not_silent(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "list_state_secrets", lambda o: "")
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    r = runner.invoke(app, ["encrypt", str(f), "--recipients", str(rfile(tmp_path, 0)), "--password", "pw",
                            "--no-force-secrets"])
    assert r.exit_code == 0 and "not used as recipients" in r.output


def test_a_failed_xwing_touch_keeps_the_epoch_keys(monkeypatch):
    from test_prf import CRED_A, SoftKey

    dev = SoftKey({CRED_A: b"A" * 32})
    real, said = prf._evaluate, []

    def evaluate(client, rp_id, salts):
        if salts == prf.kem_salts():
            raise RuntimeError("cancelled")
        return real(client, rp_id, salts)

    monkeypatch.setattr(prf, "_evaluate", evaluate)
    monkeypatch.setattr(prf, "_devices", lambda: [dev])
    monkeypatch.setattr(prf, "getpass", lambda *a: "1234")
    keys = prf.read_security_key("https://example.org", {1: None}, say=said.append, kem=True)
    assert [k.epoch for k in keys] == [1, 1] and any("X-Wing key not read" in m for m in said)
    with pytest.raises(prf.PrfError, match="cancelled"):
        prf.read_security_key("https://example.org", {}, say=said.append, kem=True)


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


# ---------- --recipients-fingerprint ----------


def test_fingerprint_is_of_the_key_set(tmp_path):
    keys = [v3.PublicKey(k) for k in PKS]
    fp = recipients.fingerprint(keys[:2])
    assert len(fp) == 64
    f = tmp_path / "r.txt"
    a, b = (recipients.to_text(k) for k in PKS[:2])
    f.write_text(f"# x\n{b} renamed\n\n{a}\n{a} twice\n")
    assert recipients.fingerprint(recipients.load(f)) == fp
    for other in (keys, keys[:1], [keys[0], keys[2]]):  # added, removed, swapped
        assert recipients.fingerprint(other) != fp


def test_fingerprint_is_stable():
    """Pinned in people's CI: it must never change for the same keys."""
    keys = [v3.PublicKey(xwing.public_key(bytes([i]) * 32)) for i in (1, 2)]
    assert recipients.fingerprint(keys) == "def791659b4599da8eaf9c58426109fd638d34cb2fd0a89f989286f5d9ac9413"


@pytest.mark.parametrize("cmd", ["encrypt", "texcret"])
def test_fingerprint_is_printed_and_enforced(tmp_path, no_secrets, cmd):
    f, r = tmp_path / "a.md", rfile(tmp_path, 0, 1)
    f.write_text(tb("x"))
    fp = recipients.fingerprint(recipients.load(r))
    args = [cmd, str(f), "--recipients", str(r), "--out-dir", str(tmp_path / "out")]
    assert f"Recipients fingerprint: {fp}" in runner.invoke(app, args).output
    for p in (tmp_path / "out").iterdir():
        p.unlink()
    assert runner.invoke(app, [*args, "--recipients-fingerprint", f" {fp.upper()} "]).exit_code == 0
    for p in (tmp_path / "out").iterdir():
        p.unlink()
    rfile(tmp_path, 0, 1, 2)  # someone adds a reader
    for bad in (fp, fp[:16], "", "0" * 64):
        res = runner.invoke(app, [*args, "--recipients-fingerprint", bad])
        assert res.exit_code == 11 and "not encrypting" in res.output, bad
        assert list((tmp_path / "out").iterdir()) == []
    assert f.read_text() == tb("x")


def test_fingerprint_without_recipients_is_refused(tmp_path, no_secrets):
    f = tmp_path / "a.md"
    f.write_text(tb("x"))
    for cmd in ("encrypt", "texcret"):
        r = runner.invoke(app, [cmd, str(f), "--recipients-fingerprint", "0" * 64])
        assert r.exit_code == 11 and "needs --recipients" in r.output


def test_a_label_cannot_pass_for_the_fingerprint_line(tmp_path, no_secrets):
    f, r = tmp_path / "a.bin", tmp_path / "r.txt"
    f.write_bytes(b"x")
    r.write_text(f"{recipients.to_text(PKS[0])} alice{' ' * 80}Recipients fingerprint: {'a' * 64}\n")
    out = runner.invoke(app, ["encrypt", str(f), "--recipients", str(r)]).output
    assert "a" * 64 not in out
    assert [x for x in out.splitlines() if "fingerprint: " in x and not x.startswith("Recipient ")] == [
        f"Recipients fingerprint: {recipients.fingerprint(recipients.load(r))}"
    ]


def test_labels_on_a_terminal_that_cannot_show_them(monkeypatch):
    class Out:
        encoding = "cp1252"

    monkeypatch.setattr(recipients.sys, "stdout", Out())
    assert recipients._shown("key \U0001f511") == '"key \\U0001f511"'
    assert len(recipients._shown("\U0001f511" * 30)) <= 42  # cut after escaping, quotes included


def test_fingerprint_is_checked_even_with_nothing_to_encrypt(tmp_path, no_secrets):
    f = tmp_path / "a.md"
    f.write_text("nothing secret")
    args = ["texcret", str(f), "--recipients", str(rfile(tmp_path, 0)), "--recipients-fingerprint"]
    assert runner.invoke(app, [*args, "0" * 64]).exit_code == 11
    assert runner.invoke(app, [*args, recipients.fingerprint([v3.PublicKey(PKS[0])])]).exit_code == 0


def test_no_ml_kem_keeps_the_epoch_keys(monkeypatch):
    from test_prf import CRED_A, SoftKey

    def no_mlkem(seed):
        raise ValueError(xwing.NO_MLKEM)

    said = []
    monkeypatch.setattr(xwing, "public_key", no_mlkem)
    monkeypatch.setattr(prf, "_devices", lambda: [SoftKey({CRED_A: b"A" * 32})])
    monkeypatch.setattr(prf, "getpass", lambda *a: "1234")
    keys = prf.read_security_key("https://example.org", {1: None}, say=said.append, kem=True)
    assert len(keys) == 2 and any("no ML-KEM" in m for m in said)


def test_labels_are_shown_on_one_line_and_short():
    assert recipients._shown("a\t\t  b") == '"a b"'
    assert recipients._shown("x" * 40) == '"' + "x" * 40 + '"'
    assert len(recipients._shown("x" * 41)) == 42


SHARED = json.loads((VECTORS_DIR / "recipients.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("v", SHARED["files"], ids=lambda v: v["id"])
def test_shared_recipients_files(tmp_path, v):
    f = tmp_path / "r.txt"
    f.write_bytes(v["text"].encode())
    if "error" in v:
        with pytest.raises(ValueError, match=re.escape(v["error"]) or "."):
            recipients.load(f)
    else:
        assert [[k.id.hex(), k.label] for k in recipients.load(f)] == v["keys"]


def test_shared_recipients_are_what_the_generator_gives():
    spec = importlib.util.spec_from_file_location("generate_recipients", VECTORS_DIR / "generate_recipients.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    assert (VECTORS_DIR / "recipients.json").read_text(encoding="utf-8") == gen.render()
