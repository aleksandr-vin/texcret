"""Rotation (#7): `texcret rotate`, texcret.toml, retired recipients."""

import base64
import importlib
import json
import os
import stat

import pytest
from typer.testing import CliRunner

from conftest import VECTORS_DIR
from texcret import blocks, config, prf, recipients, utils, v3, xwing
from texcret.cli import app
from texcret.commands.detexcret import process_texcreted_blocks
from texcret.commands.texcret import process_texcret_blocks

rot = importlib.import_module("texcret.commands.rotate")
enc_cmd = importlib.import_module("texcret.commands.encrypt")
tx_cmd = importlib.import_module("texcret.commands.texcret")
load_cmd = importlib.import_module("texcret.commands.load_secrets")
runner = CliRunner()
SEEDS = [os.urandom(32) for _ in range(3)]
PKS = [v3.PublicKey(xwing.public_key(s)) for s in SEEDS]
KEMS = [v3.KemKey(s) for s in SEEDS]
STRONG = "correct-horse-battery-staple-of-unicorns"
STRONG2 = "another-fine-passphrase-with-plenty-of-words"


def tb(s):
    return "{% texcret %}" + s + "{% endtexcret %}"


def rfile(d, *idx):
    f = d / "recipients.txt"
    f.write_text("".join(f"{recipients.to_text(PKS[i].key)} reader{i} # {PKS[i].id.hex()}\n" for i in idx))
    return f


def make(path, text, secrets=(), passwords=(), **kw):
    path.write_text(text)
    process_texcret_blocks(path, path, list(secrets), list(passwords), pretty=True, **kw)
    return path


def plain(path, secrets=(), passwords=()):
    out = path.parent / "plain.out"
    process_texcreted_blocks(path, out, list(secrets), list(passwords))
    return out.read_text()


def prf_key(epoch=1, cred=b"cred-one"):
    return v3.PrfKey(cred, epoch, os.urandom(32))


@pytest.fixture(autouse=True)
def cwd(tmp_path, monkeypatch):
    d = tmp_path / "work"
    d.mkdir()
    monkeypatch.chdir(d)
    return d


@pytest.fixture
def loaded(monkeypatch):
    box = {"secrets": [], "passwords": [], "kw": None}

    def prep(*a, **k):
        box["kw"] = k
        return list(box["secrets"]), list(box["passwords"])

    monkeypatch.setattr(rot, "prep_secrets", prep)
    return box


def run(*args):
    return runner.invoke(app, ["rotate", *map(str, args)])


# ---------- rotating ----------


def test_removed_reader_cannot_read_the_result(cwd, loaded):
    src = f"a {tb('one')} b {tb('two')} c"
    f = make(cwd / "a.md", src, PKS[:2])
    old = blocks.scan(f.read_text())
    loaded["secrets"] = [KEMS[0]]
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0, 2))
    assert r.exit_code == 0, r.output
    assert plain(f, [KEMS[0]]) == src == plain(f, [KEMS[2]])
    assert plain(f, [KEMS[1]]) == f.read_text()
    new = blocks.scan(f.read_text())
    assert {x.obj.doc_id for x in new}.isdisjoint(x.obj.doc_id for x in old)
    assert f"X-Wing {PKS[1].id.hex()}" in r.output.split("No longer readable by:")[1]
    assert PKS[2].id.hex() in r.output.split("New recipients:")[1]


def test_old_document_key_opens_nothing(cwd, loaded):
    """A removed reader who kept the document key, not just their credential."""
    f = make(cwd / "a.md", tb("one"), PKS[:2])
    h = blocks.scan(f.read_text())[0].obj
    key = v3.unlock_doc(h, [KEMS[1]], []).key
    loaded["secrets"] = [KEMS[0]]
    assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0
    header, block = (x.obj for x in blocks.scan(f.read_text()))
    stale = v3.Doc(block.doc_id, key, header.recipients_raw, list(header.block_ids))
    with pytest.raises(v3.FormatError):
        stale.open_block(block)


def test_batches_and_old_formats_merge_into_one_document(cwd, loaded):
    v = next(v for v in json.loads((VECTORS_DIR / "v2.json").read_text())["vectors"] if v["id"] == "text-password")
    f = make(cwd / "a.md", f"x {tb('one')} y", PKS[:1])
    f.write_text(f.read_text() + tb("two"))
    process_texcret_blocks(f, f, [], [], pretty=True, write_secrets=PKS[:1])  # a second batch
    f.write_text(f.read_text() + blocks.to_markdown(base64.b64decode(v["blob_b64"])))
    loaded["secrets"], loaded["passwords"] = [KEMS[0]], [v["recipients"][0]["password"]]
    before = plain(f, loaded["secrets"], loaded["passwords"])
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 0, r.output
    assert [type(x.obj) for x in blocks.scan(f.read_text())] == [v3.DocHeader] + [v3.DocBlock] * 3
    assert plain(f, [KEMS[0]]).split() == before.split()
    assert "v2 recipient" in r.output and "\n    password" not in r.output.split("New recipients:")[1].split("✓")[0]


@pytest.mark.parametrize("flag,kinds", [
    ([], [v3.Sealed, v3.DocHeader, v3.DocBlock]),
    (["--per-block"], [v3.Sealed, v3.Sealed]),
    (["--per-document"], [v3.DocHeader, v3.DocBlock, v3.DocBlock]),
])
def test_layout(cwd, loaded, flag, kinds):
    a = make(cwd / "s.md", tb("sealed"), PKS[:1], per_block=True).read_text()
    f = make(cwd / "a.md", tb("doc"), PKS[:1])
    f.write_text(a + "between" + f.read_text())
    loaded["secrets"] = [KEMS[0]]
    before = plain(f, KEMS[:1])
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0), *flag)
    assert r.exit_code == 0, r.output
    assert [type(x.obj) for x in blocks.scan(f.read_text())] == kinds
    assert plain(f, KEMS[:1]) == before


def test_rotating_again_is_stable(cwd, loaded):
    f = make(cwd / "a.md", f"a\n\n{tb('one')}\n\nb{tb('two')}c\n", PKS[:1])
    loaded["secrets"] = [KEMS[0]]
    n, before = len(f.read_text()), plain(f, KEMS[:1])
    seen = {f.read_text()}
    for _ in range(3):
        assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0
        assert len(f.read_text()) == n and f.read_text() not in seen and plain(f, KEMS[:1]) == before
        seen.add(f.read_text())


def test_contents_that_are_not_text_or_look_like_markers_survive(cwd, loaded):
    for pt in (b"\xff\xfe\x00", b"x {% endtexcret %} {% texcret %} y", b"a\r\nb"):
        f = cwd / "a.md"
        f.write_text(blocks.to_markdown(v3.seal(pt, "odd name", PKS[:1], [])))
        loaded["secrets"] = [KEMS[0]]
        assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0
        (x,) = blocks.scan(f.read_text())
        assert utils.open_blob(x.blob, KEMS[:1]) == ("odd name", pt)


def test_crlf_permissions_and_symlinks_are_kept(cwd, loaded):
    f = make(cwd / "a.md", f"a\n{tb('one')}\nb\n", PKS[:1])
    f.write_bytes(f.read_bytes().replace(b"\n", b"\r\n"))
    f.chmod(0o640)
    link = cwd / "link.md"
    link.symlink_to(f)
    loaded["secrets"] = [KEMS[0]]
    assert run(link, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0
    data = f.read_bytes()
    assert link.is_symlink() and stat.S_IMODE(f.stat().st_mode) == 0o640
    assert data.count(b"\n") == data.count(b"\r\n") and data.startswith(b"a\r\n")
    assert sorted(p.name for p in cwd.iterdir()) == ["a.md", "link.md", "recipients.txt"]


def test_encrypted_files(cwd, loaded):
    f = cwd / "a.bin.enc"
    f.write_bytes(v3.seal(b"\x00payload", "a.bin", PKS[:2], []))
    loaded["secrets"] = [KEMS[0]]
    r = run(f, "--recipients", rfile(cwd, 0))
    assert r.exit_code == 0, r.output
    new = (cwd / "a.bin.enc.rotated").read_bytes()
    assert utils.open_blob(new, KEMS[:1]) == ("a.bin", b"\x00payload")
    assert utils.open_blob(new, KEMS[1:]) is None
    assert utils.open_blob(f.read_bytes(), KEMS[1:]) is not None  # without --in-file the input stays


def test_plaintext_never_reaches_the_disk_or_the_terminal(cwd, loaded, monkeypatch):
    f = make(cwd / "a.md", tb("a very secret text"), PKS[:1])
    written = []
    real = os.fdopen
    monkeypatch.setattr(os, "fdopen", lambda fd, *a: written.append(fd) or real(fd, *a))
    loaded["secrets"] = [KEMS[0]]
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 0 and written and "secret text" not in r.output
    assert b"secret text" not in b"".join(p.read_bytes() for p in cwd.iterdir())


# ---------- all or nothing ----------


def test_a_block_that_does_not_open_leaves_the_whole_file(cwd, loaded):
    a = make(cwd / "a.md", tb("mine"), PKS[:1])
    b = make(cwd / "b.md", tb("not mine"), PKS[1:2], per_block=True)
    good = make(cwd / "good.md", tb("good"), PKS[:1])
    a.write_text(a.read_text() + b.read_text())
    before = a.read_text()
    loaded["secrets"] = [KEMS[0]]
    r = run(a, good, "--in-file", "--recipients", rfile(cwd, 0, 2))
    assert r.exit_code == 13 and "still have their old recipients" in r.output
    assert a.read_text() == before
    assert "good" in plain(good, [KEMS[2]])  # the others still go on


@pytest.mark.parametrize("damage", ["header", "block", "base64"])
def test_modified_content_is_never_laundered(cwd, loaded, damage):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    found = blocks.scan(f.read_text())
    i = 0 if damage == "header" else 1
    blob = bytearray(found[i].blob)
    blob[-1] ^= 1
    md = blocks.to_markdown(bytes(blob)) if damage != "base64" else "\n[Texcret start]: #\n\n!!!\n\n[Texcret end]: #\n"
    f.write_text(f.read_text().replace(found[i].match.group(0), md))
    before = f.read_text()
    loaded["secrets"] = [KEMS[0]]
    assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 13
    assert f.read_text() == before


def test_a_stale_block_is_not_made_valid(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    h, b = blocks.scan(f.read_text())
    doc = v3.unlock_doc(h.obj, KEMS[:1], [])
    _, unlisted = doc.seal_block(b"stale")
    f.write_text(f.read_text() + blocks.to_markdown(unlisted))
    before = f.read_text()
    loaded["secrets"] = [KEMS[0]]
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 13 and "not listed" in r.output.replace("\n", " ") and f.read_text() == before


def test_a_header_nobody_opens_is_not_dropped(cwd, loaded):
    """Its blocks are gone, but it may still be all that is left of them."""
    other = make(cwd / "b.md", tb("theirs"), PKS[1:2])
    f = make(cwd / "a.md", tb("mine"), PKS[:1])
    f.write_text(f.read_text() + blocks.scan(other.read_text())[0].match.group(0))
    before = f.read_text()
    loaded["secrets"] = [KEMS[0]]
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0), "--accept-missing")
    assert r.exit_code == 13 and f.read_text() == before


def test_missing_blocks_need_a_yes(cwd, loaded):
    f = make(cwd / "a.md", f"{tb('one')} mid {tb('two')}", PKS[:1])
    m = blocks.scan(f.read_text())[2].match
    f.write_text(f.read_text()[: m.start()])
    before = f.read_text()
    loaded["secrets"] = [KEMS[0]]
    args = (f, "--in-file", "--recipients", rfile(cwd, 0))
    r = run(*args)
    assert r.exit_code == 13 and "--accept-missing" in r.output and f.read_text() == before
    assert run(*args, "--accept-missing").exit_code == 0
    assert len(blocks.scan(f.read_text())[0].obj.block_ids) == 1
    assert run(*args).exit_code == 0  # settled now


def test_lockout_needs_a_yes(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    before = f.read_text()
    loaded["secrets"] = [KEMS[0]]
    args = (f, "--in-file", "--recipients", rfile(cwd, 1))
    r = run(*args)
    assert r.exit_code == 13 and "--allow-lockout" in r.output and f.read_text() == before
    assert run(*args, "--allow-lockout").exit_code == 0
    assert plain(f, [KEMS[1]]) == tb("one") and plain(f, [KEMS[0]]) == f.read_text()


def test_a_failed_write_leaves_the_file(cwd, loaded, monkeypatch):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    before = f.read_text()
    loaded["secrets"] = [KEMS[0]]
    monkeypatch.setattr(rot.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("disk full")))
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 13 and f.read_text() == before
    assert sorted(p.name for p in cwd.iterdir()) == ["a.md", "recipients.txt"]


# ---------- who gets in ----------


def test_loaded_credentials_only_decrypt_unless_asked(cwd, loaded):
    k = prf_key()
    f = make(cwd / "a.md", tb("one"), [k, *PKS[:1]], [STRONG])
    loaded["secrets"], loaded["passwords"] = [k, KEMS[0]], [STRONG]
    args = (f, "--in-file", "--recipients", rfile(cwd, 0))
    r = run(*args)
    assert r.exit_code == 0, r.output
    lost = r.output.split("No longer readable by:")[1]
    assert "password" in lost and k.cred_hash.hex() in lost
    assert plain(f, [k], [STRONG]) == f.read_text()
    assert run(*args, "--with-loaded").exit_code == 0
    assert plain(f, [k]) == plain(f, [], [STRONG]) == plain(f, KEMS[:1]) == tb("one")


def test_epoch_bump(cwd, loaded):
    old, new = prf_key(1), prf_key(2)
    f = make(cwd / "a.md", tb("one"), [old])
    loaded["secrets"] = [old, new]
    r = run(f, "--in-file", "--epoch", "2")
    assert r.exit_code == 0, r.output
    assert "No longer readable" not in r.output  # the same credential, at another epoch
    assert loaded["kw"]["epochs"] == {1: {b"cred-one"}, 2: None}
    assert plain(f, [new]) == tb("one") and plain(f, [old]) == f.read_text()


def test_second_credential_left_out_is_named(cwd, loaded):
    a, b = prf_key(), prf_key(cred=b"cred-two")
    f = make(cwd / "a.md", tb("one"), [a, b])
    loaded["secrets"] = [a]
    r = run(f, "--in-file")
    assert r.exit_code == 0 and b"cred-two".hex() in r.output.split("No longer readable by:")[1]


def test_retired_password(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), [], [STRONG])
    loaded["passwords"] = [STRONG, STRONG2]  # even if it is still stored
    r = run(f, "--in-file", "--old-password", STRONG)
    assert r.exit_code == 0, r.output
    assert plain(f, [], [STRONG2]) == tb("one") and plain(f, [], [STRONG]) == f.read_text()


def test_old_password_and_public_keys_need_no_stored_secrets(cwd, monkeypatch):
    monkeypatch.setattr(rot, "prep_secrets", lambda *a, **k: pytest.fail("secrets were loaded"))
    f = make(cwd / "a.md", tb("one"), [], [STRONG])
    r = run(f, "--in-file", "--old-password", STRONG, "--recipients", rfile(cwd, 0), "--allow-lockout")
    assert r.exit_code == 0, r.output
    assert plain(f, KEMS[:1]) == tb("one")


def test_weak_new_passwords_are_refused(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), [], ["password1"])
    before = f.read_text()
    loaded["passwords"] = ["password1"]
    assert run(f, "--in-file").exit_code == 12 and f.read_text() == before


def test_nobody_to_encrypt_for(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), [b"s" * 32])
    loaded["secrets"] = [b"s" * 32]
    r = run(f, "--in-file")
    assert r.exit_code == 11 and "to encrypt for" in r.output


def test_fingerprint_mismatch_stops(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    before = f.read_text()
    assert run(f, "--in-file", "--recipients", rfile(cwd, 0), "--recipients-fingerprint", "0" * 64).exit_code == 11
    assert loaded["kw"] is None and f.read_text() == before


# ---------- dry run ----------


def test_dry_run_lists_and_changes_nothing(cwd, monkeypatch):
    monkeypatch.setattr(rot, "prep_secrets", lambda *a, **k: pytest.fail("secrets were loaded"))
    monkeypatch.setattr(rot, "ask_passwords", lambda *a, **k: pytest.fail("a password was asked for"))
    k = prf_key(3)
    f = make(cwd / "a.md", f"{tb('one')}{tb('two')}", [k, *PKS[:2]], [STRONG])
    g = cwd / "b.enc"
    g.write_bytes(v3.seal(b"x", "b", PKS[:1], []))
    plain_f = cwd / "c.md"
    plain_f.write_text(tb("later"))
    rec = rfile(cwd, 0)
    state = {p.name: p.read_bytes() for p in cwd.iterdir()}
    r = run(f, g, plain_f, "--dry-run", "--recipients", rec, "--old-password", "-")
    assert r.exit_code == 0, r.output
    assert {p.name: p.read_bytes() for p in cwd.iterdir()} == state
    for want in ("2 block(s)", "document header, 2 block(s)", f"X-Wing {PKS[0].id.hex()} \"reader0\"",
                 f"X-Wing {PKS[1].id.hex()}", f"PRF credential {k.cred_hash.hex()} epoch 3", "password", "v3 sealed"):
        assert want in r.output, want
    lost = r.output.split("rotating removes:")[1]
    assert PKS[1].id.hex() in lost and "password" in lost and k.cred_hash.hex() in lost


def test_dropped():
    x, y, p1, p2, pw = ("X-Wing", "a"), ("X-Wing", "b"), ("PRF", "c", 1), ("PRF", "c", 2), ("password",)
    assert rot.dropped([[x, y]], [x]) == [y]
    assert rot.dropped([[p1]], [p2]) == []
    assert rot.dropped([[x, y], [y]], [x]) == [y]  # one reader of two objects
    assert rot.dropped([[pw, pw]], [pw]) == [pw]


# ---------- texcret.toml ----------


def test_config_finds_the_nearest_within_the_repository(cwd, tmp_path):
    sub = cwd / "a" / "b"
    sub.mkdir(parents=True)
    (tmp_path / "texcret.toml").write_text("epoch = 9\n")
    assert config.find(sub) is None  # not in a repository: only the directory itself
    (cwd / "texcret.toml").write_text("epoch = 2\n")
    assert config.find(sub) is None and config.find(cwd) == (cwd / "texcret.toml").resolve()
    (cwd / ".git").mkdir()
    assert config.find(sub) == (cwd / "texcret.toml").resolve()
    (cwd / "texcret.toml").unlink()
    assert config.find(sub) is None  # never above the repository


@pytest.mark.parametrize("text", [
    "epoch = 'two'", "epoch = true", "epoch = -1", "epoch = 4294967296", "epoch = 1.0", "recipient = 'recipients.txt'",
    "recipients = 'nope.txt'", "recipients = ''", "recipients = ['recipients.txt']", "epoch = ", "[epoch]\nn = 1",
])
def test_bad_config_stops_everything(cwd, loaded, text):
    rfile(cwd, 0)
    (cwd / "texcret.toml").write_text(text)
    f = cwd / "a.md"
    f.write_text(tb("x"))
    g = make(cwd / "g.md", tb("x"), PKS[:1])
    for cmd, p in (("texcret", f), ("encrypt", f), ("rotate", g)):
        before = p.read_text()
        r = runner.invoke(app, [cmd, str(p)])
        assert r.exit_code == 11 and "texcret.toml" in r.output, (cmd, r.output)
        assert p.read_text() == before
    assert sorted(p.name for p in cwd.iterdir()) == ["a.md", "g.md", "recipients.txt", "texcret.toml"]


def test_config_sets_recipients_and_epoch(cwd, loaded, monkeypatch):
    for m in (tx_cmd, enc_cmd):
        monkeypatch.setattr(m, "prep_secrets", lambda *a, **k: pytest.fail("secrets were loaded"))
    rfile(cwd, 0)
    (cwd / "texcret.toml").write_text('epoch = 2\nrecipients = "recipients.txt"\n')
    f = cwd / "a.md"
    f.write_text(tb("one"))
    for cmd in (["texcret", "--in-file"], ["encrypt"]):
        r = runner.invoke(app, [*cmd, str(f)])
        assert r.exit_code == 0 and "texcret.toml" in r.output, r.output
    assert plain(f, KEMS[:1]) == tb("one")
    loaded["secrets"] = [KEMS[0], prf_key(1), prf_key(2)]
    assert run(f, "--in-file", "--with-loaded").exit_code == 0
    (h, _) = blocks.scan(f.read_text())
    assert rot.who_in(h.blob) == [("PRF", b"cred-one".hex(), 2), ("X-Wing", PKS[0].id.hex())]
    # the command line wins
    assert run(f, "--in-file", "--with-loaded", "--epoch", "1").exit_code == 0
    assert rot.who_in(blocks.scan(f.read_text())[0].blob)[0] == ("PRF", b"cred-one".hex(), 1)
    loaded["secrets"] = [KEMS[0]]
    r = run(f, "--in-file", "--no-config")
    assert r.exit_code == 11 and "Using" not in r.output


def test_config_epoch_0_is_an_epoch(cwd):
    (cwd / "texcret.toml").write_text("epoch = 0\n")
    assert config.resolve(None, False, None, None) == (0, None)
    assert config.resolve(None, False, 5, None) == (5, None)
    assert config.resolve(None, True, None, None) == (prf.DEFAULT_EPOCH, None)
    with pytest.raises(ValueError):
        config.resolve(cwd / "texcret.toml", True, None, None)


def test_load_secrets_uses_the_configured_epoch(cwd, monkeypatch):
    (cwd / "texcret.toml").write_text("epoch = 4\n")
    asked = []
    monkeypatch.setattr(load_cmd, "platform_read_secret", lambda *a, **k: asked.append(k["epochs"]) or "x")
    monkeypatch.setattr(load_cmd, "save_state", lambda *a: None)
    args = ["load-secrets", "--cert", "texcret.toml", "--key", "texcret.toml"]
    assert runner.invoke(app, args).exit_code == 0
    assert runner.invoke(app, [*args, "--epoch", "5", "--epoch", "4"]).exit_code == 0
    assert asked == [[4], [5, 4]]


# ---------- recipients file ----------


def test_key_id_comment_must_match_the_key(cwd):
    f = cwd / "r.txt"
    a, b = (recipients.to_text(p.key) for p in PKS[:2])
    f.write_text(f"{a} # {PKS[0].id.hex()}\n{b} bob # {PKS[1].id.hex().upper()}\n")
    assert len(recipients.load(f)) == 2
    for line in (f"{a} # {PKS[1].id.hex()}", f"{a} bob # {PKS[1].id.hex()}", f"{a} {PKS[1].id.hex()}"):
        f.write_text(line + "\n")
        with pytest.raises(ValueError, match="r.txt:1: the key ID is"):
            recipients.load(f)
