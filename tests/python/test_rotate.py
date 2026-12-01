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
from texcret.constants import TEXCRETED_BLOCK_RE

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


def test_config_of_another_user_is_not_used(cwd, monkeypatch):
    (cwd / "texcret.toml").write_text("epoch = 2\n")
    sub = cwd / "sub"
    sub.mkdir()
    (cwd / ".git").mkdir()
    lstat = config.Path.lstat

    class Theirs:  # CI runs as root, whose files are always trusted: fake the owner, not the current user
        st_uid = os.geteuid() + 1

    def owned_by_them(name):
        monkeypatch.setattr(config.Path, "lstat", lambda self: Theirs if self.name == name else lstat(self))

    owned_by_them("texcret.toml")
    for d in (cwd, sub):
        with pytest.raises(ValueError, match="another user"):
            config.find(d)
    owned_by_them(".git")
    with pytest.raises(ValueError, match="another user"):
        config.find(sub)
    assert config.find(cwd)  # .git doesn't matter here


def test_config_that_is_not_a_file_is_not_skipped(cwd):
    (cwd / "texcret.toml").symlink_to(cwd / "nowhere")
    with pytest.raises(ValueError, match="not a file"):
        config.find(cwd)
    (cwd / "texcret.toml").unlink()
    (cwd / "texcret.toml").mkdir()
    with pytest.raises(ValueError, match="not a file"):
        config.find(cwd)


def test_a_deleted_directory_is_explained(cwd, monkeypatch):
    def gone():
        raise FileNotFoundError

    monkeypatch.setattr(config.Path, "cwd", gone)
    with pytest.raises(ValueError, match="--no-config"):
        config.resolve(None, False, None, None)


@pytest.mark.parametrize("text", [
    "x = " + "[" * 100000, "recipients = '" + "a" * 5000 + "'", 'recipients = "\\u001b]0;pwn\\u0007x"', 'recipients = "a\\u0000"',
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
        assert r.exit_code == 11 and "texcret.toml" in r.output and "\x1b" not in r.output, (cmd, r.output)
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
    for line in (f"{a} # {PKS[1].id.hex()}", f"{a} bob # {PKS[1].id.hex()}", f"{a} {PKS[1].id.hex()}",
                 f"{a} # {PKS[1].id.hex()} bob", f"{a} bob {PKS[1].id.hex()}.", f"{a} {PKS[0].id.hex()} # {PKS[1].id.hex()}"):
        f.write_text(line + "\n")
        with pytest.raises(ValueError, match="r.txt:1: the key ID is"):
            recipients.load(f)


# ---------- what the first review found ----------


def raw(path, data):
    path.write_bytes(data)
    return path


@pytest.mark.parametrize("typo", ["not-the-password", STRONG + " "])
def test_a_mistyped_old_password_stops(cwd, loaded, typo):
    f = make(cwd / "a.md", tb("one"), [], [STRONG, STRONG2])
    before = f.read_text()
    loaded["passwords"] = [STRONG, STRONG2]
    r = run(f, "--in-file", "--old-password", typo)
    assert r.exit_code == 11 and "opens nothing here" in r.output and f.read_text() == before


def test_old_password_is_never_asked_from_the_cache(cwd, loaded, monkeypatch):
    asked = []
    monkeypatch.setattr(utils, "call_pinentry_getpin", lambda *a, **k: asked.append(k) or STRONG)
    f = make(cwd / "a.md", tb("one"), [], [STRONG, STRONG2])
    loaded["passwords"] = [STRONG2]
    assert run(f, "--in-file", "--old-password", "-").exit_code == 0
    assert [k["allow_external_password_cache"] for k in asked] == [False]


def test_old_password_works_for_every_kind_of_object(cwd, loaded):
    v = next(v for v in json.loads((VECTORS_DIR / "v2.json").read_text())["vectors"] if v["id"] == "text-password")
    old = v["recipients"][0]["password"]
    files = [cwd / "v2.md", cwd / "sealed.enc"]
    files[0].write_text("x" + blocks.to_markdown(base64.b64decode(v["blob_b64"])))
    files[1].write_bytes(v3.seal(b"x", "x", [], [old]))
    for f in files:
        loaded["passwords"] = [STRONG]
        assert run(f, "--in-file", "--old-password", old).exit_code == 0


def test_excluded_credential(cwd, loaded):
    a, b = prf_key(), prf_key(cred=b"cred-two")
    f = make(cwd / "a.md", tb("one"), [a, b])
    loaded["secrets"] = [a, b]
    for bad in ("0" * 16, "xyz"):
        assert run(f, "--in-file", "--exclude-credential", bad).exit_code == 11
    r = run(f, "--in-file", "--exclude-credential", b.cred_hash.hex().upper())
    assert r.exit_code == 0, r.output
    assert plain(f, [a]) == tb("one") and plain(f, [b]) == f.read_text()


def test_a_planted_block_cannot_stand_in_for_a_deleted_one(cwd, loaded):
    f = make(cwd / "a.md", f"{tb('keep')} mid {tb('victim')}", PKS[:1])
    victim = blocks.scan(f.read_text())[2]
    evil = v3.Doc.new(PKS[:1], [])
    ids = iter([victim.obj.block_id, os.urandom(12)])
    bid, blob = evil.seal_block(b"EVIL", rand=lambda n: next(ids))
    assert bid == victim.obj.block_id
    f.write_text(f.read_text()[: victim.match.start()] + blocks.to_markdown(evil.header([bid])) + blocks.to_markdown(blob))
    before = f.read_text()
    loaded["secrets"] = [KEMS[0]]
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 13 and "missing" in r.output and f.read_text() == before


def test_detexcret_warns_about_a_replaced_block(cwd, capsys):
    f = make(cwd / "a.md", f"{tb('keep')} mid {tb('victim')}", PKS[:1])
    victim = blocks.scan(f.read_text())[2]
    evil = v3.Doc.new(PKS[:1], [])
    ids = iter([victim.obj.block_id, os.urandom(12)])
    bid, blob = evil.seal_block(b"EVIL", rand=lambda n: next(ids))
    f.write_text(f.read_text()[: victim.match.start()] + blocks.to_markdown(evil.header([bid])) + blocks.to_markdown(blob))
    capsys.readouterr()
    plain(f, KEMS[:1])
    assert "1 block(s) listed in the document header are missing" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["[b].md", "[link=x].md", "a\x1b[2Jb.md"])
def test_odd_file_names(cwd, loaded, name):
    f = make(cwd / name, tb("one"), PKS[:1])
    good = make(cwd / "z.md", tb("two"), PKS[:1])
    loaded["secrets"] = [KEMS[0]]
    r = run(f, good, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 0 and "\x1b" not in r.output, r.output
    assert ("Rotated " + str(cwd / name).replace("\x1b", "\\x1b")).replace("\n", "") in r.output.replace("\n", "")


def test_closing_markup_in_a_path(cwd, loaded):
    (cwd / "[").mkdir()
    f = make(cwd / "[" / "b].md", tb("one"), PKS[:1])
    loaded["secrets"] = [KEMS[0]]
    assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0


def test_an_edit_while_waiting_for_a_touch_is_not_lost(cwd, monkeypatch):
    f = make(cwd / "a.md", tb("one"), PKS[:1])

    def prep(*a, **k):
        f.write_text(f.read_text() + "edited meanwhile")
        return [KEMS[0]], []

    monkeypatch.setattr(rot, "prep_secrets", prep)
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 13 and "changed while" in r.output and f.read_text().endswith("edited meanwhile")


def test_outputs_do_not_collide_or_follow_symlinks(cwd, loaded):
    for d in ("a", "b"):
        (cwd / d).mkdir()
        make(cwd / d / "i.md", tb(d), PKS[:1])
    loaded["secrets"] = [KEMS[0]]
    rec, out = rfile(cwd, 0), cwd / "out"
    r = run("a/i.md", "b/i.md", "--out-dir", out, "--recipients", rec)
    assert r.exit_code == 11 and not out.exists()
    assert run("a/i.md", "--in-file", "--out-dir", out, "--recipients", rec).exit_code == 2
    out.mkdir()
    target = cwd / "bashrc"
    target.write_text("mine")
    (out / "i.md.rotated").symlink_to(target)
    (cwd / "a" / "i.md").chmod(0o600)
    r = run("a/i.md", "--out-dir", out, "--recipients", rec)
    assert r.exit_code == 13 and target.read_text() == "mine"
    (out / "i.md.rotated").unlink()
    assert run("a/i.md", "--out-dir", out, "--recipients", rec).exit_code == 0
    assert stat.S_IMODE((out / "i.md.rotated").stat().st_mode) == 0o600


def outside(text):
    """Everything but the blocks' contents."""
    return "".join(TEXCRETED_BLOCK_RE.split(text)[::2])


@pytest.mark.parametrize("around", [
    ("a\r\nb\nc\n", "\nd\r\ne\n"), ("# Title", "Intro"), ("x ", " y"), ("\ufeffa\n\n", "\n\n\nb"), ("", ""),
])
def test_text_outside_blocks_is_untouched(cwd, loaded, around):
    f = make(cwd / "a.md", around[0] + tb("one") + around[1], PKS[:1])
    for data in (f.read_bytes(), f.read_bytes().replace(b"\n", b"\r\n")):
        f.write_bytes(data)
        loaded["secrets"] = [KEMS[0]]
        assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0
        assert outside(f.read_bytes().decode()) == outside(data.decode())


@pytest.mark.parametrize("nl", ["\n", "\r\n"])
def test_mixed_line_endings_stay(cwd, loaded, nl):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    data = b"top\r\nlf\n" + f.read_bytes().replace(b"\n", nl.encode()) + b"x\r\ny\nz"
    f.write_bytes(data)
    loaded["secrets"] = [KEMS[0]]
    assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0
    new = f.read_bytes()
    assert new.startswith(b"top\r\nlf\n") and new.endswith(b"x\r\ny\nz") and len(new) == len(data)


@pytest.mark.parametrize("nl", ["\n", "\r\n"])
def test_a_header_that_goes_does_not_join_lines(cwd, loaded, nl):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    h, b = blocks.scan(f.read_text())
    text = "# Title" + h.match.group(0) + "Intro" + b.match.group(0)
    f.write_bytes(text.replace("\n", nl).encode())
    loaded["secrets"] = [KEMS[0]]
    assert run(f, "--in-file", "--recipients", rfile(cwd, 0), "--per-block").exit_code == 0
    out = f.read_bytes().decode()
    assert out.startswith(f"# Title{nl}Intro{nl}[Texcret start]") and (nl == "\n" or out.count("\n") == out.count("\r\n"))


@pytest.mark.parametrize("nl", ["\n", "\r\n"])
def test_a_new_header_before_a_v2_block(cwd, loaded, nl):
    v = next(v for v in json.loads((VECTORS_DIR / "v2.json").read_text())["vectors"] if v["id"] == "text-password")
    loaded["secrets"], loaded["passwords"] = [KEMS[0]], [v["recipients"][0]["password"]]
    f = cwd / "a.md"
    for lead in ("top\n", "top ", ""):
        md = blocks.to_markdown(base64.b64decode(v["blob_b64"])).lstrip("\n")
        f.write_bytes((lead + md + "end").replace("\n", nl).encode())
        assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0
        out = f.read_bytes().decode()
        assert [type(x.obj) for x in blocks.scan(out)] == [v3.DocHeader, v3.DocBlock]
        assert out.startswith(lead.strip()) and out.endswith(nl + "end")
        assert nl == "\n" or out.count("\n") == out.count("\r\n")
        assert "\r\r" not in out


def test_errors_while_encrypting_do_not_stop_the_other_files(cwd, loaded, monkeypatch):
    a, b = (make(cwd / n, tb(n), PKS[:1]) for n in ("a.md", "b.md"))
    real, calls = v3.Doc.new, []

    def new(*args, **k):
        calls.append(1)
        if len(calls) == 1:
            raise rot.HashingError("Memory allocation error")
        return real(*args, **k)

    monkeypatch.setattr(v3.Doc, "new", new)
    loaded["secrets"] = [KEMS[0]]
    r = run(a, b, "--in-file", "--recipients", rfile(cwd, 0, 1))
    assert r.exit_code == 13 and "Not rotated" in r.output
    assert "b.md" in plain(b, [KEMS[1]])


def test_too_many_blocks_is_an_error_not_a_crash():
    with pytest.raises(ValueError, match="65535"):
        v3.Doc.new(PKS[:1], []).header([b"x" * 16] * 65536)


def test_leftover_ciphertext_fails(cwd, loaded):
    good = make(cwd / "a.md", tb("one"), PKS[:1]).read_text()
    loaded["secrets"] = [KEMS[0]]
    for text in (good.rsplit("[Texcret end]", 1)[0], good.split("#", 1)[1], "<p>VFhDMwAA" + "A" * 60 + "</p>", "x\nWUtMQjIA" + "A" * 60):
        f = cwd / "b.md"
        f.write_text(text)
        for flag in ("--in-file", "--dry-run"):
            r = run(f, flag, "--recipients", rfile(cwd, 0))
            assert r.exit_code == 13 and f.read_text() == text


def test_dry_run_fails_where_the_real_run_would(cwd):
    f = cwd / "a.md"
    f.write_text("\n[Texcret start]: #\n\n!!!\n\n[Texcret end]: #\n")
    assert run(f, "--dry-run").exit_code == 13
    f.write_bytes(b"\xff\xfe")
    assert run(f, "--dry-run").exit_code == 13 and run(f).exit_code == 13


def test_new_readers_are_listed(cwd, loaded):
    a = make(cwd / "a.md", tb("alice only"), PKS[:1])
    b = make(cwd / "b.md", tb("both"), PKS[:2])
    a.write_text(a.read_text() + b.read_text())
    loaded["secrets"] = [KEMS[0]]
    rec = rfile(cwd, 0, 1)
    for flag, title in (("--dry-run", "rotating adds:"), ("--in-file", "Newly readable by:")):
        r = run(a, flag, "--recipients", rec)
        assert r.exit_code == 0 and PKS[1].id.hex() in r.output.split(title)[1]


def test_why_a_header_fails_is_said(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    loaded["secrets"] = [KEMS[1]]
    assert "No loaded secret opens" in run(f, "--in-file", "--recipients", rfile(cwd, 0)).output.replace("\n", " ")


@pytest.mark.parametrize("kind", ["text", "file"])
def test_the_result_is_compared_with_the_original(cwd, loaded, monkeypatch, kind):
    loaded["secrets"] = [KEMS[0]]
    if kind == "text":
        f = make(cwd / "a.md", tb("one"), PKS[:1])
        real = v3.Doc.seal_block
        monkeypatch.setattr(v3.Doc, "seal_block", lambda self, pt, rand=None: real(self, pt + b"!", rand))
    else:
        f = raw(cwd / "a.enc", v3.seal(b"one", "n", PKS[:1], []))
        seal = v3.seal
        monkeypatch.setattr(v3, "seal", lambda pt, *a, **k: seal(pt + b"!", *a, **k))
    before = f.read_bytes()
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 13 and "same content" in r.output and f.read_bytes() == before


def test_lockout_of_an_encrypted_file_needs_a_yes(cwd, loaded):
    f = raw(cwd / "a.enc", v3.seal(b"one", "n", PKS[:1], []))
    before = f.read_bytes()
    loaded["secrets"] = [KEMS[0]]
    r = run(f, "--in-file", "--recipients", rfile(cwd, 1))
    assert r.exit_code == 13 and "--allow-lockout" in r.output and f.read_bytes() == before


def test_weak_password_flag_and_plain_base64(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), [], ["password1"])
    loaded["passwords"] = ["password1"]
    assert run(f, "--in-file", "--allow-weak-password", "--no-pretty").exit_code == 0
    assert all("\n" not in x.match.group(1).strip() for x in blocks.scan(f.read_text()))


def test_read_only_prf_keys_never_write(cwd, loaded):
    k = prf_key()
    twice = v3.PrfKey(k.cred_hash, 1, os.urandom(32), read_only=True)
    f = make(cwd / "a.md", tb("one"), [k])
    loaded["secrets"] = [twice, k]
    assert run(f, "--in-file").exit_code == 0
    assert plain(f, [k]) == tb("one") and plain(f, [twice]) == f.read_text()


# ---------- security key and stored secrets, end to end ----------


@pytest.fixture
def soft_key(monkeypatch):
    from test_prf import CRED_A, SoftKey

    touches = []

    monkeypatch.setattr(prf, "_devices", lambda: [SoftKey({CRED_A: b"A" * 32})])
    monkeypatch.setattr(prf, "getpass", lambda *a: "1234")
    real = prf._evaluate
    monkeypatch.setattr(prf, "_evaluate", lambda c, rp, salts: touches.append(salts["first"]) or real(c, rp, salts))
    return touches


def test_security_key_epoch_bump_end_to_end(cwd, soft_key):
    sk = ["--security-key", "--origin", "https://example.org"]
    f = cwd / "a.md"
    f.write_text(tb("one"))
    assert runner.invoke(app, ["texcret", str(f), "--in-file", *sk]).exit_code == 0
    soft_key.clear()
    r = run(f, "--in-file", "--epoch", "2", *sk)
    assert r.exit_code == 0, r.output
    assert sorted(soft_key) == sorted([prf.epoch_salt(1), prf.epoch_salt(2)])  # no X-Wing touch
    (w,) = rot.who_in(blocks.scan(f.read_text())[0].blob)
    assert w[0] == "PRF" and w[2] == 2


def test_security_key_to_public_keys_end_to_end(cwd, soft_key):
    sk = ["--security-key", "--origin", "https://example.org"]
    f = cwd / "a.md"
    f.write_text(tb("one"))
    assert runner.invoke(app, ["texcret", str(f), "--in-file", *sk]).exit_code == 0
    mine = runner.invoke(app, ["public-key", "--origin", "https://example.org"]).stdout.splitlines()[-1]
    (cwd / "recipients.txt").write_text(mine + "\n")
    soft_key.clear()
    r = run(f, "--in-file", "--epoch", "7", "--recipients", "recipients.txt", *sk)
    assert r.exit_code == 0, r.output  # the result opened with the key's X-Wing key
    assert soft_key == [prf.epoch_salt(1), prf.kem_salts()["first"]]  # not epoch 7: nothing is written for it
    assert [w[0] for w in rot.who_in(blocks.scan(f.read_text())[0].blob)] == ["X-Wing"]


def test_security_key_is_read_even_with_an_old_password(cwd, soft_key):
    f = make(cwd / "a.md", tb("one"), [], [STRONG])
    r = run(f, "--in-file", "--security-key", "--origin", "https://example.org", "--old-password", STRONG)
    assert r.exit_code == 0, r.output
    assert [w[0] for w in rot.who_in(blocks.scan(f.read_text())[0].blob)] == ["PRF"]


def test_stored_passwords_end_to_end(cwd):
    storage = json.dumps({"secretsB64": [], "passwords": [STRONG, STRONG2], "prf": []}).encode()
    blob = v3.seal(storage, "s", [], ["unlock"])
    utils.save_state("https://stored.example", {"secrets": base64.encodebytes(blob).decode()})
    f = make(cwd / "a.md", tb("one"), [], [STRONG])
    r = run(f, "--in-file", "--origin", "https://stored.example", "--password", "unlock", "--no-arg-passwords", "--old-password", STRONG)
    assert r.exit_code == 0, r.output
    assert plain(f, [], [STRONG2]) == tb("one") and plain(f, [], [STRONG, "unlock"]) == f.read_text()


def test_security_key_proves_the_result_after_an_old_password(cwd, soft_key):
    sk = ["--security-key", "--origin", "https://example.org"]
    mine = runner.invoke(app, ["public-key", *sk[1:]]).stdout.splitlines()[-1]
    (cwd / "recipients.txt").write_text(mine + "\n")
    f = make(cwd / "a.md", tb("one"), [], [STRONG])
    args = (f, "--in-file", "--recipients", "recipients.txt", "--old-password", STRONG)
    assert run(*args).exit_code == 13  # nothing loaded opens the result
    r = run(*args, *sk)
    assert r.exit_code == 0, r.output


# ---------- what the second review found ----------


def test_prose_about_texcret_is_not_ciphertext(cwd, loaded):
    prose = "Blocks start with `[Texcret start]: #` and `VFhDMwAA` (v3) or WUtMQjIA....\n\n"
    f = cwd / "a.md"
    loaded["secrets"] = [KEMS[0]]
    g = cwd / "b.md"
    g.write_text(prose)
    r = run(g, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 0 and "Nothing to do" in r.output
    f.write_text("`VFhDMwAA...` and " + make(cwd / "c.md", tb("x"), PKS[:1]).read_text())
    assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0


def test_a_result_never_replaces_another_input(cwd, loaded):
    a, b = make(cwd / "a.md", tb("a"), PKS[:1]), make(cwd / "a.md.rotated", tb("other"), PKS[:1])
    before = b.read_bytes()
    loaded["secrets"] = [KEMS[0]]
    r = run(a, b, "--recipients", rfile(cwd, 0))
    assert r.exit_code == 11 and b.read_bytes() == before and not (cwd / "a.md.rotated.rotated").exists()


def test_outputs_that_differ_only_in_case(cwd, loaded):
    for d, n in (("a", "I.md"), ("b", "i.md")):
        (cwd / d).mkdir()
        make(cwd / d / n, tb(d), PKS[:1])
    loaded["secrets"] = [KEMS[0]]
    assert run("a/I.md", "b/i.md", "--out-dir", cwd / "out", "--recipients", rfile(cwd, 0)).exit_code == 11


def test_a_link_and_its_target_together(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    (cwd / "l.md").symlink_to(f)
    before = f.read_bytes()
    loaded["secrets"] = [KEMS[0]]
    assert run(f, "l.md", "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 11 and f.read_bytes() == before


@pytest.mark.parametrize("nl", ["\n", "\r\n"])
@pytest.mark.parametrize("n", [2, 3])
def test_several_headers_that_go_do_not_join_lines(cwd, loaded, nl, n):
    empty = "".join(blocks.to_markdown(v3.Doc.new(PKS[:1], []).header([])) for _ in range(n))
    sealed = blocks.to_markdown(v3.seal(b"x", "---", PKS[:1], []))
    f = cwd / "a.md"
    f.write_bytes(("# Title" + empty + "Intro" + sealed).replace("\n", nl).encode())
    loaded["secrets"] = [KEMS[0]]
    assert run(f, "--in-file", "--recipients", rfile(cwd, 0)).exit_code == 0
    assert f.read_bytes().decode().startswith(f"# Title{nl}Intro{nl}[Texcret start]")


def test_hard_links_are_mentioned(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    os.link(f, cwd / "b.md")
    loaded["secrets"] = [KEMS[0]]
    assert "other hard links" in run(f, "--in-file", "--recipients", rfile(cwd, 0)).output


def test_a_stored_old_password_used_nowhere_is_fine(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), [], [STRONG2])
    loaded["passwords"] = [STRONG, STRONG2]
    r = run(f, "--in-file", "--old-password", STRONG)
    assert r.exit_code == 0 and len(rot.who_in(blocks.scan(f.read_text())[0].blob)) == 1


def test_stored_secrets_are_opened_next_to_an_old_password(cwd, loaded):
    f = make(cwd / "a.md", tb("one"), PKS[:1], [STRONG])
    loaded["secrets"] = [KEMS[0]]
    args = (f, "--in-file", "--recipients", rfile(cwd, 0), "--old-password", STRONG)
    assert run(*args).exit_code == 13 and loaded["kw"] is None
    assert run(*args, "--password", "unlock").exit_code == 0


def test_excluding_a_credential_that_is_only_in_the_file(cwd, loaded):
    a, b = prf_key(), prf_key(cred=b"cred-two")
    f = make(cwd / "a.md", tb("one"), [a, b])
    loaded["secrets"] = [a]
    assert run(f, "--in-file", "--exclude-credential", b.cred_hash.hex()).exit_code == 0


def test_an_epoch_bump_adds_nobody(cwd, loaded):
    old, new = prf_key(1), prf_key(2)
    f = make(cwd / "a.md", tb("one"), [old])
    loaded["secrets"] = [old, new]
    r = run(f, "--in-file", "--epoch", "2")
    assert r.exit_code == 0 and "Newly readable" not in r.output


def test_out_of_memory_is_one_file_not_a_crash(cwd, loaded, monkeypatch):
    f = make(cwd / "a.md", tb("one"), PKS[:1])
    loaded["secrets"] = [KEMS[0]]
    monkeypatch.setattr(v3.Doc, "new", lambda *a, **k: (_ for _ in ()).throw(MemoryError()))
    r = run(f, "--in-file", "--recipients", rfile(cwd, 0))
    assert r.exit_code == 13 and "MemoryError" in r.output


def test_an_old_password_of_a_modified_file_is_not_called_a_typo(cwd, loaded):
    blob = bytearray(v3.seal(b"one", "n", [], [STRONG]))
    blob[-1] ^= 1
    f = raw(cwd / "a.enc", bytes(blob))
    good = make(cwd / "g.md", tb("g"), [], [STRONG2])
    loaded["passwords"] = [STRONG2]
    r = run(f, good, "--in-file", "--old-password", STRONG)
    assert r.exit_code == 13 and "typo" not in r.output and "Rotated" in r.output


def test_an_old_password_that_cannot_be_tried(cwd, loaded, monkeypatch):
    f = make(cwd / "a.md", tb("one"), [], [STRONG])
    loaded["passwords"] = [STRONG2]
    monkeypatch.setattr(v3, "argon2id", lambda *a: (_ for _ in ()).throw(MemoryError()))
    r = run(f, "--in-file", "--old-password", STRONG)
    assert r.exit_code == 11 and "could not be tried" in r.output


def test_config_owner_root_and_recipients(cwd, monkeypatch):
    rfile(cwd, 0)
    (cwd / "texcret.toml").write_text('recipients = "recipients.txt"\n')
    lstat = config.Path.lstat

    def owned(name, uid):
        class St:
            st_uid = uid

        monkeypatch.setattr(config.Path, "lstat", lambda self: St if self.name == name else lstat(self))

    owned("texcret.toml", 0)
    assert config.find(cwd)
    owned("recipients.txt", os.geteuid() + 1)
    with pytest.raises(ValueError, match="another user"):
        config.resolve(None, False, None, None)
    assert config.resolve(cwd / "texcret.toml", False, None, None)[1]  # named: trusted


def test_hostile_recipients_file_name(cwd):
    name = "r\x1b[2J.txt"
    (cwd / name).write_text("junk\n")
    (cwd / "texcret.toml").write_text('recipients = "r\\u001b[2J.txt"\n')
    with pytest.raises(ValueError) as e:
        recipients.prepare(config.resolve(None, False, None, None)[1], None, lambda m: None)
    assert "\x1b" not in str(e.value)
