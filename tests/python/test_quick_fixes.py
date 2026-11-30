"""Issue #2 (hardening PR 1): no plaintext in CLI output, unwrap stops at first match,
state file permissions/atomicity, safe output names, detexcret keeps unopened blocks."""

import base64
import importlib
import json
import os
import stat

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import texcret.utils as utils
from texcret.commands.detexcret import process_texcreted_blocks
from texcret.commands.texcret import process_texcret_blocks
from texcret.constants import STATE_DIR, TEXCRETED_BLOCK_RE
from texcret.utils import Recipient, derive_wrapkey_from_password, make_header_v2, parse_header_v2

SECRET_TEXT = "Top secret: the vault code is 4711"


def mode(p):
    return stat.S_IMODE(p.stat().st_mode)


# ---- no plaintext / secrets on the console ----


def test_texcret_and_detexcret_print_no_plaintext(tmp_path, capsys):
    src, enc, dec = tmp_path / "a.md", tmp_path / "a.enc.md", tmp_path / "a.dec.md"
    src.write_text(f"x\n{{% texcret %}}{SECRET_TEXT}{{% endtexcret %}}\ny\n")
    process_texcret_blocks(src, enc, [], ["output test password"], pretty=True)
    process_texcreted_blocks(enc, dec, [], ["output test password"])
    out = capsys.readouterr()
    assert SECRET_TEXT in dec.read_text()
    for chunk in (SECRET_TEXT[:20], "vault", "4711", "output test password"):
        assert chunk not in out.out + out.err
    assert "block #1" in out.out and f"{len(SECRET_TEXT)} bytes" in out.out


def test_load_secrets_does_not_print_storage(monkeypatch, capsys, tmp_path):
    load_cmd = importlib.import_module("texcret.commands.load_secrets")
    storage = base64.b64encode(b"encrypted-storage-blob-" * 4).decode()
    monkeypatch.setattr(load_cmd, "platform_read_secret", lambda *a, **k: storage)
    monkeypatch.setattr(load_cmd, "save_state", lambda *a, **k: None)
    load_cmd.load_secrets(
        cert=tmp_path, key=tmp_path, port=8443, origin="https://example.com", bridge_base_path="", epoch=[1], timeout=0.01
    )
    out = capsys.readouterr().out
    assert "secrets loaded" in out
    assert storage[:16] not in "".join(out.split())  # rich wraps long lines; compare without whitespace


# ---- unwrap stops at the first success ----


def test_unwrap_stops_at_first_match(monkeypatch, v2):
    v = next(v for v in v2["vectors"] if v["id"] == "text-mixed-4-recipients")
    hdr = parse_header_v2(base64.b64decode(v["blob_b64"]))
    calls = []
    real = utils.derive_wrapkey_from_password

    def counting(pw, salt):
        calls.append(pw)
        return real(pw, salt)

    monkeypatch.setattr(utils, "derive_wrapkey_from_password", counting)
    # recipients: [secret, secret, "first password!", "second-password-π"]
    key = utils.unwrap_data_key(hdr, passwords=["first password!", "never tried"])
    assert key == bytes.fromhex(v["data_key_hex"])
    assert calls == ["first password!"] * 3  # r0, r1 fail; r2 opens; nothing after


def test_unwrap_tries_secrets_before_passwords(monkeypatch, v2):
    v = next(v for v in v2["vectors"] if v["id"] == "text-mixed-4-recipients")
    hdr = parse_header_v2(base64.b64decode(v["blob_b64"]))
    monkeypatch.setattr(utils, "derive_wrapkey_from_password", lambda *a: pytest.fail("password tried"))
    secret = base64.b64decode(v["recipients"][0]["secret_b64"])
    assert utils.unwrap_data_key(hdr, [secret], ["first password!"]) == bytes.fromhex(v["data_key_hex"])


def test_unwrap_returns_none_when_nothing_matches(v2):
    v = next(v for v in v2["vectors"] if v["id"] == "text-password")
    hdr = parse_header_v2(base64.b64decode(v["blob_b64"]))
    assert utils.unwrap_data_key(hdr, [os.urandom(32)], ["nope nope"]) is None


# ---- state dir/file permissions, atomic writes ----


def test_state_dir_created_0700():
    assert mode(STATE_DIR) == 0o700


@pytest.fixture
def state(tmp_path, monkeypatch):
    d = tmp_path / "texcrets"
    d.mkdir(mode=0o700)
    d.chmod(0o700)
    monkeypatch.setattr(utils, "STATE_DIR", d)
    monkeypatch.setattr(utils, "STATE_FILE", d / "secrets.json")
    return d


def test_save_state_writes_0600_atomically(state):
    utils.save_state("https://a", {"secrets": "AAA"})
    utils.save_state("https://b", {"secrets": "BBB"})
    f = state / "secrets.json"
    assert mode(f) == 0o600
    assert json.loads(f.read_text()) == {"https://a": {"secrets": "AAA"}, "https://b": {"secrets": "BBB"}}
    assert [p.name for p in state.iterdir()] == ["secrets.json"]  # no temp files left


def test_save_state_failure_keeps_old_file(state):
    utils.save_state("https://a", {"secrets": "AAA"})
    before = (state / "secrets.json").read_text()
    with pytest.raises(TypeError):
        utils.save_state("https://b", {"secrets": object()})
    assert (state / "secrets.json").read_text() == before
    assert [p.name for p in state.iterdir()] == ["secrets.json"]


def test_loose_permissions_warn(state, capsys):
    utils.save_state("https://a", {"secrets": "AAA"})
    utils.load_full_state()
    assert "Warning" not in capsys.readouterr().err
    (state / "secrets.json").chmod(0o644)
    state.chmod(0o755)
    utils.load_full_state()
    err = capsys.readouterr().err
    assert "secrets.json has permissions 644" in err and "has permissions 755" in err


# ---- detexcret keeps blocks it can't open ----


def test_detexcret_wrong_password_keeps_block_for_retry(tmp_path):
    src, enc, out1, out2 = (tmp_path / n for n in ("a.md", "b.md", "c.md", "d.md"))
    src.write_text(f"x\n{{% texcret %}}{SECRET_TEXT}{{% endtexcret %}}\ny\n")
    process_texcret_blocks(src, enc, [], ["right password"], pretty=True)
    process_texcreted_blocks(enc, out1, [], ["wrong password"])
    assert out1.read_text() == enc.read_text()  # untouched, markers included
    assert len(TEXCRETED_BLOCK_RE.findall(out1.read_text())) == 2  # document header + block
    process_texcreted_blocks(out1, out2, [], ["right password"])
    assert SECRET_TEXT in out2.read_text()


# ---- decrypt never writes outside the output dir ----


def enc_file(path, name: str, pt: bytes, pw: str):
    key, iv, salt, wiv = os.urandom(32), os.urandom(12), os.urandom(16), os.urandom(12)
    wrapped = derive_wrapkey_from_password(pw, salt).encrypt(wiv, key, None)
    path.write_bytes(make_header_v2(iv, name, [Recipient(salt, wiv, wrapped)]) + AESGCM(key).encrypt(iv, pt, None))


@pytest.mark.parametrize(
    "name, expected",
    [("../../evil.txt", "evil.txt"), ("/etc/evil.txt", "evil.txt"), ("..\\..\\evil.txt", "evil.txt"), ("ok.txt", "ok.txt")],
)
def test_decrypt_keeps_output_inside_out_dir(tmp_path, monkeypatch, name, expected):
    dec_cmd = importlib.import_module("texcret.commands.decrypt")
    work = tmp_path / "a" / "b"
    out = work / "out"
    work.mkdir(parents=True)
    out.mkdir()
    enc = work / "x.enc"
    enc_file(enc, name, b"payload", "a decrypt password")
    monkeypatch.setattr(dec_cmd, "prep_secrets", lambda *a, **k: ([], ["a decrypt password"]))
    dec_cmd.decrypt(
        paths=[enc], origin="https://localhost", out_dir=out, password=None, arg_passwords=False,
        force_secrets=True, allow_external_password_cache=False, reset_external_cache=False,
    )
    assert (out / expected).read_bytes() == b"payload"
    assert not (tmp_path / "evil.txt").exists() and not (work / "evil.txt").exists()


@pytest.mark.parametrize("name", ["..", ".", "", "a\x00b"])
def test_decrypt_refuses_degenerate_names(tmp_path, monkeypatch, name):
    dec_cmd = importlib.import_module("texcret.commands.decrypt")
    enc = tmp_path / "x.enc"
    enc_file(enc, name, b"payload", "a decrypt password")
    monkeypatch.setattr(dec_cmd, "prep_secrets", lambda *a, **k: ([], ["a decrypt password"]))
    out = tmp_path / "out"
    out.mkdir()
    dec_cmd.decrypt(
        paths=[enc], origin="https://localhost", out_dir=out, password=None, arg_passwords=False,
        force_secrets=True, allow_external_password_cache=False, reset_external_cache=False,
    )
    assert list(out.iterdir()) == []


def _run_decrypt(dec_cmd, enc, out):
    dec_cmd.decrypt(
        paths=[enc], origin="https://localhost", out_dir=out, password=None, arg_passwords=False,
        force_secrets=True, allow_external_password_cache=False, reset_external_cache=False,
    )


def test_decrypt_refuses_symlink_destination(tmp_path, monkeypatch):
    dec_cmd = importlib.import_module("texcret.commands.decrypt")
    monkeypatch.setattr(dec_cmd, "prep_secrets", lambda *a, **k: ([], ["a decrypt password"]))
    target = tmp_path / "elsewhere.txt"
    target.write_text("keep me")
    out = tmp_path / "out"
    out.mkdir()
    (out / "note.txt").symlink_to(target)
    enc = tmp_path / "x.enc"
    enc_file(enc, "note.txt", b"payload", "a decrypt password")
    _run_decrypt(dec_cmd, enc, out)
    assert target.read_text() == "keep me"


def test_decrypt_refuses_overwriting_its_input(tmp_path, monkeypatch):
    dec_cmd = importlib.import_module("texcret.commands.decrypt")
    monkeypatch.setattr(dec_cmd, "prep_secrets", lambda *a, **k: ([], ["a decrypt password"]))
    enc = tmp_path / "x.enc"
    enc_file(enc, "x.enc", b"payload", "a decrypt password")
    before = enc.read_bytes()
    _run_decrypt(dec_cmd, enc, tmp_path)
    assert enc.read_bytes() == before
