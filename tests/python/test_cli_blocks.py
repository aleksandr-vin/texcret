"""File-level behaviour of `texcret texcret` / `texcret detexcret` / `encrypt` / `decrypt`."""

import base64
import os

from conftest import ROOT
from texcret.commands.detexcret import process_texcreted_blocks
from texcret.commands.texcret import process_texcret_blocks
from texcret.constants import TEXCRET_BLOCK_RE, TEXCRETED_BLOCK_RE, MAGIC2
from texcret.utils import decrypt_with_passwords, parse_header_v2

DOC = """# Notes

Public intro.

{% texcret %}
Secret line 1 🔐
Secret line 2
{% endtexcret %}

Middle text.

{% texcret %}second secret{% endtexcret %}

Outro.
"""


def test_texcret_then_detexcret_roundtrip_password(tmp_path):
    src = tmp_path / "doc.md"
    src.write_text(DOC, encoding="utf-8")
    enc, dec = tmp_path / "doc.md.texcreted", tmp_path / "doc.md.detexcreted"

    process_texcret_blocks(src, enc, [], ["roundtrip password"], pretty=True)
    enc_text = enc.read_text(encoding="utf-8")
    assert "Secret line" not in enc_text and "second secret" not in enc_text
    assert not TEXCRET_BLOCK_RE.search(enc_text)
    blocks = TEXCRETED_BLOCK_RE.findall(enc_text)
    assert len(blocks) == 2
    for b in blocks:
        blob = base64.decodebytes(b.strip().encode())
        assert blob[:6] == MAGIC2
        hdr = parse_header_v2(blob)
        assert hdr.name == "---" and len(hdr.recipients) == 1

    process_texcreted_blocks(enc, dec, [], ["roundtrip password"])
    assert dec.read_text(encoding="utf-8") == DOC


def test_roundtrip_preserves_block_contents_exactly(tmp_path):
    """Whatever the surrounding whitespace does, inner text survives byte-for-byte."""
    src = tmp_path / "a.md"
    src.write_text(DOC, encoding="utf-8")
    enc, dec = tmp_path / "a.enc.md", tmp_path / "a.dec.md"
    secret = os.urandom(32)
    process_texcret_blocks(src, enc, [secret], [], pretty=False)
    process_texcreted_blocks(enc, dec, [secret], [])
    assert TEXCRET_BLOCK_RE.findall(dec.read_text()) == TEXCRET_BLOCK_RE.findall(DOC)


def test_detexcret_with_wrong_password_leaves_block(tmp_path):
    src = tmp_path / "doc.md"
    src.write_text(DOC, encoding="utf-8")
    enc, dec = tmp_path / "enc.md", tmp_path / "dec.md"
    process_texcret_blocks(src, enc, [], ["right password"], pretty=True)
    process_texcreted_blocks(enc, dec, [], ["wrong password"])
    out = dec.read_text(encoding="utf-8")
    assert "Secret line" not in out and "second secret" not in out
    assert out.count(base64.b64encode(MAGIC2).decode()) == 2  # ciphertext kept, not lost


def test_detexcret_committed_vector_in_markdown(tmp_path, v2):
    """A block as it sits in a published Markdown file (pretty base64) detexcrets."""
    v = next(v for v in v2["vectors"] if v["id"] == "text-password")
    md = tmp_path / "post.md"
    md.write_text(f"Intro\n\n[Texcret start]: #\n\n{v['blob_b64_pretty']}\n\n[Texcret end]: #\n\nEnd\n")
    out = tmp_path / "post.out.md"
    process_texcreted_blocks(md, out, [], [v["recipients"][0]["password"]])
    pt = base64.b64decode(v["plaintext_b64"]).decode()
    assert out.read_text() == "Intro\n{% texcret %}" + pt + "{% endtexcret %}\nEnd\n"


def test_readme_sample_block_is_v2():
    """The README's example texcret parses as v2 (we can't decrypt it: password unknown)."""
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    (inner,) = TEXCRETED_BLOCK_RE.findall(text)
    hdr = parse_header_v2(base64.decodebytes(inner.strip().encode()))
    assert hdr.name == "---" and len(hdr.recipients) == 1


def test_encrypt_file_format_decrypts(tmp_path, v2):
    """`texcret encrypt` writes header+ct with the file name; decrypt_with_passwords opens it."""
    v = next(v for v in v2["vectors"] if v["id"] == "file-unicode-name")
    blob = base64.b64decode(v["blob_b64"])
    assert parse_header_v2(blob).name == "отчёт 2025.bin"
    assert decrypt_with_passwords(blob, ["file password 123"]) == base64.b64decode(v["plaintext_b64"])


# ---- The CLI encoders must produce the vector bytes (they don't share code with the generator) ----


def replay_urandom(monkeypatch, v):
    """Make os.urandom return the vector's data key, data IV, then salt/wrap IV per recipient."""
    queue = [bytes.fromhex(v["data_key_hex"]), bytes.fromhex(v["data_iv_hex"])]
    for r in v["recipients"]:
        queue += [bytes.fromhex(r["salt_hex"]), bytes.fromhex(r["wrap_iv_hex"])]

    def fake(n):
        nxt = queue.pop(0)
        assert len(nxt) == n, f"unexpected os.urandom({n})"
        return nxt

    monkeypatch.setattr(os, "urandom", fake)
    return queue


def split_creds(v):
    secrets = [base64.b64decode(r["secret_b64"]) for r in v["recipients"] if r["type"] == "secret"]
    passwords = [r["password"] for r in v["recipients"] if r["type"] == "password"]
    return secrets, passwords


def test_cli_texcret_block_matches_vector_bytes(tmp_path, monkeypatch, v2):
    v = next(v for v in v2["vectors"] if v["id"] == "text-mixed-4-recipients")
    src, dst = tmp_path / "in.md", tmp_path / "out.md"
    src.write_text("{% texcret %}" + base64.b64decode(v["plaintext_b64"]).decode() + "{% endtexcret %}")
    left = replay_urandom(monkeypatch, v)
    process_texcret_blocks(src, dst, *split_creds(v), pretty=True)
    assert left == []
    (block,) = TEXCRETED_BLOCK_RE.findall(dst.read_text())
    assert block.strip() == v["blob_b64_pretty"]


def test_cli_encrypt_file_matches_vector_bytes(tmp_path, monkeypatch, v2):
    import importlib

    # texcret.commands re-exports a function named `encrypt` that shadows the submodule
    enc_cmd = importlib.import_module("texcret.commands.encrypt")

    v = next(v for v in v2["vectors"] if v["id"] == "large-plaintext")
    src = tmp_path / v["name"]
    src.write_bytes(base64.b64decode(v["plaintext_b64"]))
    monkeypatch.setattr(enc_cmd, "prep_secrets", lambda *a, **k: split_creds(v))
    left = replay_urandom(monkeypatch, v)
    enc_cmd.encrypt(
        paths=[src],
        origin="https://localhost",
        out_dir=tmp_path / "out",
        password=None,
        arg_passwords=False,
        force_secrets=True,
        allow_external_password_cache=False,
        reset_external_cache=False,
    )
    assert left == []
    out = (tmp_path / "out" / (v["name"] + ".enc")).read_bytes()
    assert out == base64.b64decode(v["blob_b64"])
