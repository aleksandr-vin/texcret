"""File-level behaviour of `texcret texcret` / `texcret detexcret` / `encrypt` / `decrypt`."""

import base64
import json
import os

import pytest

from conftest import ROOT, VECTORS_DIR, kdf_of, secrets_of
from texcret import blocks, v3
from texcret.commands.detexcret import process_texcreted_blocks
from texcret.commands.texcret import process_texcret_blocks
from texcret.constants import TEXCRET_BLOCK_RE, TEXCRETED_BLOCK_RE, MAGIC3
from texcret.utils import decrypt_with_passwords, parse_header_v2

V3 = json.loads((VECTORS_DIR / "v3.json").read_text(encoding="utf-8"))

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
    """Default (per-document): one header before the first block, then the blocks."""
    src = tmp_path / "doc.md"
    src.write_text(DOC, encoding="utf-8")
    enc, dec = tmp_path / "doc.md.texcreted", tmp_path / "doc.md.detexcreted"

    process_texcret_blocks(src, enc, [], ["roundtrip password"], pretty=True)
    enc_text = enc.read_text(encoding="utf-8")
    assert "Secret line" not in enc_text and "second secret" not in enc_text
    assert not TEXCRET_BLOCK_RE.search(enc_text)
    found = blocks.scan(enc_text)
    assert [type(f.obj) for f in found] == [v3.DocHeader, v3.DocBlock, v3.DocBlock]
    header = found[0].obj
    assert len(header.recipients) == 1
    assert header.block_ids == [f.obj.block_id for f in found[1:]]
    assert {f.obj.doc_id for f in found} == {header.doc_id}
    assert enc_text.index("Public intro.") < found[0].match.start() < enc_text.index("Middle text.")

    process_texcreted_blocks(enc, dec, [], ["roundtrip password"])
    assert dec.read_text(encoding="utf-8") == DOC


def test_a_lone_start_marker_in_prose_is_an_error_not_a_crash(tmp_path):
    src = tmp_path / "doc.md"
    src.write_text("Blocks start with `[Texcret start]: #`.\n" + DOC)
    with pytest.raises(ValueError, match="without its end"):
        process_texcret_blocks(src, src, [], ["roundtrip password"], pretty=True)
    assert "Secret line 1" in src.read_text()  # untouched


def test_texcret_per_block_roundtrip(tmp_path):
    src = tmp_path / "doc.md"
    src.write_text(DOC, encoding="utf-8")
    enc, dec = tmp_path / "enc.md", tmp_path / "dec.md"
    process_texcret_blocks(src, enc, [], ["roundtrip password"], pretty=True, per_block=True)
    found = blocks.scan(enc.read_text())
    assert [type(f.obj) for f in found] == [v3.Sealed, v3.Sealed]
    assert all(f.obj.name == "---" and len(f.obj.recipients) == 1 for f in found)
    process_texcreted_blocks(enc, dec, [], ["roundtrip password"])
    assert dec.read_text(encoding="utf-8") == DOC


@pytest.mark.parametrize("per_block", [False, True])
def test_roundtrip_preserves_block_contents_exactly(tmp_path, per_block):
    """Whatever the surrounding whitespace does, inner text survives byte-for-byte."""
    src = tmp_path / "a.md"
    src.write_text(DOC, encoding="utf-8")
    enc, dec = tmp_path / "a.enc.md", tmp_path / "a.dec.md"
    secret = os.urandom(32)
    process_texcret_blocks(src, enc, [secret], [], pretty=False, per_block=per_block)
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
    assert out.count(base64.b64encode(MAGIC3).decode()) == 3  # header and blocks kept, not lost
    assert out == enc.read_text(encoding="utf-8")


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


def test_v2_file_still_decrypts(tmp_path, v2):
    """Files written by `texcret encrypt` before v3 still open."""
    v = next(v for v in v2["vectors"] if v["id"] == "file-unicode-name")
    blob = base64.b64decode(v["blob_b64"])
    assert parse_header_v2(blob).name == "отчёт 2025.bin"
    assert decrypt_with_passwords(blob, ["file password 123"]) == base64.b64decode(v["plaintext_b64"])


def test_v3_sealed_file_decrypts_with_passwords():
    v = next(v for v in V3["vectors"] if v["id"] == "sealed-file-unicode-name")
    assert decrypt_with_passwords(base64.b64decode(v["blob_b64"]), ["file password 123"]) == base64.b64decode(
        v["plaintext_b64"]
    )


# ---- The CLI encoders must produce the vector bytes (they don't share code with the generator) ----


def replay_urandom(monkeypatch, v):
    """Make os.urandom hand out the vector's random_hex, in order."""
    queue = [bytes.fromhex(h) for h in v["random_hex"]]

    def fake(n):
        nxt = queue.pop(0)
        assert len(nxt) == n, f"unexpected os.urandom({n})"
        return nxt

    monkeypatch.setattr(os, "urandom", fake)
    return queue


def split_creds(v):
    creds = v["credentials"]
    secrets = secrets_of(creds)
    passwords = [r["password"] for r in creds if r["type"] == "password"]
    return secrets, passwords


def use_vector_kdf(monkeypatch, v):
    monkeypatch.setattr(v3, "password_kdf", kdf_of(v))


def test_cli_texcret_document_matches_vector_bytes(tmp_path, monkeypatch):
    v = next(v for v in V3["vectors"] if v["id"] == "doc-argon2")
    use_vector_kdf(monkeypatch, v)
    src, dst = tmp_path / "in.md", tmp_path / "out.md"
    src.write_text(
        "# Title\n"
        + "".join(
            "{% texcret %}" + base64.b64decode(b["plaintext_b64"]).decode() + "{% endtexcret %}"
            + f"\nText after block {i}.\n"
            for i, b in enumerate(v["blocks"])
        )
    )
    left = replay_urandom(monkeypatch, v)
    process_texcret_blocks(src, dst, *split_creds(v), pretty=True)
    assert left == []
    assert dst.read_text() == v["markdown"]


def test_cli_texcret_per_block_matches_vector_bytes(tmp_path, monkeypatch):
    v = next(v for v in V3["vectors"] if v["id"] == "sealed-argon2-mixed")
    use_vector_kdf(monkeypatch, v)
    src, dst = tmp_path / "in.md", tmp_path / "out.md"
    src.write_text("{% texcret %}" + base64.b64decode(v["plaintext_b64"]).decode() + "{% endtexcret %}")
    left = replay_urandom(monkeypatch, v)
    process_texcret_blocks(src, dst, *split_creds(v), pretty=True, per_block=True)
    assert left == []
    (block,) = TEXCRETED_BLOCK_RE.findall(dst.read_text())
    assert block.strip() == v["blob_b64_pretty"]


def test_cli_encrypt_file_matches_vector_bytes(tmp_path, monkeypatch):
    import importlib

    # texcret.commands re-exports a function named `encrypt` that shadows the submodule
    enc_cmd = importlib.import_module("texcret.commands.encrypt")

    v = next(v for v in V3["vectors"] if v["id"] == "sealed-argon2-password")
    use_vector_kdf(monkeypatch, v)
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
        allow_weak_password=False,
        hibp=False,
        security_key=False,
        epoch=1,
        recipients_file=None,
        recipients_fingerprint=None,
        config_file=None,
        no_config=True,
    )
    assert left == []
    out = (tmp_path / "out" / (v["name"] + ".enc")).read_bytes()
    assert out == base64.b64decode(v["blob_b64"])
