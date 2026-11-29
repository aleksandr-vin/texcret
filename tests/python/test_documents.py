"""Per-document headers in Markdown: reuse, manifest, stale/moved/deleted blocks (FORMAT.md)."""

import os

import pytest

from texcret import blocks, v3
from texcret.commands.detexcret import process_texcreted_blocks
from texcret.commands.texcret import process_texcret_blocks

PW = ["document test password"]
SECRET = os.urandom(32)


def tb(s: str) -> str:
    return "{% texcret %}" + s + "{% endtexcret %}"


def texcret(tmp_path, text: str, secrets=(), passwords=PW, **kw) -> str:
    src, dst = tmp_path / "in.md", tmp_path / "out.md"
    src.write_text(text, encoding="utf-8")
    process_texcret_blocks(src, dst, list(secrets), list(passwords), pretty=True, **kw)
    return dst.read_text(encoding="utf-8")


def detexcret(tmp_path, text: str, secrets=(), passwords=PW) -> str:
    src, dst = tmp_path / "in.md", tmp_path / "out.md"
    src.write_text(text, encoding="utf-8")
    process_texcreted_blocks(src, dst, list(secrets), list(passwords))
    return dst.read_text(encoding="utf-8")


def said(capsys) -> str:
    out = capsys.readouterr()
    return out.out + out.err


def kinds(text: str):
    return [type(f.obj).__name__ for f in blocks.scan(text)]


def md_of(text: str, i: int) -> str:
    return blocks.scan(text)[i].match.group(0)


def test_adding_a_block_reuses_the_header(tmp_path):
    one = texcret(tmp_path, f"a\n{tb('one')}\nb\n")
    h1 = blocks.scan(one)[0].obj
    two = texcret(tmp_path, one + f"c\n{tb('two')}\nd\n", passwords=PW + ["an extra password"])
    found = blocks.scan(two)
    assert kinds(two) == ["DocHeader", "DocBlock", "DocBlock"]
    h2 = found[0].obj
    assert h2.doc_id == h1.doc_id
    assert [r.raw for r in h2.recipients] == [r.raw for r in h1.recipients]  # recipients untouched
    assert h2.block_ids == [f.obj.block_id for f in found[1:]]
    assert detexcret(tmp_path, two) == f"a\n{tb('one')}\nb\nc\n{tb('two')}\nd\n"


def test_header_that_does_not_open_blocks_adding(tmp_path):
    one = texcret(tmp_path, tb("one"))
    with pytest.raises(ValueError, match="none of the loaded secrets"):
        texcret(tmp_path, one + tb("two"), passwords=["some other password"])


def test_per_block_adds_sealed_blocks_next_to_a_document(tmp_path):
    one = texcret(tmp_path, tb("one"))
    mixed = texcret(tmp_path, one + tb("two"), passwords=["some other password"], per_block=True)
    assert kinds(mixed) == ["DocHeader", "DocBlock", "Sealed"]
    out = detexcret(tmp_path, mixed, passwords=PW + ["some other password"])
    assert out == tb("one") + tb("two")


def test_two_headers_are_refused(tmp_path):
    a = texcret(tmp_path, tb("a"))
    b = texcret(tmp_path, tb("b"))
    with pytest.raises(ValueError, match="2 different document headers"):
        texcret(tmp_path, a + b + tb("c"))


def test_two_documents_in_one_file_detexcret(tmp_path):
    a = texcret(tmp_path, tb("a"))
    b = texcret(tmp_path, tb("b"))
    assert detexcret(tmp_path, a + b) == tb("a") + tb("b")


def test_block_from_another_document_is_left_as_is(tmp_path, capsys):
    a = texcret(tmp_path, tb("a"))
    b = texcret(tmp_path, tb("b"))
    moved = a + md_of(b, 1)  # b's block, without b's header
    out = detexcret(tmp_path, moved)
    assert out == tb("a") + md_of(b, 1)
    assert "document header is missing" in said(capsys)


def test_rolled_back_header_rejects_newer_block(tmp_path, capsys):
    """Header v1 lists [one]; v2 lists [one, two]. Putting v1 back leaves `two` unlisted."""
    v1 = texcret(tmp_path, tb("one"))
    v2 = texcret(tmp_path, v1 + tb("two"))
    rolled = md_of(v1, 0) + md_of(v2, 1) + md_of(v2, 2)
    out = detexcret(tmp_path, rolled)
    assert "two" not in out and tb("one") in out
    assert "not listed in its document header" in said(capsys)
    assert kinds(out) == ["DocHeader", "DocBlock"]  # header kept: a block still needs it


def test_unlisted_block_is_not_added_to_the_manifest(tmp_path, capsys):
    v1 = texcret(tmp_path, tb("one"))
    v2 = texcret(tmp_path, v1 + tb("two"))
    rolled = md_of(v1, 0) + md_of(v2, 1) + md_of(v2, 2)  # `two` is unlisted in v1's header
    v3_text = texcret(tmp_path, rolled + tb("three"))
    assert "isn't in its header" in said(capsys)
    found = blocks.scan(v3_text)
    unlisted = found[2].obj.block_id
    assert unlisted not in found[0].obj.block_ids and len(found[0].obj.block_ids) == 2
    out = detexcret(tmp_path, v3_text)
    assert tb("one") in out and tb("three") in out and "two" not in out


def test_deleted_block_warns(tmp_path, capsys):
    t = texcret(tmp_path, tb("one") + "\nmiddle\n" + tb("two"))
    without_second = t.replace(md_of(t, 2), "")
    out = detexcret(tmp_path, without_second)
    assert tb("one") in out
    assert "1 block(s) listed in the document header are missing" in said(capsys)


def test_tampered_header_keeps_everything(tmp_path, capsys):
    t = texcret(tmp_path, tb("one"))
    header = bytearray(blocks.scan(t)[0].blob)
    header[-1] ^= 0x01  # the tag
    bad = t.replace(md_of(t, 0), blocks.to_markdown(bytes(header)))
    assert detexcret(tmp_path, bad) == bad
    assert "Document header rejected" in said(capsys)


def test_header_dropped_only_when_no_block_needs_it(tmp_path):
    t = texcret(tmp_path, tb("one"), secrets=[SECRET], passwords=[])
    assert kinds(detexcret(tmp_path, t, secrets=[SECRET], passwords=[])) == []
    # wrong credential: nothing opens, header and block both stay
    assert detexcret(tmp_path, t, secrets=[os.urandom(32)], passwords=[]) == t


def test_document_blocks_are_much_smaller_than_sealed(tmp_path):
    """The point of per-document mode: recipients are stored once."""
    body = "".join(tb(f"block {i}") + "\n" for i in range(10))
    creds = dict(secrets=[os.urandom(32), os.urandom(32)], passwords=PW)
    per_doc = texcret(tmp_path, body, **creds)
    per_block = texcret(tmp_path, body, per_block=True, **creds)
    assert len(per_doc) < len(per_block) / 2


def test_new_document_ids_and_keys_are_fresh(tmp_path):
    a = blocks.scan(texcret(tmp_path, tb("same")))
    b = blocks.scan(texcret(tmp_path, tb("same")))
    assert a[0].obj.doc_id != b[0].obj.doc_id
    assert v3.unlock_doc(a[0].obj, [], PW).key != v3.unlock_doc(b[0].obj, [], PW).key


# ---- review fixes ----


def test_identical_duplicate_header_is_fine(tmp_path):
    t = texcret(tmp_path, tb("one"))
    doubled = md_of(t, 0) + t  # header pasted twice
    assert detexcret(tmp_path, doubled) == tb("one")
    more = texcret(tmp_path, doubled + tb("two"))
    found = blocks.scan(more)
    assert [f.is_header for f in found] == [True, True, False, False]
    assert found[0].blob == found[1].blob and len(found[0].obj.block_ids) == 2


def test_conflicting_headers_open_nothing(tmp_path, capsys):
    v1 = texcret(tmp_path, tb("one"))
    v2 = texcret(tmp_path, v1 + tb("two"))
    both = md_of(v1, 0) + v2
    assert detexcret(tmp_path, both) == both
    assert "Conflicting document headers" in said(capsys)


def test_malformed_v2_block_does_not_stop_the_file(tmp_path, capsys):
    good = texcret(tmp_path, tb("ok"))
    bad = blocks.to_markdown(b"YKLB2\x00" + b"\x00" * 13)
    out = detexcret(tmp_path, bad + good)
    assert out.startswith(bad) and tb("ok") in out
    assert "left as is" in said(capsys)


def test_header_kept_when_some_block_is_unreadable(tmp_path):
    t = texcret(tmp_path, tb("one") + tb("two"))
    broken = t.replace(md_of(t, 2), blocks.to_markdown(blocks.scan(t)[2].blob[:40]))
    out = detexcret(tmp_path, broken)
    assert tb("one") in out
    assert kinds(out) == ["DocHeader", "NoneType"]


def test_base64_after_padding_is_rejected():
    """Python used to stop at the first '=' (the browser rejects it): both now refuse."""
    (f,) = blocks.scan("\n[Texcret start]: #\n\nQQ==QUJD\n\n[Texcret end]: #\n")
    assert f.obj is None and f.error


def test_reusing_a_header_with_other_credentials_warns(tmp_path, capsys):
    one = texcret(tmp_path, tb("one"))
    said(capsys)
    texcret(tmp_path, one + tb("two"), passwords=PW + ["an extra password"])
    assert "keep the document's 1 existing recipient(s), not the 2 loaded now" in said(capsys)
    texcret(tmp_path, one + tb("two"))
    assert "existing recipient" not in said(capsys)


def test_writers_refuse_zero_recipients():
    with pytest.raises(ValueError, match="no secrets or passwords"):
        v3.Doc.new([], [])
    with pytest.raises(ValueError, match="no secrets or passwords"):
        v3.seal(b"x", "---", [], [])
