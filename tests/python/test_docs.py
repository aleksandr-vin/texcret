"""The documents' links resolve, and the numbers in them are the code's (#9)."""

import re

import pytest

from conftest import ROOT
from texcret import passwords, v3

DOCS = ["README.md", "SECURITY.md", "FORMAT.md"]
read = lambda name: (ROOT / name).read_text(encoding="utf-8")


def anchors(text):
    """GitHub's: lower case, punctuation dropped, spaces to hyphens."""
    text = re.sub(r"^```.*?^```", "", text, flags=re.M | re.S)
    return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in re.findall(r"^#+ (.*)$", text, flags=re.M)}


@pytest.mark.parametrize("doc", DOCS)
def test_links_resolve(doc):
    text = read(doc)
    links = re.findall(r"\]\(([^)\s]+)\)", text)
    assert links
    for link in links:
        if re.match(r"https?:", link):
            continue
        path, _, anchor = link.partition("#")
        assert not path or (ROOT / path).exists(), link
        if anchor:
            assert anchor in anchors(read(path or doc)), link


def test_the_format_has_the_codes_numbers():
    text = read("FORMAT.md")
    for info in (v3.INFO_PRF_WRAP, v3.INFO_XWING_WRAP, v3.INFO_HEADER_MAC, v3.INFO_BLOCK_KEY, v3.PASSKEY_INFO):
        assert f'"{info.decode()}"' in text
    a = v3.ARGON2_DEFAULT
    assert f"`m = {a.memory_kib}` (64 MiB), `t = {a.iterations}`, `p = {a.parallelism}`" in text
    for n in (v3.PBKDF2_MAX_ITERATIONS, v3.MAX_PBKDF2_WORK, v3.ARGON2_MAX_MEMORY_KIB, v3.MAX_ARGON2_WORK, v3.PBKDF2_ITERATIONS):
        assert f"{n:,}" in text
    assert f"more than {v3.MAX_RECIPIENTS} recipients" in text
    assert f"parallelism outside 1..{v3.ARGON2_MAX_PARALLELISM}" in text and f"iterations outside 1..{v3.ARGON2_MAX_ITERATIONS}" in text


def test_record_sizes():
    sizes = dict(re.findall(r"(largeBlob|PRF|X-Wing|PBKDF2 password|Argon2id password)\s+body\s+(\d+)", read("FORMAT.md")))
    wrapped = v3.IV_LEN + v3.WRAPPED_LEN
    assert {k: int(n) for k, n in sizes.items()} == {
        "largeBlob": v3.SALT_LEN + wrapped, "PRF": v3.CRED_HASH_LEN + 4 + v3.SALT_LEN + wrapped,
        "X-Wing": v3.KEY_ID_LEN + 1120 + wrapped, "PBKDF2 password": 1 + 4 + v3.SALT_LEN + wrapped,
        "Argon2id password": 1 + 9 + v3.SALT_LEN + wrapped,
    }


def test_the_security_document_has_the_codes_numbers():
    text = read("SECURITY.md")
    assert passwords.DEFAULT_WORDS == 6 and "6 words (77 bits)" in text
    assert "64 MiB, 3 passes" in text and v3.ARGON2_DEFAULT.memory_kib == 65536 and v3.ARGON2_DEFAULT.iterations == 3
    assert f"{v3.PBKDF2_ITERATIONS:,}" in text
