"""The documents' links resolve, and the numbers in them are the code's (#9)."""

import base64
import importlib
import json
import math
import re

import pytest
import typer
from typer.testing import CliRunner

from conftest import ROOT
from texcret import blocks, passwords, prf, utils, v3
from texcret.cli import app
from texcret.constants import MAGIC2, MAGIC3, TEXCRETED_BLOCK_RE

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
    a = v3.ARGON2_DEFAULT
    assert f"({a.memory_kib // 1024} MiB, {a.iterations} passes)" in text and f"({v3.PBKDF2_ITERATIONS:,}" in text
    bits = math.log2(7776)
    assert f"{passwords.DEFAULT_WORDS} words ({int(passwords.DEFAULT_WORDS * bits)} bits)" in text
    for words, n in re.findall(r"--words (\d+)` \((\d+) bits\)", text):
        assert int(int(words) * bits) == int(n)
    assert "(mode 0600)" in text and f"use up the {prf.MAX_EPOCHS} epochs" in re.sub(r"\s+", " ", text)


JS = (ROOT / "public/texcret.js").read_text(encoding="utf-8")


def test_labels_and_limits_are_in_the_format_and_in_both_implementations():
    text = re.sub(r"\s+", " ", read("FORMAT.md"))
    py = "".join((ROOT / "texcret" / f).read_text(encoding="utf-8") for f in ("prf.py", "v3.py", "xwing.py", "recipients.py", "constants.py"))
    for label in ("texcret/epoch/", "texcret/kem/v1", "texcret1pq", "texcret/v3/prf-wrap", "texcret/v3/xwing-wrap",
                  "texcret/v3/header-mac", "texcret/v3/block-key", "YK-largeBlob-text", "WebAuthn PRF"):
        assert label in text and label in py and label in JS, label
    assert f"most {prf.MAX_EPOCHS} epochs at once" in text and f"MAX_EPOCHS: {prf.MAX_EPOCHS}," in JS
    assert f"MAX_RECIPIENTS: {v3.MAX_RECIPIENTS}," in JS
    for magic in (MAGIC2, MAGIC3):
        assert f"`{base64.b64encode(magic).decode()}`" in text
    a = v3.ARGON2_DEFAULT
    assert f"{{ memoryKib: {a.memory_kib // 1024} * 1024, iterations: {a.iterations}, parallelism: {a.parallelism} }}" in JS


COMMANDS = typer.main.get_command(app).commands


@pytest.mark.parametrize("doc", DOCS)
def test_commands_and_options_exist(doc):
    text = read(doc)
    code = re.findall(r"`([^`\n]+)`", text) + re.findall(r"^ {4}(\S.*)$", text, flags=re.M)
    every = {o for c in COMMANDS.values() for p in c.params for o in p.opts + p.secondary_opts}
    every |= {"--version"}
    seen = 0
    for line in code:
        line = line.split("#")[0]
        m = re.match(r"(?:uv run )?texcret ([a-z-]+)\b(.*)", line)
        if m and m[1] in COMMANDS:
            seen += 1
            known = {o for p in COMMANDS[m[1]].params for o in p.opts + p.secondary_opts}
            assert set(re.findall(r"(?<!\S)--[a-z-]+", m[2])) <= known, line
        elif m and not re.match(r"(uv run )?texcret (CLI|blocks?|text)", line):
            assert m[1] in COMMANDS, line
        elif line.startswith("--"):
            assert set(re.findall(r"(?<!\S)--[a-z-]+", line)) <= every, line
    assert seen >= {"README.md": 18, "SECURITY.md": 8, "FORMAT.md": 3}[doc], seen


def passphrase_commands():
    text = read("SECURITY.md")
    part = text[text.index("### A passphrase recipient") : text.index("## Decisions")]
    commands = [c.split()[1:] for c in re.findall(r"^ {4}(texcret .*)$", part, flags=re.M)]
    assert [c[0] for c in commands] == ["encrypt", "texcret"] * 2 + ["decrypt", "detexcret"]
    assert all("--no-allow-external-password-cache" in c for c in commands)
    return commands[:2], commands[2:]


PHRASE, STORED = "roman-crayon-glacial-stopped-unselfish-severity", "upscale-nimble-grief-tartly-onion-sash"
MD = "Intro\n\n{% texcret %}a block{% endtexcret %}\n"


@pytest.fixture
def work(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "list_state_secrets", lambda o: "")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "file.txt").write_text("a file")
    (tmp_path / "docs.md").write_text(MD)
    return tmp_path


def test_the_recovery_commands_work(work, monkeypatch):
    """SECURITY.md's, with nothing stored and only the passphrase."""
    monkeypatch.setattr(utils, "call_pinentry_getpin", lambda *a, **k: PHRASE)
    for i, c in enumerate(passphrase_commands()[1]):
        r = CliRunner().invoke(app, c)
        assert r.exit_code == 0, (c, r.output)
        if i == 1:
            (work / "file.txt").unlink()
            assert "a block" not in (work / "docs.md").read_text()
    assert (work / "file.txt").read_text() == "a file" and (work / "docs.md").read_text() == MD


@pytest.mark.parametrize("typo", [False, True])
def test_the_commands_for_stored_secrets_keep_them(work, monkeypatch, typo):
    storage = {"secretsB64": [], "passwords": [], "prf": [
        {"credHashB64": base64.b64encode(b"c" * 8).decode(), "epoch": 1, "keyB64": base64.b64encode(b"k" * 32).decode()}]}
    blob = v3.seal(json.dumps(storage).encode(), "secretsB64", [], [STORED])
    monkeypatch.setattr(utils, "list_state_secrets", lambda o: base64.b64encode(blob).decode())
    answers = []
    monkeypatch.setattr(utils, "call_pinentry_getpin", lambda *a, **k: answers.pop(0))
    for c in passphrase_commands()[0]:
        answers[:] = [STORED + "x" * typo, PHRASE]
        r = CliRunner().invoke(app, c)
        assert (r.exit_code != 0) == typo, (c, r.output)
    if typo:
        assert not (work / "file.txt.enc").exists() and (work / "docs.md").read_text() == MD
        return
    sealed = v3.parse((work / "file.txt.enc").read_bytes())
    header = blocks.scan((work / "docs.md").read_text())[0].obj
    for obj in (sealed, header):
        assert [x.epoch for x in obj.recipients] == [1, None, None]  # the stored key, and both passwords


def test_the_marker_rule_is_the_code_s():
    assert f"`{TEXCRETED_BLOCK_RE.pattern}`" in read("FORMAT.md")


def test_list_secrets_hides_them(monkeypatch):
    mod = importlib.import_module("texcret.commands.list_secrets")
    monkeypatch.setattr(mod, "prep_secrets", lambda *a, **k: ([b"\x01" * 32], ["zq9 [red]horse jw"]))
    hidden = CliRunner().invoke(app, ["list-secrets"]).output
    assert "zq9" not in hidden and "jw" not in hidden and "AQEB" not in hidden
    shown = CliRunner().invoke(app, ["list-secrets", "--show-secrets"]).output
    assert "zq9 [red]horse jw" in shown and "AQEB" in shown
