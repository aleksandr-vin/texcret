"""Password hardening (#4): strength gate, passphrase generator, HIBP range query, CLI wiring."""

import hashlib
import http.client
import importlib
import io
import math
import os
import subprocess
import sys
import urllib.error

import pytest
from typer.testing import CliRunner

from texcret import passwords as P
from texcret import blocks, v3
from texcret.cli import app
from texcret.utils import open_blob

enc_cmd = importlib.import_module("texcret.commands.encrypt")  # `texcret.commands.encrypt` is shadowed
tx_cmd = importlib.import_module("texcret.commands.texcret")
runner = CliRunner()


@pytest.mark.parametrize("pw", ["password", "password123", "qwertyuiop", "Summer2024!", "aaaaaaaaaaaa", "a" * 300])
def test_weak_passwords_fail(pw):
    s = P.strength(pw)
    assert not s.ok and s.score < P.MIN_SCORE
    assert s.describe().startswith(f"strength {s.score}/4")


def test_feedback_text_explains():
    assert "common" in P.strength("password123").describe().lower()


def test_wordlist_is_the_eff_large_list():
    wl = P.wordlist()
    assert len(wl) == 7776 == len(set(wl))
    assert (wl[0], wl[-1]) == ("abacus", "zoom")
    from importlib.resources import files

    raw = files("texcret").joinpath("data/eff_large_wordlist.txt").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"


def test_generator_output_passes_the_gate():
    wl = set(P.wordlist())
    for _ in range(200):
        words = P.gen_passphrase(separator=" ").split(" ")  # "-" also occurs inside 4 list words
        assert len(words) == P.DEFAULT_WORDS and set(words) <= wl
        phrase = P.gen_passphrase()
        assert P.strength(phrase).ok, phrase
    assert P.DEFAULT_WORDS * math.log2(7776) > 77


def test_generator_uses_the_whole_list():
    seen = {w for _ in range(3000) for w in P.gen_passphrase(6, " ").split(" ")}
    assert len(seen) > 7776 * 0.85  # 18000 draws cover ~90% of the list; a biased picker wouldn't


def test_hyphenated_words_stay_unambiguous():
    """No hyphenated list word splits into list words, so "-" joined phrases lose no entropy."""
    wl = set(P.wordlist())
    hyphenated = [w for w in wl if "-" in w]
    assert len(hyphenated) == 4
    assert not any(set(w.split("-")) <= wl for w in hyphenated)


def test_generator_separator_and_count():
    assert len(P.gen_passphrase(8, " ").split(" ")) == 8
    with pytest.raises(ValueError):
        P.gen_passphrase(0)


# ---- HIBP (never really called in tests) ----


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_hibp(seen: dict):
    def opener(req, timeout):
        seen["url"], seen["headers"] = req.full_url, dict(req.header_items())
        sha = hashlib.sha1(b"password123").hexdigest().upper()
        return FakeResp(f"{sha[5:]}:2254650\r\n0000000000000000000000000000000000A:0\r\n".encode())

    return opener


def test_pwned_count_sends_only_a_prefix():
    seen = {}
    assert P.pwned_count("password123", opener=fake_hibp(seen)) == 2254650
    sha = hashlib.sha1(b"password123").hexdigest().upper()
    assert seen["url"] == P.HIBP_RANGE_URL + sha[:5]
    assert sha[5:] not in seen["url"]
    assert seen["headers"].get("Add-padding") == "true"
    assert P.pwned_count("some other phrase", opener=fake_hibp({})) == 0


# ---- the gate ----


def test_gate_refuses_weak_and_allows_with_warning():
    said = []
    assert P.gate(["password123"], echo=said.append) is False
    assert any("Refusing to encrypt" in s for s in said)
    said.clear()
    assert P.gate(["password123"], allow_weak=True, echo=said.append) is True
    assert any("WARNING: --allow-weak-password" in s for s in said)
    assert P.gate([P.gen_passphrase()], echo=said.append) is True


def test_gate_hibp(monkeypatch):
    strong = P.gen_passphrase()
    monkeypatch.setattr(P, "pwned_count", lambda pw: 5)
    said = []
    assert P.gate([strong], hibp=True, echo=said.append) is False
    assert any("known breaches" in s for s in said)

    def offline(pw):
        raise P.BreachCheckError("network down")

    monkeypatch.setattr(P, "pwned_count", offline)
    assert P.gate([strong], hibp=True, echo=said.append) is False  # asked for and not done: stop
    assert P.gate([strong], hibp=False, echo=said.append) is True


# ---- CLI ----


def test_cli_gen_passphrase():
    r = runner.invoke(app, ["gen-passphrase", "--words", "7", "--separator", "_"])
    assert r.exit_code == 0
    assert len(r.stdout.strip().split("_")) == 7


@pytest.mark.parametrize("cmd_mod,cmd", [(enc_cmd, "encrypt"), (tx_cmd, "texcret")])
def test_cli_refuses_weak_password(tmp_path, monkeypatch, cmd_mod, cmd):
    f = tmp_path / "a.md"
    f.write_text("{% texcret %}secret{% endtexcret %}")
    monkeypatch.setattr(cmd_mod, "prep_secrets", lambda *a, **k: ([], ["password123"]))
    r = runner.invoke(app, [cmd, str(f)])
    assert r.exit_code == 12, r.output
    assert "Refusing to encrypt" in r.output
    assert not (tmp_path / "a.md.enc").exists() and not (tmp_path / "a.md.texcreted").exists()

    r = runner.invoke(app, [cmd, str(f), "--allow-weak-password"])
    assert r.exit_code == 0, r.output
    assert "WARNING" in r.output


def test_cli_secrets_only_needs_no_password_check(tmp_path, monkeypatch):
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    monkeypatch.setattr(enc_cmd, "prep_secrets", lambda *a, **k: ([v3.PrfKey(b"c" * 8, 1, b"\x01" * 32)], []))
    monkeypatch.setattr(P, "pwned_count", lambda pw: pytest.fail("no password, no lookup"))
    assert runner.invoke(app, ["encrypt", str(f), "--hibp"]).exit_code == 0


def test_cli_strong_password_encrypts_with_argon2id(tmp_path, monkeypatch):
    f = tmp_path / "a.bin"
    f.write_bytes(b"payload")
    phrase = P.gen_passphrase()
    monkeypatch.setattr(enc_cmd, "prep_secrets", lambda *a, **k: ([], [phrase]))
    assert runner.invoke(app, ["encrypt", str(f)]).exit_code == 0
    blob = (tmp_path / "a.bin.enc").read_bytes()
    (rec,) = v3.parse(blob).recipients
    assert isinstance(rec.kdf, v3.Argon2id)
    assert v3.open_sealed(v3.parse(blob), [], [phrase]) == b"payload"


# ---- review fixes ----


@pytest.fixture
def cheap_kdf_at_default_cost(monkeypatch):
    """Records say 64 MiB x 3 (so the limits are the real ones), but the KDF itself is faked."""
    monkeypatch.setattr(v3, "password_kdf", v3.ARGON2_DEFAULT)
    monkeypatch.setattr(v3, "argon2id", lambda pw, salt, p: hashlib.sha256(pw.encode() + salt).digest())


@pytest.mark.parametrize("make", [
    lambda s, pws: v3.seal(b"x", "---", s, pws),
    lambda s, pws: v3.Doc.new(s, pws).header([]),
])
def test_everything_writers_write_can_be_read_at_default_cost(cheap_kdf_at_default_cost, make):
    secret, pws = os.urandom(32), [f"password {i}" for i in range(32)]
    obj = v3.parse(make([secret], pws))
    assert len(obj.recipients) == 33
    with pytest.raises(ValueError, match="too many passwords .33.: at most 32"):
        make([secret], [*pws, "one more"])


def test_too_many_passwords_leaves_the_source_file_alone(cheap_kdf_at_default_cost, tmp_path, monkeypatch):
    f = tmp_path / "a.md"
    f.write_text("{% texcret %}secret{% endtexcret %}")
    pws = [P.gen_passphrase() for _ in range(33)]
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *a, **k: ([], pws))
    r = runner.invoke(app, ["texcret", str(f), "--in-file"])
    assert "too many passwords" in r.output and r.exit_code == 13
    assert f.read_text() == "{% texcret %}secret{% endtexcret %}"


def test_writers_dedupe_and_refuse_empty_passwords():
    s = os.urandom(32)
    assert len(v3.parse(v3.seal(b"x", "---", [s, s], ["pw"] * 40)).recipients) == 2
    for pws in ([""], ["ok password", ""]):
        with pytest.raises(ValueError, match="empty"):
            v3.seal(b"x", "---", [s], pws)
    assert not P.strength("").ok


def test_a_recipient_whose_kdf_fails_does_not_stop_the_others(monkeypatch):
    blob = v3.seal(b"payload", "---", [], ["first", "second"])
    real = v3.password_wrap_key

    def fail_for(salts):
        def wrap_key(password, salt, kdf):
            if salt in salts:
                raise MemoryError
            return real(password, salt, kdf)
        return wrap_key

    salts = [r.salt for r in v3.parse(blob).recipients]
    monkeypatch.setattr(v3, "password_wrap_key", fail_for(salts[:1]))
    assert open_blob(blob, [], ["second"]) == ("---", b"payload")
    monkeypatch.setattr(v3, "password_wrap_key", fail_for(salts))
    with pytest.raises(v3.KdfError, match="MemoryError"):
        open_blob(blob, [], ["second"])


def test_undecodable_password_error_does_not_quote_it():
    blob = v3.seal(b"x", "---", [], ["right password"])
    with pytest.raises(v3.KdfError) as e:
        open_blob(blob, [], ["hunter2\udcff"])
    assert "hunter2" not in str(e.value) and e.value.__suppress_context__


def test_decrypt_goes_on_after_a_file_whose_kdf_fails(tmp_path, monkeypatch):
    dec_cmd = importlib.import_module("texcret.commands.decrypt")
    (tmp_path / "bad.enc").write_bytes(v3.seal(b"bad", "bad", [], ["pw one"]))
    (tmp_path / "good.enc").write_bytes(v3.seal(b"good", "good", [], ["pw one"]))
    bad_salt = v3.parse((tmp_path / "bad.enc").read_bytes()).recipients[0].salt
    real = v3.password_wrap_key

    def wrap_key(password, salt, kdf):
        if salt == bad_salt:
            raise MemoryError
        return real(password, salt, kdf)

    monkeypatch.setattr(v3, "password_wrap_key", wrap_key)
    monkeypatch.setattr(dec_cmd, "prep_secrets", lambda *a, **k: ([], ["pw one"]))
    r = runner.invoke(app, ["decrypt", str(tmp_path / "bad.enc"), str(tmp_path / "good.enc")])
    assert "Can't decrypt bad.enc" in r.output
    assert (tmp_path / "good").read_bytes() == b"good"


def test_tracebacks_do_not_print_passwords():
    code = (
        "import sys, importlib, texcret.cli as c\n"
        "m = importlib.import_module('texcret.commands.encrypt')\n"
        "m.prep_secrets = lambda *a, **k: ([], ['sup3r-' + 'visible-password'])\n"
        "def boom(*a, **k): raise RuntimeError('boom')\n"
        "m.passwords.gate = boom\n"
        "sys.argv = ['texcret', 'encrypt', sys.argv[1]]\n"
        "c.app()\n"
    )
    r = subprocess.run([sys.executable, "-c", code, __file__], capture_output=True, text=True)
    assert r.returncode != 0 and "boom" in r.stderr
    assert "sup3r-visible-password" not in r.stdout + r.stderr


@pytest.mark.parametrize("body", [b"", b"<html>log in</html>", b"ABC:1", b"0" * 35 + b":x", b"\xff\xfe"])
def test_hibp_unusable_answer_is_not_a_pass(body):
    with pytest.raises(P.BreachCheckError):
        P.pwned_count("password123", opener=lambda req, timeout: FakeResp(body))


def test_hibp_lower_case_suffix_matches():
    sha = hashlib.sha1(b"password123").hexdigest()
    assert P.pwned_count("password123", opener=lambda req, timeout: FakeResp(f"{sha[5:]}:7".encode())) == 7


@pytest.mark.parametrize("exc", [
    http.client.IncompleteRead(b""), urllib.error.URLError("down"), TimeoutError(),
    urllib.error.HTTPError(P.HIBP_RANGE_URL, 503, "busy", {}, None),
])
def test_hibp_network_errors_stop_encryption(monkeypatch, exc):
    def opener(req, timeout):
        raise exc

    real = P.pwned_count
    monkeypatch.setattr(P, "pwned_count", lambda pw: real(pw, opener=opener))
    said = []
    assert P.gate([P.gen_passphrase()], hibp=True, echo=said.append) is False
    assert "Breach check failed" in said[0]


def test_gate_checks_only_passwords_that_will_read_the_blocks(tmp_path, monkeypatch):
    f, strong = tmp_path / "a.md", P.gen_passphrase()
    f.write_text("{% texcret %}one{% endtexcret %}")
    creds = [([], [strong])]
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *a, **k: creds[0])
    assert runner.invoke(app, ["texcret", str(f), "--in-file"]).exit_code == 0
    f.write_text(f.read_text() + "{% texcret %}two{% endtexcret %}")
    before = f.read_text()

    creds[0] = ([], [strong, "password123"])  # would become a recipient per block: refused
    assert runner.invoke(app, ["texcret", str(f), "--in-file", "--per-block"]).exit_code == 12
    assert f.read_text() == before
    r = runner.invoke(app, ["texcret", str(f), "--in-file"])  # the header keeps its own recipients
    assert r.exit_code == 0, r.output
    header = next(x.obj for x in blocks.scan(f.read_text()) if x.is_header)
    assert len(header.recipients) == 1 and v3.unlock_doc(header, [], ["password123"]) is None


def test_reusing_a_pbkdf2_header_warns(tmp_path, monkeypatch):
    f, secret = tmp_path / "a.md", os.urandom(32)
    f.write_text("{% texcret %}one{% endtexcret %}")
    monkeypatch.setattr(v3, "password_kdf", v3.Pbkdf2(1000))
    tx_cmd.process_texcret_blocks(f, f, [secret], ["password123"], pretty=True)
    f.write_text(f.read_text() + "{% texcret %}two{% endtexcret %}")
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *a, **k: ([secret], []))
    r = runner.invoke(app, ["texcret", str(f), "--in-file"])
    assert r.exit_code == 0 and "PBKDF2 password recipient" in r.output


def test_reusing_a_header_gates_the_password_that_opens_it(tmp_path, monkeypatch):
    f = tmp_path / "a.md"
    f.write_text("{% texcret %}one{% endtexcret %}")
    tx_cmd.process_texcret_blocks(f, f, [], ["password123"], pretty=True)
    f.write_text(f.read_text() + "{% texcret %}two{% endtexcret %}")
    before = f.read_text()
    monkeypatch.setattr(tx_cmd, "prep_secrets", lambda *a, **k: ([], ["password123"]))
    assert runner.invoke(app, ["texcret", str(f), "--in-file"]).exit_code == 12
    assert f.read_text() == before
    assert runner.invoke(app, ["texcret", str(f), "--in-file", "--allow-weak-password"]).exit_code == 0
