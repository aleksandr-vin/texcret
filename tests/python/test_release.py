"""tools/release.py and the published pages (#8)."""

import importlib.util
import json
import re
import shutil
import subprocess

import pytest

from conftest import ROOT

spec = importlib.util.spec_from_file_location("release_tool", ROOT / "tools/release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

PAGES = sorted((ROOT / "public").glob("*.html"))


@pytest.fixture
def repo(tmp_path):
    shutil.copytree(ROOT / "public", tmp_path / "public", ignore=shutil.ignore_patterns(".*"))
    for name in ("README.md", "pyproject.toml"):
        shutil.copy(ROOT / name, tmp_path / name)
    pp = tmp_path / "pyproject.toml"
    pp.write_text(re.sub(r'^version = ".*"', 'version = "1.2.3"', pp.read_text(), count=1, flags=re.M))
    assert release.prepare(tmp_path) == "1.2.3"
    assert release.check(tmp_path) == []
    return tmp_path


def test_this_tree_is_in_development_or_a_consistent_release():
    if not release.js_version(ROOT).endswith("-dev"):
        assert release.check(ROOT) == [], "run tools/release.py prepare, or dev X.Y.Z"


def test_a_dev_version_is_not_a_release(repo):
    release.set_js_version(repo, "1.2.4-dev")
    assert "not a release" in release.check(repo)[0]


def test_readme_gets_the_version_and_the_hash(repo):
    text = (repo / "README.md").read_text()
    assert f'integrity="{release.digest(repo / "public/texcret.js")}"' in text
    assert "https://aleksandr.vin/texcret/v1.2.3/texcret.js" in text and "texcret/vX.Y.Z/" not in text
    assert 'VERSION: "1.2.3"' in (repo / "public/texcret.js").read_text()


@pytest.mark.parametrize("change", [
    lambda r: (r / "public/texcret.js").open("a").write("//"),
    lambda r: (r / "public/vendor/eff-large-wordlist-2016-07-18.js").open("a").write("//"),
    lambda r: (r / "public/new.js").write_text(""),
    lambda r: (r / "public/style.css").unlink(),
    lambda r: (r / "public/manifest.json").unlink(),
    lambda r: (r / "public/manifest.json").write_text("{"),
    lambda r: (r / "pyproject.toml").write_text('[project]\nversion = "1.2.4"\n'),
    lambda r: (r / "README.md").write_text((r / "README.md").read_text().replace("/v1.2.3/", "/v1.2.2/")),
    lambda r: (r / "README.md").write_text(re.sub("sha384-[^\"]*", "sha384-AAAA", (r / "README.md").read_text())),
    lambda r: (r / "README.md").write_text("nothing"),
])
def test_any_change_after_prepare_is_noticed(repo, change):
    change(repo)
    assert release.check(repo)


def test_the_tag_must_be_the_version(repo):
    assert release.check(repo, "1.2.3") == [] and release.check(repo, "1.2.4")


def test_an_old_signature_does_not_stay(repo):
    sig = repo / "public/manifest.json.minisig"
    sig.write_text("old")
    assert release.check(repo) == []  # not part of what it signs
    release.prepare(repo)
    assert not sig.exists()


def test_what_git_ignores_is_not_released(repo):
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".gitignore").write_text(".omc/\n")
    (repo / "public/.omc").mkdir()
    (repo / "public/.omc/x").write_text("")
    assert release.check(repo) == []
    (repo / "public/new.js").write_text("")  # not added yet
    assert release.check(repo)


def test_hidden_files_and_symlinks_are_refused(repo):
    (repo / "public/.DS_Store").write_text("")
    with pytest.raises(ValueError, match="hidden"):
        release.prepare(repo)
    (repo / "public/.DS_Store").unlink()
    (repo / "public/x.js").symlink_to(repo / "README.md")
    with pytest.raises(ValueError, match="symlink"):
        release.prepare(repo)


def test_manifest_lists_every_file(repo):
    m = json.loads((repo / "public/manifest.json").read_text())
    assert m["version"] == "1.2.3"
    assert {"texcret.js", "demo.html", "demo.js", "style.css"} <= set(m["files"])
    assert not {"manifest.json", "manifest.json.minisig"} & set(m["files"])


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_pages_have_a_csp_and_nothing_inline(page):
    text = page.read_text(encoding="utf-8")
    csp = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)">', text)
    assert csp.start() < text.index("<script") and csp.start() < text.index("<link")
    policy = {d.split()[0]: d.split()[1:] for d in csp[1].split(";") if d.strip()}
    assert policy["default-src"] == ["'none'"] and policy["base-uri"] == ["'none'"] and policy["form-action"] == ["'none'"]
    assert policy["require-trusted-types-for"] == ["'script'"]
    assert set(policy["script-src"]) <= {"'self'", "'wasm-unsafe-eval'"} and policy["style-src"] == ["'self'"]
    assert ("connect-src" in policy) == (page.name == "bridge.html")
    assert re.findall(r"<script(?![^>]*\bsrc=)", text) == [] and "<style" not in text
    assert re.findall(r"<[^>]*\s(?:on\w+|style)\s*=", text) == []
    if page.name != "prf-check.html":
        assert re.findall(r"<script[^>]*>", text)[0] == '<script src="texcret.js">'  # first, not deferred
