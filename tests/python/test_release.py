"""tools/release.py and the published pages (#8)."""

import importlib.util
import json
import os
import re
import shutil
import subprocess

import pytest

from conftest import ROOT

spec = importlib.util.spec_from_file_location("release_tool", ROOT / "tools/release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

PAGES = sorted((ROOT / "public").glob("*.html"))
# Stands in for minisign: a "signature" is the key's text and the file's hash.
MINISIGN = """#!/bin/sh
while [ $# -gt 0 ]; do case $1 in -p) key=$2; shift;; -m) file=$2; shift;; esac; shift; done
[ "$(tail -1 "$file.minisig")" = "$(cat "$key") $(openssl dgst -sha384 -r "$file" | cut -d' ' -f1)" ]
"""


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                    "-c", "tag.gpgsign=false", *args], check=True, capture_output=True)


def sign(repo, key="key one"):
    m = repo / "public/manifest.json"
    h = subprocess.run(["openssl", "dgst", "-sha384", "-r", str(m)], capture_output=True, text=True).stdout.split()[0]
    (repo / "public/manifest.json.minisig").write_text(
        f"untrusted comment: x\nsig\ntrusted comment: texcret {json.loads(m.read_text())['version']}\n{key} {h}\n")


def set_version(repo, version):
    pp = repo / "pyproject.toml"
    pp.write_text(re.sub(r'^version = ".*"', f'version = "{version}"', pp.read_text(), count=1, flags=re.M))


def make(repo, version, tag=True, key="key one"):
    if release.js_version(repo) != version + "-dev":
        release.dev(repo, version)
    set_version(repo, version)
    with (repo / "public/texcret.js").open("a") as f:
        f.write(f"// {version}\n")
    assert release.prepare(repo) == version
    sign(repo, key)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", version)
    if tag:
        git(repo, "tag", version)


@pytest.fixture
def empty(tmp_path, monkeypatch):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/minisign").write_text(MINISIGN)
    (tmp_path / "bin/minisign").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "public", repo / "public", ignore=shutil.ignore_patterns(".*", "manifest.json*"))
    for name in ("README.md", "pyproject.toml"):
        shutil.copy(ROOT / name, repo / name)
    readme = release.URL_RE.sub(r"\1X.Y.Z\3", (repo / "README.md").read_text())
    (repo / "README.md").write_text(release.SRI_RE.sub(r"\1sha384-...\3", readme))
    (repo / "public/texcret.js").write_text(release.with_version(repo, "1.2.3-dev"))
    (repo / "keys").mkdir()
    (repo / "keys/a.pub").write_text("key one")
    git(tmp_path, "init", "-q", str(repo))
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "start")
    git(repo, "tag", "0.7.0")
    return repo


@pytest.fixture
def repo(empty):
    make(empty, "1.2.3")
    release.check(empty)
    return empty


@pytest.fixture
def site(tmp_path):
    n = 0

    def run(repo):
        nonlocal n
        n += 1
        release.site(repo, tmp_path / f"site{n}")
        return tmp_path / f"site{n}"

    return run


def fails(repo, match, tmp_path):
    out = tmp_path / "refused"
    with pytest.raises((ValueError, OSError), match=match):
        release.site(repo, out)
    assert not out.exists()


def test_this_tree_is_consistent():
    release.check(ROOT)


def test_before_the_first_release(empty, site):
    release.check(empty)
    out = site(empty)
    assert (out / "texcret.js").exists() and not list(out.glob("v[0-9]*"))
    (empty / "README.md").write_text((empty / "README.md").read_text().replace("sha384-...", "sha384-AAAA"))
    with pytest.raises(ValueError, match="there is none"):
        release.check(empty)


def test_prepare_fills_in_the_version_and_hash(repo):
    text = (repo / "README.md").read_text()
    assert f'integrity="{release.sha384((repo / "public/texcret.js").read_bytes())}"' in text
    assert "https://aleksandr.vin/texcret/v1.2.3/texcret.js" in text and "texcret/vX.Y.Z/" not in text
    m = json.loads((repo / "public/manifest.json").read_text())
    assert m["version"] == "1.2.3" and "texcret.js" in m["files"]
    assert all(n == "texcret.js" or n.startswith("vendor/") for n in m["files"])
    assert len(m["files"]) == 1 + sum(p.is_file() for p in (repo / "public/vendor").rglob("*"))


CHANGES = {
    "script": lambda r: (r / "public/texcret.js").open("a").write("//"),
    "vendor": lambda r: (r / "public/vendor/eff-large-wordlist-2016-07-18.js").open("a").write("//"),
    "new": lambda r: (r / "public/vendor/new.js").write_text(""),
    "manifest gone": lambda r: (r / "public/manifest.json").unlink(),
    "manifest": lambda r: (r / "public/manifest.json").open("a").write(" "),
    "unsigned": lambda r: (r / "public/manifest.json.minisig").unlink(),
    "comment": lambda r: (r / "public/manifest.json.minisig").write_text(
        (r / "public/manifest.json.minisig").read_text().replace("texcret 1.2.3", "texcret 1.2.2")),
    "signature": lambda r: sign(r, "another key"),
    "project": lambda r: set_version(r, "1.2.4"),
    "list": lambda r: (r / "releases.txt").write_text(""),
    "readme url": lambda r: (r / "README.md").write_text((r / "README.md").read_text().replace("/v1.2.3/", "/v1.2.2/")),
    "readme hash": lambda r: (r / "README.md").write_text(re.sub('integrity="sha384-[^"]*', 'integrity="sha384-AAAA', (r / "README.md").read_text())),
}
IN_DEV = ["manifest gone", "manifest", "unsigned", "comment", "signature", "list", "readme url", "readme hash"]


@pytest.mark.parametrize("dev,change", [(d, c) for d in (False, True) for c in (IN_DEV if d else CHANGES)])
def test_changes_after_a_release_are_noticed(repo, tmp_path, dev, change):
    if dev:
        release.dev(repo, "1.3.0")
        release.check(repo)
    CHANGES[change](repo)
    with pytest.raises((ValueError, OSError)):
        release.check(repo)
    fails(repo, ".", tmp_path)


def test_dev_opens_the_files_again(repo, site):
    release.dev(repo, "1.3.0")
    (repo / "public/texcret.js").open("a").write("// new\n")
    release.check(repo)
    out = site(repo)
    assert "// new" in (out / "texcret.js").read_text() and "// new" not in (out / "v1.2.3/texcret.js").read_text()
    for v in ("1.2.3", "1.2.2", "nonsense", "01.3.0"):
        with pytest.raises(ValueError):
            release.dev(repo, v)


def test_site(repo, site):
    first = (repo / "public/texcret.js").read_bytes()
    make(repo, "1.10.0")
    make(repo, "2.0.0")
    out = site(repo)
    assert sorted(p.name for p in out.glob("v[0-9]*")) == ["v1.10.0", "v1.2.3", "v2.0.0"]
    assert (out / "v1.2.3/texcret.js").read_bytes() == first
    for v in ("1.2.3", "2.0.0"):
        m = json.loads((out / f"v{v}/manifest.json").read_text())
        assert m["version"] == v and {n: release.sha384((out / f"v{v}" / n).read_bytes()) for n in m["files"]} == m["files"]
        assert (out / f"v{v}/manifest.json.minisig").exists()
        assert not list((out / f"v{v}").glob("*.html"))  # old pages don't stay on the origin
    assert not list(out.glob("manifest*")) and (out / "demo.html").exists()


@pytest.mark.parametrize("name", ["v1.2.3", "v9.9.9", "V1.2.3"])
def test_the_root_can_not_take_the_place_of_a_release(repo, tmp_path, name):
    (repo / "public" / name).mkdir()
    (repo / "public" / name / "texcret.js").write_text("evil")
    fails(repo, "place of a release", tmp_path)


def test_symlinks_are_not_published(repo, tmp_path):
    (repo / "public/x.js").symlink_to(repo / "README.md")
    fails(repo, "symlink", tmp_path)


def test_a_missing_or_moved_tag_stops_the_deploy(repo, tmp_path):
    make(repo, "1.3.0")
    git(repo, "tag", "-d", "1.2.3")
    fails(repo, "git archive failed", tmp_path)
    git(repo, "tag", "1.2.3", "0.7.0")
    fails(repo, ".", tmp_path)
    git(repo, "tag", "-f", "1.2.3", "1.3.0")
    fails(repo, "not the one in releases.txt", tmp_path)


def test_a_changed_file_stops_the_deploy(repo, tmp_path):
    (repo / "public/vendor/new.js").write_text("evil")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "evil")
    git(repo, "tag", "-f", "1.2.3")
    git(repo, "rm", "-q", "public/vendor/new.js")
    fails(repo, "not for these files", tmp_path)


def test_signatures(repo, tmp_path, site):
    make(repo, "1.3.0")
    (repo / "keys/a.pub").write_text("key two")  # replaced: the old releases don't verify
    make(repo, "1.4.0", key="key two")
    fails(repo, "not signed by any", tmp_path)
    (repo / "keys/old.pub").write_text("key one")  # kept
    assert len(list(site(repo).glob("v[0-9]*"))) == 3
    for k in (repo / "keys").iterdir():
        k.unlink()
    fails(repo, "no keys", tmp_path)


def test_site_verifies_the_tag_not_only_the_checkout(repo, tmp_path):
    make(repo, "1.3.0")
    good = (repo / "public/manifest.json.minisig").read_text()
    sign(repo, "stolen")
    git(repo, "commit", "-qam", "x")
    git(repo, "tag", "-f", "1.3.0")
    (repo / "public/manifest.json.minisig").write_text(good)
    fails(repo, "not signed by any", tmp_path)


def test_withdrawn(repo, site):
    make(repo, "1.3.0")
    p = repo / "releases.txt"
    p.write_text(p.read_text().replace("\n", " withdrawn\n", 1))
    git(repo, "tag", "-d", "1.2.3")
    assert [x.name for x in site(repo).glob("v[0-9]*")] == ["v1.3.0"]
    make(repo, "1.4.0")
    assert p.read_text().splitlines()[0].endswith(" withdrawn")


@pytest.mark.parametrize("text", ["1.2.3\n", "1.2.3 sha384-x gone\n", "../x sha384-x\n", "1.2.3 md5\n", "\n",
                                  "1.2.3 sha384-x\n1.2.3 sha384-y\n", "1.10.0 sha384-x\n1.9.0 sha384-x\n"])
def test_bad_release_lists(repo, text):
    (repo / "releases.txt").write_text(text)
    with pytest.raises(ValueError):
        release.releases(repo)


def test_prepare_refuses_a_release_that_exists(repo):
    with pytest.raises(ValueError, match="already tagged"):
        release.prepare(repo)
    git(repo, "tag", "-d", "1.2.3")
    release.prepare(repo)  # not tagged yet: again
    assert len((repo / "releases.txt").read_text().splitlines()) == 1
    release.dev(repo, "1.3.0")
    with pytest.raises(ValueError, match="bump"):
        release.prepare(repo)  # pyproject.toml still has 1.2.3


def test_prepare_drops_the_old_signature_and_writes_all_or_nothing(repo):
    release.dev(repo, "1.3.0")
    set_version(repo, "1.3.0")
    before = {p: p.read_bytes() for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts}
    (repo / "public/vendor/.DS_Store").write_text("")
    with pytest.raises(ValueError, match="hidden"):
        release.prepare(repo)
    (repo / "public/vendor/.DS_Store").unlink()
    assert before == {p: p.read_bytes() for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts}
    release.prepare(repo)
    assert not (repo / "public/manifest.json.minisig").exists()
    with pytest.raises(ValueError, match="not signed"):
        release.check(repo)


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
