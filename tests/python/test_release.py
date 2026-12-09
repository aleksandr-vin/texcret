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


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                    "-c", "tag.gpgsign=false", *args], check=True, capture_output=True)


def sign(repo, key="one", namespace="texcret-release"):
    m = repo / "public/manifest.json"
    (repo / "public/manifest.json.sig").unlink(missing_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", namespace, "-f", str(repo.parent / key), str(m)],
                   check=True, capture_output=True)


def allow(repo, *keys):
    (repo / "allowed_signers").write_text("".join(
        f'texcret-release namespaces="texcret-release" {(repo.parent / f"{k}.pub").read_text()}' for k in keys))


def set_version(repo, version):
    pp = repo / "pyproject.toml"
    pp.write_text(re.sub(r'^version = ".*"', f'version = "{version}"', pp.read_text(), count=1, flags=re.M))


def make(repo, version, tag=True, key="one"):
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
def empty(tmp_path):
    for key in ("one", "two"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-N", "", "-f", str(tmp_path / key)], check=True)
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "public", repo / "public", ignore=shutil.ignore_patterns(".*", "manifest.json*"))
    for name in ("README.md", "pyproject.toml"):
        shutil.copy(ROOT / name, repo / name)
    readme = release.URL_RE.sub(r"\1X.Y.Z\3", (repo / "README.md").read_text())
    (repo / "README.md").write_text(release.SRI_RE.sub(r"\1sha384-...\3", readme))
    (repo / "public/texcret.js").write_text(release.with_version(repo, "1.2.3-dev"))
    allow(repo, "one")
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
    with pytest.raises(ValueError, match="not that of X.Y.Z"):
        release.check(empty)


def test_prepare_fills_in_the_version_and_hash(repo):
    text = (repo / "README.md").read_text()
    assert f'integrity="{release.sha384((repo / "public/texcret.js").read_bytes())}"' in text
    assert "https://texcret.aleksandr.vin/v1.2.3/texcret.js" in text and "aleksandr.vin/vX.Y.Z/" not in text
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
    "unsigned": lambda r: (r / "public/manifest.json.sig").unlink(),
    "namespace": lambda r: sign(r, namespace="git"),
    "signature": lambda r: sign(r, "two"),
    "signers": lambda r: (r / "allowed_signers").unlink(),
    "project": lambda r: set_version(r, "1.2.4"),
    "list hash": lambda r: (r / "releases.txt").write_text(re.sub(r"sha384-\S+", "sha384-AAAA", (r / "releases.txt").read_text(), count=1)),
    "list": lambda r: (r / "releases.txt").write_text(""),
    "readme url": lambda r: (r / "README.md").write_text((r / "README.md").read_text().replace("/v1.2.3/", "/v1.2.2/")),
    "readme hash": lambda r: (r / "README.md").write_text(re.sub('integrity="sha384-[^"]*', 'integrity="sha384-AAAA', (r / "README.md").read_text())),
}
IN_DEV = ["manifest gone", "manifest", "unsigned", "namespace", "signature", "signers", "list hash", "list", "readme url", "readme hash"]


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
        assert (out / f"v{v}/manifest.json.sig").exists()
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
    allow(repo, "two")  # replaced: the old releases don't verify
    make(repo, "1.4.0", key="two")
    fails(repo, "not signed by any", tmp_path)
    allow(repo, "one", "two")  # kept
    assert len(list(site(repo).glob("v[0-9]*"))) == 3
    (repo / "allowed_signers").write_text("")
    fails(repo, "not signed by any", tmp_path)


def test_site_verifies_the_tag_not_only_the_checkout(repo, tmp_path):
    make(repo, "1.3.0")
    good = (repo / "public/manifest.json.sig").read_text()
    sign(repo, "two")
    git(repo, "commit", "-qam", "x")
    git(repo, "tag", "-f", "1.3.0")
    (repo / "public/manifest.json.sig").write_text(good)
    fails(repo, "not signed by any", tmp_path)


def test_withdrawn(repo, site):
    make(repo, "1.3.0")
    p = repo / "releases.txt"
    release.withdraw(repo, "1.2.3")
    git(repo, "tag", "-d", "1.2.3")
    assert [x.name for x in site(repo).glob("v[0-9]*")] == ["v1.3.0"]
    make(repo, "1.4.0")
    assert p.read_text().splitlines()[0].endswith(" withdrawn")
    with pytest.raises(ValueError, match="not in"):
        release.withdraw(repo, "9.9.9")


def test_withdrawing_the_last_release(repo, site):
    first = (repo / "README.md").read_text()
    make(repo, "1.3.0")
    release.withdraw(repo, "1.3.0")
    release.dev(repo, "1.4.0")
    assert (repo / "README.md").read_text() == first  # the one before it
    assert [x.name for x in site(repo).glob("v[0-9]*")] == ["v1.2.3"]
    release.withdraw(repo, "1.2.3")
    assert "https://texcret.aleksandr.vin/vX.Y.Z/" in (repo / "README.md").read_text()
    (repo / "allowed_signers").write_text("")  # the key was stolen
    release.check(repo)
    assert not list(site(repo).glob("v[0-9]*"))
    allow(repo, "two")
    make(repo, "1.4.0", key="two")
    assert [x.name for x in site(repo).glob("v[0-9]*")] == ["v1.4.0"]


def test_giving_up_a_prepared_release(repo, site):
    make(repo, "1.3.0", tag=False)
    release.withdraw(repo, "1.3.0")
    release.dev(repo, "1.4.0")
    assert [x.name for x in site(repo).glob("v[0-9]*")] == ["v1.2.3"]


def test_a_release_can_not_drop_out_of_the_list(repo, tmp_path, site):
    make(repo, "1.3.0")
    p = repo / "releases.txt"
    text = p.read_text()
    p.write_text(text.split("\n", 1)[1])
    fails(repo, "1.2.3 is a release, but not in", tmp_path)
    p.write_text(text)
    release.dev(repo, "1.4.0")
    git(repo, "commit", "-qam", "dev")
    git(repo, "tag", "1.3.1")  # of the CLI only
    assert len(list(site(repo).glob("v[0-9]*"))) == 2


def test_branches_and_hidden_files(repo, site):
    git(repo, "branch", "1.2.3", "0.7.0")  # not the tag
    (repo / "public/.hidden").write_text("")
    (repo / "public/vendor/.hidden").write_text("")
    release.dev(repo, "1.3.0")
    out = site(repo)
    assert (out / "v1.2.3/texcret.js").exists() and not list(out.rglob(".hidden"))


@pytest.mark.parametrize("text", [
    "1.2.3\n", "1.2.3 sha384-x\n", "1.2.3 sha384-x sha384-x gone\n", "../x sha384-x sha384-x\n", "1.2.3 md5 sha384-x\n", "\n",
    "1.2.3 sha384-x sha384-x\n" * 2, "1.10.0 sha384-x sha384-x\n1.9.0 sha384-x sha384-x\n",
])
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
    assert not (repo / "public/manifest.json.sig").exists()
    with pytest.raises(ValueError, match="not signed"):
        release.check(repo)


def test_prepare_refuses_versions_that_can_not_come_next(repo):
    make(repo, "1.4.0")
    (repo / "public/texcret.js").write_text(release.with_version(repo, "1.3.0-dev"))
    with pytest.raises(ValueError, match="not later"):
        release.check(repo)
    set_version(repo, "1.3.0")
    with pytest.raises(ValueError, match="later release"):
        release.prepare(repo)
    git(repo, "tag", "-d", "1.4.0")
    release.withdraw(repo, "1.4.0")
    set_version(repo, "1.4.0")
    (repo / "public/texcret.js").write_text(release.with_version(repo, "1.4.0"))
    with pytest.raises(ValueError, match="was withdrawn"):
        release.prepare(repo)
    with pytest.raises(ValueError, match="is withdrawn"):
        release.check(repo)
    (repo / "public/texcret.js").write_text("no version")
    with pytest.raises(ValueError, match="exactly one VERSION"):
        release.check(repo)


def test_a_release_version_without_a_release(empty):
    (empty / "public/texcret.js").write_text(release.with_version(empty, "1.2.3"))
    with pytest.raises(ValueError, match="run prepare"):
        release.check(empty)


def test_symlinks_are_not_released(empty):
    (empty / "public/vendor/x.js").symlink_to(empty / "README.md")
    set_version(empty, "1.2.3")
    with pytest.raises(ValueError, match="symlink"):
        release.prepare(empty)


def test_command_line(repo, monkeypatch, capsys):
    monkeypatch.setattr(release, "ROOT", repo)
    assert release.main(["check"]) == 0
    (repo / "allowed_signers").unlink()
    assert release.main(["check"]) == 1
    assert "allowed_signers" in capsys.readouterr().err
    assert release.main(["site"]) == 2


def test_redirect_replaces_the_pages_and_keeps_everything_else(repo, site):
    out = site(repo)
    kept = {p: p.read_bytes() for p in out.rglob("*") if p.is_file() and not (p.parent == out and p.suffix == ".html")}
    assert any(p.name == "texcret.js" and p.parent.name == "v1.2.3" for p in kept)
    release.redirect(out, "https://texcret.example.org/")
    assert {p: p.read_bytes() for p in kept} == kept
    assert (out / "redirect.js").read_text() == release.REDIRECT_JS
    assert "location.search + location.hash" in release.REDIRECT_JS
    pages = sorted(p.name for p in out.glob("*.html"))
    assert pages == sorted(p.name for p in PAGES)
    for name in pages:
        text = (out / name).read_text()
        assert '<meta name="robots" content="noindex">' in text
        assert re.findall(r"<[^>]*\s(?:on\w+|style)\s*=", text) == [] and "<style" not in text
        if name == "bridge.html":
            continue
        to = "https://texcret.example.org/" + ("" if name == "index.html" else name)
        policy = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)">', text)[1]
        assert "default-src 'none'" in policy and "script-src 'self';" in policy
        assert text.index("Content-Security-Policy") < text.index("<script")
        assert re.findall(r"<script[^>]*>", text) == [f'<script src="redirect.js" data-to="{to}">']
        assert f'<meta http-equiv="refresh" content="0; url={to}">' in text and f'<a href="{to}">' in text
    with pytest.raises(ValueError, match="already"):
        release.redirect(out, "https://texcret.example.org")


@pytest.mark.parametrize("target,command", [
    ("https://texcret.example.org/", "texcret load-secrets --origin https://texcret.example.org</pre>"),
    ("https://example.org/new", "texcret load-secrets --origin https://example.org --bridge-base-path /new</pre>"),
])
def test_redirect_leaves_the_bridge_where_the_cli_sent_it(repo, site, target, command):
    """The CLI takes secrets only from its --origin: on the new site the old command would load keys for nothing."""
    out = site(repo)
    release.redirect(out, target)
    text = (out / "bridge.html").read_text()
    policy = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]*)">', text)[1]
    assert "default-src 'none'" in policy and "script-src" not in policy
    assert "<script" not in text and "refresh" not in text
    assert command in text and f'<a href="{target.rstrip("/")}/">' in text


@pytest.mark.parametrize("target", ["http://texcret.example.org", "https://x.org/a b", 'https://x.org/"', "https://x.org/?q", "texcret.example.org"])
def test_redirect_refuses_odd_targets(repo, site, target):
    out = site(repo)
    with pytest.raises(ValueError, match="not an https URL"):
        release.redirect(out, target)
    assert not (out / "redirect.js").exists()


def test_redirect_command_line(repo, site):
    out = site(repo)
    assert release.main(["redirect", str(out), "https://texcret.example.org"]) == 0
    assert release.main(["redirect", str(out)]) == 2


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
