"""Prepare, check and deploy releases of the browser files (README, "Releasing").

    uv run python tools/release.py prepare        version from pyproject.toml into texcret.js, README,
                                                  public/manifest.json and releases.txt
    uv run python tools/release.py check          all of these agree (CI does it too)
    uv run python tools/release.py dev X.Y.Z      open the next version: the released files may change again
    uv run python tools/release.py withdraw X.Y.Z take a release off the site, and out of the README
    uv run python tools/release.py site NEW_DIR   assemble the site: public/ and, at vX.Y.Z/, every release
    uv run python tools/release.py redirect DIR URL
                                                  in an assembled site, pages that send to the same page at URL

A release is texcret.js and vendor/. Its manifest lists their SHA-384 and is signed by hand with an SSH
key (ssh-keygen -Y).
releases.txt pins every manifest and texcret.js ("X.Y.Z sha384-... sha384-... [withdrawn]"), so that a release
can't change or vanish unnoticed. allowed_signers has the current and former keys.
"""

import base64
import hashlib
import html
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
MANIFEST, SIGNATURE, LIST = "manifest.json", "manifest.json.sig", "releases.txt"
SIGNERS, SIGNER = "allowed_signers", "texcret-release"  # SIGNER: the principal, and the namespace
VERSION_RE = re.compile(r'^(  VERSION: ")([^"]*)(")', re.M)
RELEASE_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
URL_RE = re.compile(r"(https://texcret\.aleksandr\.vin/v)(X\.Y\.Z|[0-9]+\.[0-9]+\.[0-9]+)(/)")
SRI_RE = re.compile(r'(src="https://texcret\.aleksandr\.vin/v[^"]*/texcret\.js"\s+integrity=")(sha384-[^"]*)(")')


def sha384(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode()


def order(version: str) -> tuple:
    if not RELEASE_RE.fullmatch(version):
        raise ValueError(f"{version!r} is not X.Y.Z")
    return tuple(map(int, version.split(".")))


def files(public: Path) -> dict:
    """What is released: path -> SHA-384."""
    out = {}
    for p in [public / "texcret.js", public / "vendor", *sorted((public / "vendor").rglob("*"))]:
        name = p.relative_to(public).as_posix()
        if p.is_symlink():
            raise ValueError(f"{name} is a symlink")
        if any(part.startswith(".") for part in p.relative_to(public).parts):
            raise ValueError(f"{name}: hidden files are not released")
        if p.is_file():
            out[name] = sha384(p.read_bytes())
    return out


def js_version(root: Path) -> str:
    found = VERSION_RE.findall((root / "public/texcret.js").read_text(encoding="utf-8"))
    if len(found) != 1:
        raise ValueError("texcret.js must have exactly one VERSION")
    return found[0][1]


def with_version(root: Path, version: str) -> str:
    js_version(root)
    return VERSION_RE.sub(rf"\g<1>{version}\g<3>", (root / "public/texcret.js").read_text(encoding="utf-8"))


def project_version(root: Path) -> str:
    return tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def releases(root: Path) -> dict:
    """version -> (SHA-384 of its manifest, of its texcret.js, is it withdrawn), oldest first."""
    out = {}
    path = root / LIST
    for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
        fields = line.split()
        if len(fields) not in (3, 4) or fields[3:] not in ([], ["withdrawn"]) or not all(f.startswith("sha384-") for f in fields[1:3]):
            raise ValueError(f"{LIST}: bad line {line!r}")
        if out and order(fields[0]) <= order(list(out)[-1]):
            raise ValueError(f"{LIST}: {fields[0]} is out of order")
        order(fields[0])
        out[fields[0]] = (fields[1], fields[2], len(fields) == 4)
    return out


def write_releases(root: Path, known: dict) -> None:
    lines = [f"{v} {manifest} {js}{' withdrawn' * gone}\n" for v, (manifest, js, gone) in known.items()]
    (root / LIST).write_text("".join(lines), encoding="utf-8")


def for_readme(known: dict) -> tuple:
    """(version, integrity) the README must have: of the last release that isn't withdrawn."""
    good = [(v, js) for v, (_, js, gone) in known.items() if not gone]
    return good[-1] if good else ("X.Y.Z", "sha384-...")


def readme_for(root: Path, known: dict) -> str:
    version, integrity = for_readme(known)
    text = URL_RE.sub(rf"\g<1>{version}\g<3>", (root / "README.md").read_text(encoding="utf-8"))
    return SRI_RE.sub(lambda m: m[1] + integrity + m[3], text)


def git(root: Path, *args: str) -> bytes:
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True)
    if r.returncode:
        raise ValueError(f"git {args[0]} failed: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout


def prepare(root: Path) -> str:
    version = project_version(root)
    order(version)
    if js_version(root) not in (version, version + "-dev"):
        raise ValueError(f"pyproject.toml has {version}, texcret.js {js_version(root)}: bump the one, or run dev")
    if (root / ".git").exists() and git(root, "tag", "--list", version).strip():
        raise ValueError(f"{version} is already tagged; a release never changes")
    known = releases(root)
    if any(order(v) > order(version) for v in known):
        raise ValueError(f"{LIST} already has a later release than {version}")
    if version in known and known[version][2]:
        raise ValueError(f"{version} was withdrawn")
    js = with_version(root, version)
    listed = {**files(root / "public"), "texcret.js": sha384(js.encode())}
    manifest = (json.dumps({"version": version, "files": listed}, indent=1) + "\n").encode()
    known[version] = (sha384(manifest), listed["texcret.js"], False)
    readme = readme_for(root, known)
    # nothing is written before everything above went well
    (root / "public/texcret.js").write_bytes(js.encode())
    (root / "README.md").write_bytes(readme.encode())
    (root / "public" / MANIFEST).write_bytes(manifest)
    (root / "public" / SIGNATURE).unlink(missing_ok=True)  # of another manifest
    write_releases(root, known)
    return version


def withdraw(root: Path, version: str) -> None:
    known = releases(root)
    if version not in known:
        raise ValueError(f"{version} is not in {LIST}")
    known[version] = (*known[version][:2], True)
    readme = readme_for(root, known)
    write_releases(root, known)
    (root / "README.md").write_bytes(readme.encode())


def dev(root: Path, version: str) -> None:
    known = releases(root)
    if known and order(version) <= order(list(known)[-1]):
        raise ValueError(f"{version} is not later than {list(known)[-1]}")
    order(version)
    (root / "public/texcret.js").write_bytes(with_version(root, version + "-dev").encode())


def verify(root: Path, public: Path) -> None:
    if not (root / SIGNERS).exists():
        raise ValueError(f"no {SIGNERS} to verify signatures with")
    if not (public / SIGNATURE).exists():
        raise ValueError(f"{MANIFEST} is not signed")
    r = subprocess.run(
        ["ssh-keygen", "-Y", "verify", "-f", str(root / SIGNERS), "-I", SIGNER, "-n", SIGNER, "-s", str(public / SIGNATURE)],
        input=(public / MANIFEST).read_bytes(), capture_output=True,
    )
    if r.returncode:
        raise ValueError(f"{MANIFEST} is not signed by any key in {SIGNERS}: {r.stderr.decode(errors='replace').strip()}")


def check_release(public: Path, version: str, pinned: str) -> None:
    data = (public / MANIFEST).read_bytes()
    if sha384(data) != pinned:
        raise ValueError(f"{version}: {MANIFEST} is not the one in {LIST}")
    if json.loads(data) != {"version": version, "files": files(public)}:
        raise ValueError(f"{version}: {MANIFEST} is not for these files")


def check(root: Path) -> None:
    """ValueError unless the last release, the README and, if it isn't in development, this tree agree."""
    known, version = releases(root), js_version(root)
    text = (root / "README.md").read_text(encoding="utf-8")
    urls, sris = {m[1] for m in URL_RE.findall(text)}, {m[1] for m in SRI_RE.findall(text)}
    if not known:
        if not version.endswith("-dev"):
            raise ValueError(f"{version} is not in {LIST}: run prepare, or dev X.Y.Z")
        if (root / "public" / MANIFEST).exists():
            raise ValueError("there is a manifest of a release, but there is none")
    if (urls, sris) != tuple({x} for x in for_readme(known)):
        raise ValueError(f"the README's version or integrity is not that of {for_readme(known)[0]}")
    if not known:
        return
    last, (pinned, js, withdrawn) = list(known.items())[-1]
    if not withdrawn:
        data = (root / "public" / MANIFEST).read_bytes()
        if sha384(data) != pinned or json.loads(data)["files"]["texcret.js"] != js:
            raise ValueError(f"public/{MANIFEST} is not the one {LIST} has for {last}")
        verify(root, root / "public")  # a withdrawn one's key may be gone
    if version.endswith("-dev"):
        if order(version.removesuffix("-dev")) <= order(last):
            raise ValueError(f"{version} is not later than {last}")
        return
    if withdrawn:
        raise ValueError(f"{last} is withdrawn: run dev X.Y.Z")
    if not version == project_version(root) == last:
        raise ValueError(f"texcret.js has {version}, pyproject.toml {project_version(root)}, {LIST} {last}")
    check_release(root / "public", last, pinned)


def site(root: Path, out: Path) -> None:
    check(root)
    public = root / "public"
    for p in public.rglob("*"):
        if p.is_symlink():
            raise ValueError(f"{p.relative_to(public)} is a symlink")
    if any(re.match(r"v[0-9]", p.name, re.I) for p in public.iterdir()):
        raise ValueError("public/v* would take the place of a release")
    with tempfile.TemporaryDirectory() as tmp:
        ready = {}
        known = releases(root)
        for tag in git(root, "tag", "--list").decode().split():
            if RELEASE_RE.fullmatch(tag) and tag not in known and git(root, "ls-tree", f"refs/tags/{tag}", f"public/{MANIFEST}"):
                # the tag of a CLI-only release has an earlier one's manifest
                if json.loads(git(root, "show", f"refs/tags/{tag}:public/{MANIFEST}"))["version"] == tag:
                    raise ValueError(f"{tag} is a release, but not in {LIST}")
        for version, (pinned, _, withdrawn) in known.items():
            if withdrawn:
                print(f"{version} is withdrawn")
                continue
            work = Path(tmp, version)
            with tarfile.open(fileobj=io.BytesIO(git(root, "archive", f"refs/tags/{version}", "public"))) as tar:
                tar.extractall(work, filter="data")
            check_release(work / "public", version, pinned)
            verify(root, work / "public")
            ready[version] = work / "public"
        # the root may be ahead of the last release: only vX.Y.Z/ has a manifest
        shutil.copytree(public, out, ignore=shutil.ignore_patterns(MANIFEST, SIGNATURE, ".*"))
        for version, src in ready.items():
            dst = out / f"v{version}"
            dst.mkdir()
            for name in (*files(src), MANIFEST, SIGNATURE):
                (dst / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src / name, dst / name)
            print(f"{version} is at v{version}/")


TARGET_RE = re.compile(r"https://[a-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?")
STUB = """<!doctype html>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'">
<meta name="robots" content="noindex">
<title>Moved</title>
<script src="redirect.js" data-to="{to}"></script>
<meta http-equiv="refresh" content="0; url={to}">
<p>This page has moved to <a href="{to}">{to}</a>.</p>
"""
# The query and fragment go along: the pages read the user's name and email there.
REDIRECT_JS = "location.replace(document.currentScript.dataset.to + location.search + location.hash);\n"
# The bridge doesn't go along: the CLI takes secrets only from the origin it was given, so on the new site
# the user would load their keys, and then the CLI would refuse them.
BRIDGE_STUB = """<!doctype html>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="robots" content="noindex">
<title>Moved</title>
<p>This site has moved to <a href="{site}">{site}</a>. Nothing was sent to the CLI.</p>
<p>Stop the command (Ctrl-C) and run it again like this, without the old <code>--bridge-base-path</code>, and
with your other options (such as <code>--cert</code>, <code>--key</code> and <code>--epoch</code>):</p>
<pre>{command}</pre>
<p>It stores the secrets for that origin; see the README, "Moving from aleksandr.vin/texcret".</p>
"""


def redirect(out: Path, target: str) -> None:
    """Replace the pages at the root of an assembled site with ones that send to the same page at target
    (GitHub Pages can't redirect), and the bridge with one that says how to call the CLI now. Scripts, styles, vendor/ and vX.Y.Z/ stay: other pages embed them, and
    their integrity can't be checked through a redirect."""
    if not TARGET_RE.fullmatch(target):
        raise ValueError(f"{target!r} is not an https URL")
    if (out / "redirect.js").exists():
        raise ValueError("redirect.js is in the site already")
    pages = sorted(out.glob("*.html"))
    if not pages:
        raise ValueError(f"no pages in {out}")
    url = urlparse(target)
    command = f"texcret load-secrets --origin https://{url.netloc}"
    if url.path.strip("/"):
        command += " --bridge-base-path /" + url.path.strip("/")
    for page in pages:
        to = target.rstrip("/") + "/" + ("" if page.name == "index.html" else page.name)
        if page.name == "bridge.html":
            text = BRIDGE_STUB.format(site=html.escape(target.rstrip("/") + "/"), command=html.escape(command))
        else:
            text = STUB.format(to=html.escape(to))
        page.write_text(text, encoding="utf-8")
    (out / "redirect.js").write_text(REDIRECT_JS, encoding="utf-8")


def main(args) -> int:
    try:
        if args == ["prepare"]:
            version = prepare(ROOT)
            print(f"Prepared {version}. Now sign it:\n"
                  f"  ssh-keygen -Y sign -n {SIGNER} -f ~/.ssh/{SIGNER}.pub public/{MANIFEST}")
        elif args == ["check"]:
            check(ROOT)
            print("ok")
        elif len(args) == 2 and args[0] == "dev":
            dev(ROOT, args[1])
        elif len(args) == 2 and args[0] == "withdraw":
            withdraw(ROOT, args[1])
        elif len(args) == 2 and args[0] == "site":
            site(ROOT, Path(args[1]))
        elif len(args) == 3 and args[0] == "redirect":
            redirect(Path(args[1]), args[2])
        else:
            print(__doc__)
            return 2
    except (ValueError, OSError, LookupError, TypeError, tarfile.TarError) as e:
        print(f"{type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
