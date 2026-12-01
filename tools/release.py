"""Prepare, check and deploy releases of the browser files (README, "Releasing").

    uv run python tools/release.py prepare        version from pyproject.toml into texcret.js, README,
                                                  public/manifest.json and releases.txt
    uv run python tools/release.py check          all of these agree (CI does it too)
    uv run python tools/release.py dev X.Y.Z      open the next version: the released files may change again
    uv run python tools/release.py site NEW_DIR   assemble the site: public/ and, at vX.Y.Z/, every release

A release is texcret.js and vendor/. Its manifest lists their SHA-384 and is signed by hand with minisign.
releases.txt pins every manifest ("X.Y.Z sha384-..."), so that a release can't change or vanish unnoticed;
"withdrawn" after a line takes that release off the site. keys/*.pub are the current and former keys.
"""

import base64
import hashlib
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

ROOT = Path(__file__).resolve().parent.parent
MANIFEST, SIGNATURE, LIST = "manifest.json", "manifest.json.minisig", "releases.txt"
VERSION_RE = re.compile(r'^(  VERSION: ")([^"]*)(")', re.M)
RELEASE_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
URL_RE = re.compile(r"(https://aleksandr\.vin/texcret/v)(X\.Y\.Z|[0-9]+\.[0-9]+\.[0-9]+)(/)")
SRI_RE = re.compile(r'(src="https://aleksandr\.vin/texcret/v[^"]*/texcret\.js"\s+integrity=")(sha384-[^"]*)(")')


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
    """version -> (SHA-384 of its manifest, is it withdrawn), oldest first."""
    out = {}
    path = root / LIST
    for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
        fields = line.split()
        if len(fields) not in (2, 3) or fields[2:] not in ([], ["withdrawn"]) or not fields[1].startswith("sha384-"):
            raise ValueError(f"{LIST}: bad line {line!r}")
        if out and order(fields[0]) <= order(list(out)[-1]):
            raise ValueError(f"{LIST}: {fields[0]} is out of order")
        order(fields[0])
        out[fields[0]] = (fields[1], len(fields) == 3)
    return out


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
    if known.get(version, ("", False))[1]:
        raise ValueError(f"{version} was withdrawn")
    js = with_version(root, version)
    listed = {**files(root / "public"), "texcret.js": sha384(js.encode())}
    readme = URL_RE.sub(rf"\g<1>{version}\g<3>", (root / "README.md").read_text(encoding="utf-8"))
    readme = SRI_RE.sub(lambda m: m[1] + listed["texcret.js"] + m[3], readme)
    manifest = (json.dumps({"version": version, "files": listed}, indent=1) + "\n").encode()
    known[version] = (sha384(manifest), False)
    # nothing is written before everything above went well
    (root / "public/texcret.js").write_bytes(js.encode())
    (root / "README.md").write_bytes(readme.encode())
    (root / "public" / MANIFEST).write_bytes(manifest)
    (root / "public" / SIGNATURE).unlink(missing_ok=True)  # of another manifest
    (root / LIST).write_text("".join(f"{v} {h}{' withdrawn' * w}\n" for v, (h, w) in known.items()), encoding="utf-8")
    return version


def dev(root: Path, version: str) -> None:
    known = releases(root)
    if known and order(version) <= order(list(known)[-1]):
        raise ValueError(f"{version} is not later than {list(known)[-1]}")
    order(version)
    (root / "public/texcret.js").write_bytes(with_version(root, version + "-dev").encode())


def verify(root: Path, public: Path) -> None:
    keys = sorted((root / "keys").glob("*.pub"))
    if not keys:
        raise ValueError("no keys/*.pub to verify signatures with")
    for key in keys:
        r = subprocess.run(["minisign", "-V", "-q", "-p", str(key), "-m", str(public / MANIFEST)], capture_output=True)
        if r.returncode == 0:
            return
    raise ValueError(f"{MANIFEST} is not signed by any of keys/*.pub")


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
        if urls != {"X.Y.Z"} or sris != {"sha384-..."} or (root / "public" / MANIFEST).exists():
            raise ValueError("the README or the manifest is of a release, but there is none")
        return
    last, (pinned, withdrawn) = list(known.items())[-1]
    data = (root / "public" / MANIFEST).read_bytes()
    if sha384(data) != pinned:
        raise ValueError(f"public/{MANIFEST} is not the one {LIST} has for {last}")
    if urls != {last} or sris != {json.loads(data)["files"]["texcret.js"]}:
        raise ValueError(f"the README's version or integrity is not that of {last}")
    signature = root / "public" / SIGNATURE
    if not signature.exists() or f"trusted comment: texcret {last}" not in signature.read_text(encoding="utf-8").splitlines():
        raise ValueError(f"public/{MANIFEST} is not signed (with the comment 'texcret {last}')")
    if shutil.which("minisign"):
        verify(root, root / "public")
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
        for version, (pinned, withdrawn) in releases(root).items():
            if withdrawn:
                print(f"{version} is withdrawn")
                continue
            work = Path(tmp, version)
            with tarfile.open(fileobj=io.BytesIO(git(root, "archive", f"refs/tags/{version}", "public"))) as tar:
                tar.extractall(work, filter="data")
            check_release(work / "public", version, pinned)
            verify(root, work / "public")
            if js_version(work) != version:
                raise ValueError(f"{version}: texcret.js has {js_version(work)}")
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


def main(args) -> int:
    try:
        if args == ["prepare"]:
            version = prepare(ROOT)
            print(f"Prepared {version}. Now sign it:\n"
                  f"  minisign -Sm public/{MANIFEST} -s ~/.minisign/texcret.key -t 'texcret {version}'")
        elif args == ["check"]:
            check(ROOT)
            print("ok")
        elif len(args) == 2 and args[0] == "dev":
            dev(ROOT, args[1])
        elif len(args) == 2 and args[0] == "site":
            site(ROOT, Path(args[1]))
        else:
            print(__doc__)
            return 2
    except (ValueError, OSError, KeyError, tarfile.TarError) as e:
        print(f"{type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
