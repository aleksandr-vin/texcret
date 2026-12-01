"""Prepare and check a release of the browser files (README, "Releasing").

    uv run python tools/release.py prepare              version from pyproject.toml into texcret.js, README, public/manifest.json
    uv run python tools/release.py check [DIR [TAG]]    nothing has changed since `prepare` (CI; the deploy does it for every tag)
    uv run python tools/release.py dev X.Y.Z            open the next version: the released files may change again

The manifest lists the SHA-384 of every published file; it is signed by hand with minisign.
"""

import base64
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST, SIGNATURE = "manifest.json", "manifest.json.minisig"
VERSION_RE = re.compile(r'^(  VERSION: ")([^"]*)(")', re.M)
RELEASE_RE = re.compile(r"\d+\.\d+\.\d+")
URL_RE = re.compile(r"(https://aleksandr\.vin/texcret/v)(X\.Y\.Z|\d+\.\d+\.\d+)(/)")
SRI_RE = re.compile(r'(src="https://aleksandr\.vin/texcret/v[^"]*/texcret\.js"\s+integrity=")(sha384-[^"]*)(")')


def digest(path: Path) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(path.read_bytes()).digest()).decode()


def files(public: Path) -> dict:
    out = {}
    paths = sorted(public.rglob("*"))
    if (public.parent / ".git").exists():  # not what git ignores (editor and tool leftovers)
        listed = subprocess.run(
            ["git", "-C", str(public), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            capture_output=True, check=True, text=True,
        ).stdout
        paths = [public / name for name in sorted(filter(None, listed.split("\0")))]
    for p in paths:
        name = p.relative_to(public).as_posix()
        if p.is_symlink():
            raise ValueError(f"{name} is a symlink")
        if p.is_file() and name not in (MANIFEST, SIGNATURE):
            if any(part.startswith(".") for part in p.relative_to(public).parts):
                raise ValueError(f"{name}: hidden files are not released")
            out[name] = digest(p)
    return out


def js_version(root: Path) -> str:
    found = VERSION_RE.findall((root / "public/texcret.js").read_text(encoding="utf-8"))
    if len(found) != 1:
        raise ValueError("texcret.js must have exactly one VERSION")
    return found[0][1]


def set_js_version(root: Path, version: str) -> None:
    path = root / "public/texcret.js"
    js_version(root)
    path.write_text(VERSION_RE.sub(rf"\g<1>{version}\g<3>", path.read_text(encoding="utf-8")), encoding="utf-8")


def project_version(root: Path) -> str:
    return tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def prepare(root: Path) -> str:
    version = project_version(root)
    if not RELEASE_RE.fullmatch(version):
        raise ValueError(f"pyproject.toml has version {version!r}, not X.Y.Z")
    set_js_version(root, version)
    readme = root / "README.md"
    text = readme.read_text(encoding="utf-8")
    text = URL_RE.sub(rf"\g<1>{version}\g<3>", text)
    text = SRI_RE.sub(lambda m: m[1] + digest(root / "public/texcret.js") + m[3], text)
    readme.write_text(text, encoding="utf-8")
    manifest = {"version": version, "files": files(root / "public")}
    (root / "public" / MANIFEST).write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    (root / "public" / SIGNATURE).unlink(missing_ok=True)  # of another manifest
    return version


def check(root: Path, tag: str | None = None) -> list:
    """What is wrong with a release; [] if nothing is."""
    version, bad = js_version(root), []
    if tag not in (None, version):
        bad.append(f"tagged {tag}, but texcret.js has {version}")
    if not RELEASE_RE.fullmatch(version):
        return [f"texcret.js has version {version!r}: not a release"]
    if project_version(root) != version:
        bad.append(f"pyproject.toml has {project_version(root)}, texcret.js {version}")
    try:
        manifest = json.loads((root / "public" / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return [*bad, f"{MANIFEST}: {type(e).__name__}"]
    if manifest != {"version": version, "files": files(root / "public")}:
        bad.append(f"{MANIFEST} is not for these files")
    if tag is not None:
        return bad  # an old release's README was checked when it was made
    text = (root / "README.md").read_text(encoding="utf-8")
    urls, sris = {m[1] for m in URL_RE.findall(text)}, [m[1] for m in SRI_RE.findall(text)]
    if urls != {version}:
        bad.append(f"the README links to {sorted(urls)}")
    if not sris or set(sris) != {digest(root / "public/texcret.js")}:
        bad.append("the README's integrity is not texcret.js's")
    return bad


def main(args) -> int:
    try:
        if args == ["prepare"]:
            version = prepare(ROOT)
            print(f"Prepared {version}. Now sign it, then commit, and tag the merged commit {version}:\n"
                  f"  minisign -Sm public/{MANIFEST} -s ~/.minisign/texcret.key -t 'texcret {version}'")
            return 0
        if args[:1] == ["check"] and len(args) <= 3:
            bad = check(Path(args[1]) if len(args) > 1 else ROOT, *args[2:])
            print("\n".join(bad) or "ok")
            return 1 if bad else 0
        if len(args) == 2 and args[0] == "dev" and RELEASE_RE.fullmatch(args[1]):
            set_js_version(ROOT, args[1] + "-dev")
            return 0
    except ValueError as e:
        print(e)
        return 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
