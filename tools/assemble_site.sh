#!/usr/bin/env bash
# The site to deploy: this checkout's public/ at the root, and every release (a tag X.Y.Z that has
# public/manifest.json) at vX.Y.Z/, byte for byte as tagged. Stops if a release isn't signed by
# minisign.pub or its files are not those of its manifest: pages that embed it would break.
set -euo pipefail
out=${1:?usage: assemble_site.sh NEW_DIR}
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir "$out" # fails if it exists
out=$(cd "$out" && pwd)
cp -R "$root/public/." "$out/"
# the root may be ahead of the last release; only vX.Y.Z/ has a manifest
rm -f "$out/manifest.json" "$out/manifest.json.minisig"
work=$(mktemp -d)
tags=$(git -C "$root" tag --list --sort=version:refname)
seen=0
for tag in $tags; do
  [[ $tag =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
  seen=$((seen + 1))
  listed=$(git -C "$root" ls-tree --name-only "refs/tags/$tag" public/manifest.json)
  [[ -n $listed ]] || continue # before #8
  echo "release $tag"
  mkdir "$work/$tag"
  git -C "$root" archive "refs/tags/$tag" public README.md pyproject.toml | tar -x -C "$work/$tag"
  minisign -V -q -p "$root/minisign.pub" -m "$work/$tag/public/manifest.json"
  python3 -I "$root/tools/release.py" check "$work/$tag" "$tag"
  cp -R "$work/$tag/public" "$out/v$tag"
done
# a checkout without its tags would take every release off the site
if [[ $seen = 0 ]]; then echo "no release tags here" >&2; exit 1; fi
if [[ -e $root/public/manifest.json ]]; then
  version=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["version"])' "$root/public/manifest.json")
  if [[ ! -d $out/v$version ]]; then echo "the README links to $version, which is not tagged" >&2; exit 1; fi
fi
