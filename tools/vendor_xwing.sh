#!/usr/bin/env bash
#
# Rebuild public/vendor/noble-post-quantum-0.7.1/xwing.js: @noble/post-quantum's X-Wing and its three
# noble dependencies, bundled (not minified, so it can be read) in the wrapper texcret.js expects.
# Versions are pinned and the output is deterministic; after a change, update Texcret.VENDOR.
set -euo pipefail
out=$(cd "$(dirname "$0")/.." && pwd)/public/vendor/noble-post-quantum-0.7.1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
cat > package.json <<'JSON'
{"private": true, "type": "module", "dependencies": {"@noble/post-quantum": "0.7.1", "@noble/curves": "2.4.0",
 "@noble/hashes": "2.4.0", "@noble/ciphers": "2.4.0", "esbuild": "0.28.2"}}
JSON
npm install --silent --no-audit --no-fund
echo 'export { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";' > entry.js
npx esbuild entry.js --bundle --format=iife --global-name=exports.noble --platform=neutral --target=es2022 \
  --legal-comments=inline --log-level=warning --outfile=bundle.js
mkdir -p "$out"
{
  printf '(function(E){(function(module,exports,define){\n'
  cat bundle.js
  printf '\n}).call(E,{},E);document.currentScript.texcretExports=E;})({});\n'
} > "$out/xwing.js"
for p in post-quantum curves hashes; do cp "node_modules/@noble/$p/LICENSE" "$out/LICENSE-noble-$p"; done
echo "sha384-$(openssl dgst -sha384 -binary "$out/xwing.js" | base64)"
