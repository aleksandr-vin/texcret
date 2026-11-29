// Load public/texcret.js (a browser script that assigns window.Texcret) into Node
// without modifying it. Globals it touches are passed in as function parameters,
// so a test can swap `crypto` for a deterministic stand-in.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SRC = readFileSync(`${ROOT}public/texcret.js`, "utf8");

const VENDOR_DIR = `${ROOT}public/vendor/`;

/** Evaluate the vendored browser bundles once, the way a <script> tag would (globals on `this`). */
function evalVendor() {
  const g = {};
  for (const f of [
    "zxcvbn-ts-core-4.2.0/zxcvbn-ts.js",
    "zxcvbn-ts-language-common-4.1.3/zxcvbn-ts.js",
    "zxcvbn-ts-language-en-4.1.1/zxcvbn-ts.js",
    "eff-large-wordlist-2016-07-18.js",
  ]) {
    new Function(readFileSync(VENDOR_DIR + f, "utf8")).call(g);
  }
  // hash-wasm's UMD: without module/define it would assign globalThis.hashwasm; give it `exports` instead
  const mod = { exports: {} };
  new Function("module", "exports", "define", readFileSync(VENDOR_DIR + "hash-wasm-4.12.0/argon2.umd.min.js", "utf8"))(
    mod, mod.exports, undefined,
  );
  g.hashwasm = mod.exports;
  return g;
}
let vendorGlobals;
export const vendor = () => (vendorGlobals ??= evalVendor());
export const readVendorFile = (path) => readFileSync(VENDOR_DIR + path);

export const vectors = JSON.parse(readFileSync(`${ROOT}tests/vectors/v2.json`, "utf8"));

export const b64ToU8 = (s) => Uint8Array.from(Buffer.from(s, "base64"));
export const hexToU8 = (s) => Uint8Array.from(Buffer.from(s, "hex"));
export const u8ToB64 = (u8) => Buffer.from(u8).toString("base64");

/**
 * @param {object} [opts]
 * @param {Crypto} [opts.crypto]  replacement for globalThis.crypto
 * @param {object} [opts.globals] extra browser globals (navigator, document, location, setTimeout, ...)
 * @param {boolean} [opts.withVendor] pre-load public/vendor/ (as if its scripts were already on the page)
 * @param {object} [opts.argon2] Argon2id parameters encrypt() writes (default: cheap test parameters)
 * @returns {{ Texcret: any, logs: string[] }}
 */
export const ARGON2_TEST = { memoryKib: 1024, iterations: 1, parallelism: 1 };

export function loadTexcret({ crypto = globalThis.crypto, globals = {}, withVendor = true, argon2 = ARGON2_TEST } = {}) {
  const window = {};
  const logs = [];
  const console = { log: (...a) => logs.push(a.join(" ")), error: () => {} };
  const env = { window, crypto, console, ...globals };
  new Function(...Object.keys(env), SRC)(...Object.values(env));
  if (withVendor) {
    for (const [name, v] of Object.entries(window.Texcret.VENDOR)) {
      window.Texcret._vendorLoads[name] = Promise.resolve(v.get(vendor()[v.global]));
    }
  }
  if (argon2) window.Texcret.V3.ARGON2 = { ...argon2 };
  return { Texcret: window.Texcret, logs, window };
}

/** Load credentials from a vector recipient entry into a Texcret instance. */
export function useCredential(T, cred) {
  if (cred.type === "secret") T._secretsB64.push(cred.secret_b64);
  else T._passwords.push(cred.password);
}

export const vectorsV3 = JSON.parse(readFileSync(`${ROOT}tests/vectors/v3.json`, "utf8"));

/** Credentials (v3 vector `credentials` / negative `use`) into a Texcret instance. */
export function useCredentials(T, creds) {
  for (const c of creds) useCredential(T, c);
}

/** A vector's `password_kdf` as Texcret.V3.ARGON2 (null for PBKDF2 / no passwords). */
export function argon2Of(v) {
  const k = v.password_kdf;
  return k && k.kdf === "argon2id"
    ? { memoryKib: k.memory_kib, iterations: k.iterations, parallelism: k.parallelism }
    : null;
}

/**
 * A crypto object whose randomness replays `randomHex` in order: the first 32
 * bytes are what generateKey() yields (the data key), the rest feed
 * getRandomValues() (IVs, salts) — the order Texcret.encrypt() consumes them.
 */
export function replayCrypto(randomHex) {
  const subtle = globalThis.crypto.subtle;
  const [key, ...queue] = randomHex.map(hexToU8);
  let keyUsed = false;
  return {
    remaining: () => queue.length + (keyUsed ? 0 : 1),
    getRandomValues(a) {
      const next = queue.shift();
      if (!next || next.length !== a.length) throw new Error(`unexpected getRandomValues(${a.length})`);
      a.set(next);
      return a;
    },
    subtle: new Proxy(subtle, {
      get(target, prop) {
        if (prop === "generateKey") {
          return (alg, extractable, usages) => {
            if (keyUsed) throw new Error("unexpected second generateKey()");
            keyUsed = true;
            return target.importKey("raw", key, alg, extractable, usages);
          };
        }
        const val = Reflect.get(target, prop);
        return typeof val === "function" ? val.bind(target) : val;
      },
    }),
  };
}
