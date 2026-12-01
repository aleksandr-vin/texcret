// Load public/texcret.js (a browser script that assigns window.Texcret) into Node
// without modifying it. Globals it touches are passed in as function parameters,
// so a test can swap `crypto` for a deterministic stand-in.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SRC = readFileSync(`${ROOT}public/texcret.js`, "utf8");

const VENDOR_DIR = `${ROOT}public/vendor/`;

/** Run one vendored file the way its <script> tag would; returns what it hands to the element. */
export function runVendorFile(path, globals = {}) {
  const currentScript = {};
  const env = { document: { currentScript }, ...globals };
  new Function(...Object.keys(env), readVendorFile(path).toString())(...Object.values(env));
  return currentScript.texcretExports;
}
const exportsOf = new Map();
/** Same, by published path ("vendor/..."), run once and shared. */
export function vendorExports(path) {
  if (!exportsOf.has(path)) exportsOf.set(path, runVendorFile(path.replace(/^vendor\//, "")));
  return exportsOf.get(path);
}
export const readVendorFile = (path) => readFileSync(VENDOR_DIR + path);

export const vectors = JSON.parse(readFileSync(`${ROOT}tests/vectors/v2.json`, "utf8"));

export const b64ToU8 = (s) => Uint8Array.from(Buffer.from(s, "base64"));
export const hexToU8 = (s) => Uint8Array.from(Buffer.from(s, "hex"));
export const u8ToB64 = (u8) => Buffer.from(u8).toString("base64");

/**
 * @param {object} [opts]
 * @param {Crypto} [opts.crypto]  replacement for globalThis.crypto
 * @param {object} [opts.globals] extra browser globals (navigator, document, location, setTimeout, ...)
 * @param {object} [opts.window] what texcret.js sees as window (isSecureContext, top, self, trustedTypes)
 * @param {boolean} [opts.withVendor] pre-load public/vendor/ (as if its scripts were already on the page)
 * @param {object} [opts.argon2] Argon2id parameters encrypt() writes (default: cheap test parameters)
 * @returns {{ Texcret: any, logs: string[] }}
 */
export const ARGON2_TEST = { memoryKib: 1024, iterations: 1, parallelism: 1 };

export function loadTexcret({ crypto = globalThis.crypto, globals = {}, withVendor = true, argon2 = ARGON2_TEST, window = {} } = {}) {
  const logs = [];
  const console = { log: (...a) => logs.push(a.join(" ")), error: () => {} };
  const env = { window, crypto, console, ...globals };
  new Function(...Object.keys(env), SRC)(...Object.values(env));
  if (withVendor) {
    for (const [name, v] of Object.entries(window.Texcret.VENDOR)) {
      window.Texcret._vendorLoads[name] = { promise: Promise.resolve(v.get(vendorExports(v.path))) };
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
export async function useCredentials(T, creds) {
  for (const c of creds) {
    if (c.type === "prf") await T._addPrfKey(b64ToU8(c.cred_hash_b64), c.epoch, b64ToU8(c.key_b64));
    else if (c.type === "xwing") await T._addKemKey(b64ToU8(c.seed_b64));
    else useCredential(T, c);
  }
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
