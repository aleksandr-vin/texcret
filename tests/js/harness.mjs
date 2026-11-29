// Load public/texcret.js (a browser script that assigns window.Texcret) into Node
// without modifying it. Globals it touches are passed in as function parameters,
// so a test can swap `crypto` for a deterministic stand-in.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SRC = readFileSync(`${ROOT}public/texcret.js`, "utf8");

export const vectors = JSON.parse(readFileSync(`${ROOT}tests/vectors/v2.json`, "utf8"));

export const b64ToU8 = (s) => Uint8Array.from(Buffer.from(s, "base64"));
export const hexToU8 = (s) => Uint8Array.from(Buffer.from(s, "hex"));
export const u8ToB64 = (u8) => Buffer.from(u8).toString("base64");

/**
 * @param {object} [opts]
 * @param {Crypto} [opts.crypto]  replacement for globalThis.crypto
 * @param {object} [opts.globals] extra browser globals (navigator, document, location, setTimeout, ...)
 * @returns {{ Texcret: any, logs: string[] }}
 */
export function loadTexcret({ crypto = globalThis.crypto, globals = {} } = {}) {
  const window = {};
  const logs = [];
  const console = { log: (...a) => logs.push(a.join(" ")), error: () => {} };
  const env = { window, crypto, console, ...globals };
  new Function(...Object.keys(env), SRC)(...Object.values(env));
  return { Texcret: window.Texcret, logs };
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
