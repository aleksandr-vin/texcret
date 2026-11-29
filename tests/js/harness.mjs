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

/**
 * A crypto object whose randomness replays the vector: generateKey() yields the
 * vector's data key, getRandomValues() yields data IV, then salt/wrapIv per
 * recipient — the exact order Texcret.encrypt() consumes them.
 */
export function replayCrypto(v) {
  const subtle = globalThis.crypto.subtle;
  const queue = [hexToU8(v.data_iv_hex)];
  for (const r of v.recipients) queue.push(hexToU8(r.salt_hex), hexToU8(r.wrap_iv_hex));
  return {
    remaining: () => queue.length,
    getRandomValues(a) {
      const next = queue.shift();
      if (!next || next.length !== a.length) throw new Error(`unexpected getRandomValues(${a.length})`);
      a.set(next);
      return a;
    },
    subtle: new Proxy(subtle, {
      get(target, prop) {
        if (prop === "generateKey") {
          return (alg, extractable, usages) =>
            target.importKey("raw", hexToU8(v.data_key_hex), alg, extractable, usages);
        }
        const val = Reflect.get(target, prop);
        return typeof val === "function" ? val.bind(target) : val;
      },
    }),
  };
}
