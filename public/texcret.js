/*
 * Tex(t Se)cret
 *
 * Reference:
 * https://github.com/w3c/webauthn/wiki/Explainer:-WebAuthn-Large-Blob-Extension
 */
"use strict";

(() => { // not indented, to keep the history readable

if (window.Texcret && typeof window.Texcret.decrypt === "function") { // a second copy would take the first one's place
  console.log(`Texcret ${window.Texcret.VERSION} is already loaded; this copy and its data- attributes are ignored.`);
  return;
}

// What we use of the platform, taken before any later script can replace it: load this script first,
// and not deferred. It helps only with a Content-Security-Policy (see the README): a script that
// runs before this one, or shares the page with it, can still reach everything.
const native = (() => {
  const bound = (o, names) => Object.freeze(Object.fromEntries(
    names.filter((n) => o && typeof o[n] === "function").map((n) => [n, o[n].bind(o)])));
  const creds = typeof navigator !== "undefined" ? navigator.credentials : undefined;
  const encoder = new TextEncoder(), decoder = new TextDecoder();
  const strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  return Object.freeze({
    subtle: bound(crypto.subtle, ["digest", "importKey", "exportKey", "generateKey", "deriveKey", "encrypt", "decrypt", "verify"]),
    getRandomValues: crypto.getRandomValues.bind(crypto),
    credentials: bound(creds, ["get", "create"]),
    enc: bound(encoder, ["encode"]), dec: bound(decoder, ["decode"]), strictUtf8: bound(strict, ["decode"]),
    btoa: btoa.bind(globalThis), atob: atob.bind(globalThis),
  });
})();

// null in a module or bundle; something else if the page's HTML has an element of that name
const current = typeof document !== "undefined" && document.currentScript || null;
const clobbered = current !== null && typeof HTMLScriptElement === "function" && !(current instanceof HTMLScriptElement);
const script = clobbered ? null : current;
const attr = (name, selector) => {
  if (script) return script.dataset && script.dataset[name];
  const tag = typeof document !== "undefined" && document.querySelector && document.querySelector(`script[${selector}]`);
  return tag ? tag.dataset[name] : undefined;
};

// Only from this script's own tag: markup that got onto the page must not widen it.
const rpIdAttr = script && script.dataset ? script.dataset.texcretRpId : undefined;
const strayRpId = !script && typeof document !== "undefined" && !!document.querySelector
  && !!document.querySelector("script[data-texcret-rp-id]");

// Why nothing may run on this page, or null.
const refusal = (() => {
  if (window.isSecureContext === false) return "the page is not served securely (HTTPS)";
  if (window.top !== window.self) return "the page is inside a frame";
  if (clobbered) return "the page has an element named currentScript";
  const origins = attr("texcretOrigin", "data-texcret-origin"); // <script data-texcret-origin="https://a.example https://b.example">
  if (origins !== undefined && !origins.split(/\s+/).includes(location.origin)) {
    return `the page is on ${location.origin}, not where it belongs`;
  }
  if (strayRpId) return "data-texcret-rp-id is on the page, but not known to be on this script's tag";
  // <script data-texcret-rp-id="example.com"> on a page of www.example.com: its credentials are those of
  // example.com, and any page there or on another subdomain of it can use them. The browser checks the rest.
  if (rpIdAttr !== undefined && rpIdAttr !== location.hostname && !location.hostname.endsWith("." + rpIdAttr)) {
    return `the RP ID ${JSON.stringify(rpIdAttr)} is not ${location.hostname} or a domain above it`;
  }
  return null;
})();

// The RP ID of every WebAuthn call: the host name, unless the script tag names a domain above it.
const rpId = () => (rpIdAttr !== undefined ? rpIdAttr : location.hostname);

// For pages that enforce Trusted Types: for the vendored files. It doesn't check the URLs (they depend
// on vendorBase); script-src limits them.
const trusted = (() => {
  try {
    return window.trustedTypes ? window.trustedTypes.createPolicy("texcret", { createScriptURL: (u) => u }) : null;
  } catch (_) {
    return null; // the page's policy doesn't allow it; matters only if it also enforces Trusted Types
  }
})();

let magicDone = false; // magic() can be called again, for texcrets added later

window.Texcret = {
  VERSION: "0.8.0-dev", // set by tools/release.py
  MAGIC2: new Uint8Array([0x59, 0x4b, 0x4c, 0x42, 0x32, 0x00]), // "YKLB2\0", legacy (read-only)
  MAGIC3: new Uint8Array([0x54, 0x58, 0x43, 0x33, 0x00, 0x00]), // "TXC3\0\0", see FORMAT.md

  // Never log secrets, passwords or plaintext. Status messages go to log();
  // diagnostic detail (IVs, names, credential IDs, retries) only when debug is on.
  debug: false,
  log(...a) { console.log(a.join(" ")); },
  dlog(...a) { if (this.debug) this.log(...a); },
  enc: native.enc,
  dec: native.dec,
  b64(ab) {
    const u8 = new Uint8Array(ab), parts = []; // in parts: engines limit the number of arguments
    for (let i = 0; i < u8.length; i += 0x8000) parts.push(String.fromCharCode(...u8.subarray(i, i + 0x8000)));
    return native.btoa(parts.join(""));
  },
  ubuf(b64s) { return Uint8Array.from(native.atob(b64s), c => c.charCodeAt(0)).buffer; },
  be16(n) { return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]); },
  readBE16(u8, off) { return (u8[off] << 8) | u8[off + 1]; },
  be32(n) { return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]); },
  concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  },
  hex(u8) { return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join(""); },
  randBytes(n) { return native.getRandomValues(new Uint8Array(n)); },

  _secretsB64: [], // legacy largeBlob secrets, loaded on authenticate; decrypt only
  _prfKeys: [], // epoch keys, loaded on authenticate: { credHash, epoch, key (HKDF CryptoKey), raw? }
  _prfAltKeys: [], // the same epochs' twice-hashed keys (see twiceHashed): only for decrypting
  _kemKeys: [], // X-Wing secret keys, derived from PRF: { id (hex), seed, publicKey }; only for decrypting
  epoch: 1, // the epoch encrypt() uses
  MAX_EPOCHS: 8, // at most this many epochs per page (one per touch)
  _dropped: new Set(), // credential hashes whose keys were removed when the page was hidden
  _kemDropped: false, // X-Wing keys were removed when the page was hidden
  _drops: 0, // counts drops, so that a drop during a load isn't missed
  _prfIds: new Map(), // credential hash -> raw id, of PRF credentials seen on this page
  _dialogs: 0, // our own WebAuthn dialogs that are open
  _busy: 0, // decretex() is using document keys
  _passwords: [], // loaded by loadPassword() call
  _docs: new Map(), // unlocked v3 document headers: docId hex -> { key, blockIds, header }

  /* ---- Vendored libraries (public/vendor/), loaded on first use from next to this script.
   * Pinned with Subresource Integrity: a changed file is refused by the browser.
   * tests/js/passwords.test.mjs checks these hashes against the files. */
  VENDOR: {
    argon2: {
      path: "vendor/hash-wasm-4.12.0/argon2.umd.min.js",
      integrity: "sha384-5Ko+VxfxD9Knf3Pn2bwveToX4HXIJbELnxOrB+QeQXqb9kdai/8fEQsPZPZhR650",
      get: (e) => e.argon2id && e,
    },
    zxcvbnCore: {
      path: "vendor/zxcvbn-ts-core-4.2.0/zxcvbn-ts.js",
      integrity: "sha384-bWwtz+cyfrZp0e7BltI0uXc9mw/SBMhHhRkgkbD3PgSS/488TCXvowq31isVMJZD",
      get: (e) => e.zxcvbnts && e.zxcvbnts.core,
    },
    zxcvbnCommon: {
      path: "vendor/zxcvbn-ts-language-common-4.1.3/zxcvbn-ts.js",
      integrity: "sha384-V3AhjDbjcuDyScYK/rPhojlu//ABBaiqUYLlqo97iVZwWU5+8Q0J2uKoiprgaF+K",
      get: (e) => e.zxcvbnts && e.zxcvbnts["language-common"],
    },
    zxcvbnEn: {
      path: "vendor/zxcvbn-ts-language-en-4.1.1/zxcvbn-ts.js",
      integrity: "sha384-NGSMeYedPuH+Jgm5JksvuJ5xrV2egz9uULsg0AQ4DtF62CZfQjPAdXi+soYitTOV",
      get: (e) => e.zxcvbnts && e.zxcvbnts["language-en"],
    },
    wordlist: {
      path: "vendor/eff-large-wordlist-2016-07-18.js",
      integrity: "sha384-O9tqYGwThxQqe48zYQFALQOjanNWodDTC6bq+RMRP499ttEASg43Yw5ogkQS+A37",
      get: (e) => e.texcretWordlist,
    },
    xwing: { // built by tools/vendor_xwing.sh
      path: "vendor/noble-post-quantum-0.7.1/xwing.js",
      integrity: "sha384-H0p2hwRixjUp82QKGYEt/ox5YDTfnFn+uSjT12tXrv+ZkcC+p5ukdVJK+Eh2V9uV",
      get: (e) => e.noble && e.noble.xwing,
    },
  },
  // Where vendor/ lives; set it when texcret.js is a module or bundled (no document.currentScript).
  // A URL, relative to the page, ending in "/" (or of a file next to vendor/).
  vendorBase: (script && script.src) || "",
  _vendorLoads: {}, // name -> promise of its exports
  VENDOR_RETRY_MS: 5000, // a failed load is remembered this long (not refetched per recipient)

  _vendor(name) {
    const now = Date.now();
    const known = this._vendorLoads[name];
    if (known && !(known.failedAt !== undefined && now - known.failedAt >= this.VENDOR_RETRY_MS)) return known.promise;
    const load = { promise: this._loadVendorScript(this.VENDOR[name]) };
    load.promise.catch(() => { load.failedAt = Date.now(); });
    this._vendorLoads[name] = load;
    return load.promise;
  },

  // The vendored files are wrapped (see README): they hand their exports to their own <script>
  // element, so the host page's globals and AMD loader are neither used nor touched.
  async _loadVendorScript(v) {
    if (typeof document === "undefined" || !this.vendorBase) {
      throw new Error(`${v.path} is not loaded and can't be fetched here`);
    }
    const src = new URL(v.path, new URL(this.vendorBase, document.baseURI)).href;
    return new Promise((resolve, reject) => {
      const s = document.createElement("script");
      s.src = trusted ? trusted.createScriptURL(src) : src;
      s.integrity = v.integrity;
      s.crossOrigin = "anonymous";
      s.onload = () => {
        const got = s.texcretExports && v.get(s.texcretExports);
        s.remove();
        got ? resolve(got) : reject(new Error(`${v.path} loaded but did not define what it should`));
      };
      s.onerror = () => {
        s.remove();
        reject(new Error(`Could not load ${v.path} (missing, blocked, or its hash doesn't match)`));
      };
      document.head.appendChild(s);
    });
  },

  // Fetch vendored code ahead of use, so that it still works after the device goes offline.
  // Argon2 (29 KB) and X-Wing (100 KB) are preloaded by every page; pages that encrypt also want the rest (1.8 MB).
  async preload(names = Object.keys(this.VENDOR)) {
    const results = await Promise.allSettled(names.map((n) => this._vendor(n)));
    for (const r of results) if (r.status === "rejected") this.dlog("⚠️", r.reason.message);
  },

  /* ---- Password hardening (#4): strength gate at encryption time, passphrase generator */
  MIN_PASSWORD_SCORE: 4, // zxcvbn score 0..4 (the CLI's threshold; its zxcvbn port can score slightly differently)
  PASSPHRASE_WORDS: 6, // EFF large wordlist: 12.9 bits a word, ~77 bits
  _zxcvbn: null,

  async passwordStrength(password) {
    if (!this._zxcvbn) {
      const [core, common, en] = await Promise.all(
        ["zxcvbnCore", "zxcvbnCommon", "zxcvbnEn"].map((n) => this._vendor(n))
      );
      this._zxcvbn = new core.ZxcvbnFactory({
        dictionary: { ...common.dictionary, ...en.dictionary },
        graphs: common.adjacencyGraphs,
        translations: en.translations,
      });
    }
    const r = await this._zxcvbn.check(password);
    const fb = r.feedback || {};
    return {
      score: r.score,
      ok: r.score >= this.MIN_PASSWORD_SCORE,
      warning: fb.warning || "",
      suggestions: fb.suggestions || [],
    };
  },

  describeStrength(s) {
    const parts = [`strength ${s.score}/4 (needs ${this.MIN_PASSWORD_SCORE})`];
    if (s.warning) parts.push(s.warning);
    parts.push(...s.suggestions);
    return parts.map((p) => p.replace(/\.$/, "")).join(". ") + ".";
  },

  async genPassphrase(words = this.PASSPHRASE_WORDS, separator = "-") {
    if (refusal) throw new Error(refusal);
    const wl = await this._vendor("wordlist");
    if (wl.length !== 7776 || new Set(wl).size !== 7776) throw new Error("Corrupt wordlist");
    const limit = Math.floor(2 ** 32 / wl.length) * wl.length; // reject the tail: no modulo bias
    const out = [];
    while (out.length < words) {
      const [x] = native.getRandomValues(new Uint32Array(1));
      if (x < limit) out.push(wl[x % wl.length]);
    }
    return out.join(separator);
  },

  // Strength feedback and the passphrase button, shared by the pages. Elements: inputs
  // `password` and `confirm`, a `button`, and `output` for the feedback text.
  wirePasswordUi({ password, confirm, button, output }) {
    let timer;
    const show = async () => {
      const pass = password.value;
      if (!pass) { output.textContent = ""; return; }
      try {
        const s = await this.passwordStrength(pass);
        if (password.value !== pass) return; // typed on meanwhile
        output.textContent = (s.ok ? "✅ Strong enough to encrypt with: " : "⚠️ Too weak to encrypt with (decrypting is fine): ")
          + this.describeStrength(s);
      } catch (e) {
        output.textContent = "(strength check unavailable: " + e.message + ")";
      }
    };
    password.oninput = () => {
      password.type = "password"; // hide again what the button showed
      clearTimeout(timer);
      timer = setTimeout(show, 250);
    };
    button.onclick = async () => {
      try {
        const phrase = await this.genPassphrase();
        password.type = "text"; // shown, so it can be written down
        password.value = confirm.value = phrase;
        await show();
      } catch (e) {
        output.textContent = "❌ No passphrase: " + e.message;
      }
    };
  },

  clearPasswords() {
    this._passwords = [];
    this.log("🔐 Passwords removed.");
  },

  // Default RP/user (can be overridden via setters)
  rp: null, // { id: rpId, name: "Tex(t Se)cret Amnesiac" },
  user: null, // { id: null, name: "", displayName: "" },

  setRPName(name) {
    this.rp = { id: rpId(), name };
  },

  // The RP ID credentials are registered and asked for with (see data-texcret-rp-id).
  get rpId() { return rpId(); },

  setUser(name, displayName) {
    this.user = { id: this.randBytes(16), name, displayName };
  },

  // Why texcret won't run on this page (insecure, framed, or on another origin), or null.
  get refused() { return refusal; },

  _refuse() { if (refusal) this.log(`❌ Texcret won't run here: ${refusal}.`); },

  _loaded() {
    return this._secretsB64.length + this._prfKeys.length + this._passwords.length + (this._kemKeys.length ? 1 : 0);
  },

  // "n secret(s) loaded ..." for the pages
  loadedText() {
    const n = this._loaded();
    return n ? `${n} secret(s) loaded: ${this._prfKeys.length} PRF, ${this._kemKeys.length ? 1 : 0} X-Wing, ${this._secretsB64.length} largeBlob (read-only), `
      + `${this._passwords.length} password(s)` : "(secret not loaded)";
  },

  // PRF keys don't outlive the page being in front (called on visibilitychange / pagehide).
  // encrypt() then refuses until they are back (or forgotten): it would leave their owners out.
  // Some platforms hide the page behind our own passkey dialog: that waits until the dialog is done.
  _onHidden() { if (this._dialogs === 0) this.dropPrfKeys(); },

  // Runs fn with a WebAuthn dialog; if the page isn't in front soon after, everything is dropped.
  async _dialog(fn) {
    this._dialogs++;
    try {
      return await fn();
    } finally {
      const inFront = await this._untilVisible();
      this._dialogs--;
      if (!inFront && this._dialogs === 0) this.dropPrfKeys();
    }
  },

  dropPrfKeys() {
    this._drops++;
    if (!this._busy) this._docs = new Map();
    if (this._prfKeys.length + this._kemKeys.length === 0) return;
    for (const k of this._prfKeys) this._dropped.add(this.hex(k.credHash));
    if (this._kemKeys.length) this._kemDropped = true;
    this._forgetPrfKeys();
    this.log("🔐 PRF keys removed (the page was hidden). Authenticate again to go on.");
  },

  _forgetPrfKeys() {
    for (const k of [...this._prfKeys, ...this._prfAltKeys]) if (k.raw) k.raw.fill(0);
    this._prfKeys = [];
    this._prfAltKeys = [];
    for (const k of this._kemKeys) k.seed.fill(0);
    this._kemKeys = [];
  },

  cleanSecrets() {
    this._dropped.clear();
    this._kemDropped = false;
    if (this._loaded() > 0 || this._docs.size > 0) {
      this._secretsB64 = [];
      this._forgetPrfKeys();
      this._passwords = [];
      this._docs = new Map();
      this.log("🔐 Secrets removed.");
    }
  },

  // ---- WebAuthn PRF (#5): KEK_N = PRF(credential, SHA-256("texcret/epoch/" || N))
  _checkEpoch(epoch) {
    if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) throw new Error(`Bad epoch ${epoch}`);
  },

  async epochSalt(epoch) {
    this._checkEpoch(epoch);
    return new Uint8Array(await native.subtle.digest("SHA-256", this.enc.encode(`texcret/epoch/${epoch}`)));
  },

  // For security keys, Safari 26.4 and Orion on macOS apply the WebAuthn PRF prefix and hash twice. Asking
  // a correct browser for this salt gives the key they got, so what they encrypted opens everywhere.
  async twiceHashed(salt) {
    return new Uint8Array(await native.subtle.digest("SHA-256", this.concat(this.enc.encode("WebAuthn PRF\0"), salt)));
  },

  async _addPrfKey(credHash, epoch, raw, keepRaw = false, alt = null) {
    this._checkEpoch(epoch);
    const id = this.hex(credHash);
    const key = await native.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
    const altKey = alt && await native.subtle.importKey("raw", alt, "HKDF", false, ["deriveKey"]);
    if (epoch === this.epoch) this._dropped.delete(id);
    const others = (k) => this.hex(k.credHash) !== id || k.epoch !== epoch;
    const entry = (k, r) => ({ credHash, epoch, key: k, ...(keepRaw ? { raw: r.slice() } : {}) });
    this._prfKeys = [...this._prfKeys.filter(others), entry(key, raw)];
    this._prfAltKeys = [...this._prfAltKeys.filter(others), ...(alt ? [entry(altKey, alt)] : [])];
    raw.fill(0);
    if (alt) alt.fill(0);
  },

  // Epochs of the PRF recipients in a list of texcrets (base64 or bytes), as epoch -> hashes of the
  // credentials that use it; anything unreadable is skipped.
  epochsIn(texcrets) {
    const out = new Map();
    for (const t of texcrets) {
      try {
        const obj = this.parseV3(typeof t === "string" ? new Uint8Array(this.ubuf(t)) : t);
        for (const r of obj.recipients || []) {
          if (!r.supported || r.type !== this.V3.R_PRF) continue;
          if (!out.has(r.epoch)) out.set(r.epoch, new Set());
          out.get(r.epoch).add(this.hex(r.credHash));
        }
      } catch (_) { /* not a v3 object */ }
    }
    return out;
  },

  // ---- X-Wing public-key recipients (#6): seed = PRF(credential, SHA-256("texcret/kem/v1"))
  needsKem(texcrets) {
    return texcrets.some((t) => {
      try {
        const obj = this.parseV3(typeof t === "string" ? new Uint8Array(this.ubuf(t)) : t);
        return (obj.recipients || []).some((r) => r.supported && r.type === this.V3.R_XWING);
      } catch (_) {
        return false; // not a v3 object
      }
    });
  },

  async keyId(publicKey) {
    return new Uint8Array(await native.subtle.digest("SHA-256", publicKey)).slice(0, 8);
  },

  // Takes the seed over (zeroed when forgotten).
  async _addKemKey(seed) {
    const { publicKey, secretKey } = (await this._vendor("xwing")).keygen(seed);
    secretKey.fill(0); // a copy of the seed
    const id = this.hex(await this.keyId(publicKey));
    this._kemDropped = false;
    this._kemKeys = [...this._kemKeys.filter((k) => k.id !== id), { id, seed, publicKey }];
    return publicKey;
  },

  // texcret1pq + base64url(key | first 4 bytes of its SHA-256), for a recipients file.
  async publicKeyText(publicKey) {
    const check = new Uint8Array(await native.subtle.digest("SHA-256", publicKey)).slice(0, 4);
    const b64 = this.b64(this.concat(publicKey, check));
    return "texcret1pq" + b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },

  async parsePublicKey(text, label = "") {
    const prefix = "texcret1pq";
    if (!text.startsWith(prefix)) throw new Error(`not a texcret public key (they start with ${prefix})`);
    const body = text.slice(prefix.length);
    let raw;
    try {
      if (!/^[A-Za-z0-9_-]*$/.test(body)) throw new Error();
      raw = new Uint8Array(this.ubuf(body.replace(/-/g, "+").replace(/_/g, "/")));
    } catch (_) {
      throw new Error("not valid base64url");
    }
    const publicKey = raw.slice(0, 1216);
    const check = new Uint8Array(await native.subtle.digest("SHA-256", publicKey)).slice(0, 4);
    if (raw.length !== 1220 || this.hex(check) !== this.hex(raw.slice(1216))) {
      throw new Error("the key is incomplete or has a typo (bad checksum)");
    }
    if (await this.publicKeyText(publicKey) !== text) throw new Error("not valid base64url");
    const xwing = await this._vendor("xwing");
    try {
      xwing.encapsulate(publicKey, this.randBytes(64)); // includes the FIPS 203 key check
    } catch (_) {
      throw new Error("not a usable X-Wing public key");
    }
    return { id: this.hex(await this.keyId(publicKey)), publicKey, label };
  },

  // A recipients file, by the same rules as the CLI (texcret/recipients.py, tests/vectors/recipients.json):
  // a key per line, then an optional label; # starts a comment. An Error names the line.
  async parseRecipients(text) {
    const keys = new Map();
    const lines = text.replace(/^\uFEFF/, "").split("\n");
    for (const [i, full] of lines.entries()) {
      const line = full.replace(/\r$/, "");
      try {
        // a key could hide in what some tools show as a comment
        if (/[^\t\P{Cc}]|[\p{Cf}\p{Zl}\p{Zp}]/u.test(line)) throw new Error("control or invisible character");
        const at = line.indexOf("#");
        const comment = at < 0 ? "" : line.slice(at + 1);
        const [, key, rest] = /^\s*(\S*)\s*(.*)$/u.exec(at < 0 ? line : line.slice(0, at));
        if (!key) continue;
        const label = (rest || comment).trim();
        const parsed = await this.parsePublicKey(key, label);
        for (const [note] of `${label} ${comment}`.matchAll(/(?<![0-9A-Za-z])[0-9a-fA-F]{16}(?![0-9A-Za-z])/g)) {
          if (note.toLowerCase() !== parsed.id) throw new Error(`the key ID is ${parsed.id}, not ${note}`);
        }
        const bytes = this.hex(parsed.publicKey);
        if (!keys.has(bytes)) keys.set(bytes, parsed);
      } catch (e) {
        throw new Error(`line ${i + 1}: ${e.message}`);
      }
    }
    if (!keys.size) throw new Error("no recipients");
    return [...keys.values()];
  },

  // The CLI's --recipients-fingerprint: of the set of keys.
  async recipientsFingerprint(recipients) {
    const digests = await Promise.all(recipients.map(async (r) =>
      this.hex(new Uint8Array(await native.subtle.digest("SHA-256", r.publicKey)))));
    const sorted = [...new Set(digests)].sort().map((h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16)));
    const all = this.concat(this.enc.encode("texcret/recipients/v1"), ...sorted);
    return this.hex(new Uint8Array(await native.subtle.digest("SHA-256", all)));
  },

  _recipientText(r) {
    const label = [...r.label.replace(/"/g, "'").split(/\s+/).join(" ")];
    const short = label.length > 40 ? label.slice(0, 39).join("") + "…" : label.join("");
    return `${r.id}${short ? ` "${short}"` : ""}`;
  },

  // Recipients box, shared by the pages: a `text` area, a `file` input and `output` for who is in it.
  // Returns a function that reads the box: [] if it is empty, and it throws if anything in it is wrong.
  wireRecipientsUi({ text, file, output }) {
    let timer, shown = 0, loading = null, failed = null; // failed: of the chosen file, until something else is in
    const read = async () => {
      for (let l = null; l !== loading;) await (l = loading); // another file may be chosen meanwhile
      if (failed) throw failed;
      return text.value.trim() ? this.parseRecipients(text.value) : [];
    };
    const show = async () => {
      const turn = ++shown;
      let out;
      try {
        const keys = await read();
        out = keys.length ? [`${keys.length} recipient(s):`, ...keys.map((k) => this._recipientText(k)),
          `Fingerprint: ${await this.recipientsFingerprint(keys)}`].join("\n") : "";
      } catch (e) {
        out = "❌ " + e.message;
      }
      if (turn === shown) output.textContent = out;
    };
    text.oninput = () => {
      shown++; // what is shown, or being read, is of other text
      loading = failed = null;
      output.textContent = "";
      clearTimeout(timer);
      timer = setTimeout(show, 250);
    };
    const load = async (f) => {
      const turn = ++shown;
      clearTimeout(timer);
      text.value = output.textContent = "";
      try {
        if (f.size > 1 << 20) throw new Error("larger than 1 MB");
        let content;
        try {
          content = native.strictUtf8.decode(await f.arrayBuffer());
        } catch (_) {
          throw new Error("can't be read, or is not UTF-8");
        }
        await this.parseRecipients(content); // before the box changes its line ends
        if (turn !== shown) return;
        text.value = content.replace(/^\uFEFF/, "");
        show(); // not awaited: it reads the box, which waits for this
      } catch (e) {
        if (turn !== shown) return;
        failed = new Error(`${f.name}: ${e.message}`);
        output.textContent = `❌ ${failed.message}\nNothing will be encrypted until you choose another file or type in the box.`;
      }
    };
    file.onchange = () => {
      const f = file.files[0];
      if (!f) return;
      failed = null;
      loading = load(f);
      file.value = ""; // the same file can be chosen again
      return loading;
    };
    show(); // browsers refill the box on a reload
    return read;
  },

  // Create a credential with PRF and load its key for the current epoch.
  async registerPrfCredential(onLoaded, { keepRaw = false, epochs = [], exact = false, kem = false } = {}) {
    if (refusal) return this._refuse();
    if (!this.rp || !this.user) {
      this.log("❌ Registration impossible, set RP and user first.");
      return;
    }
    try {
      const cred = await this._dialog(() => native.credentials.create({
        publicKey: {
          challenge: this.randBytes(32),
          rp: { ...this.rp, id: rpId() },
          // Always a new user ID: registering again with the same one would replace the credential,
          // and with it the key to everything encrypted so far.
          user: { ...this.user, id: this.randBytes(16) },
          excludeCredentials: [...this._prfIds.values()].map((id) => ({ type: "public-key", id })),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
          authenticatorSelection: {
            residentKey: "required",
            requireResidentKey: true,
            userVerification: "required",
          },
          timeout: 60000,
          attestation: "none",
          extensions: { prf: {} },
        }
      }));
      const prf = cred.getClientExtensionResults().prf;
      if (!prf || !prf.enabled) {
        this.log("❌ This authenticator or browser doesn't support WebAuthn PRF. The new credential can't be used; "
          + "delete it from the authenticator and try another one.");
        return;
      }
      const hash = new Uint8Array(await native.subtle.digest("SHA-256", cred.rawId)).slice(0, 8);
      this._prfIds.set(this.hex(hash), cred.rawId);
      this.log("✅ Registered a PRF credential. Register a second authenticator too, or add a strong password: "
        + "losing all of them loses the content.");
      return await this.authenticate(onLoaded, {
        keepRaw, epochs, exact, kem, legacy: false, allowCredentials: [{ type: "public-key", id: cred.rawId }],
      });
    } catch (e) {
      this.log(e.name === "InvalidStateError"
        ? "❌ This authenticator already has a PRF credential for this page; use Authenticate, or another authenticator."
        : "❌ Registration failed: " + e.message);
      console.error(e);
    }
  },

  /* ---- Authentication: PRF keys for the current epoch and the given ones, and a legacy largeBlob
   * secret if the chosen credential has one. One touch per epoch.
   * `epochs`: numbers, or a Map from epochsIn(): after the first touch the credential is known, and
   * epochs the page doesn't use with it are not asked for. `exact`: only `epochs`. `kem`: also the
   * X-Wing secret key (one more touch). Resolves to the X-Wing public key then. */
  async authenticate(onLoaded, { epochs = [], exact = false, keepRaw = false, legacy = true, kem = false, allowCredentials } = {}) {
    if (refusal) return this._refuse();
    const users = epochs instanceof Map ? epochs : new Map([...epochs].map((e) => [e, null]));
    // "kem" stands for the X-Wing seed
    let todo = [...new Set([...(exact && (users.size || kem) ? [] : [this.epoch]), ...users.keys()])];
    if (kem) todo.splice(1, 0, "kem");
    const got = []; // added at the end: the page may be hidden while the dialogs are open
    let blob = null, failed = false, credHash, kemPublicKey;
    try {
      while (todo.length) {
        const [epoch] = todo.splice(0, 1);
        const salt = epoch === "kem"
          ? new Uint8Array(await native.subtle.digest("SHA-256", this.enc.encode("texcret/kem/v1")))
          : await this.epochSalt(epoch);
        const salts = { first: salt, second: await this.twiceHashed(salt) };
        const publicKey = {
          challenge: this.randBytes(32),
          rpId: rpId(),
          userVerification: "required",
          timeout: 60000,
          extensions: { prf: { eval: salts } },
        };
        if (allowCredentials) publicKey.allowCredentials = allowCredentials;
        if (legacy && !credHash) publicKey.extensions.largeBlob = { read: true };
        const assertion = await this._dialog(() => native.credentials.get({ publicKey }));
        const ext = assertion.getClientExtensionResults() || {};
        if (ext.largeBlob && ext.largeBlob.blob) blob = ext.largeBlob.blob;
        const results = ext.prf && ext.prf.results;
        if (!results || !results.first) break; // a credential without PRF
        const problem = this._prfProblem(assertion, results);
        if (problem) {
          for (const k of [results.first, results.second]) if (k) new Uint8Array(k).fill(0);
          throw new Error(problem);
        }
        credHash = new Uint8Array(await native.subtle.digest("SHA-256", assertion.rawId)).slice(0, 8);
        const id = this.hex(credHash);
        this._prfIds.set(id, assertion.rawId);
        got.push([credHash, epoch, results.first, results.second]);
        allowCredentials = [{ type: "public-key", id: assertion.rawId }]; // the same one for the other epochs
        todo = todo.filter((e) => e === "kem" || !users.get(e) || users.get(e).has(id));
        const room = this.MAX_EPOCHS + (kem ? 1 : 0) - got.length;
        if (todo.length > room) {
          this.log(`⚠️ ${todo.length - room} epoch(s) skipped; at most ${this.MAX_EPOCHS} are read at once.`);
          todo = todo.slice(0, room);
        }
      }
    } catch (e) {
      failed = true;
      this.log("❌ Authentication failed:", e.message); console.error(e);
    }
    const drops = this._drops;
    const hidden = () => (typeof document !== "undefined" && document.hidden) || this._drops !== drops;
    let inFront = !hidden();
    for (const [hash, epoch, raw, alt] of got) {
      const [k, a] = [raw, alt].map((b) => b && new Uint8Array(b));
      if (inFront && epoch === "kem") {
        try {
          if (a) await this._addKemKey(a); // the key a double-hashing browser enrolled
          kemPublicKey = await this._addKemKey(k);
        } catch (e) {
          for (const b of [k, a]) if (b) b.fill(0);
          this.log("❌ X-Wing key not loaded:", e.message);
        }
      } else if (inFront) await this._addPrfKey(hash, epoch, k, keepRaw, a);
      else for (const b of [k, a]) if (b) b.fill(0);
    }
    if (got.length && hidden()) { // also when it was hidden while the keys were being added
      inFront = false;
      kemPublicKey = undefined;
      this.dropPrfKeys();
      if (got.some((g) => g[1] !== "kem")) this._dropped.add(this.hex(credHash));
      if (got.some((g) => g[1] === "kem")) this._kemDropped = true;
    }
    if (got.length && !inFront) this.log("🔐 PRF keys discarded (the page is hidden). Authenticate again to go on.");
    else if (got.length) {
      const names = got.map((g) => (g[1] === "kem" ? "X-Wing" : `epoch ${g[1]}`)).join(", ");
      this.log(`✅ Authenticated. PRF key(s) loaded: ${names}.`);
    }
    if (blob && blob.byteLength) {
      const b64 = this.b64(blob);
      if (!this._secretsB64.includes(b64)) this._secretsB64.push(b64);
      this.log("✅ Authenticated. Read a legacy largeBlob secret (" + blob.byteLength + " bytes, decrypt only).");
    }
    if ((got.length && inFront) || (blob && blob.byteLength)) onLoaded && onLoaded();
    else if (!failed && !got.length) this.log("⚠️ No PRF key and no largeBlob secret from that credential. Register one first.");
    return kemPublicKey;
  },

  // Why a PRF result must not be used, or null. (A browser that computes a wrong but stable key can't be
  // detected here; see "Browsers that get security keys wrong" in the README.)
  _prfProblem(assertion, results) {
    // Authenticators have a separate PRF without user verification.
    const data = assertion.response && assertion.response.authenticatorData;
    if (data && !(new Uint8Array(data)[32] & 0x04)) return "the authenticator did not verify you (PIN or biometrics)";
    if ([results.first, results.second].some((k) => k && k.byteLength !== 32)) return "the browser returned a malformed PRF key";
    return null;
  },

  // Some platforms hide the page while their passkey dialog is open: give it a moment to come back.
  async _untilVisible(ms = 2000) {
    if (typeof document === "undefined") return true;
    for (const end = Date.now() + ms; document.hidden && Date.now() < end;) {
      await new Promise((r) => setTimeout(r, 50));
    }
    return !document.hidden;
  },

  // Names used before #5, kept for pages that call them.
  async registerNewCredentialAndLoadSecret(onSecretLoaded) {
    return this.registerPrfCredential(onSecretLoaded);
  },

  async authenticateAndLoadSecret(onSecretLoaded) {
    return this.authenticate(onSecretLoaded);
  },

  // ---- Store password
  async loadPassword(password, onOk, onError) {
    if (refusal) {
      this._refuse();
      onError && onError(`❌ Password not loaded: ${refusal}.`);
      return;
    }
    if (password.length < 8) {
      this.log("❌ Password not loaded.");
      onError && onError("❌ Password needs to be at least 8 characters.");
      return;
    }
    if (!this._passwords.includes(password)) this._passwords.push(password);
    onOk && onOk();
    this.log("✅ Password loaded.");
  },

  /*
    Format used here:
      blob = base64( salt(16) || iv(12) || ciphertext )
    Key derivation:
      key = PBKDF2(passphrase, salt, iterations=200000, hash=SHA-256)
      algorithm: AES-GCM with 12-byte IV
  */
  async deriveKeyFromPass(passphrase, salt, iterations = 200_000) {
    const passKey = await native.subtle.importKey(
      "raw", this.enc.encode(passphrase), { name: "PBKDF2" }, false, ["deriveKey"]
    );
    // Use a large number of iterations for PBKDF2 for reasonable brute-force cost.
    return await native.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: salt,
        iterations,
        hash: "SHA-256"
      },
      passKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  },

  // Argon2id v1.3, 32-byte output (FORMAT.md, KDF 0x02); { memoryKib, iterations, parallelism }.
  async deriveKeyFromArgon2(passphrase, salt, a) {
    const hw = await this._vendor("argon2");
    const raw = await hw.argon2id({
      password: this.enc.encode(passphrase), salt, parallelism: a.parallelism, iterations: a.iterations,
      memorySize: a.memoryKib, hashLength: 32, outputType: "binary",
    });
    const key = await native.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    raw.fill(0);
    return key;
  },

  async derivePrfWrapKey(hkdfKey, salt) {
    return native.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: this.enc.encode(this.V3.INFO_PRF_WRAP) },
      hkdfKey, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
  },

  _passwordWrapKey(password, salt, r) {
    return r.argon2
      ? this.deriveKeyFromArgon2(password, salt, r.argon2)
      : this.deriveKeyFromPass(password, salt, r.iterations);
  },

  /* ===== Key derivation (HKDF-SHA256) from largeBlob secret ===== */
  async deriveAesKey(secretRaw, salt) {
    const ikm = await native.subtle.importKey("raw", secretRaw, "HKDF", false, ["deriveKey"]);
    return native.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: this.enc.encode("YK-largeBlob-text") },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  },

  /* ====== Header v2 (multiple recipients) ======
   * MAGIC: "YKLB2\0" (6 bytes)
   * 0..5     : MAGIC
   * 6..17    : dataIv (12 bytes)
   * 18..19   : nameLen (uint16 BE)
   * 20..(20+nameLen-1): filename UTF-8
   * next 2   : recipCount (uint16 BE)
   * For each recipient:
   *   salt (16), wrapIv (12), wrapLen (uint16), wrappedKey (wrapLen)
   * After recipients: ciphertext (AES-GCM over plaintext using dataKey & dataIv)
   */

  makeHeaderV2(dataIv, name, recipEntries) {
    const nameUtf8 = this.enc.encode(name);
    const nameLen = nameUtf8.length;

    let size = 6 + 12 + 2 + nameLen + 2;
    for (const r of recipEntries) {
      size += 16 + 12 + 2 + r.wrappedKey.length;
    }

    const head = new Uint8Array(size);
    let off = 0;

    head.set(this.MAGIC2, off); off += 6;
    head.set(dataIv, off); off += 12;
    head.set(this.be16(nameLen), off); off += 2;
    head.set(nameUtf8, off); off += nameLen;

    head.set(this.be16(recipEntries.length), off); off += 2;

    for (const r of recipEntries) {
      head.set(r.salt, off); off += 16;
      head.set(r.wrapIv, off); off += 12;
      head.set(this.be16(r.wrappedKey.length), off); off += 2;
      head.set(r.wrappedKey, off); off += r.wrappedKey.length;
    }
    return head;
  },

  parseHeaderV2(u8) {
    for (let i = 0; i < 6; i++) {
      if (u8[i] !== this.MAGIC2[i]) throw new Error("Bad magic / not a YKLB2 file");
    }
    let off = 6;
    const dataIv = u8.slice(off, off + 12); off += 12;

    const nameLen = this.readBE16(u8, off); off += 2;
    const nameBytes = u8.slice(off, off + nameLen); off += nameLen;
    const name = this.dec.decode(nameBytes);

    const recipCount = this.readBE16(u8, off); off += 2;
    const recipients = [];
    for (let i = 0; i < recipCount; i++) {
      const salt = u8.slice(off, off + 16); off += 16;
      const wrapIv = u8.slice(off, off + 12); off += 12;
      const wrapLen = this.readBE16(u8, off); off += 2;
      const wrappedKey = u8.slice(off, off + wrapLen); off += wrapLen;
      recipients.push({ salt, wrapIv, wrappedKey });
    }

    return { dataIv, name, recipients, bodyOffset: off };
  },

  /* ====== Format v3 (see FORMAT.md) ======
   * prefix = MAGIC3 (6) | version (1) = 3 | kind (1) | flags (1) = 0
   * sealed (1):     prefix | dataIv (12) | nameLen (2) | name | recipients | ciphertext
   * doc header (2): prefix | docId (16) | recipients | blockCount (2) | blockId (16)* | tag (32)
   * doc block (3):  prefix | docId (16) | blockId (16) | dataIv (12) | ciphertext
   * recipients = count (2) | { type (1) | len (2) | body }*
   */
  V3: {
    SEALED: 1, DOC_HEADER: 2, DOC_BLOCK: 3,
    R_SECRET: 0, R_PASSWORD: 1, R_PRF: 2, R_XWING: 3, KDF_PBKDF2: 1, KDF_ARGON2ID: 2,
    PBKDF2_MAX_ITERATIONS: 10_000_000, // PBKDF2 is read-only: writers use Argon2id
    ARGON2: { memoryKib: 64 * 1024, iterations: 3, parallelism: 1 }, // what encrypt() writes
    // denial-of-service limits (same as texcret/v3.py)
    MAX_RECIPIENTS: 256, MAX_PBKDF2_WORK: 20_000_000,
    ARGON2_MAX_MEMORY_KIB: 256 * 1024, ARGON2_MAX_ITERATIONS: 16, ARGON2_MAX_PARALLELISM: 8,
    MAX_ARGON2_WORK: 32 * 64 * 1024 * 3, // sum of memory KiB x iterations: 32 recipients at the default cost
    INFO_PRF_WRAP: "texcret/v3/prf-wrap",
    INFO_XWING_WRAP: "texcret/v3/xwing-wrap",
    INFO_HEADER_MAC: "texcret/v3/header-mac",
    INFO_BLOCK_KEY: "texcret/v3/block-key",
    NO_KEY: "None of the provided secrets (and password) could unwrap the data key.",
  },

  isV3(u8) { return this.MAGIC3.every((b, i) => u8[i] === b); },

  v3Prefix(kind) {
    const p = new Uint8Array(9);
    p.set(this.MAGIC3);
    p[6] = 3;
    p[7] = kind;
    return p;
  },

  wrapAadV3(pfx, context, index, type) {
    return this.concat(pfx, context, this.be16(index), new Uint8Array([type]));
  },

  parseV3(u8) {
    const V = this.V3;
    let off = 0;
    const take = (n) => {
      if (off + n > u8.length) throw new Error("Truncated texcret");
      const out = u8.slice(off, off + n);
      off += n;
      return out;
    };
    const byte = () => take(1)[0];
    const u16 = () => { const b = take(2); return (b[0] << 8) | b[1]; };
    const u32 = (b) => ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;

    if (!this.isV3(u8)) throw new Error("Bad magic / not a v3 texcret");
    take(6);
    const version = byte(), kind = byte(), flags = byte();
    if (version !== 3) throw new Error(`Unsupported texcret version ${version}`);
    if (![V.SEALED, V.DOC_HEADER, V.DOC_BLOCK].includes(kind)) throw new Error(`Unknown texcret kind ${kind}`);
    if (flags !== 0) throw new Error(`Unsupported texcret flags ${flags}`);

    const recipients = () => {
      const out = [];
      const count = u16();
      if (count > V.MAX_RECIPIENTS) throw new Error(`${count} recipients (more than ${V.MAX_RECIPIENTS})`);
      for (let i = 0; i < count; i++) {
        const type = byte(), len = u16(), body = take(len);
        const r = { type, supported: false };
        let b = 0;
        if (type === V.R_SECRET) {
          if (len !== 16 + 12 + 48) throw new Error("Bad largeBlob recipient length");
        } else if (type === V.R_PASSWORD) {
          if (len < 1) throw new Error("Bad password recipient length");
          if (body[0] === V.KDF_PBKDF2) {
            if (len !== 1 + 4 + 76) throw new Error("Bad password recipient length");
            r.iterations = u32(body.slice(1, 5));
            if (r.iterations < 1 || r.iterations > V.PBKDF2_MAX_ITERATIONS) {
              throw new Error(`PBKDF2 iterations ${r.iterations} out of range`);
            }
            b = 5;
          } else if (body[0] === V.KDF_ARGON2ID) {
            if (len !== 1 + 9 + 76) throw new Error("Bad password recipient length");
            const a = { memoryKib: u32(body.slice(1, 5)), iterations: u32(body.slice(5, 9)), parallelism: body[9] };
            if (a.parallelism < 1 || a.parallelism > V.ARGON2_MAX_PARALLELISM) {
              throw new Error(`Argon2id parallelism ${a.parallelism} out of range`);
            }
            if (a.memoryKib < 8 * a.parallelism || a.memoryKib > V.ARGON2_MAX_MEMORY_KIB) {
              throw new Error(`Argon2id memory ${a.memoryKib} KiB out of range`);
            }
            if (a.iterations < 1 || a.iterations > V.ARGON2_MAX_ITERATIONS) {
              throw new Error(`Argon2id iterations ${a.iterations} out of range`);
            }
            r.argon2 = a;
            b = 10;
          } else { out.push(r); continue; } // unknown KDF: skip
        } else if (type === V.R_PRF) {
          if (len !== 8 + 4 + 76) throw new Error("Bad PRF recipient length");
          r.credHash = body.slice(0, 8);
          r.epoch = u32(body.slice(8, 12));
          b = 12;
        } else if (type === V.R_XWING) {
          if (len !== 8 + 1120 + 12 + 48) throw new Error("Bad X-Wing recipient length");
          r.keyId = body.slice(0, 8);
          r.kemCt = body.slice(8, 1128);
          r.wrapIv = body.slice(1128, 1140);
          r.wrappedKey = body.slice(1140);
          r.supported = true;
          out.push(r);
          continue;
        } else { out.push(r); continue; } // unknown type: skip
        r.salt = body.slice(b, b + 16);
        r.wrapIv = body.slice(b + 16, b + 28);
        r.wrappedKey = body.slice(b + 28, b + 76);
        r.supported = true;
        out.push(r);
      }
      if (out.reduce((n, x) => n + (x.iterations || 0), 0) > V.MAX_PBKDF2_WORK) {
        throw new Error("Password recipients need too much PBKDF2 work");
      }
      if (out.reduce((n, x) => n + (x.argon2 ? x.argon2.memoryKib * x.argon2.iterations : 0), 0) > V.MAX_ARGON2_WORK) {
        throw new Error("Password recipients need too much Argon2id work");
      }
      return out;
    };

    if (kind === V.SEALED) {
      const dataIv = take(12);
      const name = native.strictUtf8.decode(take(u16()));
      const recips = recipients();
      if (u8.length - off < 16) throw new Error("Truncated texcret");
      return { kind, dataIv, name, recipients: recips, header: u8.slice(0, off), ciphertext: u8.slice(off) };
    }
    if (kind === V.DOC_HEADER) {
      const docId = take(16);
      const recips = recipients();
      const blockIds = [];
      for (let i = 0, n = u16(); i < n; i++) blockIds.push(take(16));
      const signed = u8.slice(0, off);
      const tag = take(32);
      if (off !== u8.length) throw new Error("Trailing bytes after document header");
      return { kind, docId, recipients: recips, blockIds, signed, tag };
    }
    const docId = take(16), blockId = take(16), dataIv = take(12);
    if (u8.length - off < 16) throw new Error("Truncated texcret");
    return { kind, docId, blockId, dataIv, header: u8.slice(0, off), ciphertext: u8.slice(off) };
  },

  _credentials() {
    const V = this.V3;
    return [
      ...[...new Set(this._secretsB64)].map((s) => [V.R_SECRET, s]),
      ...[...this._prfKeys, ...this._prfAltKeys].map((k) => [V.R_PRF, k]),
      ...this._kemKeys.map((k) => [V.R_XWING, k]),
      ...[...new Set(this._passwords)].map((p) => [V.R_PASSWORD, p]),
    ];
  },

  // What encrypt() writes for: PRF keys of the current epoch, the given X-Wing public keys, and passwords.
  _writeCredentials({ passwordsOnly = false, recipients = [] } = {}) {
    const V = this.V3;
    const all = this._credentials();
    if (passwordsOnly && recipients.length) throw new Error("recipients don't go with passwordsOnly");
    if (passwordsOnly) return all.filter(([type]) => type === V.R_PASSWORD);
    this._checkEpoch(this.epoch);
    if (this._dropped.size) {
      throw new Error(`the PRF keys of ${this._dropped.size} credential(s) were removed when the page was hidden. `
        + "Authenticate with them again, or forget everything, so that nobody is left out unnoticed");
    }
    if (this._secretsB64.length) {
      this.log("⚠️ largeBlob secrets are read-only now and will NOT open what is encrypted here. "
        + "Register a PRF credential.");
    }
    const ids = (l) => new Set(l.map((k) => this.hex(k.credHash)));
    const have = ids(this._prfKeys.filter((k) => k.epoch === this.epoch));
    if ([...ids(this._prfKeys)].some((id) => !have.has(id))) {
      this.log(`⚠️ A loaded credential has no key for epoch ${this.epoch} and will NOT open what is encrypted here.`);
    }
    return [
      ...all.filter(([type, c]) => type === V.R_PRF && c.epoch === this.epoch && this._prfKeys.includes(c)),
      ...new Map(recipients.map((r) => [this.hex(r.publicKey), [V.R_XWING, r]])).values(),
      ...all.filter(([type]) => type === V.R_PASSWORD),
    ];
  },

  // Wrap key of an X-Wing recipient, or null if its ciphertext is junk.
  async _xwingWrapKey(r, seed) {
    const xwing = await this._vendor("xwing");
    let ss;
    try {
      ss = xwing.decapsulate(r.kemCt, seed);
    } catch (_) {
      return null;
    }
    return this._kemWrapKey(ss, r.kemCt, r.keyId);
  },

  // Takes the shared secret over.
  async _kemWrapKey(ss, kemCt, keyId) {
    const ikm = await native.subtle.importKey("raw", ss, "HKDF", false, ["deriveKey"]);
    ss.fill(0);
    const salt = await native.subtle.digest("SHA-256", kemCt);
    return native.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: this.concat(this.enc.encode(this.V3.INFO_XWING_WRAP), keyId) },
      ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
    );
  },

  // Body of an X-Wing recipient record: anyone can write one, only the key's owner opens it.
  async _xwingRecord(publicKey, keyRaw, aad) {
    const xwing = await this._vendor("xwing");
    const eseed = this.randBytes(64), wrapIv = this.randBytes(12);
    const { cipherText, sharedSecret } = xwing.encapsulate(publicKey, eseed);
    eseed.fill(0);
    const keyId = await this.keyId(publicKey);
    const wrapKey = await this._kemWrapKey(sharedSecret, cipherText, keyId);
    const wrapped = await native.subtle.encrypt({ name: "AES-GCM", iv: wrapIv, additionalData: aad }, wrapKey, keyRaw);
    return this.concat(keyId, cipherText, wrapIv, new Uint8Array(wrapped));
  },

  _wrapKey(type, cred, salt) {
    const V = this.V3;
    if (type === V.R_SECRET) return this.deriveAesKey(this.ubuf(cred), salt);
    if (type === V.R_PRF) return this.derivePrfWrapKey(cred.key, salt);
    return this.deriveKeyFromArgon2(cred, salt, V.ARGON2);
  },

  // Never write what readers refuse to open: throws before any KDF work.
  _checkCredentials(creds) {
    const V = this.V3, a = V.ARGON2;
    const passwords = creds.filter(([type]) => type === V.R_PASSWORD).map(([, p]) => p);
    if (creds.length > V.MAX_RECIPIENTS) throw new Error(`at most ${V.MAX_RECIPIENTS} recipients`);
    if (passwords.includes("")) throw new Error("a password is empty");
    const work = a.memoryKib * a.iterations;
    if (passwords.length * work > V.MAX_ARGON2_WORK) {
      throw new Error(`too many passwords (${passwords.length}): at most ${Math.floor(V.MAX_ARGON2_WORK / work)}`);
    }
  },

  // Wrap keyRaw for every credential, in their order: count (2) | records.
  async wrapRecipientsV3(keyRaw, pfx, context, creds) {
    const V = this.V3;
    const parts = [this.be16(creds.length)];
    for (const [i, [type, cred]] of creds.entries()) {
      if (type === V.R_XWING) {
        const body = await this._xwingRecord(cred.publicKey, keyRaw, this.wrapAadV3(pfx, context, i, type));
        parts.push(new Uint8Array([type]), this.be16(body.length), body);
        continue;
      }
      const salt = this.randBytes(16);
      const wrapIv = this.randBytes(12);
      const wrapKey = await this._wrapKey(type, cred, salt);
      const wrapped = new Uint8Array(await native.subtle.encrypt(
        { name: "AES-GCM", iv: wrapIv, additionalData: this.wrapAadV3(pfx, context, i, type) }, wrapKey, keyRaw
      ));
      const body = type === V.R_SECRET
        ? this.concat(salt, wrapIv, wrapped)
        : type === V.R_PRF
        ? this.concat(cred.credHash, this.be32(cred.epoch), salt, wrapIv, wrapped)
        : this.concat(
          new Uint8Array([V.KDF_ARGON2ID]), this.be32(V.ARGON2.memoryKib), this.be32(V.ARGON2.iterations),
          new Uint8Array([V.ARGON2.parallelism]), salt, wrapIv, wrapped
        );
      parts.push(new Uint8Array([type]), this.be16(body.length), body);
    }
    return this.concat(...parts);
  },

  // Raw key from the first recipient any secret/password opens (secrets first), else null.
  // A recipient whose KDF can't run (library blocked, out of memory) doesn't stop the others
  // from being tried; if nothing else opens, that failure is thrown.
  async unwrapKeyV3(recipients, pfx, context) {
    const V = this.V3;
    let failed = null, sameCredential = false;
    for (const [type, cred] of this._credentials()) {
      for (const [i, r] of recipients.entries()) {
        if (!r.supported || r.type !== type) continue;
        if (type === V.R_XWING && this.hex(r.keyId) !== cred.id) continue; // for another key
        let wrapKey;
        try {
          wrapKey = type === V.R_XWING
            ? await this._xwingWrapKey(r, cred.seed)
            : type === V.R_PASSWORD
            ? await this._passwordWrapKey(cred, r.salt, r)
            : await this._wrapKey(type, cred, r.salt);
        } catch (e) {
          failed = e;
          continue;
        }
        if (!wrapKey) continue;
        try {
          const raw = new Uint8Array(await native.subtle.decrypt(
            { name: "AES-GCM", iv: r.wrapIv, additionalData: this.wrapAadV3(pfx, context, i, type) },
            wrapKey, r.wrappedKey
          ));
          this.log(type === V.R_PASSWORD
            ? "✅ Unwrapped data key with the password."
            : "✅ Unwrapped data key with one of your secrets.");
          return raw;
        } catch (_) {
          this.dlog("🔁 Wrong secret for recipient; keep trying.");
          if (type === V.R_PRF && r.epoch === cred.epoch && this.hex(r.credHash) === this.hex(cred.credHash)) {
            sameCredential = true;
          }
        }
      }
    }
    if (sameCredential) {
      this.log("⚠️ It is encrypted for the credential you used, but the PRF key this browser got for it doesn't open it: "
        + "either this browser computes a wrong key for security keys (see the README), or it was encrypted with one, "
        + "or the texcret was modified. Try another browser, or another recipient.");
    }
    const kem = recipients.filter((r) => r.supported && r.type === V.R_XWING).map((r) => this.hex(r.keyId));
    if (kem.length && this._kemKeys.length && !this._kemKeys.some((k) => kem.includes(k.id))) {
      this.log(`⚠️ It is encrypted for the X-Wing key(s) ${kem.slice(0, 5).join(", ")}${kem.length > 5 ? ", …" : ""}, `
        + `not for yours (${this._kemKeys.map((k) => k.id).join(", ")}). Is it another credential?`);
    }
    if (failed) throw new Error(`A recipient could not be tried: ${failed.message}`);
    return null;
  },

  async _gcmOpen(key, iv, ct, aad, what) {
    try {
      return new Uint8Array(await native.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, ct));
    } catch (_) {
      throw new Error(`The ${what} was modified (authentication failed).`);
    }
  },

  async _decryptV3(data, docs = this._docs) {
    const V = this.V3;
    const obj = this.parseV3(data);

    if (obj.kind === V.SEALED) {
      const raw = await this.unwrapKeyV3(obj.recipients, this.v3Prefix(V.SEALED), obj.dataIv);
      if (!raw) throw new Error(V.NO_KEY);
      const key = await native.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["decrypt"]);
      raw.fill(0);
      const pt = await this._gcmOpen(key, obj.dataIv, obj.ciphertext, obj.header, "texcret");
      return { buffer: pt, name: obj.name };
    }

    if (obj.kind === V.DOC_HEADER) {
      const id = this.hex(obj.docId);
      const bytes = this.hex(this.concat(obj.signed, obj.tag));
      const known = docs.get(id);
      if (known) {
        if (known.header !== bytes) {
          known.conflict = true; // same rule as the CLI: none of its blocks open
          throw new Error("Conflicting document headers for one document.");
        }
        return { buffer: new Uint8Array(0), name: "", header: true };
      }
      const raw = await this.unwrapKeyV3(obj.recipients, this.v3Prefix(V.DOC_HEADER), obj.docId);
      if (!raw) throw new Error(V.NO_KEY);
      const docKey = await native.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
      raw.fill(0);
      const macKey = await native.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: obj.docId, info: this.enc.encode(V.INFO_HEADER_MAC) },
        docKey, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["verify"]
      );
      if (!(await native.subtle.verify("HMAC", macKey, obj.tag, obj.signed))) {
        throw new Error("The document header was modified (bad tag).");
      }
      docs.set(id, {
        key: docKey, blockIds: new Set(obj.blockIds.map((b) => this.hex(b))), header: bytes, seen: new Set(),
      });
      this.log("🔑 Document header unlocked.");
      return { buffer: new Uint8Array(0), name: "", header: true };
    }

    const doc = docs.get(this.hex(obj.docId));
    if (!doc) throw new Error("Its document header is not loaded (decrypt the header first).");
    if (doc.conflict) throw new Error("Conflicting document headers for its document.");
    doc.seen.add(this.hex(obj.blockId));
    if (!doc.blockIds.has(this.hex(obj.blockId))) {
      throw new Error("The block is not listed in its document header (stale or copied block).");
    }
    const key = await native.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: obj.docId,
        info: this.concat(this.enc.encode(V.INFO_BLOCK_KEY), obj.blockId) },
      doc.key, { name: "AES-GCM", length: 256 }, false, ["decrypt"]
    );
    const pt = await this._gcmOpen(key, obj.dataIv, obj.ciphertext, obj.header, "document block");
    return { buffer: pt, name: "---" };
  },

  /* ====== Encrypt flow: always writes a v3 sealed blob ====== */
  // passwordsOnly: leave PRF keys out (the bridge page, whose CLI opens it with a password)
  // recipients: X-Wing public keys from parseRecipients(), besides what is loaded
  async encrypt(pt, name, opts = {}) {
    if (refusal) return this._refuse();
    if (this._loaded() === 0 && this._dropped.size === 0 && !(opts.recipients && opts.recipients.length)) {
      this.log("❌ No secrets loaded. Will not encrypt anything.");
      return;
    }
    try {
      if (opts.recipients) { // the key says who it is, not the caller
        opts = { ...opts, recipients: await Promise.all(opts.recipients.map(async ({ publicKey, label }) => (
          { publicKey, label: String(label ?? ""), id: this.hex(await this.keyId(publicKey)) }))) };
      }
      // strength gate: only when encrypting (decrypting old content never checks)
      const creds = this._writeCredentials(opts); // one snapshot: what is checked is what is written
      if (creds.length === 0) {
        this.log(`❌ No PRF key for epoch ${this.epoch} and no password loaded, and no recipients. Will not encrypt anything.`);
        return;
      }
      this._checkCredentials(creds);
      const passwords = creds.filter(([type]) => type === this.V3.R_PASSWORD).map(([, p]) => p);
      for (const [i, password] of passwords.entries()) {
        const s = await this.passwordStrength(password);
        if (!s.ok) {
          this.log(`❌ Refusing to encrypt: password #${i + 1} is too weak: ${this.describeStrength(s)}`,
            "Try a generated passphrase.");
          return;
        }
      }
      // fresh AES-GCM-256 data key, wrapped for every secret and password
      const dataKey = await native.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        /* extractable */ true,
        ["encrypt", "decrypt"]
      );
      const dataKeyRaw = new Uint8Array(await native.subtle.exportKey("raw", dataKey)); // 32 bytes
      const dataIv = this.randBytes(12);
      const pfx = this.v3Prefix(this.V3.SEALED);
      const nameUtf8 = this.enc.encode(name);
      const header = this.concat(
        pfx, dataIv, this.be16(nameUtf8.length), nameUtf8,
        await this.wrapRecipientsV3(dataKeyRaw, pfx, dataIv, creds)
      );
      dataKeyRaw.fill(0);

      // the whole header is the AAD: no byte of it can change unnoticed
      const ct = new Uint8Array(
        await native.subtle.encrypt({ name: "AES-GCM", iv: dataIv, additionalData: header }, dataKey, pt)
      );
      const out = this.concat(header, ct);

      this.log("🔒 Encrypted with a fresh data key and wrapped for",
        creds.length, "recipient(s).");
      const of = (t) => creds.filter(([type]) => type === t).map(([, c]) => c);
      const keys = of(this.V3.R_XWING);
      if (keys.length) {
        this.log(`It opens with ${of(this.V3.R_PRF).length} loaded PRF key(s), ${passwords.length} loaded password(s) and these public keys:`);
        for (const r of keys) this.log("Recipient", this._recipientText(r));
        this.log("Recipients fingerprint:", await this.recipientsFingerprint(keys));
      }
      this.dlog("iv (data):", this.b64(dataIv.buffer));
      this.dlog("name:", name);
      return out;
    } catch (e) {
      this.log("❌ Encrypt error:", e.message);
    }
  },

  /* ====== Decrypt: v3 (sealed, document header, document block) or legacy v2 ======
   * Returns { buffer, name } ({ header: true } and an empty buffer for a document
   * header, which unlocks its blocks), or undefined on failure.
   */
  async decrypt(data) {
    if (refusal) return this._refuse();
    if (!this.isV3(data)) return this.decryptV2(data);
    try {
      const res = await this._decryptV3(data);
      if (!res.header) {
        this.log("🔓 Decrypted.");
        this.dlog("file name:", res.name);
      }
      return res;
    } catch (e) {
      this.log("❌ Decrypt error:", e.message);
    }
  },

  /* ====== Legacy v2 decrypt (tries all secrets & recipients) ====== */
  async decryptV2(data) {
    if (refusal) return this._refuse();
    try {
      const { dataIv, name, recipients, bodyOffset } = this.parseHeaderV2(data);
      const ct = data.slice(bodyOffset);

      this.dlog("name:", name);
      this.dlog("recipients in header:", recipients.length);

      // Try to unwrap the data key using each provided secret against each recipient
      let dataKey = null;

      outer:
      for (const secretB64 of this._secretsB64) {
        const secretRaw = this.ubuf(secretB64);
        for (const r of recipients) {
          try {
            const wrapKey = await this.deriveAesKey(secretRaw, r.salt);
            const dataKeyRaw = new Uint8Array(
              await native.subtle.decrypt({ name: "AES-GCM", iv: r.wrapIv }, wrapKey, r.wrappedKey)
            );
            dataKey = await native.subtle.importKey(
              "raw",
              dataKeyRaw,
              { name: "AES-GCM" },
              false,
              ["decrypt"]
            );
            this.log("✅ Unwrapped data key with one of your secrets.");
            break outer;
          } catch (_) {
            this.dlog("🔁 Wrong secret for recipient; keep trying.");
          }
        }
      }

      if (!dataKey) {
        outer:
        for (const password of this._passwords) {
          for (const r of recipients) {
            try {
              const wrapKey = await this.deriveKeyFromPass(password, r.salt);
              const dataKeyRaw = new Uint8Array(
                await native.subtle.decrypt({ name: "AES-GCM", iv: r.wrapIv }, wrapKey, r.wrappedKey)
              );
              dataKey = await native.subtle.importKey(
                "raw",
                dataKeyRaw,
                { name: "AES-GCM" },
                false,
                ["decrypt"]
              );
              this.log("✅ Unwrapped data key with the password.");
              break outer;
            } catch (_) {
              this.dlog("🔁 Wrong secret for password; keep trying.");
            }
          }
        }
      }

      if (!dataKey) {
        throw new Error("None of the provided secrets (and password) could unwrap the data key.");
      }

      const ptBuf = new Uint8Array(
        await native.subtle.decrypt({ name: "AES-GCM", iv: dataIv }, dataKey, ct)
      );

      this.log("🔓 Decrypted.");
      this.dlog("file name:", name);
      return { buffer: ptBuf, name };
    } catch (e) {
      this.log("❌ Decrypt error:", e.message);
    }
  },

  base64Pattern() {
    // A v2 or v3 texcret: its magic in base64, then base64 runs separated by whitespace.
    // A run that starts with another magic begins a new match, so adjacent texcrets stay
    // separate. Each whitespace run is consumed once (linear time, no nested lookaheads).
    const magic = `(?:${this.b64(this.MAGIC2)}|${this.b64(this.MAGIC3)})`;
    return new RegExp(String.raw`${magic}[A-Za-z0-9+/=]*(?:\s+(?!${magic})[A-Za-z0-9+/=]+)*`, "g");
  },

  // Texcrets in a text such as a pasted file: [{ start, ends: [{ end, text (base64) }] }]. Between [Texcret start]
  // and [Texcret end] lines (which are included), like the CLI, or on their own: then it isn't sure where one ends,
  // as a word is base64 too. The most likely end comes first: lines go on only while they are as long as the first
  // (at most 100). Then the same without the last line, then everything that could belong to it.
  _findTexcrets(text) {
    const magics = [this.b64(this.MAGIC2), this.b64(this.MAGIC3)];
    const isMagic = (t) => magics.some((m) => t.startsWith(m));
    const out = [];
    const raw = (from, to) => {
      const part = text.slice(from, to);
      const re = new RegExp(`(?:${magics.map((m) => m.replace(/[+]/g, "\\+")).join("|")})[A-Za-z0-9+/=]*`, "g");
      const greedy = new RegExp(this.base64Pattern().source, "y");
      for (let m; (m = re.exec(part));) {
        let end = re.lastIndex, last = m[0], before = null;
        while (m[0].length <= 100 && last.length === m[0].length && !last.endsWith("=")) {
          const next = /^(?:[ \t]*\r?\n[ \t]*|[ \t]+)([A-Za-z0-9+/=]+)/.exec(part.slice(end, end + 300));
          if (!next || next[1].length > m[0].length || isMagic(next[1])) break;
          before = end;
          end += next[0].length;
          last = next[1];
        }
        greedy.lastIndex = m.index;
        greedy.exec(part);
        const stops = [...new Set([end, before ?? end, Math.max(end, greedy.lastIndex)])];
        out.push({ start: from + m.index, ends: stops.map((e) => ({ end: from + e, text: part.slice(m.index, e) })) });
        re.lastIndex = end;
      }
    };
    const marker = (w) => String.raw`\[\s*texcret\s*${w}\s*\]:\s*#`;
    const starts = new RegExp(marker("start"), "gi"), ends = new RegExp(marker("end"), "gi");
    let at = 0, e = null;
    for (let m; (m = starts.exec(text));) {
      if (!e || e.index < starts.lastIndex) {
        ends.lastIndex = starts.lastIndex;
        e = ends.exec(text);
        if (!e) break;
      }
      const bracket = text.indexOf("[", starts.lastIndex);
      if (bracket < e.index) continue; // prose about markers
      const inner = text.slice(starts.lastIndex, e.index).trim();
      if (!isMagic(inner) || !/^[A-Za-z0-9+/=\s]*$/.test(inner)) continue;
      raw(at, m.index);
      const end = e.index + e[0].length;
      out.push({ start: m.index, ends: [{ end, text: inner }] });
      at = starts.lastIndex = end;
    }
    raw(at, text.length);
    return out;
  },

  // to see which keys they need; one on its own may be there with several ends
  texcretsIn(text) { return this._findTexcrets(text).flatMap((f) => f.ends.map((e) => e.text)); },

  // Decrypt every texcret in a text with what is loaded, document headers first. Resolves to the text with
  // what was decrypted in place, or undefined if no block opened. What doesn't open stays as it is, and so
  // does a document header that something left may need.
  async decryptText(text) {
    if (refusal) return this._refuse();
    const found = this._findTexcrets(text);
    if (!found.length) {
      this.log("❌ No texcret there.");
      return;
    }
    const V = this.V3, isHeader = (f) => f.kind === V.DOC_HEADER;
    for (const f of found) {
      let problem;
      f.tries = [];
      for (const { end, text: t } of f.ends) {
        try {
          const bytes = new Uint8Array(this.ubuf(t.replace(/\s/g, ""))); // also what base64 decoding refuses, like a no-break space
          const obj = this.isV3(bytes) ? this.parseV3(bytes) : null;
          f.tries.push({ end, t, bytes, obj });
        } catch (e) {
          problem = problem || e;
        }
      }
      if (f.tries.length) {
        f.obj = f.tries[0].obj;
        f.kind = f.obj && f.obj.kind;
      } else {
        this.log("❌ A texcret is damaged:", problem.message);
      }
    }
    const docs = new Map(); // of this text alone: an earlier one must not open its blocks, or be in conflict
    const done = new Map(); // a texcret that is there twice
    const open = async ({ bytes, obj }) => {
      if (!obj) return { res: await this.decryptV2(bytes) };
      try {
        return { res: await this._decryptV3(bytes, docs) };
      } catch (e) {
        return { error: e };
      }
    };
    for (const f of [...found.filter(isHeader), ...found.filter((x) => !isHeader(x))]) {
      let error;
      for (const one of f.tries) {
        if (!done.has(one.t)) done.set(one.t, await open(one));
        const got = done.get(one.t);
        if (got.res) {
          Object.assign(f, { res: got.res, end: one.end, obj: one.obj });
          break;
        }
        error = error || got.error;
        if (got.error && got.error.message === V.NO_KEY) break; // where it ends doesn't matter
      }
      if (!f.res && error) this.log("❌ Decrypt error:", error.message);
      if (f.res && !f.res.header) {
        try {
          f.plain = native.strictUtf8.decode(f.res.buffer);
          this.log("🔓 Decrypted.");
        } catch (_) {
          this.log("❌ A texcret is not text (UTF-8); left as it is.");
        }
      }
    }
    for (const doc of docs.values()) this._warnMissing(doc, "text");
    const left = found.filter((f) => !isHeader(f) && f.plain === undefined);
    if (!found.some((f) => f.plain !== undefined)) {
      if (!left.length) this.log("❌ There is only a document header, without its blocks.");
      return;
    }
    const needed = (f) => found.some((x) => !x.tries.length) || left.some((x) => x.obj && x.obj.docId && this.hex(x.obj.docId) === this.hex(f.obj.docId));
    let out = "", at = 0;
    for (const f of found) {
      if (isHeader(f) ? (!f.res || needed(f)) : f.plain === undefined) continue;
      out += text.slice(at, f.start) + (isHeader(f) ? "" : f.plain);
      at = f.end;
      if (isHeader(f)) at += /^\s*/.exec(text.slice(at))[0].length; // and the space after it
    }
    return out + text.slice(at);
  },

  _warnMissing(doc, where) {
    const missing = [...doc.blockIds].filter((id) => !doc.seen.has(id)).length;
    if (missing) this.log(`⚠️ ${missing} block(s) listed in a document header are missing from the ${where}.`);
  },

  /* ====== Decrypt text content of all .texcreted elements ====== */
  async decretex(nodes) {
    if (refusal) return this._refuse();
    const base64Pattern = this.base64Pattern();
    const texts = nodes.flatMap((n) => [...(n.nodeValue || "").matchAll(base64Pattern)].map((m) => m[0]));
    const epochs = this.epochsIn(texts), kem = this.needsKem(texts);
    if (this._loaded() === 0) {
      this.log("⏩️ No secrets loaded. Authenticating...");
      // only X-Wing (and maybe legacy) texcrets: no need for an epoch key
      await this.authenticate(null, { epochs, kem, exact: kem && epochs.size === 0 });
      if (this._loaded() === 0) {
        this.log("❌ No secrets loaded. Can't decretex.");
        return;
      }
    } else if (this._prfKeys.length || this._dropped.size || this._kemDropped) {
      // keys removed when the page was hidden, or epochs this credential has on the page but not loaded
      const ids = new Set(this._prfKeys.map((k) => this.hex(k.credHash)));
      const missing = new Map([...epochs].filter(([e, users]) =>
        [...users].some((u) => (ids.has(u) && !this._prfKeys.some((k) => k.epoch === e && this.hex(k.credHash) === u))
          || this._dropped.has(u))));
      const missingKem = kem && this._kemKeys.length === 0;
      if (missing.size || missingKem) {
        await this.authenticate(null, { epochs: missing, exact: true, kem: missingKem, legacy: false });
      }
    }

    const self = this;
    const done = new Map(); // texcret text -> replacement

    async function decryptText(text) {
      if (done.has(text)) return done.get(text);
      let res, out = text;
      try {
        res = await self.decrypt(new Uint8Array(self.ubuf(text)));
        if (res) out = res.header ? "" : native.strictUtf8.decode(res.buffer);
      } catch (_) {
        res = null; // not base64, or plaintext that isn't UTF-8: leave it as it is
        out = text;
      }
      if (!res) {
        self.log("❌ A texcret could not be decrypted.");
        self.dlog("texcret:", text);
      }
      done.set(text, out);
      return out;
    }

    function isDocHeader(text) {
      try {
        const u8 = new Uint8Array(self.ubuf(text));
        return self.isV3(u8) && u8[7] === self.V3.DOC_HEADER;
      } catch (_) {
        return false;
      }
    }

    async function processTextNode(node) {
      const text = node.nodeValue;
      let result = '';
      let lastIndex = 0;
      let m;

      const style = node.parentElement.style;
      const { color, fontSize } = style;
      style.color = "#cf2095";
      style.fontSize = "2.1em";
      try {
        // reset regex lastIndex
        base64Pattern.lastIndex = 0;

        while ((m = base64Pattern.exec(text)) !== null) {
          // Append the part before match
          result += text.slice(lastIndex, m.index);

          // Generate async replacement
          const replacement = await decryptText(m[0]);
          result += replacement;

          lastIndex = base64Pattern.lastIndex;
        }

        // Append remaining tail
        result += text.slice(lastIndex);

        // Write back
        node.nodeValue = result;
      } finally {
        style.color = color;
        style.fontSize = fontSize;
      }
    }

    this._busy++;
    try {
      // Document headers first: they unlock the keys of their blocks.
      for (const node of nodes) {
        for (const m of (node.nodeValue || "").matchAll(base64Pattern)) {
          if (isDocHeader(m[0])) await decryptText(m[0]);
        }
      }
      for (const node of nodes) {
        if (base64Pattern.test(node.nodeValue)) {
          await processTextNode(node);
        }
      }
      for (const doc of this._docs.values()) this._warnMissing(doc, "page");
    } finally {
      this._busy--;
      this.cleanSecrets();
    }
  },

  async findAllTexcrets(andColorThem) {
    const base64Pattern = this.base64Pattern();

    // Helper: walk through all text nodes in the document
    function* textNodesUnder(el) {
      const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT, null);
      let node;
      while ((node = walker.nextNode())) yield node;
    }

    function findEventTargetParent(node) {
      let parent = node;
      while (parent && parent.nodeType !== Node.ELEMENT_NODE && parent.nodeType !== Node.DOCUMENT_NODE) {
        parent = parent.parentNode;
      }
      return parent || null;
    }

    // Collect all matches
    const matches = [];

    for (const node of textNodesUnder(document.body)) {
      const text = node.nodeValue;
      let m;
      while ((m = base64Pattern.exec(text)) !== null) {
        if (andColorThem) {
          node.parentElement.style.color = ["#ba56ee", "#41cd29"][matches.length % 2];
        }
        matches.push({
          text: m[0],
          node,
          evt: findEventTargetParent(node),
          index: m.index,
        });
      }
    }
    return matches;
  },

  enableReloadOnVisChange() {
    // Visibility changes (tab change, app background, screen lock, many cases)
    document.addEventListener('visibilitychange', () => {
      console.log('Page changed visibility — reloading to keep texcrets safe');
      location.reload();
    });
  },

  /* ====== Magic: find all nodes that contain WUtMQjIA.... texcrets and add click-callback to decretex them ====== */
  async magic() {
    if (refusal) return this._refuse();
    let self = this;
    let isAltPressed = false;

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Alt') isAltPressed = true;
    });

    document.addEventListener('keyup', (e) => {
      if (e.key === 'Alt') isAltPressed = false;
    });

    await new Promise(resolve => setTimeout(resolve, 1000));
    const matches = await this.findAllTexcrets(isAltPressed);
    const els = matches.map((v) => v.evt);
    els.forEach(async el => {
      el.addEventListener('dblclick', async () => {
        if (self) {
          el.addEventListener('click', async () => {
            self && el.addEventListener('dblclick', async () => {
              if (self && !magicDone) {
                self = null;
                magicDone = true;
                try {
                  await window.Texcret.decretex(matches.map((v) => v.node));
                } catch (e) {
                  magicDone = false;
                  throw e;
                }
                window.Texcret.enableReloadOnVisChange();
                console.log("🪄");
                delete window.Texcret.magic;
                delete window.Texcret.decretex;
                delete window.Texcret;
              }
            }, { once: true });
          }, { once: true });
          await new Promise(resolve => setTimeout(resolve, 3000));
          console.log("🧹");
          self = null;
        }
      }, { once: true });
    });
  }
};

// PRF keys stay in memory only while the page is in front.
(() => {
  const T = window.Texcret; // magic() deletes window.Texcret
  if (typeof document === "undefined" || !document.addEventListener) return;
  document.addEventListener("visibilitychange", () => { if (document.hidden) T._onHidden(); });
  if (window.addEventListener) window.addEventListener("pagehide", () => T.dropPrfKeys());
})();

// The page may go offline before anything is decrypted (README): have the KDF and the KEM ready.
if (window.Texcret.vendorBase && !refusal) window.Texcret.preload(["argon2", "xwing"]);

// <script data-texcret-auto>: no inline onload needed, so the page's policy can forbid inline scripts.
if (attr("texcretAuto", "data-texcret-auto") !== undefined) {
  const T = window.Texcret;
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => T.magic());
  else T.magic();
}

})();
