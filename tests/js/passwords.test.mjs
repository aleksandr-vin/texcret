// Password hardening (#4) in public/texcret.js: Argon2id writer, strength gate, passphrase
// generator, and the SRI-pinned lazy loader for public/vendor/.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { loadTexcret, vendor, readVendorFile, vectorsV3, useCredentials, b64ToU8 } from "./harness.mjs";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const WEAK = ["password", "password123", "qwertyuiop", "Summer2024!", "aaaaaaaaaaaa"];

test("every vendored file matches the SRI hash texcret.js pins", () => {
  const { Texcret } = loadTexcret();
  for (const [name, v] of Object.entries(Texcret.VENDOR)) {
    const sri = "sha384-" + createHash("sha384").update(readVendorFile(v.path.replace(/^vendor\//, ""))).digest("base64");
    assert.equal(v.integrity, sri, name);
  }
});

test("the browser wordlist is the CLI's EFF large wordlist", () => {
  const txt = readFileSync(`${ROOT}texcret/data/eff_large_wordlist.txt`, "utf8");
  const words = txt.split("\n").filter((l) => l.trim()).map((l) => l.split("\t")[1]);
  assert.deepEqual(vendor().texcretWordlist, words);
  assert.equal(new Set(words).size, 7776);
});

for (const pw of WEAK) {
  test(`encrypt refuses a weak password: ${pw}`, async () => {
    const { Texcret, logs } = loadTexcret();
    await Texcret.loadPassword(pw);
    assert.equal(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), undefined);
    assert.ok(logs.some((l) => l.startsWith("❌ Refusing to encrypt: password #1 is too weak: strength")), logs.join("\n"));
  });
}

test("one weak password among strong ones stops encryption", async () => {
  const { Texcret, logs } = loadTexcret();
  await Texcret.loadPassword(await Texcret.genPassphrase());
  await Texcret.loadPassword("password123");
  assert.equal(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), undefined);
  assert.ok(logs.some((l) => l.includes("password #2 is too weak")));
});

test("feedback explains why", async () => {
  const { Texcret } = loadTexcret();
  const s = await Texcret.passwordStrength("password123");
  assert.equal(s.ok, false);
  assert.match(Texcret.describeStrength(s), /^strength 0\/4 \(needs 4\)\. .*common/);
});

test("decrypting old content never checks strength", async () => {
  const v = vectorsV3.vectors.find((x) => x.id === "sealed-password"); // "correct horse battery"
  const { Texcret } = loadTexcret();
  Texcret.passwordStrength = () => assert.fail("strength checked on decrypt");
  useCredentials(Texcret, v.credentials);
  assert.ok(await Texcret.decrypt(b64ToU8(v.blob_b64)));
});

test("generated passphrases: 6 words from the list, and they pass the gate", async () => {
  const { Texcret } = loadTexcret();
  const wl = new Set(vendor().texcretWordlist);
  for (let i = 0; i < 50; i++) {
    const words = (await Texcret.genPassphrase(6, " ")).split(" "); // "-" also occurs inside 4 list words
    assert.equal(words.length, 6);
    assert.ok(words.every((w) => wl.has(w)), words.join(" "));
    const p = await Texcret.genPassphrase();
    assert.ok((await Texcret.passwordStrength(p)).ok, p);
  }
  assert.equal((await Texcret.genPassphrase(8, " ")).split(" ").length, 8);
});

test("the generator rejects out-of-range draws instead of using modulo (no bias)", async () => {
  const limit = Math.floor(2 ** 32 / 7776) * 7776;
  const draws = [limit, 2 ** 32 - 1, 0, 7776 + 5]; // first two must be thrown away
  const crypto = { ...globalThis.crypto, subtle: globalThis.crypto.subtle,
    getRandomValues(a) { a[0] = draws.shift(); return a; } };
  const { Texcret } = loadTexcret({ crypto });
  const wl = vendor().texcretWordlist;
  assert.equal(await Texcret.genPassphrase(2), `${wl[0]}-${wl[5]}`);
  assert.equal(draws.length, 0);
});

test("encrypt writes Argon2id with the default parameters (64 MiB, 3 passes, 1 lane)", async () => {
  const { Texcret } = loadTexcret({ argon2: null });
  const phrase = await Texcret.genPassphrase();
  await Texcret.loadPassword(phrase);
  const out = await Texcret.encrypt(Texcret.enc.encode("payload"), "---");
  const [r] = Texcret.parseV3(out).recipients;
  assert.deepEqual(r.argon2, { memoryKib: 65536, iterations: 3, parallelism: 1 });
  assert.equal(r.iterations, undefined);
  assert.equal(Texcret.dec.decode((await Texcret.decrypt(out)).buffer), "payload");
});

test("secrets-only encryption needs no vendored code at all", async () => {
  const { Texcret } = loadTexcret({ withVendor: false });
  Texcret._secretsB64.push(Texcret.b64(Texcret.randBytes(32)));
  const out = await Texcret.encrypt(Texcret.enc.encode("x"), "---");
  assert.ok(out);
  assert.equal(Texcret.dec.decode((await Texcret.decrypt(out)).buffer), "x");
});

// ---- the loader ----

/** A fake page: appended scripts define exactly the global the real file would. */
function fakePage({ fail = () => false, define } = {}) {
  const added = [];
  const page = { added, window: null };
  page.document = {
    currentScript: { src: "https://example.org/texcret/texcret.js" },
    createElement: (tag) => ({ tag, remove() {} }),
    head: {
      appendChild(s) {
        added.push(s);
        setTimeout(() => {
          if (fail(s)) return s.onerror();
          const w = page.window, v = vendor();
          if (s.src.includes("eff-large-wordlist")) w.texcretWordlist = define?.wordlist ?? v.texcretWordlist;
          else if (s.src.includes("hash-wasm")) w.hashwasm = v.hashwasm;
          else {
            const key = ["core", "language-common", "language-en"].find((k) => s.src.includes(`zxcvbn-ts-${k}-`));
            w.zxcvbnts = w.zxcvbnts || {};
            w.zxcvbnts[key] = v.zxcvbnts[key];
          }
          s.onload();
        }, 0);
      },
    },
  };
  page.load = () => {
    const r = loadTexcret({ withVendor: false, globals: { document: page.document, setTimeout } });
    page.window = r.window;
    return r;
  };
  return page;
}
const paths = (page) => page.added.map((s) => s.src.replace("https://example.org/texcret/", ""));

test("Argon2 is preloaded, the rest on first use; pinned, once each, next to texcret.js", async () => {
  const page = fakePage();
  const { Texcret } = page.load();
  await Texcret._vendor("argon2");
  assert.deepEqual(paths(page), [Texcret.VENDOR.argon2.path]);
  await Texcret.loadPassword(await Texcret.genPassphrase());
  assert.ok(await Texcret.encrypt(Texcret.enc.encode("x"), "---"));
  assert.ok(await Texcret.encrypt(Texcret.enc.encode("y"), "---"));
  assert.deepEqual(paths(page).sort(), Object.values(Texcret.VENDOR).map((v) => v.path).sort());
  for (const s of page.added) {
    const v = Object.values(Texcret.VENDOR).find((x) => s.src.endsWith(x.path));
    assert.equal(s.integrity, v.integrity);
    assert.equal(s.crossOrigin, "anonymous");
  }
});

test("a password texcret opens offline after the page loaded", async () => {
  let offline = false;
  const page = fakePage({ fail: () => offline });
  const { Texcret } = page.load();
  await Texcret._vendor("argon2"); // the preload
  offline = true;
  const v = vectorsV3.vectors.find((x) => x.id === "sealed-argon2-password");
  useCredentials(Texcret, v.credentials);
  assert.ok(await Texcret.decrypt(b64ToU8(v.blob_b64)));
});

test("globals already on the page are neither used nor lost", async () => {
  const page = fakePage();
  const { Texcret, window } = page.load();
  const foreign = { zxcvbnts: { core: { old: true } }, texcretWordlist: ["evil"] };
  Object.assign(window, foreign);
  assert.equal((await Texcret.genPassphrase(6, " ")).split(" ").length, 6);
  assert.equal((await Texcret.passwordStrength("password123")).ok, false);
  await Texcret.preload();
  assert.equal(window.zxcvbnts, foreign.zxcvbnts);
  assert.equal(window.texcretWordlist, foreign.texcretWordlist);
  assert.ok(!("hashwasm" in window));
});

test("a wordlist of the right length but repeated words is refused", async () => {
  const page = fakePage({ define: { wordlist: Array(7776).fill("same") } });
  const { Texcret } = page.load();
  await assert.rejects(Texcret.genPassphrase(), /Corrupt wordlist/);
});

test("a vendored script that doesn't load fails encryption cleanly, and is retried", async () => {
  let fail = true;
  const page = fakePage({ fail: () => fail });
  const { Texcret, logs } = page.load();
  await Texcret.loadPassword("overripe-palpable-glandular-reseller-untwist");
  assert.equal(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), undefined);
  assert.ok(logs.some((l) => l.startsWith("❌ Encrypt error: Could not load vendor/")), logs.join("\n"));
  fail = false;
  assert.ok(await Texcret.encrypt(Texcret.enc.encode("x"), "---"));
});

// ---- review fixes ----

test("a recipient whose KDF can't run doesn't stop the others", async () => {
  const { Texcret } = loadTexcret();
  const mine = await Texcret.genPassphrase();
  for (const p of [await Texcret.genPassphrase(), mine]) await Texcret.loadPassword(p);
  const out = await Texcret.encrypt(Texcret.enc.encode("payload"), "---");
  const firstSalt = Texcret.hex(Texcret.parseV3(out).recipients[0].salt);

  const reader = loadTexcret();
  const real = reader.Texcret.deriveKeyFromArgon2;
  reader.Texcret.deriveKeyFromArgon2 = function (p, salt, a) {
    if (this.hex(salt) === firstSalt) throw new Error("out of memory");
    return real.call(this, p, salt, a);
  };
  reader.Texcret._passwords = [mine];
  assert.equal(reader.Texcret.dec.decode((await reader.Texcret.decrypt(out)).buffer), "payload");
});

test("an Argon2id texcret that can't be tried says why (not 'no key')", async () => {
  const v = vectorsV3.vectors.find((x) => x.id === "sealed-argon2-password");
  const { Texcret, logs } = loadTexcret({ withVendor: false });
  useCredentials(Texcret, v.credentials);
  assert.equal(await Texcret.decrypt(b64ToU8(v.blob_b64)), undefined);
  assert.ok(logs.some((l) => /could not be tried: .*argon2\.umd\.min\.js is not loaded/.test(l)), logs.join("\n"));
});

test("encrypt never writes what decrypt refuses: 32 passwords at the default cost, not 33", async () => {
  const { Texcret, logs } = loadTexcret({ argon2: null });
  Texcret.passwordStrength = async () => ({ ok: true, score: 4, warning: "", suggestions: [] });
  Texcret.deriveKeyFromArgon2 = (p, salt) => Texcret.deriveKeyFromPass(p, salt, 1); // records keep the real cost
  Texcret._passwords = Array.from({ length: 32 }, (_, i) => `password ${i}`);
  const out = await Texcret.encrypt(Texcret.enc.encode("x"), "---");
  assert.equal(Texcret.parseV3(out).recipients.length, 32);
  assert.ok(await Texcret.decrypt(out));
  Texcret._passwords.push("one more");
  assert.equal(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), undefined);
  assert.ok(logs.some((l) => l.includes("too many passwords (33): at most 32")));
});

test("duplicates become one recipient; empty passwords are refused", async () => {
  const { Texcret, logs } = loadTexcret();
  const p = await Texcret.genPassphrase();
  for (let i = 0; i < 40; i++) Texcret._passwords.push(p);
  const out = await Texcret.encrypt(Texcret.enc.encode("x"), "---");
  assert.equal(Texcret.parseV3(out).recipients.length, 1);
  Texcret._passwords.push("");
  assert.equal(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), undefined);
  assert.ok(logs.some((l) => l.includes("a password is empty")));
});

test("clearPasswords unblocks encryption and keeps the secrets", async () => {
  const { Texcret } = loadTexcret();
  Texcret._secretsB64.push(Texcret.b64(Texcret.randBytes(32)));
  await Texcret.loadPassword("password123");
  assert.equal(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), undefined);
  Texcret.clearPasswords();
  assert.ok(await Texcret.encrypt(Texcret.enc.encode("x"), "---"));
});

test("page UI: a generated phrase is shown, hidden again on typing, and failures are reported", async () => {
  const el = () => ({ value: "", textContent: "", type: "password" });
  const ui = { password: el(), confirm: el(), button: el(), output: el() };
  const { Texcret } = loadTexcret({ globals: { setTimeout, clearTimeout } });
  Texcret.wirePasswordUi(ui);
  await ui.button.onclick();
  assert.equal(ui.password.type, "text");
  assert.equal(ui.password.value, ui.confirm.value);
  assert.match(ui.output.textContent, /^✅/);
  ui.password.oninput();
  assert.equal(ui.password.type, "password");

  const broken = loadTexcret({ withVendor: false, globals: { setTimeout, clearTimeout } });
  broken.Texcret.wirePasswordUi(ui);
  await ui.button.onclick();
  assert.match(ui.output.textContent, /^❌ No passphrase/);
});
