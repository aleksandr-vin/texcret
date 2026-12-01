// Password hardening (#4) in public/texcret.js: Argon2id writer, strength gate, passphrase
// generator, and the SRI-pinned lazy loader for public/vendor/.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { loadTexcret, vendorExports, runVendorFile, readVendorFile, vectorsV3, useCredentials, b64ToU8 } from "./harness.mjs";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const WORDLIST = vendorExports("vendor/eff-large-wordlist-2016-07-18.js").texcretWordlist;
const WEAK = ["password", "password123", "qwertyuiop", "Summer2024!", "aaaaaaaaaaaa"];

test("every vendored file matches the SRI hash texcret.js pins", () => {
  const { Texcret } = loadTexcret();
  for (const [name, v] of Object.entries(Texcret.VENDOR)) {
    const sri = "sha384-" + createHash("sha384").update(readVendorFile(v.path.replace(/^vendor\//, ""))).digest("base64");
    assert.equal(v.integrity, sri, name);
  }
});

// sha384 of the files as they are in the npm tarballs (hash-wasm 4.12.0, zxcvbn-ts 4.2.0/4.1.3/4.1.1)
const UPSTREAM = {
  argon2: "sha384-tP0Wy54CKmng7i9EoTlPySD0hBx6Octj0VS6MfwlnUu111MPa+JLm0CCbep6XJ1W",
  zxcvbnCore: "sha384-/Bct/gOHeClYXAzAH6Kzdod1PDRfleHFnhI1HNabMVxGgT+hZmZPj+M6IutBvcex",
  zxcvbnCommon: "sha384-n5wSZfoE49tPi99XOYqNHKP5DFivTXQ0y5PU3r6r8G0fmDa4vVfF796xRWeGBeqs",
  zxcvbnEn: "sha384-Lnk2I6AHeqDi+LYjblWTCKHvdA3616L8NjiQdr6bm3cnCOaQxx0wCR5UwE9X72BL",
};

test("a vendored file is the upstream file plus a wrapper", () => {
  const { Texcret } = loadTexcret();
  const pre = "(function(E){(function(module,exports,define){\n", post = "\n}).call(E,{},E);document.currentScript.texcretExports=E;})({});\n";
  for (const [name, hash] of Object.entries(UPSTREAM)) {
    const b = readVendorFile(Texcret.VENDOR[name].path.replace(/^vendor\//, ""));
    assert.equal(b.subarray(0, pre.length).toString(), pre);
    assert.equal(b.subarray(b.length - post.length).toString(), post);
    const inner = b.subarray(pre.length, b.length - post.length);
    assert.equal("sha384-" + createHash("sha384").update(inner).digest("base64"), hash, name);
  }
});

test("vendored files ignore the page's AMD loader and leave no globals", () => {
  const { Texcret } = loadTexcret();
  const before = Object.keys(globalThis).length;
  const define = Object.assign(() => assert.fail("define() called"), { amd: {} });
  for (const v of Object.values(Texcret.VENDOR)) {
    assert.ok(v.get(runVendorFile(v.path.replace(/^vendor\//, ""), { define })));
  }
  assert.equal(Object.keys(globalThis).length, before);
  for (const g of ["hashwasm", "zxcvbnts", "texcretWordlist"]) assert.ok(!(g in globalThis), g);
});

test("the browser wordlist is the CLI's EFF large wordlist", () => {
  const txt = readFileSync(`${ROOT}texcret/data/eff_large_wordlist.txt`, "utf8");
  const words = txt.split("\n").filter((l) => l.trim()).map((l) => l.split("\t")[1]);
  assert.deepEqual(WORDLIST, words);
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
  await useCredentials(Texcret, v.credentials);
  assert.ok(await Texcret.decrypt(b64ToU8(v.blob_b64)));
});

test("generated passphrases: 6 words from the list, and they pass the gate", async () => {
  const { Texcret } = loadTexcret();
  const wl = new Set(WORDLIST);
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
  const wl = WORDLIST;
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
  await Texcret._addPrfKey(Texcret.randBytes(8), 1, Texcret.randBytes(32));
  const out = await Texcret.encrypt(Texcret.enc.encode("x"), "---");
  assert.ok(out);
  assert.equal(Texcret.dec.decode((await Texcret.decrypt(out)).buffer), "x");
});

// ---- the loader ----

/** A fake page: appended scripts run the real vendored file (or `define` replaces its exports). */
function fakePage({ fail = () => false, define } = {}) {
  const added = [];
  const page = { added };
  page.document = {
    baseURI: "https://example.org/blog/post.html",
    currentScript: { src: "https://example.org/texcret/texcret.js" },
    createElement: (tag) => ({ tag, remove() {} }),
    head: {
      appendChild(s) {
        added.push(s);
        setTimeout(() => {
          if (fail(s)) return s.onerror();
          s.texcretExports = define ?? vendorExports(s.src.slice(s.src.indexOf("vendor/")));
          s.onload();
        }, 0);
      },
    },
  };
  page.load = () => loadTexcret({ withVendor: false, globals: { document: page.document, setTimeout } });
  return page;
}
const tick = () => new Promise((r) => setTimeout(r, 5));
const paths = (page) => page.added.map((s) => s.src.replace("https://example.org/texcret/", ""));

test("Argon2 is preloaded, the rest on first use; pinned, once each, next to texcret.js", async () => {
  const page = fakePage();
  const { Texcret } = page.load();
  await tick(); // nothing asked for it: the script itself preloads
  assert.deepEqual(paths(page), [Texcret.VENDOR.argon2.path, Texcret.VENDOR.xwing.path]);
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
  await tick(); // the preload
  offline = true;
  const v = vectorsV3.vectors.find((x) => x.id === "sealed-argon2-password");
  await useCredentials(Texcret, v.credentials);
  assert.ok(await Texcret.decrypt(b64ToU8(v.blob_b64)));
});

test("vendorBase may be relative to the page", async () => {
  const page = fakePage();
  const { Texcret } = page.load();
  Texcret.vendorBase = "/static/texcret/";
  await Texcret.genPassphrase();
  assert.equal(page.added.at(-1).src, "https://example.org/static/texcret/" + Texcret.VENDOR.wordlist.path);
});

test("a blocked library is not refetched for every recipient", async () => {
  const page = fakePage({ fail: () => true });
  const { Texcret } = page.load();
  await tick();
  const v = vectorsV3.vectors.find((x) => x.id === "sealed-argon2-mixed");
  Texcret._passwords = ["one wrong password", "another wrong one"];
  assert.equal(await Texcret.decrypt(b64ToU8(v.blob_b64)), undefined);
  assert.equal(page.added.length, 2, "argon2 and xwing, once each");
});

test("a wordlist of the right length but repeated words is refused", async () => {
  const page = fakePage({ define: { texcretWordlist: Array(7776).fill("same") } });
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
  Texcret.VENDOR_RETRY_MS = 0; // don't wait in the test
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
  await useCredentials(Texcret, v.credentials);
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
  await Texcret._addPrfKey(Texcret.randBytes(8), 1, Texcret.randBytes(32));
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
