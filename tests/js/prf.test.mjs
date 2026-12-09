// WebAuthn PRF (#5) in public/texcret.js, with a mocked navigator.credentials.
// tests/browser/prf.mjs runs the same flow in Chrome with a virtual authenticator.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { loadTexcret, useCredentials, vectorsV3, b64ToU8 } from "./harness.mjs";

const sha = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};

/** Credentials: { id, prf: bool, blob: Uint8Array|undefined }; the user always picks `chosen`. */
function fakeAuthenticator(creds, { chosen = 0, prfSupported = true, mangle = (r) => r, uv = true, attachment, twice = false } = {}) {
  const calls = [];
  const enc = (id) => new TextEncoder().encode(id).buffer;
  const same = (a, b) => Buffer.from(a).equals(Buffer.from(b));
  const state = { calls, chosen, creds };
  // like a browser: the salt is hashed with the WebAuthn prefix (or, with the bug, twice)
  const hashed = (s) => sha("WebAuthn PRF\0", s);
  const prf = (id, salt) => sha(`secret of ${id}`, state.twice ? hashed(hashed(salt)) : hashed(salt));
  state.twice = twice;
  state.kek = (id, epoch) => prf(id, sha(`texcret/epoch/${epoch}`));
  state.navigator = {
    credentials: {
      async create({ publicKey }) {
        calls.push(["create", publicKey]);
        const id = `new-${creds.length}`;
        creds.push({ id, prf: prfSupported });
        state.chosen = creds.length - 1;
        return { rawId: enc(id), getClientExtensionResults: () => ({ prf: { enabled: prfSupported } }) };
      },
      async get({ publicKey }) {
        calls.push(["get", publicKey]);
        const allow = publicKey.allowCredentials;
        const c = allow ? creds.find((x) => allow.some((a) => same(a.id, enc(x.id)))) : creds[state.chosen];
        if (!c) throw new Error("no credential");
        const ext = {};
        const salts = publicKey.extensions.prf?.eval;
        if (salts && c.prf) {
          const out = (s) => s && prf(c.id, s).buffer;
          ext.prf = { results: mangle({ first: out(salts.first), second: out(salts.second) }) };
        }
        if (publicKey.extensions.largeBlob?.read && c.blob) ext.largeBlob = { blob: c.blob.slice().buffer };
        const authenticatorData = new Uint8Array(37);
        authenticatorData[32] = 0x01 | (uv ? 0x04 : 0);
        return { rawId: enc(c.id), response: { authenticatorData: authenticatorData.buffer },
          authenticatorAttachment: attachment, getClientExtensionResults: () => ext };
      },
    },
  };
  return state;
}

// texcret.js takes navigator.credentials at load; tests replace the mock's get() later
const live = (auth) => ({ credentials: {
  create: (o) => auth.navigator.credentials.create(o), get: (o) => auth.navigator.credentials.get(o),
} });

function load(auth, globals = {}) {
  const r = loadTexcret({ globals: { navigator: live(auth), location: { hostname: "example.org" }, ...globals } });
  r.Texcret.setRPName("test");
  r.Texcret.setUser("u", "U");
  return r;
}
const pageDoc = () => {
  const on = {};
  const d = { hidden: false, addEventListener: (e, f) => { on[e] = f; } };
  d.hide = () => { d.hidden = true; on.visibilitychange?.(); };
  d.show = () => { d.hidden = false; on.visibilitychange?.(); };
  return d;
};
const gets = (auth) => auth.calls.filter(([c]) => c === "get").map(([, o]) => o);
const text = (T, res) => T.dec.decode(res.buffer);

test("registration asks for PRF, a resident key and user verification, never largeBlob", async () => {
  const auth = fakeAuthenticator([]);
  const { Texcret } = load(auth);
  let loaded = 0;
  await Texcret.registerPrfCredential(() => loaded++);
  const [, o] = auth.calls[0];
  assert.equal(o.authenticatorSelection.residentKey, "required");
  assert.equal(o.authenticatorSelection.userVerification, "required");
  assert.deepEqual(o.extensions, { prf: {} });
  const [g] = gets(auth);
  assert.equal(g.userVerification, "required");
  assert.deepEqual(Buffer.from(g.extensions.prf.eval.first), Buffer.from(sha("texcret/epoch/1")));
  assert.equal(g.extensions.largeBlob, undefined);
  assert.equal(loaded, 1);
  assert.equal(Texcret._prfKeys.length, 1);
});

test("an authenticator without PRF is reported, nothing is loaded", async () => {
  const auth = fakeAuthenticator([], { prfSupported: false });
  const { Texcret, logs } = load(auth);
  await Texcret.registerPrfCredential(() => assert.fail("loaded"));
  assert.equal(gets(auth).length, 0);
  assert.equal(Texcret._loaded(), 0);
  assert.ok(logs.some((l) => l.includes("doesn't support WebAuthn PRF")));
});

test("encrypt, then decrypt in a fresh page after authenticating; another credential can't", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }, { id: "b", prf: true }]);
  const w = load(auth).Texcret;
  await w.authenticate();
  const out = await w.encrypt(w.enc.encode("payload"), "---");
  const [rec] = w.parseV3(out).recipients;
  assert.deepEqual([rec.type, rec.epoch], [2, 1]);
  assert.deepEqual(Buffer.from(rec.credHash), Buffer.from(sha("a").slice(0, 8)));

  const r = load(auth).Texcret;
  await r.authenticate();
  assert.equal(text(r, await r.decrypt(out)), "payload");

  auth.chosen = 1;
  const other = load(auth);
  await other.Texcret.authenticate();
  assert.equal(await other.Texcret.decrypt(out), undefined);
});

test("keys are non-extractable and raw bytes are kept only when asked (bridge)", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const T = load(auth).Texcret;
  await T.authenticate();
  assert.equal(T._prfKeys[0].raw, undefined);
  assert.equal(T._prfKeys[0].key.extractable, false);
  const B = load(auth).Texcret;
  await B.authenticate(null, { keepRaw: true });
  assert.deepEqual(Buffer.from(B._prfKeys[0].raw), Buffer.from(auth.kek("a", 1)));
});

test("one epoch per touch; later touches stay with the same credential; many epochs are capped", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }, { id: "b", prf: true }]);
  const { Texcret, logs } = load(auth);
  await Texcret.authenticate(null, { epochs: [2, 3] });
  assert.equal(gets(auth).length, 3);
  assert.equal(gets(auth)[0].allowCredentials, undefined);
  assert.equal(gets(auth)[1].allowCredentials.length, 1);
  assert.deepEqual(Texcret._prfKeys.map((k) => k.epoch), [1, 2, 3]);
  auth.calls.length = 0;
  await Texcret.authenticate(null, { epochs: Array.from({ length: 100 }, (_, i) => i + 10) });
  assert.equal(gets(auth).length, 8);
  assert.ok(logs.some((l) => /9\d epoch\(s\) skipped; at most 8/.test(l)), logs.join("\n"));
});

test("encrypt writes for the current epoch only and warns about what it leaves out", async () => {
  const blob = new Uint8Array(32).fill(7);
  const auth = fakeAuthenticator([{ id: "a", prf: true, blob }]);
  const { Texcret, logs } = load(auth);
  await Texcret.authenticate(null, { epochs: [2] });
  assert.equal(Texcret._secretsB64.length, 1);
  Texcret.epoch = 2;
  const recs = Texcret.parseV3(await Texcret.encrypt(Texcret.enc.encode("x"), "---")).recipients;
  assert.deepEqual(recs.map((r) => [r.type, r.epoch]), [[2, 2]]);
  assert.ok(logs.some((l) => l.includes("largeBlob secrets are read-only")));
  Texcret.epoch = 3;
  assert.equal(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), undefined);
  assert.ok(logs.some((l) => l.includes("has no key for epoch 3")));
});

test("a largeBlob-only credential still decrypts old texcrets but can't encrypt", async () => {
  const v = vectorsV3.vectors.find((x) => x.id === "sealed-secret");
  const auth = fakeAuthenticator([{ id: "old", prf: false, blob: b64ToU8(v.credentials[0].secret_b64) }]);
  const { Texcret, logs } = load(auth);
  await Texcret.authenticateAndLoadSecret(); // the pre-#5 name still works
  assert.ok(await Texcret.decrypt(b64ToU8(v.blob_b64)));
  assert.equal(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), undefined);
  assert.ok(logs.some((l) => l.startsWith("❌ No PRF key for epoch 1")));
});

test("a credential with neither is reported", async () => {
  const { Texcret, logs } = load(fakeAuthenticator([{ id: "x", prf: false }]));
  await Texcret.authenticate(() => assert.fail("loaded"));
  assert.ok(logs.some((l) => l.includes("No PRF key and no largeBlob secret")));
});

test("decretex authenticates for the page's epochs, opens PRF documents, and forgets the keys", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const w = load(auth).Texcret;
  await w.authenticate(null, { epochs: [5] });
  w.epoch = 5;
  const out = w.b64(await w.encrypt(w.enc.encode("epoch five"), "---"));
  auth.calls.length = 0;
  const { Texcret } = load(auth);
  const node = { nodeValue: out, parentElement: { style: {} } };
  await Texcret.decretex([node]);
  assert.equal(node.nodeValue, "epoch five");
  assert.equal(gets(auth).length, 2, "epoch 1 (current), then epoch 5");
  assert.equal(Texcret._prfKeys.length, 0);

  const page2 = load(auth).Texcret; // a key for epoch 1 is loaded already: only the missing epoch is asked for
  await page2.authenticate();
  const node2 = { nodeValue: out, parentElement: { style: {} } };
  auth.calls.length = 0;
  await page2.decretex([node2]);
  assert.equal(gets(auth).length, 1);
  assert.deepEqual(Buffer.from(gets(auth)[0].extensions.prf.eval.first), Buffer.from(sha("texcret/epoch/5")));
  assert.equal(node2.nodeValue, "epoch five");
});

test("PRF documents from the vectors open on a page", async () => {
  const v = vectorsV3.vectors.find((x) => x.id === "doc-prf");
  const { Texcret } = loadTexcret();
  await useCredentials(Texcret, v.credentials.filter((c) => c.type === "prf"));
  const nodes = [v.header_b64, ...v.blocks.map((b) => b.blob_b64)].map((t) => ({ nodeValue: t, parentElement: { style: {} } }));
  await Texcret.decretex(nodes);
  assert.deepEqual(nodes.slice(1).map((n) => n.nodeValue), v.blocks.map((b) => new TextDecoder().decode(b64ToU8(b.plaintext_b64))));
});

test("hiding the page drops PRF keys, and encrypt refuses to leave their owner out", async () => {
  const document = pageDoc();
  const auth = fakeAuthenticator([{ id: "a", prf: true }, { id: "b", prf: true }]);
  const { Texcret, logs } = load(auth, { document, setTimeout });
  await Texcret.loadPassword(await Texcret.genPassphrase());
  await Texcret.authenticate(null, { keepRaw: true });
  const raw = Texcret._prfKeys[0].raw;
  document.show();
  assert.equal(Texcret._prfKeys.length, 1, "only hiding drops");
  document.hide();
  assert.equal(Texcret._prfKeys.length, 0);
  assert.ok(raw.every((b) => b === 0), "raw copy zeroed");
  document.show();
  const enc = () => Texcret.encrypt(Texcret.enc.encode("x"), "---");
  assert.equal(await enc(), undefined);
  assert.ok(logs.some((l) => l.includes("1 credential(s) were removed when the page was hidden")), logs.join("\n"));
  auth.chosen = 1; // another credential doesn't make up for it
  await Texcret.authenticate();
  assert.equal(await enc(), undefined);
  auth.chosen = 0;
  await Texcret.authenticate();
  assert.deepEqual(Texcret.parseV3(await enc()).recipients.map((r) => r.type), [2, 2, 1]);
  document.hide();
  document.show();
  Texcret.cleanSecrets(); // forgetting is explicit
  await Texcret.loadPassword(await Texcret.genPassphrase());
  assert.ok(await enc());
});

test("keys that arrive while the page is hidden are discarded; a short hide by the dialog is fine", async () => {
  const document = pageDoc();
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const { Texcret } = load(auth, { document, setTimeout });
  const real = auth.navigator.credentials.get;
  auth.navigator.credentials.get = async (o) => { document.hide(); setTimeout(document.show, 100); return real(o); };
  await Texcret.authenticate();
  assert.equal(Texcret._prfKeys.length, 1);
  Texcret.cleanSecrets();
  auth.navigator.credentials.get = async (o) => { document.hide(); return real(o); };
  await Texcret.authenticate(() => assert.fail("loaded"));
  assert.equal(Texcret._prfKeys.length, 0);
  assert.equal(Texcret._dropped.size, 1);
});

test("two credentials load together even where the dialog hides the page", async () => {
  const document = pageDoc();
  const auth = fakeAuthenticator([{ id: "a", prf: true }, { id: "b", prf: true }]);
  const real = auth.navigator.credentials.get;
  auth.navigator.credentials.get = async (o) => {
    document.hide();
    setTimeout(document.show, 100);
    return real(o);
  };
  const { Texcret } = load(auth, { document, setTimeout });
  await Texcret.authenticate();
  auth.chosen = 1;
  await Texcret.authenticate();
  assert.equal(Texcret._prfKeys.length, 2);
  assert.equal(Texcret.parseV3(await Texcret.encrypt(Texcret.enc.encode("x"), "---")).recipients.length, 2);
  auth.navigator.credentials.get = async (o) => { document.hide(); return real(o); }; // and never comes back
  await Texcret.authenticate();
  assert.equal(Texcret._prfKeys.length, 0);
  assert.equal(Texcret._dropped.size, 2);
});

test("a hide while keys are being added leaves none and keeps the refusal", async () => {
  const document = pageDoc();
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const { Texcret } = load(auth, { document, setTimeout });
  await Texcret.loadPassword(await Texcret.genPassphrase());
  const add = Texcret._addPrfKey;
  Texcret._addPrfKey = async function (...a) { await add.apply(this, a); if (a[1] === 1) document.hide(); };
  await Texcret.authenticate(null, { epochs: [5] });
  assert.equal(Texcret._prfKeys.length, 0);
  document.show();
  assert.equal(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), undefined);
});

test("a cancelled sign-in after registering still excludes the new credential next time", async () => {
  const auth = fakeAuthenticator([]);
  const { Texcret } = load(auth);
  const real = auth.navigator.credentials.get;
  auth.navigator.credentials.get = async () => { throw new Error("cancelled"); };
  await Texcret.registerPrfCredential();
  auth.navigator.credentials.get = real;
  await Texcret.registerPrfCredential();
  const creates = auth.calls.filter(([c]) => c === "create").map(([, o]) => o.excludeCredentials.length);
  assert.deepEqual(creates, [0, 1]);
});

test("hiding also forgets document keys", async () => {
  const v = vectorsV3.vectors.find((x) => x.id === "doc-prf");
  const document = pageDoc();
  const { Texcret } = loadTexcret({ globals: { document } });
  await useCredentials(Texcret, v.credentials.filter((c) => c.type === "prf"));
  await Texcret.decrypt(b64ToU8(v.header_b64));
  assert.equal(Texcret._docs.size, 1);
  document.hide();
  assert.equal(await Texcret.decrypt(b64ToU8(v.blocks[0].blob_b64)), undefined);
});

test("registering twice never reuses the user ID, and excludes credentials already seen", async () => {
  const auth = fakeAuthenticator([{ id: "legacy", prf: false, blob: new Uint8Array(32) }]);
  const { Texcret } = load(auth);
  await Texcret.authenticate(); // a largeBlob-era credential must not be excluded: that is who migrates
  await Texcret.registerPrfCredential();
  await Texcret.registerPrfCredential();
  const [a, b] = auth.calls.filter(([c]) => c === "create").map(([, o]) => o);
  assert.notDeepEqual(Buffer.from(a.user.id), Buffer.from(b.user.id));
  assert.equal(a.excludeCredentials.length, 0);
  assert.equal(b.excludeCredentials.length, 1);
});

test("junk epochs for other credentials don't crowd out the real one", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const w = load(auth).Texcret;
  w.epoch = 99;
  await w.authenticate();
  const real = w.b64(await w.encrypt(w.enc.encode("real"), "---"));
  const h = loadTexcret().Texcret;
  for (let e = 10; e < 40; e++) await h._addPrfKey(h.randBytes(8), e, h.randBytes(32));
  h._writeCredentials = h._credentials;
  const junk = h.b64(await h.encrypt(h.enc.encode("junk"), "---"));
  auth.calls.length = 0;
  const { Texcret } = load(auth);
  const nodes = [junk, real].map((t) => ({ nodeValue: t, parentElement: { style: {} } }));
  await Texcret.decretex(nodes);
  assert.equal(nodes[1].nodeValue, "real");
  assert.equal(gets(auth).length, 2, "the current epoch, then 99");
});

test("decretex after the page was hidden asks again instead of failing", async () => {
  const document = pageDoc();
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const { Texcret } = load(auth, { document, setTimeout });
  await Texcret.authenticate();
  const out = Texcret.b64(await Texcret.encrypt(Texcret.enc.encode("again"), "---"));
  await Texcret.loadPassword("some loaded password");
  document.hide();
  document.show();
  const node = { nodeValue: out, parentElement: { style: {} } };
  await Texcret.decretex([node]);
  assert.equal(node.nodeValue, "again");
});

test("bad epochs are refused, never truncated", async () => {
  for (const epoch of [2 ** 32, -1, 1.5, "1", NaN]) {
    const auth = fakeAuthenticator([{ id: "a", prf: true }]);
    const { Texcret } = load(auth);
    Texcret.epoch = epoch;
    await Texcret.authenticate();
    assert.equal(Texcret._prfKeys.length, 0);
    await assert.rejects(Texcret._addPrfKey(new Uint8Array(8), epoch, new Uint8Array(32)), /Bad epoch/);
  }
});

test("exact epochs leave the current one out; passwordsOnly leaves PRF keys out", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const { Texcret } = load(auth);
  await Texcret.authenticate(null, { epochs: [7], exact: true });
  assert.deepEqual(Texcret._prfKeys.map((k) => k.epoch), [7]);
  await Texcret.loadPassword(await Texcret.genPassphrase());
  const out = await Texcret.encrypt(Texcret.enc.encode("x"), "---", { passwordsOnly: true });
  assert.deepEqual(Texcret.parseV3(out).recipients.map((r) => r.type), [1]);
});

test("a cancelled dialog doesn't tell the user to register", async () => {
  const auth = fakeAuthenticator([]);
  const { Texcret, logs } = load(auth);
  await Texcret.authenticate();
  assert.ok(logs.some((l) => l.includes("Authentication failed")));
  assert.ok(!logs.some((l) => l.includes("Register one first")));
});

test("cancelling a later touch keeps the epochs already read", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const real = auth.navigator.credentials.get;
  let n = 0;
  auth.navigator.credentials.get = async (o) => { if (++n === 3) throw new Error("cancelled"); return real(o); };
  const { Texcret, logs } = load(auth);
  await Texcret.authenticate(null, { epochs: [2, 3] });
  assert.deepEqual(Texcret._prfKeys.map((k) => k.epoch), [1, 2]);
  assert.ok(logs.some((l) => l.includes("cancelled")));
});

// ---- wrong PRF results ----

test("a malformed PRF result is refused", async () => {
  const auth = fakeAuthenticator([{ id: "key", prf: true }], { mangle: () => ({ first: new ArrayBuffer(16) }) });
  const { Texcret, logs } = load(auth);
  await Texcret.authenticate(() => assert.fail("loaded"));
  assert.equal(Texcret._prfKeys.length, 0);
  assert.ok(logs.some((l) => l.includes("malformed PRF key")));
});

test("a result without user verification is refused (it is another PRF)", async () => {
  const { Texcret, logs } = load(fakeAuthenticator([{ id: "a", prf: true }], { uv: false }));
  await Texcret.authenticate();
  assert.equal(Texcret._prfKeys.length, 0);
  assert.ok(logs.some((l) => l.includes("did not verify you")));
});

test("same credential, wrong key is told apart from another credential", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }, { id: "b", prf: true }]);
  const w = load(auth).Texcret;
  await w.authenticate();
  const out = await w.encrypt(w.enc.encode("x"), "---");
  const hash = w._prfKeys[0].credHash;
  const wrong = loadTexcret();
  await wrong.Texcret._addPrfKey(hash, 1, new Uint8Array(32).fill(9));
  assert.equal(await wrong.Texcret.decrypt(out), undefined);
  assert.ok(wrong.logs.some((l) => l.includes("encrypted for the credential you used")));
  auth.chosen = 1;
  const other = load(auth);
  await other.Texcret.authenticate();
  assert.equal(await other.Texcret.decrypt(out), undefined);
  assert.ok(!other.logs.some((l) => l.includes("encrypted for the credential you used")));
});

// ---- browsers that hash the salt twice (Safari 26.4 and Orion on macOS, for security keys) ----

async function encryptedBy(auth) {
  const w = load(auth).Texcret;
  await w.authenticate();
  return w.encrypt(w.enc.encode("payload"), "---");
}
async function openedBy(auth, out) {
  const { Texcret, logs } = load(auth);
  await Texcret.authenticate();
  const res = await Texcret.decrypt(out);
  return { text: res && Texcret.dec.decode(res.buffer), logs };
}

test("what a double-hashing browser encrypts opens in a correct one, and in itself once it is fixed", async () => {
  const bad = await encryptedBy(fakeAuthenticator([{ id: "a", prf: true }], { twice: true }));
  assert.equal((await openedBy(fakeAuthenticator([{ id: "a", prf: true }]), bad)).text, "payload");
  assert.equal((await openedBy(fakeAuthenticator([{ id: "a", prf: true }], { twice: true }), bad)).text, "payload");
  assert.equal((await openedBy(fakeAuthenticator([{ id: "b", prf: true }]), bad)).text, undefined);
});

test("the twice-hashed key only reads: a correct browser never writes with it", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const { Texcret } = load(auth);
  await Texcret.authenticate();
  assert.equal(Texcret._prfAltKeys.length, 1);
  const out = await Texcret.encrypt(Texcret.enc.encode("x"), "---");
  assert.equal(Texcret.parseV3(out).recipients.length, 1);
  const reader = loadTexcret().Texcret;
  await reader._addPrfKey(sha("a").slice(0, 8), 1, auth.kek("a", 1));
  assert.ok(await reader.decrypt(out), "encrypted with the correct key");
  Texcret.cleanSecrets();
  assert.equal(Texcret._prfAltKeys.length, 0);
});

test("a double-hashing browser can't open what a correct one wrote, and says why", async () => {
  const good = await encryptedBy(fakeAuthenticator([{ id: "a", prf: true }]));
  const { text: t, logs } = await openedBy(fakeAuthenticator([{ id: "a", prf: true }], { twice: true }), good);
  assert.equal(t, undefined);
  assert.ok(logs.some((l) => l.includes("encrypted for the credential you used")));
});

test("hiding the page drops the twice-hashed keys too, raw copies zeroed", async () => {
  const document = pageDoc();
  const { Texcret } = load(fakeAuthenticator([{ id: "a", prf: true }]), { document, setTimeout });
  await Texcret.authenticate(null, { keepRaw: true });
  const raw = Texcret._prfAltKeys[0].raw;
  assert.ok(raw.some((b) => b));
  document.hide();
  assert.equal(Texcret._prfAltKeys.length, 0);
  assert.ok(raw.every((b) => b === 0));
});

// ---- X-Wing public-key recipients (#6) ----

const kemSeed = (id, times) => {
  let s = sha("texcret/kem/v1");
  for (let i = 0; i < times; i++) s = sha("WebAuthn PRF\0", s);
  return sha(`secret of ${id}`, s);
};
// what the CLI writes; the browser has no X-Wing writer, so build the one-recipient sealed blob here
async function sealForPublicKey(T, publicKey, text) {
  const xwing = await T._vendor("xwing");
  const { cipherText, sharedSecret } = xwing.encapsulate(publicKey);
  const keyId = await T.keyId(publicKey), key = T.randBytes(32), iv = T.randBytes(12), wrapIv = T.randBytes(12);
  const raw = (k, use) => crypto.subtle.importKey("raw", k, "AES-GCM", false, [use]);
  const hk = await crypto.subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]);
  const wk = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: sha(cipherText),
    info: T.concat(T.enc.encode("texcret/v3/xwing-wrap"), keyId) }, hk, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const pfx = T.v3Prefix(1);
  const gcm = async (k, i, aad, pt) => new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: i, additionalData: aad }, k, pt));
  const wrapped = await gcm(wk, wrapIv, T.wrapAadV3(pfx, iv, 0, 3), key);
  const body = T.concat(keyId, cipherText, wrapIv, wrapped);
  const header = T.concat(pfx, iv, T.be16(3), T.enc.encode("---"), T.be16(1), new Uint8Array([3]), T.be16(body.length), body);
  return T.concat(header, await gcm(await raw(key, "encrypt"), iv, header, T.enc.encode(text)));
}

async function enroll(auth) {
  const { Texcret } = load(auth);
  return { Texcret, publicKey: await Texcret.authenticate(null, { kem: true, exact: true, legacy: false }) };
}

test("enrolling takes one touch and gives the credential's public key as text", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const { Texcret, publicKey } = await enroll(auth);
  assert.equal(gets(auth).length, 1);
  assert.equal(Texcret._prfKeys.length, 0);
  const xwing = await Texcret._vendor("xwing");
  assert.deepEqual(publicKey, xwing.keygen(kemSeed("a", 1)).publicKey);
  const text = await Texcret.publicKeyText(publicKey);
  assert.match(text, /^texcret1pq[A-Za-z0-9_-]{1627}$/);
  const raw = Buffer.from(text.slice(10), "base64url");
  assert.deepEqual(raw.subarray(0, 1216), Buffer.from(publicKey));
  assert.deepEqual(raw.subarray(1216), Buffer.from(sha(publicKey).slice(0, 4)));
});

test("the key text is the same as Python's (vectors)", async () => {
  const { Texcret } = loadTexcret();
  const v = vectorsV3.vectors.find((x) => x.id === "sealed-xwing");
  const pk = await Texcret._addKemKey(b64ToU8(v.credentials[0].seed_b64));
  assert.equal(await Texcret.publicKeyText(pk), v.credentials[0].public_key);
});

test("registering with kem gives the public key too", async () => {
  const auth = fakeAuthenticator([]);
  const { Texcret } = load(auth);
  const pk = await Texcret.registerPrfCredential(null, { kem: true, exact: true });
  assert.equal(pk.length, 1216);
  assert.equal(gets(auth).length, 1);
});

test("a page with only X-Wing texcrets opens with one touch, whichever browser enrolled the key", async () => {
  for (const [enrolledTwice, readsTwice, opens] of [[false, false, true], [true, false, true], [true, true, true], [false, true, false]]) {
    const { Texcret: T, publicKey } = await enroll(fakeAuthenticator([{ id: "a", prf: true }], { twice: enrolledTwice }));
    const out = T.b64(await sealForPublicKey(T, publicKey, "to a public key"));
    const auth = fakeAuthenticator([{ id: "a", prf: true }], { twice: readsTwice });
    const { Texcret } = load(auth);
    const node = { nodeValue: out, parentElement: { style: {} } };
    await Texcret.decretex([node]);
    assert.equal(node.nodeValue, opens ? "to a public key" : out, `${enrolledTwice}/${readsTwice}`);
    assert.equal(gets(auth).length, 1);
    assert.equal(Texcret._kemKeys.length, 0);
  }
});

test("another credential can't open it, and a public key alone opens nothing", async () => {
  const { Texcret: T, publicKey } = await enroll(fakeAuthenticator([{ id: "a", prf: true }]));
  const out = await sealForPublicKey(T, publicKey, "x");
  const { Texcret } = await enroll(fakeAuthenticator([{ id: "b", prf: true }]));
  assert.equal(await Texcret.decrypt(out), undefined);
});

test("decretex asks for the X-Wing key even when PRF keys are loaded already", async () => {
  const { Texcret: T, publicKey } = await enroll(fakeAuthenticator([{ id: "a", prf: true }]));
  const out = T.b64(await sealForPublicKey(T, publicKey, "later"));
  const { Texcret } = load(fakeAuthenticator([{ id: "a", prf: true }]));
  await Texcret.authenticate();
  const node = { nodeValue: out, parentElement: { style: {} } };
  await Texcret.decretex([node]);
  assert.equal(node.nodeValue, "later");
});

test("X-Wing seeds are zeroed and dropped when the page is hidden, and are never used to encrypt", async () => {
  const document = pageDoc();
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const { Texcret } = load(auth, { document, setTimeout });
  await Texcret.authenticate(null, { kem: true });
  assert.equal(Texcret._kemKeys.length, 2);
  assert.deepEqual(Texcret.parseV3(await Texcret.encrypt(Texcret.enc.encode("x"), "---")).recipients.map((r) => r.type), [2]);
  const seeds = Texcret._kemKeys.map((k) => k.seed);
  document.hide();
  assert.equal(Texcret._kemKeys.length, 0);
  assert.ok(seeds.every((s) => s.every((b) => b === 0)));
});

test("recipients for other keys aren't decapsulated", async () => {
  const v = vectorsV3.vectors.find((x) => x.id === "sealed-xwing-mixed");
  const { Texcret } = loadTexcret();
  const real = await Texcret._vendor("xwing");
  let n = 0;
  Texcret._vendorLoads.xwing = { promise: Promise.resolve({ ...real, decapsulate: (...a) => { n++; return real.decapsulate(...a); } }) };
  const xw = v.credentials.filter((c) => c.type === "xwing");
  await useCredentials(Texcret, [xw[1]]); // the second of two X-Wing recipients
  assert.ok(await Texcret.decrypt(b64ToU8(v.blob_b64)));
  assert.equal(n, 1);
  Texcret.cleanSecrets();
  await Texcret._addKemKey(new Uint8Array(32).fill(3)); // nobody's
  assert.equal(await Texcret.decrypt(b64ToU8(v.blob_b64)), undefined);
  assert.equal(n, 1);
});

test("an X-Wing key dropped with the page is asked for again, and doesn't block encrypting", async () => {
  const { Texcret: T, publicKey } = await enroll(fakeAuthenticator([{ id: "a", prf: true }]));
  const out = T.b64(await sealForPublicKey(T, publicKey, "again"));
  const document = pageDoc();
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const { Texcret } = load(auth, { document, setTimeout });
  await Texcret.loadPassword(await Texcret.genPassphrase());
  await Texcret.authenticate(null, { kem: true, exact: true });
  document.hide();
  document.show();
  assert.ok(await Texcret.encrypt(Texcret.enc.encode("x"), "---"), "X-Wing keys never encrypt");
  const node = { nodeValue: out, parentElement: { style: {} } };
  await Texcret.decretex([node]);
  assert.equal(node.nodeValue, "again");
});

test("a kem-only sign-in that ends hidden doesn't block encrypting either", async () => {
  const document = pageDoc();
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const real = auth.navigator.credentials.get;
  auth.navigator.credentials.get = async (o) => { document.hide(); return real(o); };
  const { Texcret } = load(auth, { document, setTimeout });
  await Texcret.loadPassword(await Texcret.genPassphrase());
  assert.equal(await Texcret.authenticate(null, { kem: true, exact: true }), undefined);
  assert.equal(Texcret._kemKeys.length, 0);
  document.show();
  assert.ok(await Texcret.encrypt(Texcret.enc.encode("x"), "---"));
});

test("hiding the page while the X-Wing code loads leaves no seed behind", async () => {
  const document = pageDoc();
  const { Texcret } = load(fakeAuthenticator([{ id: "a", prf: true }]), { document, setTimeout });
  const loaded = Texcret._vendorLoads.xwing.promise;
  Texcret._vendorLoads.xwing = { promise: new Promise((r) => setTimeout(() => { document.hide(); document.show(); r(loaded); }, 20)) };
  await Texcret.authenticate(null, { kem: true, exact: true });
  assert.equal(Texcret._kemKeys.length, 0);
});

test("seeds are zeroed when the X-Wing code can't load", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const results = [];
  const real = auth.navigator.credentials.get;
  auth.navigator.credentials.get = async (o) => {
    const a = await real(o);
    const ext = a.getClientExtensionResults();
    results.push(...Object.values(ext.prf.results));
    return a;
  };
  const { Texcret, logs } = load(auth);
  Texcret._vendorLoads.xwing = { promise: Promise.reject(new Error("blocked")) };
  Texcret._vendorLoads.xwing.promise.catch(() => {});
  await Texcret.authenticate(null, { kem: true, exact: true });
  assert.ok(logs.some((l) => l.includes("X-Wing key not loaded: blocked")));
  assert.equal(results.length, 2);
  assert.ok(results.every((b) => new Uint8Array(b).every((x) => x === 0)));
});

// data-texcret-rp-id (#22): the site moved from aleksandr.vin/texcret to a subdomain, and its keys stay usable.
function onHost(hostname, dataset = {}) {
  const auth = fakeAuthenticator([]);
  return { auth, ...load(auth, { location: { hostname }, document: { ...pageDoc(), currentScript: { dataset } } }) };
}

test("the RP ID is the host name by default", async () => {
  const { auth, Texcret } = onHost("example.org");
  assert.equal(Texcret.rpId, "example.org");
  assert.equal(Texcret.refused, null);
  await Texcret.registerPrfCredential(null, { kem: true });
  const [[, created]] = auth.calls;
  assert.equal(created.rp.id, "example.org");
  assert.deepEqual(gets(auth).map((g) => g.rpId), ["example.org", "example.org"]);
});

test("data-texcret-rp-id names a domain above the page's, for every create and get", async () => {
  for (const [host, rp] of [["texcret.example.org", "example.org"], ["a.b.example.org", "example.org"], ["example.org", "example.org"]]) {
    const { auth, Texcret } = onHost(host, { texcretRpId: rp });
    assert.equal(Texcret.refused, null, host);
    assert.equal(Texcret.rpId, rp);
    assert.throws(() => { Texcret.rpId = host; }, TypeError);
    assert.equal(Texcret.rp.id, rp); // set by load()
    Texcret.rp = { id: host, name: "n" }; // a page's own rp doesn't change it
    await Texcret.registerPrfCredential(null, { epochs: [2], kem: true });
    await Texcret.authenticate(null, { epochs: [3] });
    const created = auth.calls.filter(([c]) => c === "create").map(([, o]) => o.rp);
    assert.deepEqual(created, [{ id: rp, name: "n" }]);
    assert.ok(gets(auth).length >= 4 && gets(auth).every((g) => g.rpId === rp), host);
  }
});

test("an RP ID that isn't the host name or a domain above it is refused", async () => {
  for (const rp of ["other.org", "xample.org", "texcret.example.org.evil", "www.texcret.example.org", "", ".example.org"]) {
    const { auth, Texcret } = onHost("texcret.example.org", { texcretRpId: rp });
    assert.match(Texcret.refused, /RP ID/, rp);
    await Texcret.authenticate();
    await Texcret.registerPrfCredential();
    assert.equal(auth.calls.length, 0, rp);
  }
});

test("data-texcret-rp-id counts only on texcret.js's own tag; elsewhere without one it refuses", async () => {
  const other = { dataset: { texcretRpId: "example.org" } };
  const querySelector = (q) => (q === "script[data-texcret-rp-id]" ? other : null);
  // texcret.js knows its tag: another tag's attribute doesn't widen the RP ID
  const mine = load(fakeAuthenticator([]), { location: { hostname: "texcret.example.org" },
    document: { ...pageDoc(), currentScript: { dataset: {} }, querySelector } }).Texcret;
  assert.equal(mine.refused, null);
  assert.equal(mine.rpId, "texcret.example.org");
  // a module or bundle can't tell which tag is its own
  const auth = fakeAuthenticator([]);
  const T = load(auth, { location: { hostname: "texcret.example.org" },
    document: { ...pageDoc(), currentScript: null, querySelector } }).Texcret;
  assert.match(T.refused, /data-texcret-rp-id/);
  assert.equal(T.rpId, "texcret.example.org");
  await T.authenticate();
  assert.equal(auth.calls.length, 0);
  const none = load(fakeAuthenticator([]), { location: { hostname: "x.org" },
    document: { ...pageDoc(), currentScript: null, querySelector: () => null } }).Texcret;
  assert.equal(none.refused, null);
});
