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
function fakeAuthenticator(creds, { chosen = 0, prfSupported = true } = {}) {
  const calls = [];
  const enc = (id) => new TextEncoder().encode(id).buffer;
  const same = (a, b) => Buffer.from(a).equals(Buffer.from(b));
  const state = { calls, chosen, creds };
  state.kek = (id, epoch) => sha(`secret of ${id}`, sha(`texcret/epoch/${epoch}`));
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
          const out = (s) => s && sha(`secret of ${c.id}`, s).buffer;
          ext.prf = { results: { first: out(salts.first), second: out(salts.second) } };
        }
        if (publicKey.extensions.largeBlob?.read && c.blob) ext.largeBlob = { blob: c.blob.slice().buffer };
        return { rawId: enc(c.id), getClientExtensionResults: () => ext };
      },
    },
  };
  return state;
}

function load(auth, globals = {}) {
  const r = loadTexcret({ globals: { navigator: auth.navigator, location: { hostname: "example.org" }, ...globals } });
  r.Texcret.setRPName("test");
  r.Texcret.setUser("u", "U");
  return r;
}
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

test("two epochs per touch; later touches stay with the same credential; many epochs are capped", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }, { id: "b", prf: true }]);
  const { Texcret, logs } = load(auth);
  await Texcret.authenticate(null, { epochs: [2, 3] });
  assert.equal(gets(auth).length, 2);
  assert.equal(gets(auth)[0].allowCredentials, undefined);
  assert.equal(gets(auth)[1].allowCredentials.length, 1);
  assert.deepEqual(Texcret._prfKeys.map((k) => k.epoch), [1, 2, 3]);
  auth.calls.length = 0;
  await Texcret.authenticate(null, { epochs: Array.from({ length: 100 }, (_, i) => i + 10) });
  assert.equal(gets(auth).length, 4);
  assert.ok(logs.some((l) => l.includes("101 epochs on this page; only 8")));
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
  assert.equal(gets(auth).length, 1, "epochs 1 and 5 in one touch");
  assert.equal(Texcret._prfKeys.length, 0);

  const page2 = load(auth).Texcret; // a key for epoch 1 is loaded already: only the missing epoch is asked for
  await page2.authenticate();
  const node2 = { nodeValue: out, parentElement: { style: {} } };
  await page2.decretex([node2]);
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

test("hiding the page drops PRF keys (and only then)", async () => {
  const on = {};
  const document = { addEventListener: (e, f) => { on[e] = f; }, hidden: false };
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const { Texcret } = load(auth, { document });
  await Texcret.authenticate();
  on.visibilitychange();
  assert.equal(Texcret._prfKeys.length, 1);
  document.hidden = true;
  on.visibilitychange();
  assert.equal(Texcret._prfKeys.length, 0);
});

test("cancelling a later touch keeps the epochs already read", async () => {
  const auth = fakeAuthenticator([{ id: "a", prf: true }]);
  const real = auth.navigator.credentials.get;
  let n = 0;
  auth.navigator.credentials.get = async (o) => { if (++n === 2) throw new Error("cancelled"); return real(o); };
  const { Texcret, logs } = load(auth);
  await Texcret.authenticate(null, { epochs: [2, 3] });
  assert.deepEqual(Texcret._prfKeys.map((k) => k.epoch), [1, 2]);
  assert.ok(logs.some((l) => l.includes("cancelled")));
});
