// Issue #2 (hardening PR 1): no secrets in logs, UV required, cleanSecrets, strict mode.
import { test } from "node:test";
import assert from "node:assert/strict";
import { vectors, loadTexcret, useCredential, b64ToU8 } from "./harness.mjs";

const V = vectors.vectors;
const textVectors = V.filter((v) => v.name === "---" && v.plaintext_b64 !== "");
const decodePt = (v) => new TextDecoder().decode(b64ToU8(v.plaintext_b64));

function assertNoLeak(logs, v) {
  const all = logs.join("\n");
  for (const line of decodePt(v).split("\n").filter((l) => l.trim().length >= 4)) {
    assert.ok(!all.includes(line), `plaintext ${JSON.stringify(line)} found in logs`);
  }
  for (const r of v.recipients) {
    const secret = r.type === "secret" ? r.secret_b64 : r.password;
    assert.ok(!all.includes(secret), `${r.type} found in logs`);
  }
}

for (const v of textVectors) {
  test(`decrypt logs no plaintext or credentials: ${v.id}`, async () => {
    const { Texcret, logs } = loadTexcret();
    for (const r of v.recipients) useCredential(Texcret, r);
    assert.ok(await Texcret.decrypt(b64ToU8(v.blob_b64)));
    assertNoLeak(logs, v);
  });
}

test("debug flag gates diagnostic logs, still without plaintext", async () => {
  const v = textVectors[0];
  const quiet = loadTexcret();
  const loud = loadTexcret();
  loud.Texcret.debug = true;
  for (const t of [quiet, loud]) {
    useCredential(t.Texcret, v.recipients[0]);
    await t.Texcret.decrypt(b64ToU8(v.blob_b64));
  }
  assert.ok(!quiet.logs.some((l) => l.startsWith("name:")));
  assert.ok(loud.logs.some((l) => l.startsWith("name:")));
  assertNoLeak(loud.logs, v);
});

test("decretex replaces texcrets in text nodes, logs no plaintext, then forgets secrets", async () => {
  const v = V.find((x) => x.id === "text-mixed-4-recipients");
  const { Texcret, logs } = loadTexcret();
  for (const r of v.recipients) useCredential(Texcret, r);
  // A texcret sits in its own paragraph (the base64 pattern also eats any
  // whitespace-separated word after it, so it can't share a text node with prose).
  const node = { nodeValue: v.blob_b64_pretty, parentElement: { style: {} } };
  await Texcret.decretex([node]);
  assert.equal(node.nodeValue, decodePt(v));
  assertNoLeak(logs, v);
  assert.deepEqual(Texcret._secretsB64, []);
  assert.deepEqual(Texcret._passwords, []);
});

test("cleanSecrets clears passwords too (even with no secrets loaded)", () => {
  const { Texcret } = loadTexcret();
  Texcret._passwords.push("a password here");
  Texcret.cleanSecrets();
  assert.deepEqual(Texcret._passwords, []);
});

test("WebAuthn calls require user verification", async () => {
  const calls = [];
  const navigator = {
    credentials: {
      async create(opts) {
        calls.push(["create", opts.publicKey.authenticatorSelection.userVerification]);
        return { rawId: new Uint8Array(16).buffer, getClientExtensionResults: () => ({ largeBlob: { supported: true } }) };
      },
      async get(opts) {
        calls.push(["get", opts.publicKey.userVerification]);
        return {
          getClientExtensionResults: () => ({ largeBlob: { written: true, blob: new Uint8Array(32).buffer } }),
        };
      },
    },
  };
  const { Texcret } = loadTexcret({ globals: { navigator, location: { hostname: "example.com" } } });
  Texcret.setRPName("test");
  Texcret.setUser("u", "U");
  await Texcret.registerNewCredentialAndLoadSecret();
  await Texcret.authenticateAndLoadSecret();
  assert.deepEqual(calls, [
    ["create", "required"],
    ["get", "required"],
    ["get", "required"],
  ]);
});

test("password minimum message says 'at least 8'", async () => {
  const { Texcret } = loadTexcret();
  let msg;
  await Texcret.loadPassword("1234567", null, (m) => (msg = m));
  assert.match(msg, /at least 8 characters/);
  let ok = false;
  await Texcret.loadPassword("12345678", () => (ok = true));
  assert.ok(ok, "8 characters must be accepted");
});

test("magic() runs in strict mode without creating globals", async () => {
  const v = textVectors[0];
  const listeners = [];
  const el = { nodeType: 1, style: {}, addEventListener: (type, fn, opts) => listeners.push({ type, opts }) };
  const textNode = { nodeType: 3, nodeValue: `x ${v.blob_b64} y`, parentNode: el, parentElement: el };
  const document = {
    body: {},
    addEventListener() {},
    createTreeWalker: () => {
      let done = false;
      return { nextNode: () => (done ? null : ((done = true), textNode)) };
    },
  };
  const globals = {
    document,
    NodeFilter: { SHOW_TEXT: 4 },
    Node: { ELEMENT_NODE: 1, DOCUMENT_NODE: 9 },
    setTimeout: (fn) => fn(),
  };
  const { Texcret } = loadTexcret({ globals });
  await Texcret.magic();
  assert.deepEqual(listeners, [{ type: "dblclick", opts: { once: true } }]);
  assert.equal(globalThis.withColor, undefined);
  assert.equal(globalThis.options, undefined);
});
