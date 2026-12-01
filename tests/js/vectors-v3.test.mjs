// public/texcret.js against the committed v3 vectors (tests/vectors/v3.json, Python reference).
import { test } from "node:test";
import assert from "node:assert/strict";
import { vectorsV3, loadTexcret, useCredentials, replayCrypto, argon2Of, b64ToU8, u8ToB64 } from "./harness.mjs";

const { vectors: V, negative: N } = vectorsV3;
const SEALED = V.filter((v) => v.kind === "sealed");
const DOCS = V.filter((v) => v.kind === "document");
const NO_KEY = /could unwrap the data key/;
const NO_HEADER = /document header is not loaded/;

function lastError(logs) {
  return [...logs].reverse().find((l) => l.startsWith("❌ Decrypt error:")) ?? "";
}

for (const v of SEALED) {
  for (const [i, cred] of v.credentials.entries()) {
    test(`decrypt ${v.id} with credential #${i} (${cred.type})`, async () => {
      const { Texcret } = loadTexcret();
      await useCredentials(Texcret, [cred]);
      const res = await Texcret.decrypt(b64ToU8(v.blob_b64));
      assert.ok(res, "decrypt returned nothing");
      assert.equal(res.name, v.name);
      assert.deepEqual(res.buffer, b64ToU8(v.plaintext_b64));
    });
  }

  // Writers use Argon2id; PBKDF2 vectors (written before #4) are decrypt-only.
  if (!v.encoder && (!v.password_kdf || argon2Of(v))) {
    test(`encrypt reproduces Python bytes exactly: ${v.id}`, async () => {
      const crypto = replayCrypto(v.random_hex);
      const { Texcret } = loadTexcret({ crypto, argon2: argon2Of(v) });
      await useCredentials(Texcret, v.credentials);
      // the vectors also cover what encrypt() itself no longer writes: largeBlob, two epochs in one blob
      Texcret._writeCredentials = Texcret._credentials;
      const out = await Texcret.encrypt(b64ToU8(v.plaintext_b64), v.name);
      assert.ok(out, "encrypt returned nothing");
      assert.equal(crypto.remaining(), 0, "not all replayed randomness was consumed");
      assert.equal(u8ToB64(out), v.blob_b64);
    });
  }
}

for (const v of SEALED.filter((x) => x.eseed_hex)) {
  test(`encrypt reproduces Python bytes exactly, X-Wing: ${v.id}`, async () => {
    const crypto = replayCrypto(v.random_hex);
    const eseeds = v.eseed_hex.map((h) => Uint8Array.from(Buffer.from(h, "hex")));
    const getRandomValues = crypto.getRandomValues;
    let replay = false;
    crypto.getRandomValues = (a) => {
      if (a.length !== 64) return getRandomValues(a);
      if (replay) a.set(eseeds.shift()); // else the check of a parsed key
      return a;
    };
    const { Texcret } = loadTexcret({ crypto, argon2: argon2Of(v) });
    await useCredentials(Texcret, v.credentials.filter((c) => c.type !== "xwing"));
    const recipients = await Texcret.parseRecipients(v.credentials.filter((c) => c.type === "xwing").map((c) => c.public_key).join("\n"));
    const prf = v.credentials.find((c) => c.type === "prf");
    if (prf) Texcret.epoch = prf.epoch;
    Texcret.passwordStrength = async () => ({ ok: true });
    replay = true;
    const out = await Texcret.encrypt(b64ToU8(v.plaintext_b64), v.name, { recipients });
    assert.ok(out, "encrypt returned nothing");
    assert.equal(crypto.remaining() + eseeds.length, 0, "not all replayed randomness was consumed");
    assert.equal(u8ToB64(out), v.blob_b64);
  });
}

test("there are X-Wing vectors to reproduce", () => assert.equal(SEALED.filter((x) => x.eseed_hex).length, 2));

test("unknown recipient types are skipped", () => {
  const v = SEALED.find((x) => x.id === "sealed-unknown-recipient-type");
  const { Texcret } = loadTexcret();
  const h = Texcret.parseV3(b64ToU8(v.blob_b64));
  assert.deepEqual(h.recipients.map((r) => [r.type, r.supported]), [[0x7f, false], [1, true]]);
});

for (const v of DOCS) {
  for (const [i, cred] of v.credentials.entries()) {
    test(`document ${v.id}: header then blocks with credential #${i} (${cred.type})`, async () => {
      const { Texcret } = loadTexcret();
      await useCredentials(Texcret, [cred]);
      const h = await Texcret.decrypt(b64ToU8(v.header_b64));
      assert.ok(h?.header, "header did not unlock");
      assert.equal(h.buffer.length, 0);
      for (const b of v.blocks) {
        const res = await Texcret.decrypt(b64ToU8(b.blob_b64));
        assert.ok(res, "block did not decrypt");
        assert.deepEqual(res.buffer, b64ToU8(b.plaintext_b64));
      }
    });
  }
}

test("a document block needs its header first, and cleanSecrets forgets headers", async () => {
  const v = DOCS[0];
  const { Texcret, logs } = loadTexcret();
  await useCredentials(Texcret, v.credentials);
  assert.equal(await Texcret.decrypt(b64ToU8(v.blocks[0].blob_b64)), undefined);
  assert.match(lastError(logs), NO_HEADER);
  await Texcret.decrypt(b64ToU8(v.header_b64));
  assert.ok(await Texcret.decrypt(b64ToU8(v.blocks[0].blob_b64)));
  Texcret.cleanSecrets();
  assert.equal(Texcret._docs.size, 0);
  assert.equal(await Texcret.decrypt(b64ToU8(v.blocks[0].blob_b64)), undefined);
});

for (const n of N) {
  test(`negative: ${n.id}`, async () => {
    const { Texcret, logs } = loadTexcret();
    await useCredentials(Texcret, n.use);
    if (n.header_b64) {
      const h = await Texcret.decrypt(b64ToU8(n.header_b64));
      if (!h) {
        assert.match(lastError(logs), n.expect === "no-key" ? NO_KEY : /./);
        assert.notEqual(n.expect, "no-header");
        if (n.expect === "error") assert.doesNotMatch(lastError(logs), NO_KEY);
        return;
      }
    }
    const res = await Texcret.decrypt(b64ToU8(n.blob_b64));
    assert.equal(res, undefined, "must not decrypt");
    const err = lastError(logs);
    if (n.expect === "no-key") assert.match(err, NO_KEY);
    else if (n.expect === "no-header") assert.match(err, NO_HEADER);
    else {
      assert.doesNotMatch(err, NO_KEY);
      assert.doesNotMatch(err, NO_HEADER);
      assert.match(err, /modified|not listed|version|kind|flags|Truncated|iterations|length|recipients|PBKDF2 work|Argon2id|PRF|X-Wing|encoded data/i);
    }
  });
}

// ---- every header byte is authenticated ----

function flipped(u8, off) {
  const out = u8.slice();
  out[off] ^= 0x01;
  return out;
}

for (const v of SEALED.filter((x) => !["sealed-large", "sealed-argon2-default-params"].includes(x.id))) {
  test(`flipping any header byte fails: ${v.id}`, async () => {
    const blob = b64ToU8(v.blob_b64);
    const { Texcret } = loadTexcret();
    await useCredentials(Texcret, v.credentials);
    const headerLen = Texcret.parseV3(blob).header.length;
    for (const off of [...Array(headerLen).keys(), blob.length - 1]) {
      assert.equal(await Texcret.decrypt(flipped(blob, off)), undefined, `offset ${off}`);
    }
  });
}

test("flipping any byte of a document header or block fails", async () => {
  const v = DOCS.find((x) => x.id === "doc-3-blocks");
  const header = b64ToU8(v.header_b64);
  for (let off = 0; off < header.length; off++) {
    const { Texcret } = loadTexcret();
    await useCredentials(Texcret, v.credentials);
    const res = await Texcret.decrypt(flipped(header, off));
    assert.ok(!res?.header, `header offset ${off} unlocked`);
  }
  const { Texcret } = loadTexcret();
  await useCredentials(Texcret, v.credentials);
  assert.ok((await Texcret.decrypt(header)).header);
  const block = b64ToU8(v.blocks[0].blob_b64);
  for (let off = 0; off < block.length; off++) {
    const res = await Texcret.decrypt(flipped(block, off));
    assert.ok(!res || res.header, `block offset ${off} decrypted`);
  }
});

// ---- the page ----

test("base64Pattern finds v2 and v3 texcrets and keeps adjacent ones apart", () => {
  const { Texcret } = loadTexcret();
  const d = DOCS[0];
  const text = `${d.header_b64}\n\n${d.blocks[0].blob_b64} ${d.blocks[1].blob_b64}\n${vectorsV3.vectors[0].blob_b64}`;
  const found = [...text.matchAll(Texcret.base64Pattern())].map((m) => m[0].trim());
  assert.deepEqual(found, [d.header_b64, d.blocks[0].blob_b64, d.blocks[1].blob_b64, vectorsV3.vectors[0].blob_b64]);
});

test("decretex unlocks headers first, whatever the node order", async () => {
  const v = DOCS.find((x) => x.id === "doc-3-blocks");
  const node = (text) => ({ nodeValue: text, parentElement: { style: {} } });
  const blocks = v.blocks.map((b) => node(b.blob_b64));
  const header = node(v.header_b64);
  const sealed = SEALED.find((x) => x.id === "sealed-password");
  const sealedNode = node(sealed.blob_b64);
  const { Texcret, logs } = loadTexcret();
  await useCredentials(Texcret, [...v.credentials, ...sealed.credentials]);
  await Texcret.decretex([blocks[2], header, blocks[0], sealedNode, blocks[1]]);
  assert.equal(header.nodeValue, "");
  assert.deepEqual(
    blocks.map((n) => n.nodeValue),
    v.blocks.map((b) => new TextDecoder().decode(b64ToU8(b.plaintext_b64))),
  );
  assert.equal(sealedNode.nodeValue, new TextDecoder().decode(b64ToU8(sealed.plaintext_b64)));
  assert.equal(logs.filter((l) => l === "🔑 Document header unlocked.").length, 1);
  assert.equal(Texcret._docs.size, 0, "decretex must forget document keys");
});

test("a second, different header for the same document is rejected", async () => {
  const v = DOCS.find((x) => x.id === "doc-3-blocks");
  const n = N.find((x) => x.id === "doc-header-manifest-flip");
  const { Texcret, logs } = loadTexcret();
  await useCredentials(Texcret, v.credentials);
  assert.ok((await Texcret.decrypt(b64ToU8(v.header_b64))).header);
  assert.equal(await Texcret.decrypt(b64ToU8(n.header_b64)), undefined);
  assert.match(lastError(logs), /Conflicting document headers/);
});

// ---- review fixes ----

const pageNode = (text) => ({ nodeValue: text, parentElement: { style: { color: "red", fontSize: "1em" } } });

test("base64Pattern is linear on long whitespace runs", () => {
  const { Texcret } = loadTexcret();
  const text = "VFhDMwAA" + " ".repeat(200_000) + "."; // "." ends the match, so every space gets tried
  const t0 = performance.now();
  const found = [...text.matchAll(Texcret.base64Pattern())];
  assert.ok(performance.now() - t0 < 500, "regex took too long");
  assert.deepEqual(found.map((m) => m[0]), ["VFhDMwAA"]);
});

test("a malformed texcret on the page doesn't stop the others", async () => {
  const v = DOCS.find((x) => x.id === "doc-3-blocks");
  const junk = pageNode("see VFhDMwAAA, ok");
  const header = pageNode(v.header_b64);
  const block = pageNode(v.blocks[0].blob_b64);
  const { Texcret } = loadTexcret();
  await useCredentials(Texcret, v.credentials);
  await Texcret.decretex([junk, header, block]);
  assert.equal(junk.nodeValue, "see VFhDMwAAA, ok");
  assert.equal(block.nodeValue, new TextDecoder().decode(b64ToU8(v.blocks[0].plaintext_b64)));
  assert.deepEqual(junk.parentElement.style, { color: "red", fontSize: "1em" }, "style restored");
});

test("conflicting headers: no block of that document opens (same rule as the CLI)", async () => {
  const v = DOCS.find((x) => x.id === "doc-3-blocks");
  const other = N.find((x) => x.id === "doc-header-manifest-flip"); // same docId, different bytes
  const block = pageNode(v.blocks[0].blob_b64);
  const { Texcret } = loadTexcret();
  await useCredentials(Texcret, v.credentials);
  await Texcret.decretex([pageNode(v.header_b64), pageNode(other.header_b64), block]);
  assert.equal(block.nodeValue, v.blocks[0].blob_b64);
});

test("an identical duplicate header is fine", async () => {
  const v = DOCS.find((x) => x.id === "doc-3-blocks");
  const block = pageNode(v.blocks[0].blob_b64);
  const { Texcret } = loadTexcret();
  await useCredentials(Texcret, v.credentials);
  await Texcret.decretex([pageNode(v.header_b64), pageNode(v.header_b64), block]);
  assert.equal(block.nodeValue, new TextDecoder().decode(b64ToU8(v.blocks[0].plaintext_b64)));
});

test("decretex warns about blocks missing from the page", async () => {
  const v = DOCS.find((x) => x.id === "doc-3-blocks");
  const { Texcret, logs } = loadTexcret();
  await useCredentials(Texcret, v.credentials);
  await Texcret.decretex([pageNode(v.header_b64), pageNode(v.blocks[0].blob_b64)]);
  assert.ok(logs.includes("⚠️ 2 block(s) listed in a document header are missing from the page."), logs.join("\n"));
});
