import { test } from "node:test";
import assert from "node:assert/strict";
import {
  vectors,
  loadTexcret,
  useCredential,
  replayCrypto,
  b64ToU8,
  u8ToB64,
} from "./harness.mjs";

const { vectors: V, negative: N } = vectors;
const pt = (v) => b64ToU8(v.plaintext_b64);

test("vector set covers both recipient types", () => {
  const types = new Set(V.flatMap((v) => v.recipients.map((r) => r.type)));
  assert.deepEqual([...types].sort(), ["password", "secret"]);
});

for (const v of V) {
  test(`parseHeaderV2: ${v.id}`, () => {
    const { Texcret } = loadTexcret();
    const h = Texcret.parseHeaderV2(b64ToU8(v.blob_b64));
    assert.equal(h.name, v.name);
    assert.equal(Buffer.from(h.dataIv).toString("hex"), v.data_iv_hex);
    assert.deepEqual(
      h.recipients.map((r) => [Buffer.from(r.salt).toString("hex"), Buffer.from(r.wrapIv).toString("hex")]),
      v.recipients.map((r) => [r.salt_hex, r.wrap_iv_hex]),
    );
  });

  for (const [i, cred] of v.recipients.entries()) {
    test(`decrypt ${v.id} with recipient #${i} (${cred.type})`, async () => {
      const { Texcret } = loadTexcret();
      useCredential(Texcret, cred);
      const res = await Texcret.decrypt(b64ToU8(v.blob_b64));
      assert.ok(res, "decrypt returned nothing");
      assert.equal(res.name, v.name);
      assert.deepEqual(res.buffer, pt(v));
    });
  }

  test(`encrypt reproduces Python bytes exactly: ${v.id}`, async () => {
    const crypto = replayCrypto(v);
    const { Texcret } = loadTexcret({ crypto });
    // Texcret.encrypt wraps all secrets, then all passwords — same as the vector order.
    for (const r of v.recipients) useCredential(Texcret, r);
    const out = await Texcret.encrypt(pt(v), v.name);
    assert.ok(out, "encrypt returned nothing");
    assert.equal(crypto.remaining(), 0, "not all replayed randomness was consumed");
    assert.equal(u8ToB64(out), v.blob_b64);
  });
}

test("vectors list secrets before passwords (encoder order)", () => {
  for (const v of V) {
    const order = v.recipients.map((r) => r.type).join(",");
    assert.match(order, /^(secret,)*(secret|password)?(,password)*$/, v.id);
  }
});

for (const n of N) {
  test(`negative: ${n.id}`, async () => {
    const { Texcret, logs } = loadTexcret();
    useCredential(Texcret, n.use);
    const res = await Texcret.decrypt(b64ToU8(n.blob_b64));
    if (n.expect === "fail") {
      assert.equal(res, undefined);
      // failed for a crypto/format reason, not a harness bug (e.g. a TypeError)
      const err = logs.find((l) => l.startsWith("❌ Decrypt error:"));
      assert.match(err ?? "", /could unwrap the data key|Bad magic|operation failed/i, err);
    } else {
      const ref = V.find((v) => v.id === n.vector);
      assert.equal(res.name, n.expect_name);
      assert.deepEqual(res.buffer, pt(ref));
    }
  });
}

test("random encrypt -> decrypt roundtrip with real randomness", async () => {
  const { Texcret } = loadTexcret();
  Texcret._secretsB64.push(u8ToB64(globalThis.crypto.getRandomValues(new Uint8Array(32))));
  Texcret._passwords.push("a roundtrip password");
  const msg = new TextEncoder().encode("roundtrip ✓");
  const blob = await Texcret.encrypt(msg, "---");
  const reader = loadTexcret().Texcret;
  reader._passwords.push("a roundtrip password");
  const res = await reader.decrypt(blob);
  assert.deepEqual(res.buffer, msg);
});

test("encrypt refuses with no secrets loaded", async () => {
  const { Texcret } = loadTexcret();
  assert.equal(await Texcret.encrypt(new Uint8Array([1]), "x"), undefined);
});
