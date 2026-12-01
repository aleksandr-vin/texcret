// The vendored X-Wing (public/vendor/noble-post-quantum-0.7.1) against the draft's test vectors, the
// same file tests/python/test_xwing.py uses.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadTexcret, hexToU8 } from "./harness.mjs";

const { vectors } = JSON.parse(readFileSync(new URL("../vectors/xwing.json", import.meta.url), "utf8"));
const load = () => loadTexcret().Texcret._vendor("xwing");
const hex = (u8) => Buffer.from(u8).toString("hex");

test("there are vectors", () => assert.equal(vectors.length, 3));

for (const [i, v] of vectors.entries()) {
  test(`draft vector ${i}: key generation, encapsulation, decapsulation`, async () => {
    const xwing = await load();
    const { publicKey, secretKey } = xwing.keygen(hexToU8(v.seed));
    assert.equal(hex(publicKey), v.pk);
    assert.equal(hex(secretKey), v.sk);
    const { cipherText, sharedSecret } = xwing.encapsulate(hexToU8(v.pk), hexToU8(v.eseed));
    assert.equal(hex(cipherText), v.ct);
    assert.equal(hex(sharedSecret), v.ss);
    assert.equal(hex(xwing.decapsulate(hexToU8(v.ct), hexToU8(v.sk))), v.ss);
  });
}

test("bad public keys and ciphertexts are refused", async () => {
  const xwing = await load();
  const { publicKey, secretKey } = xwing.keygen(new Uint8Array(32));
  const unreduced = publicKey.slice();
  unreduced.fill(0xff, 0, 1152); // fails the FIPS 203 modulus check
  const smallOrder = publicKey.slice();
  smallOrder.fill(0, 1184); // X25519 gives an all-zero secret
  for (const pk of [publicKey.slice(1), unreduced, smallOrder]) assert.throws(() => xwing.encapsulate(pk));
  assert.throws(() => xwing.decapsulate(new Uint8Array(1119), secretKey));
  assert.throws(() => xwing.decapsulate(new Uint8Array(1120), secretKey));
  assert.throws(() => xwing.decapsulate(new Uint8Array(1120), new Uint8Array(31)));
});
