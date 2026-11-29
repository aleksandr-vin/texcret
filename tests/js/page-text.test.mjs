// How the page finds texcrets in text: base64Pattern() + ubuf() on what it matched.
import { test } from "node:test";
import assert from "node:assert/strict";
import { vectors, loadTexcret, useCredential, b64ToU8 } from "./harness.mjs";

const v = vectors.vectors.find((x) => x.id === "text-password");
const mixed = vectors.vectors.find((x) => x.id === "text-mixed-4-recipients");

test("magic prefix is the base64 of YKLB2\\0", () => {
  const { Texcret } = loadTexcret();
  assert.equal(Texcret.b64(Texcret.MAGIC2), "WUtMQjIA");
});

for (const [label, blob] of [
  ["single-line", v.blob_b64],
  ["pretty (76-col, as the CLI writes it)", v.blob_b64_pretty],
]) {
  test(`finds and decrypts a ${label} texcret inside surrounding text`, async () => {
    const { Texcret } = loadTexcret();
    const text = `Before: <${blob}> after.`;
    const re = Texcret.base64Pattern();
    const matches = [...text.matchAll(re)].map((m) => m[0]);
    assert.equal(matches.length, 1);
    assert.equal(matches[0].replace(/\s/g, ""), v.blob_b64);

    useCredential(Texcret, v.recipients[0]);
    const res = await Texcret.decrypt(new Uint8Array(Texcret.ubuf(matches[0])));
    assert.deepEqual(res.buffer, b64ToU8(v.plaintext_b64));
  });
}

test("finds two adjacent texcrets separately", () => {
  const { Texcret } = loadTexcret();
  const text = `${v.blob_b64}\n\n— and —\n\n${mixed.blob_b64_pretty}\n`;
  const found = [...text.matchAll(Texcret.base64Pattern())].map((m) => m[0].replace(/\s/g, ""));
  assert.deepEqual(found, [v.blob_b64, mixed.blob_b64]);
});

test("ignores text without the magic prefix", () => {
  const { Texcret } = loadTexcret();
  assert.equal([..."plain words and QUJD base64".matchAll(Texcret.base64Pattern())].length, 0);
});
