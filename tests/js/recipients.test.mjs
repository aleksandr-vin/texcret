// Encrypting for X-Wing public keys, recipients files, and decrypting pasted text.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadTexcret, vectorsV3, useCredentials, b64ToU8, hexToU8, u8ToB64 } from "./harness.mjs";

const shared = JSON.parse(readFileSync(new URL("../vectors/recipients.json", import.meta.url), "utf8"));

for (const v of shared.files) {
  test(`recipients file ${v.id}`, async () => {
    const { Texcret } = loadTexcret();
    if (v.keys) {
      assert.deepEqual((await Texcret.parseRecipients(v.text)).map((r) => [r.id, r.label]), v.keys);
    } else {
      const at = /^:(\d+): (.*)/.exec(v.error); // the CLI's file:line: message
      const want = at ? `line ${at[1]}: ${at[2]}` : v.error;
      await assert.rejects(Texcret.parseRecipients(v.text), (e) => e.message.includes(want) || assert.fail(e.message));
    }
  });
}

test("fingerprints are the CLI's", async () => {
  const { Texcret } = loadTexcret();
  for (const f of shared.fingerprints) {
    const keys = await Promise.all(f.keys.map((k) => Texcret.parsePublicKey(k)));
    assert.equal(await Texcret.recipientsFingerprint(keys), f.fingerprint);
  }
});

const seeds = [1, 2, 3].map((b) => new Uint8Array(32).fill(b));
async function owners() {
  const { Texcret: T } = loadTexcret();
  return Promise.all(seeds.map(async (s) => T.publicKeyText((await T._vendor("xwing")).keygen(s).publicKey)));
}
const opens = async (ct, seed) => {
  const { Texcret } = loadTexcret();
  await Texcret._addKemKey(seed.slice());
  return Texcret.decrypt(ct);
};
const pt = new TextEncoder().encode("for you");

test("encrypts for public keys with nothing loaded; only their owners open it", async () => {
  const [a, b] = await owners();
  const { Texcret, logs } = loadTexcret();
  const recipients = await Texcret.parseRecipients(`${a} alice\n${b}\n`);
  const ct = await Texcret.encrypt(pt, "n", { recipients: [...recipients, recipients[0]] }); // repeated: once
  assert.deepEqual(Texcret.parseV3(ct).recipients.map((r) => [r.type, Texcret.hex(r.keyId)]), recipients.map((r) => [3, r.id]));
  assert.ok(logs.includes(`Recipient ${recipients[0].id} "alice"`) && logs.includes(`Recipient ${recipients[1].id}`), logs.join("\n"));
  for (const i of [0, 1]) assert.deepEqual((await opens(ct, seeds[i])).buffer, pt);
  assert.equal(await opens(ct, seeds[2]), undefined);
  const again = await Texcret.encrypt(pt, "n", { recipients });
  assert.notDeepEqual(again.slice(-40), ct.slice(-40));
});

test("recipients add to what is loaded: PRF keys, X-Wing, passwords, in that order", async () => {
  const [a] = await owners();
  const { Texcret } = loadTexcret();
  await Texcret._addPrfKey(new Uint8Array(8), 1, new Uint8Array(32).fill(9));
  await Texcret._addKemKey(seeds[1].slice()); // only opens: not a recipient
  Texcret._passwords = [await Texcret.genPassphrase()];
  const recipients = await Texcret.parseRecipients(a);
  const ct = await Texcret.encrypt(pt, "n", { recipients });
  assert.deepEqual(Texcret.parseV3(ct).recipients.map((r) => r.type), [2, 3, 1]);
  const own = await Texcret.encrypt(pt, "n");
  assert.deepEqual(Texcret.parseV3(own).recipients.map((r) => r.type), [2, 1]);
  assert.equal(await Texcret.encrypt(pt, "n", { recipients, passwordsOnly: true }), undefined);
});

test("no recipients and nothing loaded, or keys dropped: refused", async () => {
  const [a] = await owners();
  const { Texcret, logs } = loadTexcret();
  assert.equal(await Texcret.encrypt(pt, "n", { recipients: [] }), undefined);
  assert.match(logs.at(-1), /No secrets loaded/);
  await Texcret._addKemKey(seeds[0].slice());
  assert.equal(await Texcret.encrypt(pt, "n", { recipients: [] }), undefined);
  assert.match(logs.at(-1), /no recipients/);
  Texcret._forgetPrfKeys();
  Texcret._dropped.add("00");
  assert.equal(await Texcret.encrypt(pt, "n", { recipients: await Texcret.parseRecipients(a) }), undefined);
  assert.match(logs.at(-1), /removed when the page was hidden/);
});

test("at most 256 recipients, and 256 of them survive base64", async () => {
  const [a] = await owners();
  const { Texcret, logs } = loadTexcret();
  const [r] = await Texcret.parseRecipients(a);
  const many = (n) => Array.from({ length: n }, (_, i) => ({ ...r, publicKey: Texcret.concat(r.publicKey.slice(0, 1184), new Uint8Array(32).fill(i % 250 + 2, 0, 1 + (i >> 7))) }));
  const ct = await Texcret.encrypt(pt, "n", { recipients: many(256) });
  assert.equal(Texcret.parseV3(ct).recipients.length, 256);
  assert.equal(Texcret.b64(ct), u8ToB64(ct));
  assert.equal(await Texcret.encrypt(pt, "n", { recipients: many(257) }), undefined);
  assert.match(logs.at(-1), /at most 256/);
});

// ---- pasted text

const doc = vectorsV3.vectors.find((v) => v.id === "doc-xwing");
const text = (v) => new TextDecoder().decode(b64ToU8(v.plaintext_b64));

test("a whole Markdown file opens in place, header first, also when it comes last", async () => {
  const { Texcret } = loadTexcret();
  await useCredentials(Texcret, doc.credentials);
  const [one, two] = doc.blocks.map(text);
  assert.equal(await Texcret.decryptText(`Top\n\n${doc.markdown}\nEnd\n`),
    `Top\n\n# Title\n\n${one}\n\nText after block 0.\n\n${two}\n\nText after block 1.\n\nEnd\n`);
  const { Texcret: other } = loadTexcret();
  await useCredentials(other, doc.credentials);
  const raw = [...doc.blocks.map((b) => b.blob_b64), doc.header_b64].join("\n\n");
  assert.equal(await other.decryptText(raw), `${one}\n\n${two}\n\n`); // only the header is gone
});

test("one texcret alone gives exactly its text", async () => {
  const [a] = await owners();
  const { Texcret } = loadTexcret();
  const s = " two\n  lines \n";
  const ct = await Texcret.encrypt(Texcret.enc.encode(s), "n", { recipients: await Texcret.parseRecipients(a) });
  await Texcret._addKemKey(seeds[0].slice());
  assert.equal(await Texcret.decryptText(Texcret.b64(ct)), s);
});

test("what doesn't open stays, and nothing that opens gives undefined", async () => {
  const [a, b] = await owners();
  const { Texcret, logs } = loadTexcret();
  const seal = async (k) => Texcret.b64(await Texcret.encrypt(pt, "n", { recipients: await Texcret.parseRecipients(k) }));
  const [mine, theirs] = [await seal(a), await seal(b)];
  await Texcret._addKemKey(seeds[0].slice());
  const md = (x) => `[Texcret start]: #\n\n${x}\n\n[Texcret end]: #\n`;
  assert.equal(await Texcret.decryptText(`x\n${md(theirs)}y\n${md(mine)}z`), `x\n${md(theirs)}y\nfor you\nz`);
  assert.equal(await Texcret.decryptText(theirs), undefined);
  assert.equal(await Texcret.decryptText("no texcret"), undefined);
  assert.match(logs.at(-1), /No texcret there/);
  assert.equal(await Texcret.decryptText("VFhDMwAA=A=A"), undefined);
});

test("plaintext with replacement patterns is not interpreted", async () => {
  const [a] = await owners();
  const { Texcret } = loadTexcret();
  const s = "cost $& $1 $` $'";
  const ct = await Texcret.encrypt(Texcret.enc.encode(s), "n", { recipients: await Texcret.parseRecipients(a) });
  await Texcret._addKemKey(seeds[0].slice());
  assert.equal(await Texcret.decryptText(Texcret.b64(ct)), s);
});

test("texcretsIn finds them in a file, for the keys to ask for", () => {
  const { Texcret } = loadTexcret();
  const found = Texcret.texcretsIn(doc.markdown);
  assert.equal(found.length, 1 + doc.blocks.length);
  assert.equal(Texcret.needsKem(found), true);
});

// ---- the recipients box

function box(Texcret) {
  const el = () => ({ value: "", textContent: "", files: [] });
  const ui = { text: el(), file: el(), output: el() };
  ui.read = Texcret.wireRecipientsUi(ui);
  ui.choose = (content, name = "r.txt", size = 1) => {
    const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
    ui.file.files = [{ name, size, arrayBuffer: async () => bytes.buffer }];
    return ui.file.onchange();
  };
  return ui;
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const timers = { setTimeout, clearTimeout };

test("the box says who is in it, and gives what is in it now", async () => {
  const [a, b] = await owners();
  const { Texcret } = loadTexcret({ globals: timers });
  const ui = box(Texcret);
  assert.deepEqual(await ui.read(), []);
  ui.text.value = `${a} alice\n${b}`;
  ui.text.oninput();
  assert.equal(ui.output.textContent, "");
  await wait(600);
  const keys = await ui.read();
  assert.equal(ui.output.textContent, `2 recipient(s):\n${keys[0].id} "alice"\n${keys[1].id}\nFingerprint: ${await Texcret.recipientsFingerprint(keys)}`);
  ui.text.value = `${a}\noops`;
  ui.text.oninput();
  await assert.rejects(ui.read(), /line 2/); // before the box says so
  await wait(600);
  assert.match(ui.output.textContent, /❌ line 2: not a texcret public key/);
});

test("a chosen file fills the box, and a bad one empties it", async () => {
  const [a, b] = await owners();
  const { Texcret } = loadTexcret({ globals: timers });
  const ui = box(Texcret);
  await ui.choose(`\ufeff${a} alice\r\n`);
  assert.equal((await ui.read()).length, 1);
  assert.match(ui.output.textContent, /1 recipient/);
  for (const [content, size, msg] of [
    [`# old\r${b}\n${a}\n`, 1, /line 1: control/], // a box would turn the CR into a new line
    [new Uint8Array([0xff, 0xfe]), 1, /not UTF-8/], [a, 2 ** 20 + 1, /larger/], ["", 1, /no recipients/],
  ]) {
    ui.text.value = a;
    await ui.choose(content, "bad.txt", size);
    assert.match(ui.output.textContent, msg);
    assert.match(ui.output.textContent, /bad\.txt/);
    assert.deepEqual(await ui.read(), []);
  }
});

test("a slow answer about older text is not shown", async () => {
  const [a, b] = await owners();
  const { Texcret } = loadTexcret({ globals: timers });
  const ui = box(Texcret);
  await wait(50);
  const real = Texcret.parseRecipients.bind(Texcret);
  let go;
  const gate = new Promise((r) => { go = r; });
  Texcret.parseRecipients = async (t) => { if (t === a) await gate; return real(t); };
  ui.text.value = a;
  ui.text.oninput();
  await wait(300); // it is being read
  ui.text.value = b;
  ui.text.oninput();
  go();
  await wait(100);
  assert.equal(ui.output.textContent, "");
  await wait(500);
  assert.ok(ui.output.textContent.includes((await real(b))[0].id));
});
