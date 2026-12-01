// Encrypting for X-Wing public keys, recipients files, and decrypting pasted text.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadTexcret, vectors as vectorsV2, vectorsV3, useCredential, useCredentials, b64ToU8, hexToU8, u8ToB64 } from "./harness.mjs";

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
  assert.equal(await other.decryptText(raw), `${one}\n\n${two}\n\n`); // only the header, and the space after it, is gone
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

test("a chosen file fills the box, and a bad one refuses until something else is in", async () => {
  const [a, b] = await owners();
  const { Texcret } = loadTexcret({ globals: timers });
  const ui = box(Texcret);
  await ui.choose(`\ufeff${a} alice\r\n`);
  assert.equal((await ui.read()).length, 1);
  await wait(50);
  assert.match(ui.output.textContent, /1 recipient/);
  for (const [content, size, msg] of [
    [`# old\r${b}\n${a}\n`, 1, /line 1: control/], // a box would turn the CR into a new line
    [new Uint8Array([0xff, 0xfe]), 1, /not UTF-8/], [a, 2 ** 20 + 1, /larger/], ["", 1, /no recipients/],
  ]) {
    ui.text.value = a;
    await ui.choose(content, "bad.txt", size);
    assert.match(ui.output.textContent, msg);
    assert.match(ui.output.textContent, /bad\.txt/);
    assert.equal(ui.text.value, "");
    await assert.rejects(ui.read(), msg);
    await assert.rejects(ui.read(), /bad\.txt/); // and again
  }
  await ui.choose(b);
  assert.equal((await ui.read()).length, 1);
  await ui.choose("oops");
  ui.text.oninput(); // emptied, or typed in
  assert.deepEqual(await ui.read(), []);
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

test("encrypting waits for a file that is still being read; typing meanwhile wins", async () => {
  const [a, b] = await owners();
  const { Texcret } = loadTexcret({ globals: timers });
  const ui = box(Texcret);
  const slow = (content) => {
    let go;
    const gate = new Promise((r) => { go = r; });
    ui.file.files = [{ name: "r.txt", size: 1, arrayBuffer: async () => { await gate; return new TextEncoder().encode(content).buffer; } }];
    ui.file.onchange();
    return go;
  };
  let go = slow(a);
  const reading = ui.read();
  go();
  assert.equal((await reading).length, 1);
  for (const content of [a, "oops"]) {
    go = slow(content);
    ui.text.value = b;
    ui.text.oninput();
    go();
    await wait(20);
    assert.equal((await ui.read())[0].id, (await Texcret.parsePublicKey(b)).id);
    assert.equal(ui.text.value, b);
  }
});

test("encrypt() says who the keys are, whatever the caller says", async () => {
  const [a] = await owners();
  const { Texcret, logs } = loadTexcret();
  const [r] = await Texcret.parseRecipients(`${a} x" (verified) "y`);
  assert.ok(await Texcret.encrypt(pt, "n", { recipients: [{ ...r, id: "spoofed" }] }));
  assert.ok(logs.includes(`Recipient ${r.id} "x' (verified) 'y"`), logs.join("\n"));
  assert.ok(logs.includes(`Recipients fingerprint: ${await Texcret.recipientsFingerprint([r])}`));
  assert.ok(logs.some((l) => l.includes("0 loaded PRF key(s), 0 loaded password(s)")));
  assert.ok(await Texcret.encrypt(pt, "n", { recipients: [{ publicKey: r.publicKey }] }), "no label");
});

test("the X-Wing key of another credential is named", async () => {
  const [a] = await owners();
  const { Texcret, logs } = loadTexcret();
  const recipients = await Texcret.parseRecipients(a);
  const ct = await Texcret.encrypt(pt, "n", { recipients });
  await Texcret._addKemKey(seeds[1].slice());
  assert.equal(await Texcret.decrypt(ct), undefined);
  assert.ok(logs.some((l) => l.includes(recipients[0].id) && l.includes(Texcret._kemKeys[0].id)), logs.join("\n"));
});

const DOC = async (globals) => {
  const r = loadTexcret({ globals });
  await useCredentials(r.Texcret, doc.credentials);
  return r;
};
const damaged = (b64) => { const u8 = b64ToU8(b64); u8[u8.length - 1] ^= 1; return u8ToB64(u8); };

test("one pasted text doesn't affect another", async () => {
  const { Texcret } = await DOC();
  assert.equal(await Texcret.decryptText(damaged(doc.header_b64)), undefined);
  assert.ok(await Texcret.decryptText(doc.markdown), "a damaged copy of its header must not stay in conflict");
  assert.equal(await Texcret.decryptText(doc.blocks[0].blob_b64), undefined, "its header is not in this text");
  assert.equal(Texcret._docs.size, 0, "no document key outlives the text (or a hidden page)");
});

test("a header stays while something left may need it", async () => {
  const [one, two] = doc.blocks.map((b) => b.blob_b64);
  const { Texcret } = await DOC();
  const bad = damaged(two);
  assert.equal(await Texcret.decryptText([doc.header_b64, one, bad].join("\n\n")), [doc.header_b64, text(doc.blocks[0]), bad].join("\n\n"));
  const cut = two.slice(0, 41); // not even base64
  assert.ok((await Texcret.decryptText([doc.header_b64, one, cut].join("\n\n"))).startsWith(doc.header_b64));
  assert.equal(await Texcret.decryptText([doc.header_b64, damaged(doc.header_b64), one].join("\n\n")), undefined, "in conflict");
});

test("a header alone gives nothing, and missing blocks are said", async () => {
  const { Texcret, logs } = await DOC();
  assert.equal(await Texcret.decryptText(doc.header_b64), undefined);
  assert.ok(logs.some((l) => /only a document header/.test(l)));
  assert.equal(await Texcret.decryptText(`${doc.header_b64}\n\n${doc.blocks[1].blob_b64}`), text(doc.blocks[1]));
  assert.match(logs.at(-1), /1 block\(s\) listed .* missing from the text/);
});

test("words after a texcret, spellings of the markers, and wrapped lines", async () => {
  const [a] = await owners();
  const { Texcret } = loadTexcret();
  const recipients = await Texcret.parseRecipients(a);
  await Texcret._addKemKey(seeds[0].slice());
  for (const n of [1, 2, 3, 40, 60]) { // with and without padding
    const ct = Texcret.b64(await Texcret.encrypt(new Uint8Array(n).fill(120), "n", { recipients }));
    const x = "x".repeat(n), wrapped = ct.replace(/.{76}/g, "$&\n").trim();
    for (const t of [ct, wrapped, wrapped.replace(/\n/g, "\r\n"), wrapped.replace(/\n/g, " ")]) {
      assert.equal(await Texcret.decryptText(t), x);
      assert.equal(await Texcret.decryptText(`${t}\n\nEND OF FILE`), `${x}\n\nEND OF FILE`);
      assert.equal(await Texcret.decryptText(`${t}\n\n${t}`), `${x}\n\n${x}`);
    }
    assert.equal(await Texcret.decryptText(`${ct}\nEND OF FILE`), `${x}\nEND OF FILE`);
    assert.equal(await Texcret.decryptText(`Intro [Texcret start]: # \n[ texcret START ] :  #\n${wrapped}\n\n[TEXCRET end]: #\nend`),
      `Intro [Texcret start]: # \n${x}\nend`);
  }
});

test("bytes that are not text stay encrypted, and a BOM stays", async () => {
  const [a] = await owners();
  const { Texcret, logs } = loadTexcret();
  const recipients = await Texcret.parseRecipients(a);
  await Texcret._addKemKey(seeds[0].slice());
  const seal = async (u8) => Texcret.b64(await Texcret.encrypt(u8, "n", { recipients }));
  const bin = await seal(new Uint8Array([0xff, 0xfe]));
  assert.equal(await Texcret.decryptText(bin), undefined);
  assert.ok(logs.some((l) => /not text/.test(l)));
  assert.equal(await Texcret.decryptText(await seal(Texcret.enc.encode("\ufeffx"))), "\ufeffx");
});

test("v2 texcrets in a pasted text", async () => {
  const { Texcret } = loadTexcret();
  const v = vectorsV2.vectors.find((x) => x.id === "text-password");
  useCredential(Texcret, v.recipients[0]);
  assert.equal(await Texcret.decryptText(`a\n\n${v.blob_b64_pretty}\n\nb`), `a\n\n${text(v)}\n\nb`);
});

test("finding texcrets is not slow on hostile text", () => {
  const { Texcret } = loadTexcret();
  const start = Date.now();
  for (const t of ["[Texcret start]: #\n".repeat(40000) + "[Texcret end]: #", "[Texcret start]: #\n".repeat(3000), "VFhDMwAA".repeat(50000), "VFhDMwAA\n".repeat(20000), `VFhDMwAA${"\nAAAAAAAA".repeat(20000)}`,
    "[Texcret start]: #\nVFhDMwAA\n".repeat(40000) + "[Texcret end]: #", "[ ".repeat(20000), `[Texcret start]: #${" ".repeat(100000)}x`, "[" + " ".repeat(50000), `VFhDMwAA${" ".repeat(100000)}`]) Texcret.texcretsIn(t);
  assert.ok(Date.now() - start < 3000, `${Date.now() - start} ms`);
});

test("where a wrapped texcret ends", () => {
  const { Texcret } = loadTexcret();
  const M = "VFhDMwAA", full = M + "A".repeat(68), line = "B".repeat(76);
  const find = (t) => Texcret._findTexcrets(t).map((f) => f.ends[0].text); // the likely ends
  assert.deepEqual(find(`${full}\n${line}\nCC\nEND`), [`${full}\n${line}\nCC`]); // after a shorter line
  assert.deepEqual(find(`${full}\n${line.slice(1)}=\nEND`), [`${full}\n${line.slice(1)}=`]); // after padding
  assert.deepEqual(find(`${full}\n${line}D`), [full]); // a longer one
  assert.deepEqual(find(`${full}\n${full}\nCC`), [full, `${full}\nCC`]); // another one
  assert.deepEqual(find(`${full}\n\n${line}`), [full]);
  assert.deepEqual(find(`${full}\nCC and\n[Texcret start]: #\n${M}\n[Texcret end]: #\n${M}B`), [`${full}\nCC`, M, `${M}B`]);
});

test("a header that doesn't open stays, also when nothing left is of its document", async () => {
  const [a] = await owners();
  const { Texcret, logs } = loadTexcret();
  const ct = await Texcret.encrypt(pt, "n", { recipients: await Texcret.parseRecipients(a) });
  await Texcret._addKemKey(seeds[0].slice());
  assert.equal(await Texcret.decryptText(`Intro.\n\n${doc.header_b64}\n\n${Texcret.b64(ct)}`), `Intro.\n\n${doc.header_b64}\n\nfor you`);
  ct[ct.length - 1] ^= 1;
  logs.length = 0;
  assert.equal(await Texcret.decrypt(ct), undefined);
  assert.ok(!logs.some((l) => /another credential/.test(l)), "it is ours, only damaged");
  const broken = await Texcret.encrypt(pt, "n", { recipients: await Texcret.parseRecipients(a) });
  broken[6 + 3 + 12 + 2 + 1 + 2 + 3 + 8 + 5] ^= 1; // the KEM ciphertext of our recipient
  logs.length = 0;
  assert.equal(await Texcret.decrypt(broken), undefined);
  assert.ok(!logs.some((l) => /another credential/.test(l)), logs.join("\n"));
});

test("a second file chosen while the first is read: encrypting waits for the second", async () => {
  const [a, b] = await owners();
  for (const first of [a, "oops"]) {
    const { Texcret } = loadTexcret({ globals: timers });
    const ui = box(Texcret);
    const slow = (content) => {
      let go;
      const gate = new Promise((r) => { go = r; });
      ui.file.files = [{ name: "r.txt", size: 1, arrayBuffer: async () => { await gate; return new TextEncoder().encode(content).buffer; } }];
      ui.file.onchange();
      return go;
    };
    const one = slow(first), reading = ui.read(), two = slow(b);
    one();
    await wait(20);
    two();
    assert.deepEqual((await reading).map((r) => r.id), [(await Texcret.parsePublicKey(b)).id]);
  }
});

test("unusual wrapping still opens, and a word taken for a last line is given back", async () => {
  const [a] = await owners();
  const { Texcret } = loadTexcret();
  const recipients = await Texcret.parseRecipients(a);
  await Texcret._addKemKey(seeds[0].slice());
  const ct = Texcret.b64(await Texcret.encrypt(pt, "n", { recipients }));
  for (const t of [ct.replace(/.{128}/g, "$&\n"), `${ct.slice(0, 50)}\n${ct.slice(50).replace(/.{76}/g, "$&\n")}`,
    ct.replace(/.{76}/g, "$&\n\n"), ct.replace(/(.{70})(.{61})/g, "$1\n$2\n"), ct.replace(/.{76}/g, "$&\u00a0\n")]) {
    assert.equal((await Texcret.decryptText(t)).trim(), "for you");
  }
  let full = 0; // the last line is full and has no padding
  for (let n = 3; n < 200 && !full; n++) {
    const c = Texcret.b64(await Texcret.encrypt(new Uint8Array(n).fill(120), "n", { recipients }));
    if (c.length % 76 || c.endsWith("=")) continue;
    full = n;
    assert.equal(await Texcret.decryptText(`${c.replace(/.{76}/g, "$&\n")}END`), `${"x".repeat(n)}\nEND`);
  }
  assert.ok(full);
});

test("keys are tried once per texcret, however its end is read and however often it is there", async () => {
  const [a] = await owners();
  const { Texcret } = loadTexcret();
  const recipients = await Texcret.parseRecipients(a);
  let ct, n = 0;
  for (let i = 1; !ct || ct.endsWith("="); i++) ct = Texcret.b64(await Texcret.encrypt(new Uint8Array(i), "n", { recipients }));
  Texcret.unwrapKeyV3 = async () => { n++; return null; };
  assert.equal(await Texcret.decryptText(`${ct}\nSOME WORD\n\n.\n${ct}`), undefined); // 4 letters: base64 too
  assert.equal(n, 1);
});
