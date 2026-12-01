// The page texcret.js runs on (#8): what it refuses, what it captures, how it starts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadTexcret } from "./harness.mjs";

const doc = (dataset, extra = {}) => ({
  currentScript: { src: "", dataset }, readyState: "loading", listeners: {},
  addEventListener(name, fn) { (this.listeners[name] ||= []).push(fn); }, ...extra,
});
const at = (origin, dataset) => loadTexcret({ globals: { document: doc(dataset), location: { origin } } }).Texcret.refused;

test("refuses insecure pages and frames", () => {
  const self = {};
  const on = (window) => loadTexcret({ window }).Texcret.refused;
  assert.match(on({ isSecureContext: false }), /HTTPS/);
  assert.match(on({ isSecureContext: true, self, top: {} }), /frame/);
  assert.equal(on({ isSecureContext: true, self, top: self }), null);
});

test("refuses other origins than the configured ones", () => {
  const both = { texcretOrigin: "https://a.example  https://b.example:8443" };
  assert.equal(at("https://a.example", both), null);
  assert.equal(at("https://b.example:8443", both), null);
  for (const o of ["https://b.example", "http://a.example", "https://a.example.evil", "null"]) {
    assert.match(at(o, both), /not where it belongs/, o);
  }
  assert.match(at("https://a.example", { texcretOrigin: "" }), /not where it belongs/);
  assert.equal(at("https://a.example", {}), null);
});

test("a refusal can't be lifted and stops every entry point", async () => {
  let touched = 0;
  const touch = async () => { touched++; throw new Error("touched"); };
  const { Texcret: T, logs } = loadTexcret({
    window: { isSecureContext: false }, globals: { navigator: { credentials: { get: touch, create: touch } } },
  });
  assert.throws(() => { T.refused = null; }, TypeError); // strict mode: only a getter
  T._refuse = () => { logs.push("won't run here"); }; // replacing it changes nothing
  T.rp = { id: "x" };
  T.user = { name: "u" };
  let error;
  assert.equal(await T.authenticate(), undefined);
  assert.equal(await T.registerPrfCredential(), undefined);
  await T.loadPassword("long enough password", () => assert.fail("loaded"), (m) => { error = m; });
  assert.match(error, /HTTPS/);
  assert.equal(T._passwords.length, 0);
  T._passwords = ["x"];
  assert.equal(await T.encrypt(new Uint8Array(1), "n"), undefined);
  assert.equal(await T.decrypt(new Uint8Array(1)), undefined);
  T._decryptV3 = () => assert.fail("decrypting");
  assert.equal(await T.decrypt(T.MAGIC3), undefined);
  assert.equal(await T.decryptV2(new Uint8Array(1)), undefined);
  assert.equal(await T.decretex([{}]), undefined);
  assert.equal(await T.decryptText("VFhDMwAAAw=="), undefined);
  assert.equal(await T.magic(), undefined);
  await assert.rejects(T.genPassphrase(), /HTTPS/);
  assert.equal(touched, 0);
  assert.equal(logs.length, 10);
  assert.ok(logs.every((l) => /won't run here/.test(l)), logs.join());
});

test("crypto and WebAuthn functions replaced later are not used", async () => {
  const boom = () => { throw new Error("replaced"); };
  const real = globalThis.crypto.subtle;
  const subtle = Object.fromEntries(["digest", "importKey", "exportKey", "generateKey", "deriveKey", "encrypt", "decrypt", "verify"]
    .map((n) => [n, real[n].bind(real)]));
  const crypto = { subtle, getRandomValues: (a) => globalThis.crypto.getRandomValues(a) };
  const credentials = { get: async () => { throw new Error("the real get"); }, create: async () => { throw new Error("the real create"); } };
  const { Texcret: T, logs } = loadTexcret({ crypto, globals: { navigator: { credentials }, location: { hostname: "x" } } });
  for (const n of Object.keys(subtle)) subtle[n] = boom;
  crypto.getRandomValues = credentials.get = credentials.create = boom;
  const { encode } = TextEncoder.prototype, { decode } = TextDecoder.prototype;
  await T._addPrfKey(new Uint8Array(8), 1, new Uint8Array(32).fill(7));
  const ct = await T.encrypt(new Uint8Array([1, 2, 3]), "n");
  assert.deepEqual([...(await T.decrypt(ct)).buffer], [1, 2, 3]);
  T.setRPName("r");
  T.setUser("u", "U");
  await T.authenticate();
  await T.registerPrfCredential();
  assert.ok(logs.some((l) => l.includes("the real get")) && logs.some((l) => l.includes("the real create")), logs.join("\n"));
  TextEncoder.prototype.encode = TextDecoder.prototype.decode = boom;
  try {
    assert.equal(T.dec.decode(T.enc.encode("é")), "é");
    assert.equal(T.parseV3(ct).name, "n");
  } finally {
    TextEncoder.prototype.encode = encode;
    TextDecoder.prototype.decode = decode;
  }
});

test("texcret.js uses the platform's crypto only through what it captured", () => {
  const src = readFileSync(new URL("../../public/texcret.js", import.meta.url), "utf8");
  const body = src.slice(src.indexOf("window.Texcret = {"));
  assert.doesNotMatch(body, /\b(crypto|navigator)\b(?!")|new Text(En|De)coder|(?<![\w.])(atob|btoa)\(/);
});

test("data-texcret-auto starts magic once the page is there, and not without it", () => {
  for (const [dataset, readyState, now, later] of [
    [{ texcretAuto: "" }, "loading", 0, 1], [{ texcretAuto: "" }, "interactive", 1, 1], [{}, "loading", 0, 0],
  ]) {
    let started = 0;
    const window = { set Texcret(v) { v.magic = async () => { started++; }; this._t = v; }, get Texcret() { return this._t; } };
    const document = doc(dataset, { readyState });
    loadTexcret({ window, globals: { document } });
    assert.equal(started, now);
    for (const fn of document.listeners.DOMContentLoaded || []) fn();
    assert.equal(started, later);
  }
});

test("vendored scripts get a trusted URL where there are Trusted Types", async () => {
  const policies = [], added = [];
  const window = { trustedTypes: { createPolicy: (name, p) => { policies.push(name); return { createScriptURL: (u) => ({ trusted: p.createScriptURL(u) }) }; } } };
  const document = doc({}, {
    currentScript: { src: "https://x.example/t/texcret.js", dataset: {} }, baseURI: "https://x.example/",
    createElement: () => ({ remove() {} }), head: { appendChild: (s) => added.push(s) },
  });
  loadTexcret({ window, withVendor: false, globals: { document } });
  await new Promise((r) => setTimeout(r, 5));
  assert.deepEqual(policies, ["texcret"]);
  assert.ok(added.length > 0 && added.every((s) => s.src.trusted.startsWith("https://x.example/t/vendor/")));
});

test("works where the policy forbids our Trusted Types policy but doesn't enforce any", () => {
  const { Texcret } = loadTexcret({ window: { trustedTypes: { createPolicy() { throw new TypeError("no"); } } } });
  assert.equal(Texcret.refused, null);
});

test("a second copy leaves the first one alone, but an element with its name doesn't", () => {
  const window = {};
  const { Texcret } = loadTexcret({ window });
  assert.equal(loadTexcret({ window, argon2: null }).Texcret, Texcret);
  assert.equal(typeof loadTexcret({ window: { Texcret: { VERSION: {} } } }).Texcret.encrypt, "function");
});

test("magic() called again finds new texcrets, and the pattern decrypts once", async () => {
  let nodes = [];
  const element = () => ({ nodeType: 1, style: {}, on: [],
    addEventListener(name, fn) { this.on.push([name, fn]); },
    async fire(name) { const now = this.on.filter(([n]) => n === name); this.on = this.on.filter(([n]) => n !== name); await Promise.all(now.map(([, fn]) => fn())); } });
  const text = (el) => ({ nodeValue: "VFhDMwAAAw==", parentElement: el, parentNode: el, nodeType: 3 });
  const document = doc({}, { body: {}, createTreeWalker: () => { const left = [...nodes]; return { nextNode: () => left.shift() }; } });
  const window = {};
  const { Texcret: T } = loadTexcret({ window, globals: { document, NodeFilter: {}, Node: { ELEMENT_NODE: 1, DOCUMENT_NODE: 9 },
    setTimeout: (f, ms) => (ms === 1000 ? f() : undefined) } });
  const calls = [];
  T.decretex = async (ns) => { calls.push(ns.length); if (calls.length === 1) throw new Error("no"); };
  T.enableReloadOnVisChange = () => {};
  const pattern = async (el) => { const a = el.fire("dblclick"); await null; const b = el.fire("click"); await null; void a; void b; await el.fire("dblclick"); };
  const [one, two] = [element(), element()];
  nodes = [text(one)];
  await T.magic();
  await assert.rejects(pattern(one), /no/);
  nodes = [text(one), text(two)];
  await Promise.all([T.magic(), T.magic()]); // twice: the second one must not fail at the end
  await pattern(two);
  assert.deepEqual(calls, [1, 2]);
  assert.equal(window.Texcret, undefined);
});

test("a module or bundle finds its attributes on the script tag", () => {
  const tag = { dataset: { texcretOrigin: "https://a.example" } };
  const document = doc({}, { currentScript: null, querySelector: (q) => (q === "script[data-texcret-origin]" ? tag : null) });
  const on = (origin) => loadTexcret({ globals: { document, location: { origin } } }).Texcret.refused;
  assert.equal(on("https://a.example"), null);
  assert.match(on("https://b.example"), /not where it belongs/);
});

test("refuses when the page's HTML stands in for document.currentScript", () => {
  class HTMLScriptElement {}
  const el = (o) => Object.assign(o, { src: "", dataset: {} });
  const on = (currentScript) => loadTexcret({ globals: { HTMLScriptElement, document: doc({}, { currentScript }) } }).Texcret.refused;
  assert.match(on(el({})), /currentScript/);
  assert.equal(on(el(new HTMLScriptElement())), null);
});
