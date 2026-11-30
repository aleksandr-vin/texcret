// WebAuthn PRF end to end in real Chrome with a virtual authenticator (CDP), no dependencies:
//
//   npm run test:browser          (CHROME=/path/to/chrome to override)
//
// Not part of `npm test`: CI's container has no browser. Same flow, mocked: tests/js/prf.test.mjs.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const PUBLIC = fileURLToPath(new URL("../../public/", import.meta.url));
const CHROME = process.env.CHROME || ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome", "/usr/bin/chromium"].find(existsSync);
if (!CHROME) throw new Error("no Chrome found; set CHROME");
const TYPES = { ".js": "text/javascript", ".html": "text/html; charset=utf-8" };
let posted = null; // what the bridge page sends "to the CLI"

const server = createServer((req, res) => {
  const path = normalize(new URL(req.url, "http://x").pathname);
  if (req.method === "POST") {
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => { posted = JSON.parse(body); res.end("ok"); });
    return;
  }
  try {
    const data = readFileSync(join(PUBLIC, path));
    res.setHeader("content-type", TYPES[extname(path)] || "text/plain");
    res.end(data);
  } catch { res.statusCode = 404; res.end(); }
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://localhost:${server.address().port}`;
const profile = mkdtempSync(join(tmpdir(), "texcret-chrome-"));
const chrome = spawn(CHROME, ["--headless=new", "--no-first-run", "--remote-debugging-port=0",
  `--user-data-dir=${profile}`, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

try {
  const port = await new Promise((resolve, reject) => {
    let err = "";
    chrome.stderr.on("data", (d) => {
      err += d;
      const m = /ws:\/\/127\.0\.0\.1:(\d+)\//.exec(err);
      if (m) resolve(m[1]);
    });
    chrome.on("exit", () => reject(new Error("Chrome exited: " + err)));
  });
  const target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === "page");
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener("open", r));
  let id = 0;
  const pending = new Map();
  ws.addEventListener("message", (m) => {
    const d = JSON.parse(m.data);
    pending.get(d.id)?.(d);
    pending.delete(d.id);
  });
  const send = async (method, params = {}) => {
    const d = await new Promise((r) => { pending.set(++id, r); ws.send(JSON.stringify({ id, method, params })); });
    if (d.error) throw new Error(`${method}: ${d.error.message}`);
    return d.result;
  };
  const run = async (code) => {
    const r = await send("Runtime.evaluate", {
      expression: `(async () => { ${code} })()`, awaitPromise: true, returnByValue: true, userGesture: true,
    });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || "page error");
    return r.result.value;
  };
  const open = async (path) => {
    await send("Page.navigate", { url: base + path });
    for (let i = 0; i < 100; i++) {
      if (await run(`return document.readyState === "complete" && !!window.Texcret && !!document.querySelector("#register")?.onclick`).catch(() => false)) break;
      await sleep(50);
    }
    await run(`window.__logs = []; const l = Texcret.log; Texcret.log = (...a) => { __logs.push(a.join(" ")); };`);
  };
  const addAuthenticator = async (hasPrf) => (await send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true, hasPrf, hasLargeBlob: true,
  } })).authenticatorId;

  await send("Page.enable");
  await send("WebAuthn.enable");
  const first = await addAuthenticator(true);

  await open("/demo.html");
  const enc = await run(`
    await document.querySelector("#register").onclick();
    const n = Texcret._prfKeys.length, state = document.querySelector("#authState").textContent;
    const one = Texcret.b64(await Texcret.encrypt(Texcret.enc.encode("from chrome"), "---"));
    await Texcret.authenticate(null, { epochs: [7] });
    Texcret.epoch = 7;
    const seven = Texcret.b64(await Texcret.encrypt(Texcret.enc.encode("epoch 7"), "---"));
    return { n, state, one, seven, extractable: Texcret._prfKeys[0].key.extractable, logs: __logs };`);
  assert.equal(enc.n, 1, enc.logs.join("\n"));
  assert.match(enc.state, /1 PRF/);
  assert.equal(enc.extractable, false);
  console.log("ok  register, encrypt");

  await open("/demo.html");
  const dec = await run(`
    const nodes = ${JSON.stringify([enc.one, enc.seven])}.map((t) => document.body.appendChild(document.createElement("p")).appendChild(document.createTextNode(t)));
    const before = Texcret._loaded();
    await Texcret.decretex(nodes);
    return { before, texts: nodes.map((n) => n.nodeValue), left: Texcret._prfKeys.length, logs: __logs };`);
  assert.deepEqual(dec, { before: 0, texts: ["from chrome", "epoch 7"], left: 0, logs: dec.logs }, dec.logs.join("\n"));
  console.log("ok  after a reload one sign-in opens both epochs, and the keys are gone afterwards");

  await open("/bridge.html?token=t&lh=" + encodeURIComponent(base) + "&epochs=1,7");
  const sent = await run(`
    await document.querySelector("#authenticate").onclick();
    await document.querySelector("#send-to-cli").onclick();
    const refused = __logs.some((l) => l.includes("Load a password first")) || document.querySelector("#log").textContent.includes("Load a password first");
    await document.querySelector("#gen-pass").onclick();
    await document.querySelector("#pass-to-secret").onclick();
    const password = document.querySelector("#password").value;
    await document.querySelector("#send-to-cli").onclick();
    return { refused, password, logs: __logs };`);
  assert.ok(sent.refused, "must ask for a password first");
  assert.ok(posted?.storage, "nothing posted: " + sent.logs.join("\n"));
  await open("/demo.html");
  const storage = JSON.parse(await run(`
    Texcret._passwords = [${JSON.stringify(sent.password)}];
    const r = await Texcret.decrypt(new Uint8Array(Texcret.ubuf(${JSON.stringify(posted.storage)})));
    return Texcret.dec.decode(r.buffer);`));
  assert.deepEqual(storage.prf.map((k) => k.epoch).sort(), [1, 7]);
  assert.ok(storage.prf.every((k) => Buffer.from(k.keyB64, "base64").length === 32));
  console.log("ok  bridge sends epoch keys, sealed, and only with a password");
  if (process.argv[2]) (await import("node:fs")).writeFileSync(process.argv[2], JSON.stringify({ ...sent, storage: posted.storage, one: enc.one, seven: enc.seven }));

  await send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: first });
  await addAuthenticator(false);
  await open("/demo.html");
  const none = await run(`
    await document.querySelector("#register").onclick();
    return { loaded: Texcret._loaded(), log: __logs.join("\\n") + document.querySelector("#log").textContent };`);
  assert.equal(none.loaded, 0);
  assert.match(none.log, /doesn't support WebAuthn PRF/);
  console.log("ok  an authenticator without PRF is refused");
  ws.close();
} finally {
  chrome.kill();
  server.close();
  await sleep(300);
  rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
}
