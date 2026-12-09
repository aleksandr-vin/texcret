// WebAuthn PRF end to end in real Chrome with a virtual authenticator (CDP), no dependencies:
//
//   npm run test:browser          (CHROME=/path/to/chrome to override)
//
// Not part of `npm test`: CI's container has no browser. Same flow, mocked: tests/js/prf.test.mjs.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const PUBLIC = fileURLToPath(new URL("../../public/", import.meta.url));
const CHROME = process.env.CHROME || ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome", "/usr/bin/chromium"].find(existsSync);
if (!CHROME) throw new Error("no Chrome found; set CHROME");
const TYPES = { ".js": "text/javascript", ".html": "text/html; charset=utf-8", ".css": "text/css" };

const server = createServer((req, res) => {
  const path = normalize(new URL(req.url, "http://x").pathname).replace(/^\/texcret\/v1\.2\.3\//, "/");
  res.setHeader("access-control-allow-origin", "*"); // like GitHub Pages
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
  const pending = new Map(), violations = [], errors = [];
  ws.addEventListener("message", (m) => {
    const d = JSON.parse(m.data);
    if (d.method === "Runtime.consoleAPICalled" && d.params.args[0]?.value === "CSP!") violations.push(d.params.args[1].value);
    if (d.method === "Log.entryAdded" && d.params.entry.level === "error") errors.push(d.params.entry.text);
    if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description);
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
  await send("Runtime.enable");
  await send("Log.enable");
  // texcret.js takes get() when it loads, so count (and replace) it before that
  await send("Page.addScriptToEvaluateOnNewDocument", { source: `
    document.addEventListener("securitypolicyviolation", (e) => console.log("CSP!", e.effectiveDirective + " " + e.blockedURI));
    if (navigator.credentials) {
      const get = navigator.credentials.get.bind(navigator.credentials);
      window.__touches = 0;
      navigator.credentials.get = (o) => { window.__touches++; return (window.__get || get)(o); };
    }` });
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
    return { touches: window.__touches, before, texts: nodes.map((n) => n.nodeValue), left: Texcret._prfKeys.length, logs: __logs };`);
  assert.deepEqual(dec, { touches: 2, before: 0, texts: ["from chrome", "epoch 7"], left: 0, logs: dec.logs }, dec.logs.join("\n"));
  console.log("ok  after a reload a touch per epoch opens both, and the keys are gone afterwards");

  await open("/bridge.html?token=t&lh=" + encodeURIComponent("https://evil.example") + "&epochs=7");
  assert.match(await run(`
    Texcret._passwords = ["x"];
    window.fetch = async () => { throw new Error("SENT"); };
    await document.querySelector("#send-to-cli").onclick();
    return document.querySelector("#log").textContent + __logs.join("\\n");`), /doesn't point to a local/);

  await open("/bridge.html?token=t&lh=" + encodeURIComponent("https://localhost:8443") + "&epochs=7,9");
  const sent = await run(`
    window.fetch = (url, o) => { // stands in for the CLI's HTTPS server
      if (!url.startsWith("https://localhost:8443/secrets?token=t")) throw new Error("wrong url " + url);
      window.__sends = (window.__sends || 0) + 1;
      return Promise.resolve(new Response(window.__body = o.body));
    };
    await document.querySelector("#authenticate").onclick();
    await document.querySelector("#send-to-cli").onclick();
    if (window.__sends) throw new Error("sent without a password");
    const refused = __logs.some((l) => l.includes("Load a password first")) || document.querySelector("#log").textContent.includes("Load a password first");
    await document.querySelector("#gen-pass").onclick();
    await document.querySelector("#pass-to-secret").onclick();
    const password = document.querySelector("#password").value;
    await document.querySelector("#send-to-cli").onclick();
    return { refused, password, logs: __logs, body: window.__body };`);
  const posted = sent.body && JSON.parse(sent.body);
  assert.ok(sent.refused, "must ask for a password first");
  assert.ok(posted?.storage, "nothing posted: " + sent.logs.join("\n"));
  await open("/demo.html");
  const storage = JSON.parse(await run(`
    Texcret._passwords = [${JSON.stringify(sent.password)}];
    if (Texcret.parseV3(new Uint8Array(Texcret.ubuf(${JSON.stringify(posted.storage)}))).recipients.some((r) => r.type !== 1)) throw new Error("not only passwords");
    const r = await Texcret.decrypt(new Uint8Array(Texcret.ubuf(${JSON.stringify(posted.storage)})));
    return Texcret.dec.decode(r.buffer);`));
  assert.deepEqual(storage.prf.map((k) => k.epoch).sort(), [7, 9]);
  assert.deepEqual(storage.prfReadOnly.map((k) => k.epoch).sort(), [7, 9]);
  assert.ok([...storage.prf, ...storage.prfReadOnly].every((k) => Buffer.from(k.keyB64, "base64").length === 32));
  console.log("ok  bridge sends epoch keys, sealed, and only with a password");
  if (process.argv[2]) (await import("node:fs")).writeFileSync(process.argv[2], JSON.stringify({ ...sent, storage: posted.storage, one: enc.one, seven: enc.seven }));

  await open("/demo.html");
  const twice = await run(`
    await document.querySelector("#register").onclick();
    const a = Texcret._prfKeys.length, n = __logs.length;
    await document.querySelector("#register").onclick();
    return { a, b: Texcret._prfKeys.length, log: __logs.slice(n).join("\\n") + document.querySelector("#log").textContent };`);
  assert.deepEqual([twice.a, twice.b], [1, 1]);
  assert.match(twice.log, /already has a PRF credential/);
  const creds = (await send("WebAuthn.getCredentials", { authenticatorId: first })).credentials;
  assert.equal(creds.length, 2, "registering on a reloaded page adds a credential, it never replaces one");
  console.log("ok  registering again never replaces a credential");

  // #6: enroll in Chrome, encrypt with the CLI and nothing but recipients.txt (empty HOME), decrypt in Chrome
  await open("/enroll.html");
  const line = await run(`await document.querySelector("#register").onclick(); return document.querySelector("#key").value;`);
  assert.match(line, /^texcret1pq[A-Za-z0-9_-]+ texcret # [0-9a-f]{16}$/);
  await open("/enroll.html");
  const again = await run(`await document.querySelector("#authenticate").onclick(); return document.querySelector("#key").value;`);
  assert.match(again, /^texcret1pq[A-Za-z0-9_-]+ # [0-9a-f]{16}$/, "no made-up name for an existing credential");
  const [pk] = again.split(" ");
  assert.equal(again.split("# ")[1], createHash("sha256").update(Buffer.from(pk.slice(10), "base64url").subarray(0, 1216)).digest("hex").slice(0, 16));
  const cancelled = await run(`
    window.__get = async () => { throw new Error("cancelled"); };
    await document.querySelector("#authenticate").onclick();
    return [document.querySelector("#key").value, document.querySelector("#copy").disabled];`);
  assert.deepEqual(cancelled, ["", true], "no stale key after a cancelled sign-in");
  const work = mkdtempSync(join(tmpdir(), "texcret-cli-"));
  try {
    writeFileSync(join(work, "recipients.txt"), `${line}\n${again}\n`);
    writeFileSync(join(work, "a.md"), "{% texcret %}written with public keys{% endtexcret %}");
    const cli = (...args) => execFileSync("uv", ["run", "--no-sync", "python", "-m", "texcret.cli", ...args], {
      cwd: fileURLToPath(new URL("../..", import.meta.url)), stdio: "pipe",
      env: { ...process.env, HOME: work, UV_CACHE_DIR: join(work, "uv"), UV_PYTHON_DOWNLOADS: "never" } });
    cli("texcret", join(work, "a.md"), "--in-file", "--recipients", join(work, "recipients.txt"));
    const md = () => readFileSync(join(work, "a.md"), "utf8");
    writeFileSync(join(work, "a.md"), md() + "{% texcret %}second batch{% endtexcret %}");
    cli("texcret", join(work, "a.md"), "--in-file", "--recipients", join(work, "recipients.txt"));
    const texts = [...md().matchAll(/VFhDMwAA[A-Za-z0-9+/=\s]+/g)].map((m) => m[0]);
    assert.equal(texts.length, 4); // two headers, two blocks
    await open("/demo.html");
    const got = await run(`
      const nodes = ${JSON.stringify(texts)}.map((t) => document.body.appendChild(document.createElement("p")).appendChild(document.createTextNode(t)));
      await Texcret.decretex(nodes);
      return nodes.map((n) => n.nodeValue.trim()).concat(__logs);`);
    assert.deepEqual(got.slice(0, 4), ["", "written with public keys", "", "second batch"], got.join("\n"));
    // the pages: the recipients box, Load X-Wing key, and a whole file in the ciphertext box
    for (const page of ["/demo.html", "/index.html"]) {
      await open(page);
      const r = await run(`
        const $ = (q) => document.querySelector(q), set = (q, v) => { $(q).value = v; $(q).oninput?.(); };
        const out = {};
        set("#recipients", ${JSON.stringify(`${line}\noops`)});
        set("#pt", "from the page");
        await $("#encrypt").onclick();
        out.refused = $("#ct").value;
        set("#recipients", ${JSON.stringify(`${line}\n${again}\n`)}); // the authenticator picks either credential
        for (let i = 0; i < 60 && !$("#recipients-state").textContent; i++) await new Promise((r) => setTimeout(r, 50));
        out.state = $("#recipients-state").textContent;
        await $("#encrypt").onclick();
        out.types = Texcret.parseV3(new Uint8Array(Texcret.ubuf($("#ct").value))).recipients.map((x) => x.type);
        set("#pt", "");
        await $("#load-kem").onclick();
        out.loaded = $("#authState").textContent;
        out.touches = __touches;
        await $("#decrypt").onclick();
        out.own = $("#pt").value;
        set("#ct", ${JSON.stringify(md())});
        await $("#decrypt").onclick();
        out.file = $("#pt").value;
        $("#forget-all").onclick();
        out.after = [$("#recipients").value, $("#recipients-state").textContent, Texcret._loaded()];
        await $("#authenticate").onclick(); // the file in the box needs the X-Wing key
        out.auto = $("#authState").textContent;
        return out;`);
      assert.equal(r.refused, "", page);
      assert.match(r.state, new RegExp(`^\\d recipient.*\\n${line.slice(-16)} [^]*\\nFingerprint: [0-9a-f]{64}$`));
      assert.ok(r.types.length && r.types.every((t) => t === 3), "for public keys only");
      assert.match(r.loaded, /0 PRF, 1 X-Wing/);
      assert.equal(r.touches, 1);
      assert.equal(r.own, "from the page");
      assert.match(r.file, /^\s*written with public keys\s*second batch\s*$/);
      assert.deepEqual(r.after, ["", "", 0]);
      assert.match(r.auto, /1 PRF, 1 X-Wing/);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  console.log("ok  enroll in Chrome, encrypt with only recipients.txt in the CLI (two batches), decrypt in Chrome");
  console.log("ok  pages: encrypt for a public key with nothing loaded, load the X-Wing key, decrypt a pasted file");

  await send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: first });
  await addAuthenticator(false);
  await open("/demo.html");
  const none = await run(`
    await document.querySelector("#register").onclick();
    return { loaded: Texcret._loaded(), log: __logs.join("\\n") + document.querySelector("#log").textContent };`);
  assert.equal(none.loaded, 0);
  assert.match(none.log, /doesn't support WebAuthn PRF/);
  console.log("ok  an authenticator without PRF is refused");

  // #8: the policies hold, and nothing the pages do above or here runs into them
  await open("/prf-check.html").catch(() => {});
  assert.equal(await run(`return !!document.querySelector("#b1").onclick && getComputedStyle(document.querySelector("pre")).fontSize`), "13px");
  for (const page of ["index", "demo", "bridge", "enroll"]) {
    await open(`/${page}.html`);
    const r = await run(`
      await Texcret.preload();
      await Promise.all(Object.keys(Texcret.VENDOR).map((n) => Texcret._vendor(n)));
      Texcret.V3.ARGON2 = { memoryKib: 1024, iterations: 1, parallelism: 1 };
      Texcret._passwords = [await Texcret.genPassphrase()];
      const ct = await Texcret.encrypt(Texcret.enc.encode("x"), "n", { passwordsOnly: true });
      const el = document.querySelector("#log");
      return { pt: Texcret.dec.decode((await Texcret.decrypt(ct)).buffer), ws: getComputedStyle(el).whiteSpace, refused: Texcret.refused };`);
    assert.deepEqual(r, { pt: "x", ws: "pre-wrap", refused: null }, page);
  }
  await sleep(200);
  assert.deepEqual(violations, []);
  assert.deepEqual(errors.filter((e) => !/favicon|404/.test(e)), []);
  console.log("ok  every page works under its policy: vendored code, Argon2id, styles, no violations or errors");

  const blocked = async (path, code) => {
    await open(path);
    violations.length = 0;
    await run(code);
    await sleep(200);
    return violations.map((v) => v.split(" ")[0]);
  };
  const at = (path) => (code) => blocked(path, code);
  const demo = at("/demo.html"), bridge = at("/bridge.html");
  assert.deepEqual(await demo(`const s = document.createElement("script"); s.append("window.__x = 1"); try { document.body.append(s); } catch {} if (window.__x) throw new Error("ran")`).then((v) => v.length > 0), true);
  assert.deepEqual(await demo(`try { document.body.innerHTML = "<b>x</b>"; } catch { return; } throw new Error("no Trusted Types")`), ["require-trusted-types-for"]);
  assert.deepEqual(await demo(`try { trustedTypes.createPolicy("other", {}); } catch { return; } throw new Error("allowed")`), ["trusted-types"]);
  assert.deepEqual(await demo(`await fetch("https://localhost:8443/").catch(() => {});`), ["connect-src"]);
  assert.deepEqual(await demo(`document.body.append(Object.assign(new Image(), { src: "https://evil.example/x" }));`), ["img-src"]);
  assert.deepEqual(await bridge(`await fetch("https://evil.example/").catch(() => {});`), ["connect-src"]);
  assert.deepEqual(await bridge(`await fetch("https://localhost:9443/").catch(() => {}); await fetch("https://127.0.0.1:8443/").catch(() => {});`), []);
  console.log("ok  the policies block inline scripts, HTML strings, other policies, and connections except the bridge's to this computer");

  // The README's snippet on another origin
  const readme = readFileSync(join(PUBLIC, "../README.md"), "utf8");
  const snippet = /```html\n([\s\S]*?Content-Security-Policy[\s\S]*?)```/.exec(readme)[1];
  const sri = "sha384-" + createHash("sha384").update(readFileSync(join(PUBLIC, "texcret.js"))).digest("base64");
  let embedSri = sri, origin;
  const embed = createServer((req, res) => {
    res.setHeader("content-type", "text/html; charset=utf-8");
    if (req.url === "/frame") return res.end(`<!doctype html><iframe src="/"></iframe>`);
    if (req.url !== "/") { res.statusCode = 404; return res.end(); }
    const head = snippet.replace(/https:\/\/texcret\.aleksandr\.vin\/v[^/]*\//g, `${base}/texcret/v1.2.3/`)
      .replace(/sha384-[^"]*/, embedSri).replace("https://your.site", origin);
    res.end(`<!doctype html><html><head><meta charset="utf-8">${head}</head><body><p id="t">${enc.one}</p></body></html>`);
  });
  await new Promise((r) => embed.listen(0, "127.0.0.1", r));
  const embedBase = origin = `http://localhost:${embed.address().port}`;
  const visit = async (path = "/") => {
    violations.length = errors.length = 0;
    await send("Page.navigate", { url: embedBase + path });
    for (let i = 0; i < 100 && !(await run(`return document.readyState === "complete"`).catch(() => false)); i++) await sleep(50);
    await sleep(1500); // magic() waits a second
  };
  try {
    await visit();
    const r = await run(`
      await Promise.all(["argon2", "xwing"].map((n) => Texcret._vendor(n)));
      let found = 0;
      Texcret.decretex = async (nodes) => { found = nodes.length; };
      const el = document.querySelector("#t"), click = (t) => el.dispatchEvent(new MouseEvent(t, { bubbles: true }));
      const refused = Texcret.refused;
      click("dblclick"); click("click"); click("dblclick");
      await new Promise((r) => setTimeout(r, 50));
      return { refused, found };`);
    assert.deepEqual(r, { refused: null, found: 1 });
    assert.deepEqual(violations, []);
    origin = "https://elsewhere.example";
    await visit();
    assert.match(await run(`return Texcret.refused`), /not where it belongs/);
    origin = embedBase;
    await visit("/frame");
    assert.match(await run(`return frames[0].Texcret.refused`), /inside a frame/);
    embedSri = sri.replace(/.{4}$/, "AAAA");
    await visit();
    assert.equal(await run(`return typeof window.Texcret`), "undefined");
    assert.ok(errors.some((e) => /integrity/.test(e)), errors.join("\n"));
  } finally {
    embed.close();
  }
  console.log("ok  the README's snippet works across origins, and not on another origin, in a frame, or with a wrong hash");
  ws.close();
} finally {
  chrome.kill();
  server.close();
  await sleep(300);
  rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
}
