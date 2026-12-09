const $ = (s) => document.querySelector(s);
const log = (t) => { $("#out").textContent += t + "\n"; };
const sha = async (u8) => new Uint8Array(await crypto.subtle.digest("SHA-256", u8));
const enc = (s) => new TextEncoder().encode(s);
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
const refused = window.Texcret ? Texcret.refused : null; // e.g. a data-texcret-rp-id that doesn't fit the host
const rpId = window.Texcret ? Texcret.rpId : location.hostname; // the site's, as the other pages use
const fp = async (buf) => buf ? `${hex((await sha(cat(enc("fp"), new Uint8Array(buf)))).slice(0, 4))}(${buf.byteLength}B)` : "none";
async function run(label, names, largeBlob) {
  if (refused) return log(`${label}: not run: ${refused}`);
  try {
    const salts = {};
    for (const [i, n] of names.entries()) salts[["first", "second"][i]] = await sha(enc("texcret/diag/" + n));
    const extensions = { prf: { eval: salts } };
    if (largeBlob) extensions.largeBlob = { read: true };
    const a = await navigator.credentials.get({ publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)), rpId, userVerification: "required", timeout: 60000, extensions } });
    const r = a.getClientExtensionResults().prf?.results;
    const flags = new Uint8Array(a.response.authenticatorData)[32];
    log(`${label}: cred=${hex((await sha(new Uint8Array(a.rawId))).slice(0, 8))} flags=0x${flags.toString(16)} attach=${a.authenticatorAttachment} `
      + names.map((n) => n).join(",") + ` -> ${await fp(r?.first)} ${await fp(r?.second)}`);
  } catch (e) { log(`${label}: ${e.name}: ${e.message}`); }
}
$("#b1").onclick = () => run("1", ["A", "B"]);
$("#b2").onclick = () => run("2", ["B", "A"]);
$("#b3").onclick = () => run("3", ["A"]);
$("#b4").onclick = () => run("4", ["A", "B"], true);
$("#copy").onclick = () => navigator.clipboard.writeText($("#out").textContent);
log(navigator.userAgent); log(refused ? "won't run here: " + refused : "rp " + rpId);
