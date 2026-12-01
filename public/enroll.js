const $ = (sel) => document.querySelector(sel);
const log = (...a) => { $("#log").textContent += a.join(" ") + "\n"; };

async function init() {
  Texcret.log = log;
  if (Texcret.refused) return Texcret._refuse();
  Texcret.setRPName("Tex(t Se)cret");

  // run() gives the public key, or undefined if it was cancelled or failed
  async function enroll(run, name = "") {
    const buttons = [$("#register"), $("#authenticate")];
    $("#key").value = $("#key-id").textContent = ""; // never leave another credential's key here
    $("#copy").disabled = true;
    for (const b of buttons) b.disabled = true;
    try {
      const publicKey = await run();
      if (!publicKey) return;
      const label = name.replace(/[^\p{L}\p{M}\p{N}\p{P} ]/gu, "").replace(/#/g, "").trim();
      const id = Texcret.hex(await Texcret.keyId(publicKey));
      // the same line as `texcret public-key` prints, plus the name of a new credential
      $("#key").value = [await Texcret.publicKeyText(publicKey), label, "# " + id].filter(Boolean).join(" ");
      $("#key-id").textContent = "key ID " + id;
      $("#copy").disabled = false;
    } finally {
      Texcret.cleanSecrets(); // nothing secret is needed any more
      for (const b of buttons) b.disabled = false;
    }
  }

  $("#register").onclick = () => {
    const name = $("#user-name").value.trim() || "texcret";
    return enroll(() => {
      Texcret.setUser(name, name);
      return Texcret.registerPrfCredential(null, { kem: true, exact: true });
    }, name);
  };
  $("#authenticate").onclick = () => enroll(() => Texcret.authenticate(null, { kem: true, exact: true, legacy: false }));
  $("#copy").onclick = () => navigator.clipboard.writeText($("#key").value);
  Texcret.preload(["xwing"]);
}

init();
