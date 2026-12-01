const $ = (sel) => { return document.querySelector(sel); };
const log = (...a) => { $('#log').textContent += a.join(' ') + "\n"; };

async function init() {
  Texcret.log = log;
  if (Texcret.refused) return Texcret._refuse();

  Texcret.setRPName("Tex(t Se)cret Demo");
  Texcret.setUser("jay@example.com", "Jay");

  function showLoaded() {
    $("#authState").textContent = Texcret.loadedText();
    $("#authState").className = Texcret._loaded() ? "ok" : "muted";
  }

  document.addEventListener("visibilitychange", showLoaded); // PRF keys are dropped when the page is hidden

  async function doRegister() {
    await Texcret.registerPrfCredential(showLoaded);
  }

  async function doAuthenticate() {
    const matches = await Texcret.findAllTexcrets();
    const texts = [...Texcret.texcretsIn($("#ct").value), ...matches.map((m) => m.text)];
    const epochs = Texcret.epochsIn(texts), kem = Texcret.needsKem(texts);
    await Texcret.authenticate(showLoaded, { epochs, kem });
  }

  async function doLoadKem() {
    await Texcret.authenticate(showLoaded, { kem: true, exact: true, legacy: false });
  }

  async function doLoadPassword() {
    const pass = $("#password").value;
    const confirm = $("#confirm").value;
    if (pass != confirm) {
      log("❌ Password does not match confirmation!");
      return;
    }
    await Texcret.loadPassword(pass, showLoaded, (msg) => {
      log(msg);
    });
  }

  async function doEncrypt() {
    const data = Texcret.enc.encode($("#pt").value);
    let recipients;
    try {
      recipients = await readRecipients(); // what the box has now
    } catch (e) {
      log("❌ Nothing encrypted. Recipients: " + e.message);
      return;
    }
    const out = await Texcret.encrypt(data, "some file name", { recipients });
    if (out) {
      $("#ct").value = Texcret.b64(out.buffer);
    }
  }

  async function doDecrypt() {
    const pt = await Texcret.decryptText($("#ct").value);
    if (pt !== undefined) $("#pt").value = pt;
  }

  // ---- Fake: a random PRF epoch key (not from any authenticator)
  async function doFake() {
    await Texcret._addPrfKey(Texcret.randBytes(8), Texcret.epoch, Texcret.randBytes(32));
    showLoaded();
    log("✅ Faked PRF key loaded.");
  }

  async function doDecretex() {
    const matches = await Texcret.findAllTexcrets();
    const nodes = matches.map((v) => v.node);
    await Texcret.decretex(nodes);
  }

  /* ======= shuffle array https://en.wikipedia.org/wiki/Fisher–Yates_shuffle ====== */
  function shuffle(array) {

    let currentIndex = array.length;

    // While there remain elements to shuffle...
    while (currentIndex != 0) {

      // Pick a remaining element...
      let randomIndex = Math.floor(Math.random() * currentIndex);
      currentIndex--;

      // And swap it with the current element.
      [array[currentIndex], array[randomIndex]] = [
        array[randomIndex], array[currentIndex]];
    }
  }

  $('#decrypt').onclick = doDecrypt;
  $('#encrypt').onclick = doEncrypt;
  $('#register').onclick = doRegister;
  $('#authenticate').onclick = doAuthenticate;
  $('#load-kem').onclick = doLoadKem;
  $('#pass-to-secret').onclick = doLoadPassword;

  Texcret.wirePasswordUi({
    password: $("#password"), confirm: $("#confirm"), button: $("#gen-pass"), output: $("#pass-strength"),
  });
  const readRecipients = Texcret.wireRecipientsUi({
    text: $("#recipients"), file: $("#recipients-file"), output: $("#recipients-state"),
  });
  $("#forget-all").onclick = () => {
    Texcret.cleanSecrets();
    $("#recipients").value = $("#pt").value = "";
    $("#recipients").oninput();
    $("#password").value = $("#confirm").value = $("#pass-strength").textContent = "";
    showLoaded();
  };
  $("#forget-pass").onclick = () => {
    Texcret.clearPasswords();
    $("#password").value = $("#confirm").value = $("#pass-strength").textContent = "";
    showLoaded();
  };
  Texcret.preload(); // encrypting should work offline too
  $('#fake').onclick = doFake;
  $('#shuffle').onclick = () => {
    shuffle(Texcret._prfKeys);
    shuffle(Texcret._secretsB64);
    log("🔀 Secrets shuffled.");
  };
  $('#decretex').onclick = doDecretex;

  await Texcret.magic();
}

init();
