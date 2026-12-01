const $ = (sel) => { return document.querySelector(sel); };
const log = (...a) => { $('#log').textContent += a.join(' ') + "\n"; };

// ---- get user name and email from query string or fragments, trying different option aliases ----
function parseNameEmail(url = location.href) {
  const u = new URL(url, location.origin);

  const qs = new URLSearchParams(u.search);
  const hs = new URLSearchParams(u.hash.startsWith('#') ? u.hash.slice(1) : u.hash);

  const first = (...keys) => {
    for (const k of keys) {
      const v = qs.get(k) ?? hs.get(k);
      if (v != null && v !== "") return v;
    }
    return null;
  };

  let name = first('name', 'full_name', 'user', 'username', 'u');
  let email = first('email', 'mail', 'e', 'user_email');

  const normalize = (s) => s ? s.replace(/\+/g, ' ').trim() : null;
  name = normalize(name);
  email = email ? email.trim() : null;

  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) email = null;

  return { name, email };
}

const { name, email } = parseNameEmail();
const userName = name || "Jay";
const userEmail = email || "jay@example.com";
$("#user-name").value = userName;
$("#user-email").value = userEmail;

async function init() {
  Texcret.log = log;
  if (Texcret.refused) return Texcret._refuse();

  Texcret.setRPName("Tex(t Se)cret");

  function showLoaded() {
    $("#authState").textContent = Texcret.loadedText();
    $("#authState").className = Texcret._loaded() ? "ok" : "muted";
  }

  document.addEventListener("visibilitychange", showLoaded); // PRF keys are dropped when the page is hidden

  async function doRegister() {
    Texcret.setUser($("#user-email").value, $("#user-name").value);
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
  $('#decretex').onclick = doDecretex;

  await Texcret.magic();
}

init();
