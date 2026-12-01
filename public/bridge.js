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

const q = new URLSearchParams(location.search);
const token = q.get('token'); // from CLI
const localhost = localOnly(q.get('lh') || 'https://localhost:8443'); // from CLI

// Keys are only ever sent to this computer, whatever the link says.
function localOnly(lh) {
  try {
    const u = new URL(lh);
    if (u.protocol === "https:" && ["localhost", "127.0.0.1"].includes(u.hostname)) return u.origin;
  } catch (_) { /* not a URL */ }
  return null;
}

const epochs = (q.get('epochs') || '').split(',').filter((e) => /^\d{1,10}$/.test(e)).map(Number).filter((e) => e <= 0xffffffff); // from CLI

async function init() {
  Texcret.log = log;
  if (Texcret.refused) return Texcret._refuse();

  if (epochs.length) Texcret.epoch = epochs[0];
  log(localhost
    ? `ℹ️ Will load PRF keys for epoch ${epochs.join(", ") || Texcret.epoch} and send them to ${localhost}`
    : "❌ This link doesn't point to a local texcret CLI; nothing will be sent.");

  Texcret.setRPName("Tex(t Se)cret");

  function showLoaded() {
    $("#authState").textContent = Texcret.loadedText();
    $("#authState").className = Texcret._loaded() ? "ok" : "muted";
  }

  document.addEventListener("visibilitychange", showLoaded); // PRF keys are dropped when the page is hidden

  async function doRegister() {
    Texcret.setUser($("#user-email").value, $("#user-name").value);
    await Texcret.registerPrfCredential(showLoaded, { keepRaw: true, epochs, exact: true });
  }

  async function doAuthenticate() {
    await Texcret.authenticate(showLoaded, { keepRaw: true, epochs, exact: true });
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

  async function doSendToCLI() {
    try {
      if (!localhost) {
        log("❌ This link doesn't point to a local texcret CLI; nothing was sent.");
        return;
      }
      if (Texcret._dropped.size) {
        log("❌ PRF keys were removed when the page was hidden. Authenticate again (or forget everything) before sending.");
        return;
      }
      if (Texcret._passwords.length === 0) {
        log("❌ Load a password first: the CLI opens what is sent with a password.");
        return;
      }
      // epoch keys only, never anything a whole credential could be rebuilt from
      const list = (keys) => keys.filter((k) => k.raw).map((k) => (
        { credHashB64: Texcret.b64(k.credHash), epoch: k.epoch, keyB64: Texcret.b64(k.raw) }
      ));
      const prf = list(Texcret._prfKeys), prfReadOnly = list(Texcret._prfAltKeys);
      const data = Texcret.enc.encode(JSON.stringify({ secretsB64: Texcret._secretsB64, passwords: Texcret._passwords, prf, prfReadOnly }));
      const out = await Texcret.encrypt(data, "secretsB64", { passwordsOnly: true });
      if (!out) {
        log("❌ Nothing was sent (see above).");
        return;
      }
      const res = await fetch(`${localhost}/secrets?token=${encodeURIComponent(token)}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ storage: Texcret.b64(out.buffer) }),
        // CORS will succeed only if CLI replies with Access-Control-Allow-Origin: https://example.com
        mode: 'cors',
        credentials: 'omit'
      });
      if (!res.ok) throw new Error("CLI refused secrets");
      log("✅ Secrets delivered to CLI. You can close this tab.");
    } catch (e) {
      log("❌ " + e.message);
      console.error(e);
    }
  }

  $('#register').onclick = doRegister;
  $('#authenticate').onclick = doAuthenticate;
  $('#pass-to-secret').onclick = doLoadPassword;

  Texcret.wirePasswordUi({
    password: $("#password"), confirm: $("#confirm"), button: $("#gen-pass"), output: $("#pass-strength"),
  });
  $("#forget-all").onclick = () => {
    Texcret.cleanSecrets();
    $("#password").value = $("#confirm").value = $("#pass-strength").textContent = "";
    showLoaded();
  };
  $("#forget-pass").onclick = () => {
    Texcret.clearPasswords();
    $("#password").value = $("#confirm").value = $("#pass-strength").textContent = "";
    showLoaded();
  };
  Texcret.preload(); // encrypting should work offline too
  $('#send-to-cli').onclick = doSendToCLI;
}

init();
