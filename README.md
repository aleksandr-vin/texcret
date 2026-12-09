# Texcret — from Tex(t Se)cret

Encryption and decryption of texts on a web page, and in a CLI. The page sends nothing to any server (only the
CLI's bridge page does, to your own computer), and loads only its own files.

Page loads from server with encrypted payload. Then device can go offline.
User authenticates **ON THE PAGE** with Yubikey: no remote calls to servers are made.
The authenticator computes a key for the page's origin (WebAuthn PRF), and the page uses it to decrypt
the payload. Before #5 it read a secret stored on the Yubikey (largeBlob); such payloads still open.
When user wants to hide page payload again, they refresh or close the page.

What it protects, against whom, and what it doesn't: [SECURITY.md](SECURITY.md). The byte format:
[FORMAT.md](FORMAT.md).

## Live demo

Go to [https://texcret.aleksandr.vin/demo.html](https://texcret.aleksandr.vin/demo.html) for live demo.

### Moving from aleksandr.vin/texcret

The site moved from https://aleksandr.vin/texcret/ to https://texcret.aleksandr.vin. The old pages send you to
the same page there, with the query and fragment, except the bridge: it says how to run `load-secrets` now.
The scripts and releases at the old address stay, for pages that embed them.

- Security keys and passkeys registered on the old site keep working: the new one sets the RP ID to
  `aleksandr.vin` (`data-texcret-rp-id`, see [Secrets providers](#secrets-providers)), as before.
- `--security-key --origin https://aleksandr.vin` works as before.
- `load-secrets` needs `--origin https://texcret.aleksandr.vin` (and no `--bridge-base-path`): the CLI only
  takes secrets from the bridge page's own origin. It stores them for that origin, so give the other commands
  the same one, and `--rp-id aleksandr.vin` with `--security-key`. Secrets loaded before stay under
  `https://aleksandr.vin`.

## Usage

To encrypt texts we'll need secrets. Secrets are loaded **ON THE PAGE** from
a security key or passkey ([WebAuthn PRF](https://www.w3.org/TR/webauthn-3/#prf-extension)), or a password.

The result cipertexts are called _**texcrets**_. You can load many secrets before encrypting,
then it will be possible to read the resulting *texcret* with any of the secret.

To decrypt *texcrets* you need to load at least one of the secrets.

You can place your *texcrets* anywhere on your HTML page. Add this to its `<head>`, before any other script,
with your site in `data-texcret-origin`:

```html
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src https://texcret.aleksandr.vin/v0.8.0/ 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types texcret">
<script src="https://texcret.aleksandr.vin/v0.8.0/texcret.js"
        integrity="sha384-dL5XVzOPcqeWUSgF/3S7VZRODnCl5lBahqvo92KyfsFDGDrewYNtdR7AzXUQbeMy" crossorigin="anonymous"
        data-texcret-auto data-texcret-origin="https://your.site"></script>
```

`vX.Y.Z` and the hash are those of a release, filled in here when one is made. (While they are `X.Y.Z` and
`sha384-...`, no release has versioned files yet.) A version's files never change, and the browser refuses
the script if its hash is different. Better still, copy the release's files to your own site and use
`script-src 'self' 'wasm-unsafe-eval'`. Don't link to `https://texcret.aleksandr.vin/texcret.js`: it changes
with every deploy, so whoever controls that site could change what runs on your page. See
[Protecting the page](#protecting-the-page).

And when page loads, perform this click pattern on any *texcret*: *dblclick - click - dblclick*. And magic
will happen ! 🪄

Want to encrypt/decrypt or _texcret/detexcret_ files from CLI? — Possible, see below.

## Secrets providers

All secrets except passwords are bond to origin of the page, works in secure context (over HTTPS). So you'll
need to register key from the same origin, which you plan to use them.

More exactly, to its RP ID: the host name, or with `data-texcret-rp-id` on the `<script>` tag a domain above it.
https://texcret.aleksandr.vin has `data-texcret-rp-id="aleksandr.vin"`, so its keys are those of aleksandr.vin,
and any page on aleksandr.vin or its subdomains can ask for them. Anything that isn't the host name or a domain
above it is refused. `Texcret.rpId` has the one in use; the CLI takes `--rp-id`.

### Security keys and passkeys

Texcret uses the WebAuthn **PRF** extension: the authenticator computes a key for your origin after a touch
and user verification (PIN or biometrics), and the page keeps it in memory, non-extractable (the bridge page
keeps the raw key, to send it, and X-Wing keys are raw bytes), and drops it when the page is hidden. After
that, encrypting is refused until you authenticate again or press **Forget everything**, so no credential is
left out unnoticed. Nothing is stored on the authenticator except the credential itself.

- A security key needs CTAP2 `hmac-secret` (YubiKey 5 series) and a PIN. Passkeys in iCloud Keychain,
  Google Password Manager and Windows Hello work where the browser and OS support PRF.
- **Register at least two authenticators, or add a strong password.** Losing all of them loses the
  content. See [So as not to lose access](SECURITY.md#so-as-not-to-lose-access).
- For secrets that have to last, prefer USB, NFC or a passkey on the device to a phone through a QR code, see
  [A future quantum computer](SECURITY.md#a-future-quantum-computer).
- **Some browsers compute a wrong key for security keys**, see below. Passkeys aren't affected.
- **NOTE that iOS will share passkeys to your devices via iCloud.**

Keys belong to an *epoch* (`Texcret.epoch`, CLI `--epoch` or `texcret.toml`, default 1), so a later rotation
can move to new keys. Each epoch costs a touch. `texcret texcret` refuses to add blocks to a document whose
header is for another epoch.

Epochs limit what a leaked epoch key opens. They don't protect against a compromised origin: any script
on it (or on another page with the same RP ID) can ask for any epoch, with one touch, because the
salts are public. And a hostile texcret that copies a real credential's hash can use up the 8 epochs
read at once (the current epoch always gets through).

Pages that call `registerNewCredentialAndLoadSecret` or `authenticateAndLoadSecret` keep working; they
now do `registerPrfCredential` and `authenticate`.

#### Browsers that get security keys wrong

For security keys, some browsers hash the PRF salt twice and so get a different key than everyone else
(measured 2026-12-01 with a YubiKey 5 NFC):

| Browser | Security keys |
|---|---|
| Safari 26.4 and Orion 1.1.4 on macOS 26.4.1 | **wrong** (hashed twice) |
| Chrome 158 on macOS, Safari 26.6.1 and Orion on iOS 26.6.2, the CLI | correct |

A page can't detect this: the wrong key is stable and looks like any other. So sign-in and the CLI also
compute the twice-hashed key and use it **for decrypting only**. What an affected browser encrypts opens
everywhere, also after the browser is fixed. An affected browser can't open what others encrypted for
the security key; use another browser or recipient. Passkeys aren't affected.

Other bugs are possible ([WebKit 311099](https://bugs.webkit.org/show_bug.cgi?id=311099) was one).
To be sure before you encrypt with a security key in a browser, check it against the CLI's library:

1. Register a PRF credential on the key, open `prf-check.html` on the same site, and press 1 to 4.
2. From a checkout of this repo, with the key plugged in over USB:
   `uv run python tools/prf_check.py https://<rp>`, with the RP ID the page shows (`rp ...`)
3. Lines 1, 3 and 4 must show the same fingerprints as the "correct" line for the same `cred`, and line
   2 the same two swapped. A match with "if it hashed twice" is the bug above.

Both use test salts and print short fingerprints, never real keys.

#### Coming from largeBlob

Earlier versions stored a secret in the key's largeBlob. That is read-only now: texcrets made with it
still open (one sign-in reads both a credential's PRF keys and its largeBlob secret), but nothing new is
encrypted for it, and both the pages and the CLI say so when a largeBlob secret is loaded.

1. Register a PRF credential for each authenticator (**Register key**). Old credentials usually can't
   do PRF, so this makes a new one next to it.
2. Encrypt with the new credential from then on.
3. To move old content, [`texcret rotate`](#rotate-keys-and-remove-readers) it with the largeBlob secret
   loaded. Keep the old credential until that is done.

On a page that mixes both, one sign-in opens what the chosen credential can open.

### Password

If you want you can use password as well. Read this first:

**A password recipient can be attacked offline, forever.** Anyone who gets a copy of a texcret (a
published page, a backup, a leaked file) can guess passwords on their own hardware, at their own
pace, for as long as they like. Nothing rate-limits them and the ciphertext never changes. Argon2id
(64 MiB, 3 passes per guess) makes each guess expensive, but a guessable password is still
guessable. For anything important use a PRF credential or public-key recipients instead, or in addition.

So texcret refuses weak passwords when encrypting (never when decrypting):

- The strength check is [zxcvbn](https://github.com/zxcvbn-ts/zxcvbn): a password must score 4/4.
  That is a floor (over 10^10 estimated guesses, and only English dictionaries), not proof of a good
  password. The pages and the CLI use different zxcvbn ports, which now and then disagree.
  The pages show feedback as you type; the CLI prints it and stops.
- Generate one instead: the **Generate passphrase** button on the pages, or
  `texcret gen-passphrase` (6 random words from the [EFF large wordlist](https://www.eff.org/dice),
  about 77 bits).
- CLI only: `--hibp` also refuses passwords found in
  [Have I Been Pwned](https://haveibeenpwned.com/Passwords). It is a k-anonymity range query: only
  the first 5 hex digits of the password's SHA-1 are sent, never the password. Off by default;
  the pages never make this request.
- CLI only: `--allow-weak-password` encrypts anyway, with a loud warning.


## Running locally

Create local cert:

    mkcert -install
    mkcert $(hostname) localhost 127.0.0.1 ::1

This will be used for the *texcret* CLI tool and for local demo web app.

Also can be handy to trust that CA on your iPhone (for development and home use). Send *rootCA.pem* to your
iPhone from:

    cd $(mkcert -CAROOT)

Then on your iPhone:

1. Go to **Settings → General → VPN & Device Management** (or **Profiles & Device Management**).
2.	Tap the downloaded profile and install it.
3.	Go to **Settings → General → About → Certificate Trust Settings**.
4.	You’ll see your mkcert root listed (something like “mkcert development CA”).
5.	Toggle **Enable Full Trust for Root Certificates** ON for that CA.

Then, on your mac again, you ca start a demo web app:

    ./web.sh

That will open an https-served page (see [public/index.html](public/index.html)), you can open it on your iPhone
or continue on mac.

If you want to access a demo page (same as live demo
[https://texcret.aleksandr.vin/demo.html](https://texcret.aleksandr.vin/demo.html)), you can add `demo.html`
to the url that was opened when `./web.sh` was started.

## CLI

There is a handy cli tool, that can do many ways of encryption-decryption.

Installing is simple with uv:

    uv tool install git+https://github.com/aleksandr-vin/texcret.git@stable

It will need secrets to operate, so let's start with this.

### Encrypt with public keys only

Encrypting needs nothing secret if the readers' public keys are in a file:

1. Each reader opens `enroll.html` on the site, registers or uses a credential, and copies the public
   key line. With a security key on USB, `texcret public-key --origin https://<host>` prints it too.
2. Put the lines in a `recipients.txt` (a label after the key and `#` comments are fine;
   a key ID there must be the key's own) and review
   changes to it like code: **whoever can add a line to it can read what is encrypted afterwards.**
3. `texcret texcret --recipients recipients.txt --in-file docs.md` (or `encrypt --recipients`). With only
   `--recipients`, no stored secrets, password or security key are used, so it suits pre-commit and CI. It
   prints each recipient's label and key ID, and a fingerprint of the whole set of keys. Pass that as
   `--recipients-fingerprint <hex>` and it refuses to encrypt (exit 11) if a key was added, removed or
   swapped; order, labels and comments don't matter. Keep the pinned value where someone who can change
   `recipients.txt` can't change it too, such as CI settings: next to the file, it only catches mistakes. It
   covers the file's keys, not passwords or security keys added on the command line. Adding `--security-key`
   adds that key's epoch key; `--password` opens the stored secrets and adds those (`--arg-passwords` makes it
   a recipient itself). For pre-commit there is a ready hook, `texcret-recipients`.

Readers open it on the site with their authenticator, or with `--security-key` in the CLI. The key is
X-Wing (post-quantum ML-KEM-768 combined with X25519), derived from the credential's PRF each time; it
isn't stored, and the bridge page doesn't send it.

- The site's pages (`index.html`, `demo.html`) encrypt for public keys too: paste the lines of a
  `recipients.txt`, or choose the file. It is read by the same rules, and shows the same fingerprint (a
  browser turns a lone CR that is pasted into a new line, so there it is not refused as in a file, but listed
  as what it is). Whatever else is loaded on the page (PRF keys, passwords) also becomes a recipient; with
  nothing loaded, only the public keys. "Load X-Wing key" (one touch) or Authenticate loads the key that
  decrypts, and a whole encrypted Markdown file can be pasted as ciphertext.
- With `--recipients`, new blocks always get a header of their own (about 1.6 KB of base64 per recipient
  and run). Existing blocks stay as they are. An existing header is never reused on the strength of an
  X-Wing key: whoever has the public keys could have planted it, to read what is added.
- A reader removed from `recipients.txt` can't read what is encrypted afterwards, but still everything
  before, until you [rotate](#rotate-keys-and-remove-readers).
- Anyone with the public keys can encrypt, so a readable texcret doesn't prove who wrote it.
- Lose a credential and its key is gone: enroll at least two. The key has no epochs: if it ever leaks,
  everything encrypted for it, before and after, is readable.

### Load secrets

Loading secrets for specific origin is possible only in browser at a page from that origin.
The CLI tool starts a transient web-server on https://localhost:8443, and
opens browser pointing to a special bridge page that should be hosted on the origin. It looks like the demo page.
On this bridge page you can load your secret(s): authenticate using platform passkeys, yubikeys or passwords.
Then all these secrets are self-encrypted and sent to CLI locally via https://localhost:8443.
CLI tool will store them (encrypted) as *texcret* in *~/.config/texcrets/secrets.json*.

The command to load the secrets is this:

    texcret load-secrets --origin https://texcret.aleksandr.vin

Check help for options (`--bridge-base-path` if the bridge isn't at the root of the origin). You'll need cert
and key for the local server, see *Running locally* section above in this documentation.

Beware that bridge page will self-encrypt secrets, so to use them you'll need a password: an extra one you
loaded on the bridge page before sending secrets back to the CLI, which you then provide to the commands that
use these secrets. You can also force excluding that password from use in encryption/decryption with
`--no-arg-passwords`.

The bridge page sends the epoch keys of the requested epochs (`--epoch`, repeatable), never anything a
credential could be rebuilt from, plus the loaded passwords and any legacy largeBlob secrets. All of it
is encrypted with the loaded passwords only, so it needs one, and it is only sent to this computer.

### Use a security key directly

With a security key plugged in over USB, no bridge page and no stored secrets are needed:

    texcret texcret --security-key --origin https://aleksandr.vin --in-file docs.md
    texcret detexcret --security-key --origin https://aleksandr.vin --in-file docs.md

It uses the PRF credentials registered on a page of that origin (RP ID = the host name, or `--rp-id`) and asks
for the key's PIN and a touch. If secrets are stored for the origin too, they must open (give their password, or
`--no-force-secrets` to leave them out). On Windows, run it as administrator. `encrypt` and `decrypt` take the
option too.

To check it with a real key:

1. Open the bridge or demo page on the origin, **Register key** on the security key (not a platform
   passkey), and encrypt something. Save the ciphertext: `base64 -d > t.enc`.
2. `texcret decrypt --security-key --origin https://<host> --no-force-secrets t.enc` must ask for the PIN
   and a touch, and write the plaintext.
3. `echo hi > t2 && texcret encrypt --security-key --origin https://<host> t2`, then paste
   `base64 < t2.enc` into the page's ciphertext field, **Authenticate** and decrypt.
4. Repeat 2 with a different key plugged in: it must refuse.

### List secrets

Once you loaded secrets, you can list them with:

    texcret list-secrets --origin https://texcret.aleksandr.vin

### Encrypt files locally

Encryption is done with:

    texcret encrypt --origin https://texcret.aleksandr.vin --password - file.tar.gz

Which will create a *file.tar.gz.enc*, for the secrets stored for the origin; the password opens them. To use
a password itself, see [A passphrase recipient](SECURITY.md#a-passphrase-recipient-and-recovering-with-it).

### Decrypt files locally

Decryption is done with:

    texcret decrypt --origin https://texcret.aleksandr.vin --password - file.tar.gz.enc

### Create *texcrets* in files

You markup blocks that you wish to encrypt like:

```
{% texcret %}
This text must be secured
{% endtexcret %}
```

Then you run:

    texcret texcret --origin https://texcret.aleksandr.vin --password - --in-file docs.md

It will replace markup blocks with *texcret* blocks, see next section on how to *detexcret* them back.

By default all blocks of a file share one *document header*: a *texcret* block placed before the
first block that holds the recipients once, plus a signed list of the file's blocks. That keeps each
block small, and a reader notices blocks that were swapped in from another file, restored from an
older version, or deleted. Running `texcret texcret` again on a file that already has a header adds
the new blocks to it (the loaded secrets/passwords must open it).

Use `--per-block` to make every block self-contained (its own recipients, can be copied to another
file on its own):

    texcret texcret --per-block --origin https://texcret.aleksandr.vin --password - --in-file docs.md

The byte format is described in [FORMAT.md](FORMAT.md). Files and blocks written before v3 (`WUtMQjIA…`)
still decrypt; everything new is written as v3 (`VFhDMwAA…`).

### *Detexcret* blocks like

*Texcret* blocks like:

```
[Texcret start]: #

WUtMQjIASxrk8R5NUTHg7sJ1AAMtLS0AAeaug2XOZ6mnjZl0CtI81+T7mHVkuuSy2lhelYkAMBD+OGpmXUKBfWGeEhGefz5yS4mAmqs1oNlDYAtprzAQn3RdaxITBoIWsbQGc/6m1FBQ+Hfd2EmZsChHeHy3HQvyNAx6yjPBMJeTRSm7tnXa/FfCZ/OcSxhGzH0=

[Texcret end]: #
```

Can be *detexcreted* with reverse call:

    texcret detexcret --origin https://texcret.aleksandr.vin --password - --in-file docs.md

That should render the original file.

### Keep the epoch and recipients in `texcret.toml`

```toml
epoch = 2
recipients = "recipients.txt"   # relative to this file
```

`texcret`, `encrypt`, `rotate` and `load-secrets` (epoch only) read it from the current directory, or
from a directory above within the same git repository, and print its path. The directory you run in
counts, not where the files are, so use `--no-config` in a checkout you don't trust. One that belongs to
another user (it, its recipients file, or the `.git` above you; also under `sudo`, and in CI containers that
run as another user) is refused unless named with `--config`. `--epoch` and `--recipients`
win over it, `--config FILE` picks another, `--no-config` ignores it. Anything unknown in it is an error.
Like `recipients.txt`, **it decides who can read**: review changes to it.

Pages don't read it: set `Texcret.epoch` to the same number where a page encrypts.

### Rotate keys and remove readers

`texcret rotate` decrypts texcreted blocks (or files from `encrypt`) with what you have loaded and
encrypts them again under new keys, for the current recipients and epoch. Plaintext stays in memory.

    texcret rotate --dry-run docs/*.md                     # who can read what; opens nothing
    texcret rotate --security-key --origin https://aleksandr.vin --in-file docs/*.md

To remove a reader:

| Reader's recipient | Do this, then rotate |
|---|---|
| public key | delete the line from `recipients.txt` |
| PRF credential | `--exclude-credential <hash>` (from `--dry-run`) if it is loaded, else just leave it out; bump `epoch` if one of its keys may have leaked; `load-secrets` again without it |
| password | `--old-password -` for the old one (it decrypts, and is never a recipient), with the new one loaded; `load-secrets` again without it |

- **With a recipients file, only its keys get in.** Loaded PRF keys and passwords then only decrypt, so
  a recipient you are removing doesn't come back; `--with-loaded` adds them.
- Without one, the recipients are the loaded PRF keys of the current epoch and the passwords. **Load every
  credential that should stay** (a second security key too). Only one key can be plugged in at a time, so
  for several, use public keys. Rotate lists each recipient that is gone ("No longer readable by").
- With `--password` or `--security-key`, `texcret` and `encrypt` (and the `texcret` pre-commit hook) add what
  is loaded even with a recipients file. So a reader left in the stored secrets would come back in new blocks.
- `--old-password` and `--exclude-credential` stop everything if they match nothing (a typo); `--dry-run`
  doesn't check them. Old passwords are always asked for, never taken from the pinentry cache.
- A file is rotated completely or not at all. It stays as it is, and the exit code is 13, if something in
  it doesn't open, was modified, or is missing from its document header (`--accept-missing` if you deleted
  blocks on purpose), or if what you loaded couldn't open the result with the same content (`--allow-lockout` skips
  that check). Also if it finds texcreted data outside of complete blocks, such as built HTML, which rotate
  can't handle (rebuild the site instead). That check is a heuristic.
- v3 self-contained blocks stay so; all others, v2 and separate batches included, end up under one document
  header. `--per-block` and `--per-document` choose one layout. So blocks of one file that had different
  readers all get the same ones; "Newly readable by" lists who gains something. Text outside blocks doesn't change.
- Rotate trusts what it can open. Anyone can encrypt for your public keys, and a whole old document (header
  and blocks) put back from history opens too. Review the file's history first.
- Recipients in the lists are read from the file and not proof: keys and credentials are shown by ID,
  passwords and largeBlob secrets only counted.
- Rotate doesn't touch a security key, so a credential itself isn't changed. X-Wing keys have no epoch:
  if one leaks, enroll a new credential and remove the old line.

### What rotation can't do

**Ciphertext that someone already copied can't be revoked.** A removed reader, or whoever gets their key,
can open every old copy forever: git history, a clone, a web archive, a search cache, a backup. Rotation
protects only copies made after it. If the content itself was the secret (a password, a token), change
that instead.

- An epoch key opens the content of that epoch, so one leaked key (or a session that was compromised, if
  it asked for no other epoch) doesn't open other epochs. A script running on the origin can ask for any
  epoch while you sign in, see above.
- An offline reader needs no server, so there is nothing to switch off. Real revocation needs a server that
  releases keys, which texcret doesn't have.

So keep old ciphertext from spreading:

- Keep the source repository private, with its history, and publish only the built site, for example from CI
  as a [GitHub Pages
  artifact](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages)
  instead of a `gh-pages` branch, which keeps every old version. (Pages from a private repository depend on
  your GitHub plan. Check mirrors, forks and CI artifacts and logs too.)
- Put `<meta name="robots" content="noarchive">` on pages with texcrets. It is a request, and a weak one:
  Google dropped it in 2024 with its cached pages, Bing uses it to keep content out of its AI answers, and the
  Internet Archive doesn't say that it follows it. `noindex` keeps the page out of search results altogether.
- Ask the Internet Archive to exclude the site by mail to info@archive.org, with the URLs and period. It
  stopped relying on `robots.txt` [in
  2017](https://blog.archive.org/2017/04/17/robots-txt-meant-for-search-engines-dont-work-well-for-web-archives/).
  Others (archive.today, Common Crawl, scrapers) have their own rules or none.

## Protecting the page

Whatever script runs on the page when you decrypt can read the result, and can use a security key you touch for it.
So the page must run nothing else:

- **Content-Security-Policy** (CSP): the policy above lets only texcret's scripts run, and blocks the usual
  ways to send data elsewhere. It can't stop a script that runs anyway from opening another page with the text
  in its URL. Add only what your page needs. `'wasm-unsafe-eval'` is for Argon2id; it doesn't allow
  JavaScript's `eval`. The `<meta>` must come before any script. If you can set HTTP headers, send the policy
  as one too, with `frame-ancestors 'none'`, which a `<meta>` can't express.
- **Trusted Types** (the last two directives) keep strings from becoming scripts, in browsers that have them; others
  ignore them.
- **Checks in `texcret.js`**: it refuses to load keys, encrypt or decrypt if the page isn't secure (HTTPS), is inside
  a frame, or, with `data-texcret-origin` (a list separated by spaces), is on another origin. Archives that rewrite
  scripts can get around that.
- **Early references**: it takes the browser's crypto and WebAuthn functions when it loads, so that a later script
  can't replace them. That needs it to be the first script and not deferred.

The last two are only a second line: without a CSP, a script on the page can undo them, or remove `texcret.js`
altogether. They also don't help if the page itself is replaced. The pages on https://texcret.aleksandr.vin
itself (demo, bridge, enrollment) are not signed, and change with every deploy: host your own copy if that
matters. Out of scope are browser extensions that can access the page, and a compromised browser or operating
system: use a clean browser profile, without extensions, for texcrets that matter.

### Verifying a release

Each version has a `manifest.json` with the SHA-384 of every file, signed with an SSH key. The private key is
in the Secure Enclave of the maintainer's computer ([Secretive](https://secretive.dev)), not in CI, and can't
be copied. The public key is in `allowed_signers` in this repository. Whoever controls the repository can
change it and deploy, so get it once, compare it with another source if you can, and keep your copy: that is
what later releases have to match.

    V=X.Y.Z; B=https://texcret.aleksandr.vin/v$V
    curl -fO $B/manifest.json -fO $B/manifest.json.sig
    ssh-keygen -Y verify -f allowed_signers -I texcret-release -n texcret-release -s manifest.json.sig < manifest.json
    grep -E '"version"|"texcret.js"' manifest.json
    curl -f $B/texcret.js | openssl dgst -sha384 -binary | base64

`allowed_signers` is your copy. The version must be the one you asked for (an old release has a valid
signature too), the two hashes must be the same, and equal to the `integrity` on your page. That covers the
libraries too: `texcret.js` has their hashes. It shows nothing about what the server sends to others, so let
`integrity` check it on every load. The signature (ECDSA P-256) isn't post-quantum: it proves something only
while nobody can break that. ML-DSA should replace it once OpenSSH has it.

## Development

Run both test suites (Python and JS check the same vectors in `tests/vectors/`, which keeps them byte-compatible):

    uv run pytest
    npm test        # Node ≥ 22, no dependencies to install
    npm run test:browser   # WebAuthn PRF in real Chrome with a virtual authenticator (not in CI)

`tests/vectors/v3.json` and `tests/vectors/v2.json` hold deterministic ciphertexts built by the
Python code (`tests/vectors/generate_v3.py`, `generate_v2.py`). The JS suite loads `public/texcret.js`
as is, decrypts every vector, and re-encrypts the v3 sealed ones with the same randomness to get the
same bytes (v2 is read-only now). A test fails if a committed file differs from what its generator
produces, so only regenerate on purpose:

    uv run python tests/vectors/generate_v3.py

The browser's Argon2id ([hash-wasm](https://github.com/Daninet/hash-wasm)), password strength
([zxcvbn-ts](https://github.com/zxcvbn-ts/zxcvbn)) and wordlist are vendored in `public/vendor/`
(versions in the folder names, licenses next to them). Each file is the upstream file inside a
one-line wrapper that keeps it off the page's globals and AMD loader. `texcret.js` loads them from
next to itself (or `Texcret.vendorBase`), pinned by Subresource Integrity (`Texcret.VENDOR`): Argon2
with the page, so passwords work offline, and the rest on first use or `Texcret.preload()`. The tests
check the pins, and that unwrapped files match the recorded upstream hashes. To update one, wrap the
file from the npm tarball (`npm pack <name>@<version>`) the same way, then update its path and hash in
`Texcret.VENDOR` (`openssl dgst -sha384 -binary <file> | base64`) and the upstream hash in
`tests/js/passwords.test.mjs`.

X-Wing (`public/vendor/noble-post-quantum-0.7.1/`) is bundled from pinned npm versions by
`tools/vendor_xwing.sh`, and checked against the draft's test vectors like the Python one.

Pages that embed `texcret.js` from another origin need it served with CORS (GitHub Pages does, and so must
texcret.aleksandr.vin). Pages opened from `file://` can't load their scripts under the Content-Security-Policy;
serve them over HTTP(S).

The pages have no inline scripts or styles, and a Content-Security-Policy each; `tests/python/test_release.py` and
the browser tests check that. The README's hash, `public/manifest.json` and the versions belong to the last release.

CI runs both suites on Gitea (`.gitea/workflows/ci.yml`).

### Releasing

Once, create a key in Secretive, only for this and with "require authentication", and save its public key as
`~/.ssh/texcret-release.pub`. Then commit what this writes:

    echo "texcret-release namespaces=\"texcret-release\" $(cut -d' ' -f1,2 ~/.ssh/texcret-release.pub)" >> allowed_signers

`ssh-keygen` finds Secretive only through `SSH_AUTH_SOCK` (it ignores `IdentityAgent` in `~/.ssh/config`), so put this
before the signing command in step 2, if it isn't set:

    SSH_AUTH_SOCK=~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh

For each release:

1. Set the version in `pyproject.toml`, run `uv lock`, then `uv run python tools/release.py prepare`. It puts the
   version into `texcret.js`, the version and hash into this README, and writes `public/manifest.json` and a line
   in `releases.txt`.
2. Sign it with the command `prepare` prints, run `uv run python tools/release.py check`, and commit everything,
   `manifest.json.sig` included.
3. Release the CLI, then tag the merged commit `X.Y.Z`. Never move a released tag: pages that embed it would break.
4. Pushing the tag deploys that tag's pages to https://texcret.aleksandr.vin, not main's
   (`.gitea/workflows/site.yml` starts the build in the `texcret-site` repository, which runs
   `tools/release.py site` in a checkout of the tag; to deploy a tag again, run the workflow by hand with it). It
   publishes `texcret.js` and `vendor/` of every release in `releases.txt` at `/vX.Y.Z/`, and the tag's pages at
   the root. It stops if a tag, signature, hash or version is missing or wrong. These checks are against
   mistakes; whoever can change this repository can change them. `texcret-site` refuses a `texcret.js` without
   `data-texcret-rp-id`, so the first deploy is that of the first release that has it.
5. Only once that is live, `gh workflow run static.yml`: it publishes the releases at https://aleksandr.vin/texcret/
   too, and replaces its pages with ones that send to the new site.
6. `uv run python tools/release.py dev <next version>`. Until then, CI refuses any change to the released files.

To take a bad release down (pages that embed it stop working), or to give up one that was prepared but never
tagged, run `uv run python tools/release.py withdraw X.Y.Z`, then `dev <next version>` if it was the last one,
commit and deploy. The root of the site has the current `texcret.js`, so fix that too.

The key can't be backed up. For a new one (another Mac), add its line to `allowed_signers` and keep the old
line, so that older releases still verify; if the old key was misused, remove its line and withdraw its
releases. Don't put `valid-before` on an old line: old releases would stop verifying.
