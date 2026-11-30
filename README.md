# Texcret — from Tex(t Se)cret

PoC for the encryption/decryption happenning on web page. No server communication, no OS communication.

Page loads from server with encrypted payload. Then device can go offline.
User authenticates **ON THE PAGE** with Yubikey: no remote calls to servers are made.
Page reads a secret key from the Yubikey credentials (securely stored on Yubikey per registered credential:
User x Relying Party x Page Origin) and decrypts the payload on the page.
When user wants to hide page payload again, they refresh or close the page.

## Live demo

Go to [https://aleksandr.vin/texcret/demo.html](https://aleksandr.vin/texcret/demo.html) for live demo.

## Usage

To encrypt texts we'll need secrets. Secrets are loaded **ON THE PAGE** from
Yubikey [largeBlob](https://github.com/w3c/webauthn/wiki/Explainer:-WebAuthn-Large-Blob-Extension), passkey or password.

The result cipertexts are called _**texcrets**_. You can load many secrets before encrypting,
then it will be possible to read the resulting *texcret* with any of the secret.

To decrypt *texcrets* you need to load at least one of the secrets.

You can place your *texcrets* anywhere on your HTML page. Add then to the end of your page this line:

```html
<script defer src="https://aleksandr.vin/texcret/texcret.js" onload="Texcret.magic();"></script>
```

And when page loads, perform this click pattern on any *texcret*: *dblclick - click - dblclick*. And magic will happen ! 🪄

Want to encrypt/decrypt or _texcret/detexcret_ files from CLI? — Possible, see below.

## Secrets providers

All secrets except passwords are bond to origin of the page, works in secure context (over HTTPS). So you'll need to register key from the same origin, which
you plan to use them.

### Yubikey

You'll need Yubikey 5C NFC with fw 5.7+, which support largeBlobs.

You can check for support with something like this:

    brew install libfido2
    fido2-token -L
    fido2-token -I ioreg://4337239362 | grep largeBlobs

You want to see smth. like:

```
options: ... largeBlobs ...
```

Then Yubikey supports FIDO2 CTAP 2.1 features (✅ firmware ≥ 5.7).

### Passkey

If you don't have a Yubikey that supports largeBlobs, you can use platform's passkey.

**NOTE that iOS will share passkey to your devices via iCloud.**

### Password

If you want you can use password as well. Read this first:

**A password recipient can be attacked offline, forever.** Anyone who gets a copy of a texcret (a
published page, a backup, a leaked file) can guess passwords on their own hardware, at their own
pace, for as long as they like. Nothing rate-limits them and the ciphertext never changes. Argon2id
(64 MiB, 3 passes per guess) makes each guess expensive, but a guessable password is still
guessable. For anything important use a largeBlob/passkey secret instead, or in addition (the
planned WebAuthn PRF and public-key recipients, #5 and #6, are the better long-term options).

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

Also can be handy to trust that CA on your iPhone (for development and home use). Send *rootCA.pem* to your iPhone from:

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

If you want to access a demo page (same as live demo [https://aleksandr.vin/texcret/demo.html](https://aleksandr.vin/texcret/demo.html)),
you can add `demo.html` to the url that was opened when `./web.sh` was started.

## CLI

There is a handy cli tool, that can do many ways of encryption-decryption.

Installing is simple with uv:

    uv tool install git+https://github.com/aleksandr-vin/texcret.git@stable

It will need secrets to operate, so let's start with this.

### Load secrets

Loading secrets for specific origin is possible only in browser at a page from that origin.
The CLI tool starts a transient web-server on https://localhost:8443, and
opens browser pointing to a special bridge page that should be hosted on the origin. It looks like the demo page.
On this bridge page you can load your secret(s): authenticate using platform passkeys, yubikeys or passwords.
Then all these secrets are self-encrypted and sent to CLI locally via https://localhost:8443.
CLI tool will store them (encrypted) as *texcret* in *~/.config/texcrets/secrets.json*.

The command to load the secrets is this:

    texcret load-secrets --origin https://aleksandr.vin --bridge-base-path /texcret

Check help for options. You'll need cert and key for the local server, see *Running locally* section above in this documentation.

Beware that bridge page will self-encrypt secrets, so to use them you'll need to posess at lease one secret.
That could be an extra one password you loaded on the bridge page before sending secrets to back CLI and then you provide this exact password for the commands that use these secrets.
You can also force excluding that password from use in encryption/decryption with `--no-arg-passwords`.

### List secrets

Once you loaded secrets, you can list them with:

    texcret list-secrets --origin https://aleksandr.vin

### Encrypt files locally

Encryption is done with:

    texcret encrypt --origin https://aleksandr.vin --password - file.tar.gz

Which will create a *file.tar.gz.enc*.

### Decrypt files locally

Decryption is done with:

    texcret decrypt --origin https://aleksandr.vin --password - file.tar.gz.enc

### Create *texcrets* in files

You markup blocks that you wish to encrypt like:

```
{% texcret %}
This text must be secured
{% endtexcret %}
```

Then you run:

    texcret texcret --origin https://aleksandr.vin --password - --in-file docs.md

It will replace markup blocks with *texcret* blocks, see next section on how to *detexcret* them back.

By default all blocks of a file share one *document header*: a *texcret* block placed before the
first block that holds the recipients once, plus a signed list of the file's blocks. That keeps each
block small, and a reader notices blocks that were swapped in from another file, restored from an
older version, or deleted. Running `texcret texcret` again on a file that already has a header adds
the new blocks to it (the loaded secrets/passwords must open it).

Use `--per-block` to make every block self-contained (its own recipients, can be copied to another
file on its own):

    texcret texcret --per-block --origin https://aleksandr.vin --password - --in-file docs.md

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

    texcret detexcret --origin https://aleksandr.vin --password - --in-file docs.md

That should render the original file.

## Development

Run both test suites (Python and JS check the same vectors in `tests/vectors/`, which keeps them byte-compatible):

    uv run pytest
    npm test        # Node ≥ 22, no dependencies to install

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

Pages that embed `texcret.js` from another origin need it served with CORS (GitHub Pages does), and a
Content-Security-Policy, if any, must allow `'wasm-unsafe-eval'` for Argon2id. Pages opened from
`file://` can't load Argon2id; serve them over HTTP(S).

CI runs both suites on Gitea (`.gitea/workflows/ci.yml`).
