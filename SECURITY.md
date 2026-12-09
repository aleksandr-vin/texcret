# Security

What texcret protects, against whom, and what it doesn't. The byte format is in [FORMAT.md](FORMAT.md), and
how to use it in the [README](README.md).

Texcret has not been audited by anyone independent. X-Wing is an Internet-Draft, not yet an RFC.

To report a problem, open an issue on [GitHub](https://github.com/aleksandr-vin/texcret/issues). If it can be
exploited, leave the details out and ask for a private channel.

## What is protected

- **The text of texcrets and the content of encrypted files**: AES-256-GCM, readable only with a key or password of
  one of its recipients. Ciphertext is meant to be public.
- **The bytes of each v3 object, against outsiders**: if one changes, or a recipient is moved or retyped, it
  doesn't open. (In the old v2 format only the ciphertext is protected, not the header.)
- **Which blocks belong to a document**, for blocks that share a document header (what `texcret texcret`
  writes unless told otherwise): one copied from another document, or an older version of one, doesn't open. A
  deleted one gives a warning, and stops `texcret rotate`. Their order isn't protected, nor that each is there
  only once.
- **Keys of other epochs**, if an epoch key leaks. This is only about PRF recipients: an **X-Wing key has no
  epochs**. If its seed leaks, everything ever encrypted for that public key is readable, and a new epoch
  changes nothing: enroll a new credential, replace the line in `recipients.txt`, and rotate.

**Sealed texcrets are not bound to a place**: that is everything the pages encrypt, `--per-block`, and
encrypted files. Whoever can change the text around them can swap, move, copy or delete them, or put an old
one back, and each still opens without a warning.

Not protected, and visible to anyone who has the ciphertext:

- that there is a texcret, its length, and the number and kinds of its recipients;
- which recipients are the same in different texcrets: credential hashes and public key IDs don't change. They don't
  name a person, but `recipients.txt` does if it has labels;
- epoch numbers, KDF parameters, document and block IDs, and when and how often the file changes (git);
- **the file name** given to `texcret encrypt` (it is authenticated, not encrypted).

## Where keys are

| What | Where | Protected by |
|---|---|---|
| PRF credential | security key, or passkey provider | the hardware and its PIN, or the provider's account and devices |
| Epoch keys, in a page | memory, non-extractable (on the bridge page also raw) | dropped when the page is hidden or closed |
| X-Wing secret key | derived from the credential each time; raw in memory | the same; never stored or sent by the bridge |
| largeBlob secrets (legacy) | raw in a page's memory, **not** dropped when it is hidden; sent by the bridge | Forget everything, the end of a Decretex, or closing the page |
| Passwords | your head, a password manager, paper; in a page, memory, as for largeBlob secrets | their strength |
| Secrets loaded into the CLI: epoch keys, largeBlob secrets and **the passwords loaded on the bridge** | `~/.config/texcrets/secrets.json` (mode 0600), until you replace or delete it | encrypted with those passwords (Argon2id): the weakest one opens all of it, without the security key (they had to pass the strength check) |
| CLI passwords | pinentry's cache, if it has one (`--no-allow-external-password-cache`) | the operating system's keychain |
| Plaintext | the page while it is shown; files after `detexcret` or `decrypt` | nothing: it is yours to look after |

Neither JavaScript nor Python can be relied on to erase memory. What is overwritten is only what we know of.
A password given as a command-line argument can be seen by other processes and in the shell's history: use `-`.

## Attackers

### Scrapers, archives, anyone with a copy of the ciphertext

They can keep it forever and work on it offline. Nothing is rate-limited.

- With PRF or public-key recipients only, they have to break the cryptography, the authenticator, or a passkey
  provider's account.
- **With a password recipient they can guess.** Each guess costs an Argon2id run (64 MiB, 3 passes); PBKDF2
  (200,000 iterations) in texcrets from before that. Weak passwords are refused when encrypting, as far as
  zxcvbn can tell, unless `--allow-weak-password` is given. Blocks added to a document keep its old password
  recipients, with a warning if they are PBKDF2. One guessable password recipient undoes all the others.
- **Nothing can be revoked.** `texcret rotate` protects only copies made after it. See
  [What rotation can't do](README.md#what-rotation-cant-do).

They can also publish a changed copy of your page, and ask you to open it. WebAuthn keys work only for the host they
were made for (and its subdomains), but a password typed there is theirs.

### Scripts on the page, or a replaced page

A script on the page while you decrypt reads the plaintext, and while you sign in it can ask for **any epoch
key or the X-Wing seed** with the same touch: the PRF inputs are public. That also holds for any page that may
use the same RP ID: pages of the same host and of its subdomains. Epochs don't help against it.

The page's Content-Security-Policy, Trusted Types, Subresource Integrity, and the checks in `texcret.js` make
it hard to get a script in. They don't help if the page itself is replaced, by whoever controls the host, its
DNS or its repository, or by a TLS interceptor your device trusts. See [Protecting the
page](README.md#protecting-the-page).

- Don't put other applications, or user content, on an origin (or RP ID) that has texcrets.
- Signed releases and `integrity` protect pages that embed a version of `texcret.js`. The pages on
  texcret.aleksandr.vin are not signed.
- The site's credentials have the RP ID aleksandr.vin (`data-texcret-rp-id`, kept from when it was at
  aleksandr.vin/texcret), so a page on aleksandr.vin or on any of its subdomains can ask for them, not only one
  on texcret.aleksandr.vin.

### People who can change the source

- **Whoever can change `recipients.txt` or `texcret.toml` decides who reads what is encrypted next.** Review
  changes like code, and pin `--recipients-fingerprint` where they can't change it.
- **A public key can be swapped on its way to `recipients.txt`.** Compare the key ID with its owner over
  another channel.
- Anyone with your public keys can encrypt for you. A texcret that opens doesn't prove who wrote it.
- Any recipient can write a valid new version of a document: its tag is a MAC, not a signature.
- A whole file, a whole document in it, or a sealed texcret can be deleted or put back to an older version
  unnoticed. Use signed commits if that matters.
- A hostile texcret can cost time: limits are per object, and a page can have many. One with a copied
  credential hash can use up the 8 epochs that are read at once.

### A stolen or lost device

- **Security key:** the thief needs its PIN (at most 8 tries, then it has to be reset, which destroys the
  credentials). Remove it as a recipient and rotate; that doesn't reach copies made before.
- **Laptop, locked, disk encrypted:** nothing beyond that encryption.
- **Laptop, with access to the files:** `secrets.json` can be attacked offline like any password recipient,
  and what you detexcreted is there in plain, also in editor backups, swap, and Time Machine. Browsers may
  keep what is in a text box (session restore, spell-check services), and so does the clipboard.
- **Laptop, unlocked with a session open:** what is on the screen, cached passwords, and an open page: hiding
  it drops PRF and X-Wing keys, but not passwords or text that is already shown. Reload or close it.
- **A synced passkey's account** (iCloud, Google) taken over: the credential with it, so everything encrypted for it.

### Whoever owns the domain next

Browsers give a credential's keys to whoever serves its host name. A new owner of the domain, with a page you
open and a few touches, gets every epoch key and the X-Wing seed, for all the ciphertext they have kept. Keep
the domain, or rotate to other credentials first; copies made before stay at risk. For the site's credentials
that domain is aleksandr.vin, with all its subdomains.

### A compromised device or browser

Out of scope: malware, a malicious browser, and **browser extensions that can read the page** see what you see.
Use a separate browser profile without extensions, and a device you trust.

Some browsers compute a wrong PRF key for security keys; see
[the list](README.md#browsers-that-get-security-keys-wrong). That is a question of access, not of confidentiality.

## A future quantum computer

Ciphertext that is public today can be stored and attacked later, so it has to hold up now.

| Part | Against a quantum computer |
|---|---|
| AES-256-GCM, HKDF and HMAC-SHA256 | fine: Grover's algorithm leaves about 128 bits, and is hard to run in parallel |
| PRF: on security keys HMAC-SHA256 with a random 32-byte secret (CTAP `hmac-secret`); passkey providers may do it otherwise | fine, as above |
| X-Wing recipients | ML-KEM-768 and X25519 together. A quantum computer breaks X25519, so this rests on ML-KEM; X25519 is there in case ML-KEM turns out to be weak today |
| Argon2id | no known shortcut beyond Grover, which needs 64 MiB of quantum memory per try |
| Passwords | in theory, half their bits. 6 words (77 bits) are plenty against today's attackers; for text that has to stay secret for decades take `texcret gen-passphrase --words 10` (129 bits) |
| Release signatures (ECDSA P-256) | broken then, but they only matter when they are checked |
| TLS to a public page, WebAuthn signatures | the same: an attacker then, not a recording from now, is what threatens them. What is private and sent over TLS (a push to a private repository) is another matter |

**The channel between browser and authenticator isn't post-quantum.** A browser and a security key or phone
agree on a key with ECDH on P-256, to protect the PIN, the PRF inputs and **the PRF results** ([CTAP
2.3](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html),
PIN/UV auth protocols 1 and 2). Whoever records that exchange now could compute the keys later:

- **USB, NFC:** they have to record it on the wire or from very near.
- **A passkey on the device itself** (Touch ID, Windows Hello): nothing leaves the device.
- **A phone through a QR code ("hybrid"):** usually goes through a relay on the internet. That tunnel also
  uses P-256, and mixes in a secret from the QR code and a Bluetooth message. So a recording of the network
  alone isn't enough, as long as nobody has the QR code or, for a linked phone, the link secret, which
  computers store and may sync. It is still the weakest of the three.

So for secrets that have to last, use a security key over USB or NFC, or a passkey on the device. A synced passkey is
also only as post-quantum as its provider's synchronization.

## So as not to lose access

There is no recovery service and no master key. If every recipient is lost, so is the content.

- **At least two authenticators** as recipients, kept in different places. Two credentials on the same
  security key are one. Resetting FIDO on a key destroys them all.
- **Or a strong passphrase recipient, kept offline**: generated (`texcret gen-passphrase`), on paper, never
  stored on a computer. It is the only one that works without the host name and without special hardware, and
  the only one that can be guessed, so don't invent it yourself. Write it as it is printed (ASCII): passwords
  are compared byte by byte, and an `é` can be typed in two ways. The commands are below.
- **The origin is part of the key.** PRF credentials work only for the host name (RP ID) they were made for. A
  security key also works over USB with the CLI and `--origin`. Otherwise, to use them without the real site,
  serve a copy of the pages from your own computer under that host name (a line in the hosts file, and a
  certificate for it from `mkcert <host name>`, see [Running locally](README.md#running-locally)). Remove the
  line and mkcert's CA (`mkcert -uninstall`) afterwards: that CA can sign for any site.
- A platform passkey can disappear with the account or the device. Don't rely on one kind only.
- Test it: open something with each recipient, and again after each rotation. `texcret rotate --dry-run` lists
  the recipients, as the file claims them: only opening proves it.
- Keep a copy of the texcret release you use, with the packages in `uv.lock` (or the pages, with `vendor/`).
  The format is documented, and old formats still open.

### A passphrase recipient, and recovering with it

`--arg-passwords` makes the given passwords themselves recipients (without it, they only open the stored secrets).
`--no-allow-external-password-cache` keeps the passphrase out of the keychain, and a cached password out of its place.

With secrets stored for the origin, give the password that opens them first and then the passphrase. Both become
recipients, besides the stored secrets:

    texcret encrypt --arg-passwords --no-allow-external-password-cache --password - --password - file.txt
    texcret texcret --arg-passwords --no-allow-external-password-cache --password - --password - --in-file docs.md

**Don't add `--no-force-secrets` there**: a mistyped password would then leave the stored secrets out, and become a
recipient itself. It is for when nothing is stored, and then these encrypt for the passphrase only:

    texcret encrypt --arg-passwords --no-force-secrets --no-allow-external-password-cache --password - file.txt
    texcret texcret --arg-passwords --no-force-secrets --no-allow-external-password-cache --password - --in-file docs.md

Blocks added to a document keep its recipients; to change them, `texcret rotate` the file. The passphrase is asked for
only once, so check it: `texcret rotate --dry-run` lists the recipients, and recover once before you rely on it.

To recover on a new computer, with nothing but the passphrase:

    texcret decrypt --arg-passwords --no-force-secrets --no-allow-external-password-cache --password - file.txt.enc
    texcret detexcret --arg-passwords --no-force-secrets --no-allow-external-password-cache --password - --in-file docs.md

In a browser, any copy of `index.html` over HTTPS or localhost does: type the passphrase twice, **Load secret from
password**, paste the text (for an encrypted file, what `base64 < file.txt.enc` prints), decrypt. Binary files need
the CLI.

## Decisions

- **Password recipients stay**, with a strength check, because they are the simplest recovery. They are never added by
  themselves.
- **largeBlob (v2, and type 0x00) is read-only.** Reading it stays until it is announced otherwise.
- **PBKDF2 is read-only** too. `texcret rotate` replaces it.
- **No sender authentication**: public-key recipients give confidentiality only.
