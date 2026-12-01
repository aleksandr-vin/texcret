# Security

What texcret protects, against whom, and what it doesn't. The byte format is in [FORMAT.md](FORMAT.md), and
how to use it in the [README](README.md).

Texcret has not been audited by anyone independent. X-Wing is an Internet-Draft, not yet an RFC.

To report a problem, open an issue on [GitHub](https://github.com/aleksandr-vin/texcret/issues). If it can be
exploited, leave the details out and ask for a private channel.

## What is protected

- **The text of texcrets and the content of encrypted files**: AES-256-GCM, readable only with a key or password of
  one of its recipients. Ciphertext is meant to be public.
- **Its integrity, against outsiders**: changing a byte of a v3 object, moving or retyping a recipient, or
  copying a block from another document or an older version of it makes it fail to open. A deleted block gives
  a warning, or stops `texcret rotate`. (The old v2 format only protects the ciphertext itself.)
- **Keys of other epochs**, if an epoch key leaks.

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
| Passwords | your head, a password manager, paper; in a page, memory until forgotten | their strength |
| Secrets loaded into the CLI | `~/.config/texcrets/secrets.json` (mode 0600) | encrypted with a password (Argon2id) |
| CLI passwords | pinentry's cache, if it has one (`--no-allow-external-password-cache`) | the operating system's keychain |
| Plaintext | the page while it is shown; files after `detexcret` or `decrypt` | nothing: it is yours to look after |

Neither JavaScript nor Python can be relied on to erase memory. What is overwritten is only what we know of.
A password given as a command-line argument can be seen by other processes and in the shell's history: use `-`.

## Attackers

### Scrapers, archives, anyone with a copy of the ciphertext

They can keep it forever and work on it offline. Nothing is rate-limited.

- With PRF or public-key recipients only, they have to break AES-256 or the key agreement.
- **With a password recipient they can guess.** Each guess costs an Argon2id run (64 MiB, 3 passes); PBKDF2 (200,000
  iterations) in texcrets from before that. Weak passwords are refused when encrypting, as far as zxcvbn can tell. One
  guessable password recipient undoes all the others.
- **Nothing can be revoked.** `texcret rotate` protects only copies made after it. See
  [What rotation can't do](README.md#what-rotation-cant-do).

They can also publish a changed copy of your page, and ask you to open it. WebAuthn keys work only on the
origin they were made for, but a password typed there is theirs.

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
  aleksandr.vin are not signed.

### People who can change the source

- **Whoever can change `recipients.txt` or `texcret.toml` decides who reads what is encrypted next.** Review
  changes like code, and pin `--recipients-fingerprint` where they can't change it.
- Anyone with your public keys can encrypt for you. A texcret that opens doesn't prove who wrote it.
- Any recipient can write a valid new version of a document: its tag is a MAC, not a signature.
- A whole file, or a whole document in it, can be deleted or put back to an older version unnoticed. Use
  signed commits if that matters.
- A hostile texcret can cost time: limits are per object, and a page can have many. One with a copied
  credential hash can use up the 8 epochs that are read at once.

### A stolen or lost device

- **Security key:** the thief needs its PIN (8 tries, then FIDO is locked and has to be reset, which destroys
  the credentials). Remove it as a recipient and rotate; that doesn't reach copies made before.
- **Laptop, locked, disk encrypted:** nothing beyond that encryption.
- **Laptop, with access to the files:** `secrets.json` can be attacked offline like any password recipient,
  and what you detexcreted is there in plain, also in editor backups, swap, and Time Machine.
- **Laptop, unlocked with a session open:** what is on the screen, cached passwords, and keys on an open page.
- **A synced passkey's account** (iCloud, Google) taken over: the credential with it, so everything encrypted for it.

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
| PRF (CTAP `hmac-secret`: HMAC-SHA256 with a random 32-byte secret) | fine, as above |
| X-Wing recipients | ML-KEM-768 and X25519 together: safe if **either** holds; X25519 alone would not be |
| Argon2id | no known shortcut beyond Grover, which needs 64 MiB of quantum memory per try |
| Passwords | in theory, half their bits. 6 words (77 bits) are plenty against today's attackers; for text that has to stay secret for decades take `texcret gen-passphrase --words 10` (129 bits) |
| Release signatures (ECDSA P-256) | broken then, but they only matter when they are checked |
| TLS, WebAuthn signatures | the same: an attacker then, not a recording from now, is what threatens them |

**The channel between browser and authenticator isn't post-quantum.** A browser and a security key or phone
agree on a key with ECDH on P-256, to protect the PIN, the PRF inputs and **the PRF results** ([CTAP
2.3](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html),
PIN/UV auth protocols 1 and 2). Whoever records that exchange now could compute the keys later:

- **USB, NFC:** they have to record it on the wire or from very near.
- **A passkey on the device itself** (Touch ID, Windows Hello): nothing leaves the device.
- **A phone through a QR code ("hybrid"):** usually goes through a relay on the internet. That tunnel also
  uses P-256, and mixes in a secret from the QR code and a Bluetooth message. So a recording of the network
  alone isn't enough, as long as nobody has the QR code or, for a linked phone, the stored link secret. It is
  still the weakest of the three.

So for secrets that have to last, use a security key over USB or NFC, or a passkey on the device. A synced passkey is
also only as post-quantum as its provider's synchronization.

## So as not to lose access

There is no recovery service and no master key. If every recipient is lost, so is the content.

- **At least two authenticators** as recipients, kept in different places. Two credentials on the same
  security key are one. Resetting FIDO on a key destroys them all.
- **Or a strong passphrase recipient, kept offline**: generated (`texcret gen-passphrase`), on paper, never
  stored on a computer. It is the only one that works without the origin and without special hardware, and the
  only one that can be guessed, so don't invent it yourself.
- **The origin is part of the key.** PRF credentials work only for the host name (RP ID) they were made for.
  If you lose the domain, browsers won't use them (a security key still works over USB with the CLI and
  `--origin`, a passkey doesn't).
- A platform passkey can disappear with the account or the device. Don't rely on one kind only.
- Test it: open something with each recipient, and again after each rotation. `texcret rotate --dry-run` lists
  the recipients.
- Keep a copy of the texcret release you use; the format is documented, and old formats still open.

## Decisions

- **Password recipients stay**, with a strength check, because they are the simplest recovery. They are never added by
  themselves.
- **largeBlob (v2, and type 0x00) is read-only.** Reading it stays until it is announced otherwise.
- **PBKDF2 is read-only** too. `texcret rotate` replaces it.
- **No sender authentication**: public-key recipients give confidentiality only.
