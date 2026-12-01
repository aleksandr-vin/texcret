# Texcret binary format

What the format protects against and what not: [SECURITY.md](SECURITY.md).

All integers are big-endian. All encryption is AES-256-GCM (12-byte IV, 16-byte tag).
HKDF and HMAC use SHA-256. Every blob is base64-encoded when embedded in text.

Readers accept v2 (`YKLB2\0`, legacy) and v3 (`TXC3\0\0`). Writers produce v3 only.

## v3

Every v3 object starts with the same 9 bytes:

```
MAGIC "TXC3\0\0" (6) | version (1) = 0x03 | kind (1) | flags (1) = 0x00
```

An unknown `version` or `kind`, or a non-zero `flags`, is a hard error.

| kind | name            | what it is                                                       |
|------|-----------------|------------------------------------------------------------------|
| 0x01 | sealed          | self-contained: its own recipients, its own data key             |
| 0x02 | document header | recipients + manifest for a document key shared by many blocks   |
| 0x03 | document block  | ciphertext under a key derived from a document key               |

Which one a writer produces is chosen at encryption time:

- `texcret encrypt` (files), the browser's `Texcret.encrypt()` and `texcret texcret --per-block`
  write **sealed** blobs.
- `texcret texcret` (default, per-document) writes one **document header** per Markdown file (with
  `--recipients`, one per run) and one **document block** per `{% texcret %}` block. A file may also contain
  sealed blocks.

### Recipients

```
recipCount (2) | recipient*
recipient = type (1) | len (2) | body (len)
```

| type | body                                                                                 |
|------|--------------------------------------------------------------------------------------|
| 0x00 | largeBlob secret: `salt (16) | wrapIv (12) | wrappedKey (48)`                         |
| 0x01 | password: `kdf (1) | kdf params | salt (16) | wrapIv (12) | wrappedKey (48)`          |
| 0x02 | WebAuthn PRF: `credHash (8) | epoch (4) | salt (16) | wrapIv (12) | wrappedKey (48)`  |
| 0x03 | X-Wing public key: `keyId (8) | ct (1120) | wrapIv (12) | wrappedKey (48)`            |

Password KDFs:

| kdf  | params                                              | wrap key                                                  |
|------|-----------------------------------------------------|-----------------------------------------------------------|
| 0x01 | `iterations (4)`                                    | PBKDF2-HMAC-SHA256(password UTF-8, salt, iterations, 32)  |
| 0x02 | `memoryKiB (4) \| iterations (4) \| parallelism (1)` | Argon2id v1.3(password UTF-8, salt, m, t, p), 32 bytes    |

Passwords are used as their UTF-8 bytes, without Unicode normalization.

Argon2id is RFC 9106 Argon2id, version 0x13, with no secret key and no associated data. Writers
(the CLI and the browser) use Argon2id with `m = 65536` (64 MiB), `t = 3`, `p = 1`. PBKDF2 (0x01) is
read-only: blobs written before Argon2id still open and no new recipient is created with it. (Adding
blocks to a document keeps its header's recipients, so a PBKDF2 recipient stays until the file is
rotated; `texcret texcret` warns.)

Record sizes: largeBlob body 76 bytes, PRF body 88 bytes, X-Wing body 1188 bytes, PBKDF2 password body 81
bytes, Argon2id password body 86 bytes.

Denial-of-service limits (readers reject the object):

- more than 256 recipients;
- PBKDF2: an iteration count outside 1..10,000,000, or more than 20,000,000 iterations summed over
  the object's PBKDF2 recipients;
- Argon2id: parallelism outside 1..8, memory outside `8 × parallelism`..262,144 KiB (256 MiB),
  iterations outside 1..16, or more than 6,291,456 (memory KiB × iterations) summed over the
  object's Argon2id recipients (32 recipients at the default cost).

The limits are per object; a page or file with many objects can still be slow to open.

Writers drop duplicate credentials and refuse to write an object with no recipients, with an empty
password, or over any of these limits (at the default cost: at most 32 passwords).

A password recipient whose KDF fails (out of memory, library unavailable) is skipped like one that
doesn't match. If nothing else opens the object, readers report that failure.

largeBlob wrap key: `HKDF(ikm = secret, salt, info = "YK-largeBlob-text", 32)`.

largeBlob recipients are read-only: the CLI and the browser no longer create them. (Adding blocks to a
document keeps its header's recipients, largeBlob ones included.)

PRF recipients wrap with an *epoch key* of one credential:

```
KEK_N   = PRF(credential, SHA-256("texcret/epoch/" | N))     N in ASCII decimal, 0..2^32-1
wrapKey = HKDF(ikm = KEK_N, salt, info = "texcret/v3/prf-wrap", 32)
```

`PRF` is the WebAuthn `prf` extension with user verification (CTAP2 `hmac-secret` over
`SHA-256("WebAuthn PRF" | 0x00 | input)`), so a browser and a CTAP client get the same key from the
same credential and RP ID. Some browsers apply the prefix and hash twice for security keys, so readers
also try `PRF(credential, SHA-256("WebAuthn PRF" | 0x00 | SHA-256("texcret/epoch/" | N)))`, the key those
browsers got; writers never use it. `epoch` tells the reader which `N` to evaluate. `credHash` is the first 8
bytes of SHA-256(credential ID): a hint for tools, not used to decide what opens. Readers evaluate at
most 8 epochs at once, and may skip epochs whose recipients all name other credentials; writers use one, the current epoch (default 1).

X-Wing recipients (draft-connolly-cfrg-xwing-kem-11, the same as -10: ML-KEM-768 + X25519) need only a
public key to write:

```
(ss, ct) = X-Wing.Encapsulate(publicKey)
keyId    = SHA-256(publicKey)[0..8]
wrapKey  = HKDF(ikm = ss, salt = SHA-256(ct), info = "texcret/v3/xwing-wrap" | keyId, 32)
```

The secret key is the 32-byte X-Wing seed `PRF(credential, SHA-256("texcret/kem/v1"))`, derived when
needed and never stored; readers also try the twice-hashed seed (as for epoch keys above). Readers skip
recipients whose `keyId` isn't theirs. The draft isn't an RFC: a changed KEM would get a new type.
Public keys are written as `texcret1pq` + unpadded base64url of `publicKey (1216) | SHA-256(publicKey)[0..4]`.

A recipient of an unknown type, or a password recipient with an unknown KDF, is skipped (forward
compatibility). The `len` field lets readers skip it. A known type whose body has the wrong length
is a hard error.

Each `wrappedKey` is the AES-GCM encryption of a 32-byte key under the recipient's wrap key, with

```
wrapAAD = prefix (9) | context | recipientIndex (2) | recipientType (1)
```

where `prefix` is the 9 common bytes and `context` is `dataIv` (sealed) or `docId` (document
header). Moving a wrap to another position, retyping it or moving it to another object makes it
fail to open.

Writers list PRF keys first, then X-Wing keys, then passwords (largeBlob secrets came first, before they became
read-only); readers try secrets before passwords
(HKDF is cheap, password KDFs are slow) and stop at the first recipient that opens.

The KDF parameters are not in `wrapAAD`, but they are covered by the object's own authentication
(the sealed AAD or the document header tag), and changing them gives a different wrap key.

### Sealed (kind 0x01)

```
prefix (9) | dataIv (12) | nameLen (2) | name (UTF-8) | recipients | ciphertext
```

- `dataKey`: random 32 bytes, wrapped for every recipient (`context = dataIv`).
- `ciphertext = AES-GCM(dataKey, dataIv, plaintext, AAD = every byte before the ciphertext)`.
- `name` is the file name for `texcret encrypt`, `"---"` for inline texcrets. It is
  authenticated; readers still use only its last path component.

Writer randomness order: dataKey (32), dataIv (12), then per recipient salt (16), wrapIv (12) (only
wrapIv for X-Wing, besides its encapsulation: the vectors have its 64 bytes as `eseed_hex`).

### Document header (kind 0x02)

```
prefix (9) | docId (16) | recipients | blockCount (2) | blockId (16) * blockCount | tag (32)
```

- `docKey`: random 32 bytes, wrapped for every recipient (`context = docId`).
- `macKey = HKDF(ikm = docKey, salt = docId, info = "texcret/v3/header-mac", 32)`.
- `tag = HMAC(macKey, every byte before the tag)`. A reader that unwraps `docKey` must verify
  the tag before using the key; a wrong tag is a hard error (the header was modified).
- The block IDs are the document's blocks in document order (the manifest), at most 65,535.

Writer randomness order: docId (16), docKey (32), then per recipient as in a sealed blob.

When new blocks are added to a document that already has a header, the writer unlocks the
header, keeps its recipients byte-for-byte, and writes a new manifest and tag. Blocks that claim
the document but are not in the old manifest are not added to the new one.

### Document block (kind 0x03)

```
prefix (9) | docId (16) | blockId (16) | dataIv (12) | ciphertext
```

- `blockKey = HKDF(ikm = docKey, salt = docId, info = "texcret/v3/block-key" | blockId, 32)`.
- `ciphertext = AES-GCM(blockKey, dataIv, plaintext, AAD = every byte before the ciphertext)`.

Writer randomness order: blockId (16), dataIv (12).

Readers decrypt a document block only if its `blockId` is in the verified manifest of the header
with the same `docId`. That catches blocks moved in from another document (different key), stale
copies of a block (no longer listed) and, as a warning, deleted blocks (listed but absent).

Identical copies of a header are treated as one (a writer updates all of them). Two different headers with the
same `docId` make every block of that document fail.

A file can hold several documents. A writer that has only public keys can't change an existing header
(its tag needs the document key), so `texcret texcret --recipients` puts new blocks in a document of
their own. Writers must not add blocks to a header they opened only with an X-Wing key: anyone with the
public keys can make such a header, and knows its document key.

Not detected:

- anything about where a **sealed** object is: it can be moved, copied, deleted, or replaced by an older one;
- who wrote a document or sealed blob with X-Wing recipients: anyone with the public keys can write one.
  Public-key recipients give confidentiality, not sender authenticity;
- a whole document (header and its blocks) deleted from a file that holds several;
- rolling back a whole file (header and blocks together);
- blocks reordered or duplicated within a document (the manifest order isn't enforced);
- anyone who can open a document can also write a valid header and blocks for it (the tag is an
  HMAC under the document key, not a signature), so it protects against outsiders only;
- AES-GCM isn't key-committing: a malicious *writer* could make a blob that shows different
  plaintext to different recipients. Writers are assumed honest.

### In Markdown

Each blob, header included, is its own block (base64 is decoded strictly: whitespace is ignored,
anything after the padding is an error):

```
[Texcret start]: #

VFhDMwAAAwIA...

[Texcret end]: #
```

The plaintext is UTF-8. A block is `\n?\[\s*Texcret\s*start\s*\]:\s*#(.*?)\[\s*Texcret\s*end\s*\]:\s*#\n?` in
any case, with `.` matching newlines too. A block ends at the first end marker. Writers put a newline before
the start marker and after the end one, which belong to the block. The CLI reads only marked blocks. In pasted
text the browser uses the same markers, and also finds unmarked ones, by the base64 of their magic
(`VFhDMwAA`, v2 `WUtMQjIA`); in a page's text it looks only for that.

`texcret texcret` puts the header immediately before the first block of the document.
`texcret detexcret` drops the header once none of its blocks is left encrypted, so the next
`texcret texcret` starts a new document with the current recipients.

In the browser, a decrypted header's text is replaced with nothing; headers are processed before
blocks. In pasted text a header stays while something that didn't open may need it.

## v2 (legacy, read-only)

```
MAGIC "YKLB2\0" (6) | dataIv (12) | nameLen (2) | name | recipCount (2) |
  { salt (16) | wrapIv (12) | wrapLen (2) | wrappedKey }* | ciphertext
```

`ciphertext` is AES-GCM with a random 32-byte data key and `dataIv`; each `wrappedKey` is that key, AES-GCM
encrypted under a recipient's wrap key and `wrapIv`. No AAD anywhere, so the name and the header aren't
authenticated. No recipient types: each recipient is tried as a largeBlob secret (wrap key as for type 0x00)
and as a password (PBKDF2-HMAC-SHA256, 200,000 iterations). Readers have no limits on the number of
recipients.
