import os
import re
import stat
import tempfile
import typing as t
import unicodedata
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import typer
from argon2.exceptions import HashingError

from texcret import blocks, config, passwords, prf, recipients, v3
from texcret.constants import MAGIC2, MAGIC3, TEXCRET_BLOCK_RE, TEXCRETED_BLOCK_RE
from texcret.display import shown
from texcret.utils import RP_ID_OPTION, ask_passwords, open_blob, parse_header_v2, prep_secrets


def red(msg: str) -> None:
    typer.secho(msg, fg="red")


# ---------- who can read ----------

# what a recipient is, as far as its record tells: ("X-Wing", key ID), ("PRF", credential hash, epoch),
# ("password",), ("largeBlob",), ("v2",) (a largeBlob secret or a password) or ("unknown", type)
Who = t.Tuple[t.Any, ...]


def who_in(blob: bytes) -> t.List[Who]:
    """The recipients in a sealed blob or document header. Unauthenticated: hints, not proof."""
    if not v3.is_v3(blob):
        return [("v2",)] * len(parse_header_v2(blob).recipients)
    out: t.List[Who] = []
    for r in getattr(v3.parse(blob), "recipients", []):
        if r.type == v3.R_XWING:
            out.append(("X-Wing", r.key_id.hex()))
        elif r.type == v3.R_PRF:
            out.append(("PRF", r.cred_hash.hex(), r.epoch))
        elif r.type == v3.R_PASSWORD:
            out.append(("password",))
        else:
            out.append(("largeBlob",) if r.type == v3.R_SECRET else ("unknown", r.type))
    return out


def describe(who: Who, labels: t.Mapping[str, str]) -> str:
    kind, *rest = who
    if kind == "X-Wing":
        return f"X-Wing {rest[0]} {labels.get(rest[0], '')}".rstrip()
    if kind == "PRF":
        return " epoch ".join(map(str, ["PRF credential " + rest[0], *rest[1:]]))
    if kind == "v2":
        return "v2 recipient (largeBlob or password, can't tell which)"
    return f"unknown recipient type {rest[0]}" if kind == "unknown" else kind


def show(title: str, whos: t.Iterable[Who], labels: t.Mapping[str, str]) -> None:
    typer.echo(f"  {title}")
    for who, n in sorted(Counter(whos).items(), key=lambda x: str(x[0])):
        typer.echo(f"    {describe(who, labels)}" + (f" x{n}" if n > 1 else ""))


def same_reader(who: Who) -> Who:
    """A credential is the same reader in every epoch."""
    return who[:2] if who[0] == "PRF" else who


def dropped(before: t.Iterable[t.Sequence[Who]], after: t.Iterable[Who]) -> t.List[Who]:
    """Recipients some object has and the new set doesn't. Passwords and largeBlob secrets have no
    identity, so only their number counts."""
    left = Counter(map(same_reader, after))
    out: Counter = Counter()
    for whos in before:  # the same reader of two objects is one reader
        out |= Counter(map(same_reader, whos)) - left
    return list(out.elements())


def added(before: t.Iterable[t.Sequence[Who]], after: t.Sequence[Who]) -> t.List[Who]:
    """Recipients in the new set that some object didn't have until now."""
    out: Counter = Counter()
    for whos in before:
        out |= Counter(map(same_reader, after)) - Counter(map(same_reader, whos))
    return list(out.elements())


# ---------- files ----------


@dataclass
class Source:
    """A file to rotate: an encrypted file (`blob`) or Markdown with texcreted blocks (`found`)."""

    path: Path
    blob: bytes = b""
    data: bytes = b""
    text: str = ""
    found: t.Sequence[blocks.Found] = ()

    @property
    def blobs(self) -> t.List[bytes]:
        return [self.blob] if self.blob else [f.blob for f in self.found]

    @property
    def holders(self) -> t.List[bytes]:
        """The different objects that have recipients."""
        if self.blob:
            return [self.blob]
        return list(dict.fromkeys(f.blob for f in self.found if f.obj is not None and not f.is_doc_block))


def read(path: Path) -> t.Optional[Source]:
    """None if there is nothing encrypted in it. ValueError if it isn't text."""
    data = path.read_bytes()
    if data.startswith((MAGIC2, MAGIC3)):
        return Source(path, blob=data, data=data)
    text = data.decode("utf-8")
    found = blocks.scan(text)
    # A lost marker, or built HTML: not ours to rotate, but not "nothing encrypted" either.
    spans = [f.match.span() for f in found]
    for m in re.finditer(r"(?:VFhDMwAA|WUtMQjIA)[A-Za-z0-9+/]{40}", text):
        if not any(a <= m.start() < b for a, b in spans):
            line = text.count("\n", 0, m.start()) + 1
            raise ValueError(f"line {line} has texcreted data outside of complete [Texcret start] ... [Texcret end] blocks")
    return Source(path, data=data, text=text, found=found) if found else None


@dataclass
class Writer:
    secrets: t.Sequence[v3.Secret]
    passwords: t.Sequence[str]
    per_block: t.Optional[bool] = None  # None: sealed v3 blocks stay sealed, the rest share a header
    pretty: bool = True
    check: bool = True  # whether the result must open with what is loaded

    @property
    def whos(self) -> t.List[Who]:
        out: t.List[Who] = [("password",) for _ in self.passwords]
        for s in self.secrets:
            out.append(("X-Wing", s.id.hex()) if isinstance(s, v3.PublicKey) else ("PRF", s.cred_hash.hex(), s.epoch))
        return out


@dataclass
class Opener:
    secrets: t.Sequence[v3.Secret]
    passwords: t.Sequence[str]
    accept_missing: bool = False

    def file(self, blob: bytes) -> t.Tuple[str, bytes]:
        res = open_blob(blob, self.secrets, self.passwords)
        if res is None:
            raise ValueError("no matching secret")
        return res

    def prove(self, old: t.Any, read: t.Callable[["Opener"], t.Any]) -> None:
        """Prove that the result opens, with what opened the original, and holds the same."""
        try:
            new = read(Opener(self.secrets, self.passwords))
        except ValueError as e:
            raise ValueError(
                f"nothing loaded would open the result ({e}); "
                "load a credential that stays, or pass --allow-lockout"
            ) from None
        if new != old:
            raise ValueError("the result doesn't decrypt to the same content")

    def blocks(self, found: t.Sequence[blocks.Found]) -> t.List[t.Optional[bytes]]:
        """Plaintext of every block (None: a header). ValueError unless everything opens."""
        said: t.List[str] = []
        docs = blocks.unlock_headers(found, self.secrets, self.passwords, said.append)
        if None in docs.values():
            raise ValueError("document header: " + " ".join(dict.fromkeys(said)).replace("; its blocks are left as is", "").replace("; their blocks are left as is", ""))
        out: t.List[t.Optional[bytes]] = []
        for n, f in enumerate(found, start=1):
            try:
                out.append(None if f.is_header else blocks.open_block(f, docs, self.secrets, self.passwords))
            except ValueError as e:
                raise ValueError(f"object #{n} can't be opened ({e})") from None
        # the new header can't list a block that isn't there, so the trace of a deletion would be lost
        missing = sum(blocks.missing_blocks(found, docs).values())
        if missing and not self.accept_missing:
            raise ValueError(
                f"{missing} block(s) listed in a document header are missing; "
                "if they were deleted on purpose, pass --accept-missing"
            )
        return out


def rotate_file(blob: bytes, opener: Opener, writer: Writer) -> bytes:
    name, pt = opener.file(blob)
    new = v3.seal(pt, name, writer.secrets, writer.passwords)
    if writer.check:
        opener.prove((name, pt), lambda o: o.file(new))
    return new


def _span(text: str, m: re.Match) -> t.Tuple[int, int]:
    """The block with the line breaks that belong to it (see TEXCRETED_BLOCK_RE), CRLF too."""
    start, end = m.span()
    if text[start] == "\n" and text[:start].endswith("\r"):
        start -= 1
    if text.startswith("\r\n", end) and text[end - 1] != "\n":
        end += 2
    return start, end


def rotate_text(src: Source, opener: Opener, writer: Writer) -> str:
    """Every block re-encrypted under new keys, for the writer's recipients. The plaintext stays in
    memory, and nothing of the old headers is reused: their document keys are known to old readers.

    Blocks change in place, between their markers. The new header takes the place of the first old
    one (or, if none is before its first block, comes right before that), other headers go; all other text stays byte for byte."""
    plain = opener.blocks(src.found)
    text, doc = src.text, None
    manifest: t.List[bytes] = []
    new: t.Dict[int, bytes] = {}  # index in found -> new object
    for i, (f, pt) in enumerate(zip(src.found, plain)):
        if pt is None:
            continue
        sealed = isinstance(f.obj, v3.Sealed)
        if writer.per_block or (writer.per_block is None and sealed):
            new[i] = v3.seal(pt, f.obj.name if sealed else "---", writer.secrets, writer.passwords)
        else:
            doc = doc or v3.Doc.new(writer.secrets, writer.passwords)
            block_id, new[i] = doc.seal_block(pt)
            manifest.append(block_id)
    before: t.Optional[int] = None  # the block to put a header before, if there is no old one to replace
    if doc is not None:
        header = doc.header(manifest)
        first = next(i for i in new if isinstance(v3.parse(new[i]), v3.DocBlock))
        slot = next((i for i, f in enumerate(src.found[:first]) if f.is_header), None)
        if slot is not None:
            new[slot] = header
        else:
            before = first

    out: t.List[str] = []
    gap = ""  # the line break that a removed header took with it

    def emit(piece: str) -> None:
        nonlocal gap
        if piece:
            if gap and out and out[-1][-1] != "\n" and piece[0] not in "\r\n":
                out.append(gap)  # don't join two lines
            gap = ""
            out.append(piece)

    last = 0
    for i, f in enumerate(src.found):
        m = f.match
        nl = "\r\n" if "\r\n" in m.group(0) else "\n"
        if i not in new:  # a header that goes
            start, end = _span(text, m)
            emit(text[last:start])
            if text[start] in "\r\n" or text[end - 1] == "\n":
                gap = nl
            last = end
            continue
        if i == before:
            start = m.start() + (text[m.start()] == "\n")
            emit(text[last:start])
            emit("" if start == 0 or text[start - 1] == "\n" else nl)
            emit(blocks.to_markdown(header, writer.pretty).strip().replace("\n", nl) + nl + nl)
            last = start
        body = blocks.to_markdown(new[i], writer.pretty).replace("\n", nl)
        inner = TEXCRETED_BLOCK_RE.search(body).group(1)
        emit(text[last : m.start(1)])
        emit(inner)
        last = m.end(1)
    emit(text[last:])
    result = "".join(out)
    if writer.check:
        opener.prove(
            [p for p in plain if p is not None],
            lambda o: [p for p in o.blocks(blocks.scan(result)) if p is not None],
        )
    return result


def write(path: Path, data: bytes, mode: int) -> None:
    """Write whole or not at all."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name[:100]}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def save(src: Source, dst: Path, data: bytes) -> None:
    """To `dst`, with the source's permissions; in place (through a symlink) if that is the source."""
    real = src.path.resolve()
    st = real.stat()
    if src.path.read_bytes() != src.data:
        raise ValueError("it changed while it was being rotated; run rotate again")
    if dst == src.path:
        dst = real
        if st.st_nlink > 1:
            typer.secho(f"Warning: {shown(src.path)} has other hard links; they keep the old content.", fg="yellow")
    elif dst.is_symlink():
        raise ValueError(f"{shown(dst)} is a symlink")
    write(dst, data, stat.S_IMODE(st.st_mode))


def opens(blob: bytes, password: str) -> bool:
    """Whether the password is a recipient, even if the rest was modified. KdfError if it can't be tried."""
    obj: t.Any = parse_header_v2(blob) if not v3.is_v3(blob) else v3.parse(blob)
    try:
        if isinstance(obj, v3.DocHeader):
            return v3.unlock_doc(obj, [], [password]) is not None
        if isinstance(obj, v3.DocBlock):
            return False
        return open_blob(blob, [], [password]) is not None
    except v3.KdfError:
        raise
    except ValueError:  # opened, but the authentication of what is inside failed
        return True


def same_file(path: Path) -> str:
    """For comparing paths; macOS and Windows ignore case and Unicode form."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", str(path)).casefold())


# ---------- command ----------


def rotate(
    paths: t.List[Path] = typer.Argument(..., exists=True, dir_okay=False, readable=True),
    dry_run: bool = typer.Option(False, "--dry-run", help="Only list what is there and its recipients; opens nothing, needs no secrets"),
    origin: str = typer.Option("https://localhost", help="Secrets origin"),
    out_dir: Path = typer.Option(None, help="Output dir (default: alongside input)"),
    password: t.List[str] = typer.Option(None, help="Password(s) that open the stored secrets; '-' to prompt"),
    arg_passwords: bool = typer.Option(False, help="Use argument passwords"),
    old_password: t.List[str] = typer.Option(
        None, help="Password(s) being retired: they open the old texcrets and are never recipients; '-' to prompt"
    ),
    force_secrets: bool = typer.Option(True, help="Continue only if secrets opened"),
    in_file: bool = typer.Option(False, help="Replace the file content"),
    allow_external_password_cache: bool = typer.Option(
        True, help="Allow external password cache (if pinentry is available)"
    ),
    reset_external_cache: bool = typer.Option(
        False, help="Reset external password cache (if pinentry is available)"
    ),
    security_key: bool = typer.Option(
        False, "--security-key", help="Also use this origin's PRF credentials on the plugged-in security key"
    ),
    rp_id: str = RP_ID_OPTION,
    epoch: int = typer.Option(
        None, min=0, max=2**32 - 1, help=f"Current epoch (default: texcret.toml, then {prf.DEFAULT_EPOCH})"
    ),
    recipients_file: Path = typer.Option(
        None,
        "--recipients",
        exists=True,
        dir_okay=False,
        readable=True,
        help="File of public keys to encrypt for (default: from texcret.toml)",
    ),
    recipients_fingerprint: str = typer.Option(
        None, "--recipients-fingerprint", help="Refuse unless the --recipients keys have this fingerprint"
    ),
    exclude: t.List[str] = typer.Option(
        None, "--exclude-credential", help="PRF credential (16 hex digits, see --dry-run) that only decrypts and is never a recipient"
    ),
    with_loaded: bool = typer.Option(
        False,
        "--with-loaded",
        help="With a recipients file: also encrypt for the loaded PRF keys (current epoch) and passwords. "
        "Without this, what is loaded only decrypts",
    ),
    per_block: bool = typer.Option(
        None,
        "--per-block/--per-document",
        help="Layout of the new blocks (default: v3 self-contained blocks stay so, all others share one document header)",
    ),
    accept_missing: bool = typer.Option(
        False, "--accept-missing", help="Go on if blocks listed in a document header are gone from the file"
    ),
    allow_lockout: bool = typer.Option(
        False, "--allow-lockout", help="Don't check that what is loaded can open the result"
    ),
    pretty: bool = typer.Option(True, help="Produce a pretty-looking base64"),
    allow_weak_password: bool = typer.Option(
        False, "--allow-weak-password", help="Encrypt even for passwords that fail the strength (or --hibp) check; loud warning"
    ),
    hibp: bool = typer.Option(
        False, "--hibp", help="Also refuse passwords found in Have I Been Pwned (sends a 5-hex-digit SHA-1 prefix)"
    ),
    config_file: Path = config.CONFIG_OPTION,
    no_config: bool = config.NO_CONFIG_OPTION,
):
    """Re-encrypt texcreted blocks and encrypted files for the current recipients and epoch."""
    if in_file and out_dir:
        raise typer.BadParameter("--in-file and --out-dir don't go together")
    try:
        excluded = {h.lower() for h in exclude or []}
        if bad := [h for h in excluded if not re.fullmatch("[0-9a-f]{16}", h)]:
            raise ValueError(f"not a credential hash (16 hex digits): {bad[0]!r}")
        epoch, recipients_file = config.resolve(config_file, no_config, epoch, recipients_file)
        public_keys = recipients.prepare(recipients_file, recipients_fingerprint, typer.echo)
    except ValueError as e:
        red(str(e))
        raise typer.Exit(11) from None
    labels = {k.id.hex(): recipients._shown(k.label) for k in public_keys}

    failed = False
    sources: t.List[Source] = []
    for p in dict.fromkeys(paths):
        try:
            src = read(p)
            if src is None:
                typer.echo(f"Nothing encrypted in {shown(p)}")
                continue
            before = [who_in(b) for b in src.holders]
        except (OSError, ValueError) as e:
            why = str(e) if isinstance(e, ValueError) and not isinstance(e, UnicodeError) else type(e).__name__
            red(f"Skipped {shown(p)}: {why}")
            failed = True
            continue
        sources.append(src)
        if src.text and TEXCRET_BLOCK_RE.search(src.text):
            typer.secho(f"Warning: {shown(p)} has blocks that aren't encrypted yet; rotate leaves them.", fg="yellow")
        if dry_run:
            typer.echo(f"{shown(p)}: {len(src.found) - sum(f.is_header for f in src.found) if src.found else 1} "
                       f"{'block(s)' if src.found else 'encrypted file'}")
            for n, (b, whos) in enumerate(zip(src.holders, before), start=1):
                obj = v3.parse(b) if v3.is_v3(b) else None
                kind = "document header" if isinstance(obj, v3.DocHeader) else "v3 sealed" if obj else "v2"
                title = f"#{n} {kind}" + (f", {len(obj.block_ids)} block(s)" if isinstance(obj, v3.DocHeader) else "")
                show(f"{title}, readable by:", whos, labels)
            for f in src.found:
                if f.obj is None:
                    red(f"  unreadable block: {f.error}")
                    failed = True
            if public_keys and not with_loaded:
                after = [("X-Wing", k.id.hex()) for k in public_keys]
                for title, whos in (("rotating removes:", dropped(before, after)), ("rotating adds:", added(before, after))):
                    if whos:
                        show(title, whos, labels)
    if dry_run:
        raise typer.Exit(13 if failed else 0)
    if not sources:
        typer.echo("Nothing to do.")
        raise typer.Exit(13 if failed else 0)

    dsts = {s.path: s.path if in_file else (out_dir or s.path.parent) / (s.path.name + ".rotated") for s in sources}
    real = [same_file(d.resolve() if in_file else d.parent.resolve() / d.name) for d in dsts.values()]
    if len(set(real)) < len(real):
        red("Two of the files would be written to the same place; rotate them separately.")
        raise typer.Exit(11)
    if not in_file and set(real) & {same_file(p.resolve()) for p in paths}:
        red("The result of one file would replace another one given; leave out old .rotated files, or use --out-dir.")
        raise typer.Exit(11)

    # never from the cache: that could answer with a password retired earlier
    old = list(dict.fromkeys(ask_passwords(origin, old_password, False, False, kind="old ")))
    storage_secrets, used_passwords = [], []
    if not old or password or security_key or not public_keys:
        all_blobs = [b for s in sources for b in s.blobs]
        loaded_write = with_loaded or not public_keys
        epochs: prf.Epochs = {**prf.epochs_in(all_blobs), **({epoch: None} if loaded_write else {})}
        kem = bool(public_keys) or prf.needs_kem(all_blobs)  # with public keys, to prove that the result opens
        (storage_secrets, used_passwords) = prep_secrets(
            origin,
            password,
            use_arg_passwords=arg_passwords,
            force_secrets=force_secrets,
            allow_external_password_cache=allow_external_password_cache,
            reset_external_cache=reset_external_cache,
            security_key=security_key and (bool(epochs) or kem),
            rp_id=rp_id,
            epochs=epochs,
            kem=kem,
        )
    # a typo must not leave someone in who was meant to go
    known = {s.cred_hash.hex() for s in storage_secrets if isinstance(s, v3.PrfKey)}
    known |= {w[1] for s in sources for b in s.holders for w in who_in(b) if w[0] == "PRF"}
    if excluded - known:
        red(f"--exclude-credential {min(excluded - known)}: no such credential here")
        raise typer.Exit(11)
    for n, p in enumerate(old, start=1):
        try:
            match = p in used_passwords or any(opens(b, p) for s in sources for b in s.holders)
        except v3.KdfError as e:
            red(f"--old-password #{n}: {e}; nothing was rotated.")
            raise typer.Exit(11) from None
        if not match:
            red(f"--old-password #{n} opens nothing here and isn't among the loaded passwords (a typo?); nothing was rotated.")
            raise typer.Exit(11)
    write_secrets: t.List[v3.Secret] = list(public_keys)
    write_passwords: t.List[str] = []
    if with_loaded or not public_keys:
        write_secrets = [
            s for s in prf.writers(storage_secrets, epoch, warn=red) if s.cred_hash.hex() not in excluded
        ] + write_secrets
        write_passwords = [p for p in used_passwords if p not in old]
    if not write_secrets and not write_passwords:
        red(f"No public keys, PRF keys (epoch {epoch}) or passwords to encrypt for.")
        raise typer.Exit(11)
    if write_passwords and not passwords.gate(write_passwords, allow_weak=allow_weak_password, hibp=hibp, echo=red):
        raise typer.Exit(12)

    opener = Opener(storage_secrets, list(dict.fromkeys([*used_passwords, *old])), accept_missing)
    writer = Writer(write_secrets, write_passwords, per_block, pretty, check=not allow_lockout)
    show("New recipients:", writer.whos, labels)
    for src in sources:
        p = src.path
        try:
            data = rotate_file(src.blob, opener, writer) if src.blob else rotate_text(src, opener, writer).encode("utf-8")
            dst = dsts[p]
            dst.parent.mkdir(parents=True, exist_ok=True)
            save(src, dst, data)
        except (OSError, ValueError, HashingError, MemoryError) as e:
            why = str(e) if isinstance(e, ValueError) and not isinstance(e, UnicodeError) else type(e).__name__
            red(f"Not rotated {shown(p)}: {why}")
            failed = True
            continue
        typer.echo(f"✓ Rotated {shown(p)}" + ("" if dst == p else f" -> {shown(dst)}"))
        before = [who_in(b) for b in src.holders]
        for title, whos in (("No longer readable by:", dropped(before, writer.whos)), ("Newly readable by:", added(before, writer.whos))):
            if whos:
                show(title, whos, labels)
    if failed:  # old recipients can still read something
        red("Some files still have their old recipients.")
        raise typer.Exit(13)
