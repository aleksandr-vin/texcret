import os
import stat
import tempfile
import typing as t
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import typer
from rich import print

from texcret import blocks, config, passwords, prf, recipients, v3
from texcret.constants import MAGIC2, MAGIC3, TEXCRET_BLOCK_RE
from texcret.utils import ask_passwords, open_blob, parse_header_v2, prep_secrets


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


# ---------- files ----------


@dataclass
class Source:
    """A file to rotate: an encrypted file (`blob`) or Markdown with texcreted blocks (`found`)."""

    path: Path
    blob: bytes = b""
    text: str = ""
    crlf: bool = False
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
        return Source(path, blob=data)
    text = data.decode("utf-8")
    crlf = "\r\n" in text
    text = text.replace("\r\n", "\n")
    found = blocks.scan(text)
    return Source(path, text=text, crlf=crlf, found=found) if found else None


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
            raise ValueError("a document header can't be opened (no matching secret, modified, or conflicting)")
        out: t.List[t.Optional[bytes]] = []
        for n, f in enumerate(found, start=1):
            try:
                out.append(None if f.is_header else blocks.open_block(f, docs, self.secrets, self.passwords))
            except ValueError as e:
                raise ValueError(f"object #{n} can't be opened ({e})") from None
        # the new header can't list a block that isn't there, so the trace of a deletion would be lost
        present = {f.obj.block_id for f in found if f.is_doc_block}
        missing = {b for doc in docs.values() for b in doc.block_ids} - present
        if missing and not self.accept_missing:
            raise ValueError(
                f"{len(missing)} block(s) listed in a document header are missing; "
                "if they were deleted on purpose, pass --accept-missing"
            )
        return out


def rotate_file(blob: bytes, opener: Opener, writer: Writer) -> bytes:
    name, pt = opener.file(blob)
    new = v3.seal(pt, name, writer.secrets, writer.passwords)
    if writer.check:
        opener.prove((name, pt), lambda o: o.file(new))
    return new


def rotate_text(src: Source, opener: Opener, writer: Writer) -> str:
    """Every block re-encrypted under new keys, for the writer's recipients. The plaintext stays in
    memory, and nothing of the old headers is reused: their document keys are known to old readers."""
    plain = opener.blocks(src.found)
    doc: t.Optional[v3.Doc] = None
    manifest: t.List[bytes] = []
    out: t.List[str] = []
    first: t.Optional[int] = None  # where in `out` the document's first block is
    last = 0
    for f, pt in zip(src.found, plain):
        out.append(src.text[last : f.match.start()])
        last = f.match.end()
        if pt is None:
            continue
        sealed = isinstance(f.obj, v3.Sealed)
        if writer.per_block or (writer.per_block is None and sealed):
            blob = v3.seal(pt, f.obj.name if sealed else "---", writer.secrets, writer.passwords)
        else:
            if doc is None:
                doc, first = v3.Doc.new(writer.secrets, writer.passwords), len(out)
            block_id, blob = doc.seal_block(pt)
            manifest.append(block_id)
        out.append(blocks.to_markdown(blob, writer.pretty))
    out.append(src.text[last:])
    if doc is not None:
        out.insert(first, blocks.to_markdown(doc.header(manifest), writer.pretty))
    text = "".join(out)
    if writer.check:
        opener.prove(
            [p for p in plain if p is not None],
            lambda o: [p for p in o.blocks(blocks.scan(text)) if p is not None],
        )
    return text


def replace(path: Path, data: bytes) -> None:
    """Write whole or not at all, keeping the file's permissions (and a symlink)."""
    path = path.resolve()
    mode = stat.S_IMODE(path.stat().st_mode)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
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
    try:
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
                print(f"Nothing encrypted in {p}")
                continue
            before = [who_in(b) for b in src.holders]
        except (OSError, ValueError) as e:
            red(f"Skipped {p}: {e}")
            failed = True
            continue
        sources.append(src)
        if src.text and TEXCRET_BLOCK_RE.search(src.text):
            typer.secho(f"Warning: {p} has blocks that aren't encrypted yet; rotate leaves them.", fg="yellow")
        if dry_run:
            typer.echo(f"{p}: {len(src.found) - sum(f.is_header for f in src.found) if src.found else 1} "
                       f"{'block(s)' if src.found else 'encrypted file'}")
            for n, (b, whos) in enumerate(zip(src.holders, before), start=1):
                obj = v3.parse(b) if v3.is_v3(b) else None
                kind = "document header" if isinstance(obj, v3.DocHeader) else "v3 sealed" if obj else "v2"
                title = f"#{n} {kind}" + (f", {len(obj.block_ids)} block(s)" if isinstance(obj, v3.DocHeader) else "")
                show(f"{title}, readable by:", whos, labels)
            for f in src.found:
                if f.obj is None:
                    red(f"  unreadable block: {f.error}")
            if public_keys and not with_loaded:
                lost = dropped(before, [("X-Wing", k.id.hex()) for k in public_keys])
                if lost:
                    show("rotating removes:", lost, labels)
    if dry_run:
        raise typer.Exit(13 if failed else 0)
    if not sources:
        print("Nothing to do.")
        raise typer.Exit(13 if failed else 0)

    old = ask_passwords(origin, old_password, allow_external_password_cache, reset_external_cache, kind="old ")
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
            epochs=epochs,
            kem=kem,
        )
    write_secrets: t.List[v3.Secret] = list(public_keys)
    write_passwords: t.List[str] = []
    if with_loaded or not public_keys:
        write_secrets = prf.writers(storage_secrets, epoch, warn=red) + write_secrets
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
            if src.blob:
                data = rotate_file(src.blob, opener, writer)
            else:
                text = rotate_text(src, opener, writer)
                data = (text.replace("\n", "\r\n") if src.crlf else text).encode("utf-8")
            if in_file:
                dst = p
                replace(p, data)
            else:
                (out_dir or p.parent).mkdir(parents=True, exist_ok=True)
                dst = (out_dir or p.parent) / (p.name + ".rotated")
                dst.write_bytes(data)
        except (OSError, ValueError) as e:
            red(f"Not rotated {p}: {e}")
            failed = True
            continue
        print(f"[green]✓[/green] Rotated {p}" + ("" if dst == p else f" -> {dst}"))
        lost = dropped([who_in(b) for b in src.holders], writer.whos)
        if lost:
            show("No longer readable by:", lost, labels)
    if failed:  # old recipients can still read something
        red("Some files still have their old recipients.")
        raise typer.Exit(13)
