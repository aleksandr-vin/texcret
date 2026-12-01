import itertools
import typing as t
from pathlib import Path

import typer
from rich import print
from rich.progress import track

from texcret import blocks, prf, v3
from texcret.utils import prep_secrets, has_blocks, open_blob
from texcret.constants import TEXCRETED_BLOCK_RE


def process_texcreted_blocks(
    in_path: Path, out_path: Path, storage_secrets, used_passwords
):
    """Decrypt the content inside

    [Texcret start]: #
    ...
    [Texcret end]: #

    blocks.

    Blocks that can't be opened are left as they are, so a later run with other
    credentials can retry. A document header is dropped once none of its blocks is
    left encrypted.
    """

    text = in_path.read_text(encoding="utf-8")
    found = blocks.scan(text)

    # Unlock document headers first: their blocks need the document key.
    # Same rule as the browser: identical copies of a header are fine, two different
    # headers for one document make all of its blocks fail.
    docs: t.Dict[bytes, t.Optional[v3.Doc]] = {}
    header_bytes: t.Dict[bytes, bytes] = {}
    for f in (f for f in found if f.is_header):
        doc_id = f.obj.doc_id
        if doc_id in header_bytes:
            if header_bytes[doc_id] != f.blob:
                typer.secho("Conflicting document headers; their blocks are left as is.", fg="red")
                docs[doc_id] = None
            continue
        header_bytes[doc_id] = f.blob
        try:
            docs[doc_id] = v3.unlock_doc(f.obj, storage_secrets, used_passwords)
        except ValueError as e:
            typer.secho(f"Document header rejected: {e}; its blocks are left as is.", fg="red")
            docs[doc_id] = None
            continue
        if docs[doc_id] is None:
            typer.secho("No loaded secret opens a document header; its blocks are left as is.", fg="red")

    counter = itertools.count(1)
    out: t.Dict[int, str] = {}  # index in found -> replacement
    still_encrypted: t.Set[bytes] = set()  # doc ids with a block left as is
    present: t.Set[bytes] = set()  # block ids seen

    for i, f in enumerate(found):
        if f.is_header:
            continue
        n = next(counter)
        try:
            if f.obj is None:
                raise ValueError(f.error or "unreadable")
            if f.is_doc_block:
                present.add(f.obj.block_id)
                doc = docs.get(f.obj.doc_id)
                if doc is None:
                    if f.obj.doc_id not in docs:
                        raise ValueError("its document header is missing")
                    raise ValueError("its document header could not be opened")
                pt = doc.open_block(f.obj)
            else:
                res = open_blob(f.blob, storage_secrets, used_passwords)
                if res is None:
                    raise ValueError("no matching secret")
                pt = res[1]
            out[i] = "{% texcret %}" + pt.decode(encoding="utf-8") + "{% endtexcret %}"
            print(f"[green]✓[/green] Detexcreted block #{n} ({len(pt)} bytes)")
        except ValueError as e:  # includes UnicodeDecodeError and v3.FormatError
            typer.secho(f"Can't detexcret block #{n} ({e}); left as is.", fg="red")
            if f.is_doc_block:
                still_encrypted.add(f.obj.doc_id)

    # A block that didn't even parse might belong to any document: keep every header.
    unreadable = any(f.obj is None for f in found)
    warned: t.Set[bytes] = set()
    for i, f in enumerate(found):
        if not f.is_header:
            continue
        doc = docs.get(f.obj.doc_id)
        missing = [b for b in f.obj.block_ids if b not in present]
        if doc is not None and missing and f.obj.doc_id not in warned:
            warned.add(f.obj.doc_id)
            typer.secho(
                f"Warning: {len(missing)} block(s) listed in the document header are missing from {in_path}",
                fg="yellow",
            )
        if doc is not None and f.obj.doc_id not in still_encrypted and not unreadable:
            out[i] = ""  # nothing left that needs it

    pieces, last = [], 0
    for i, f in enumerate(found):
        if i in out:
            pieces += [text[last : f.match.start()], out[i]]
            last = f.match.end()
    pieces.append(text[last:])
    out_path.write_text("".join(pieces), encoding="utf-8")


def detexcret(
    paths: t.List[Path] = typer.Argument(..., exists=True, readable=True),
    origin: str = typer.Option("https://localhost", help="Secrerts origin"),
    out_dir: Path = typer.Option(None, help="Output dir (default: alongside input)"),
    password: t.List[str] = typer.Option(None, help="Password(s); '-' to prompt"),
    arg_passwords: bool = typer.Option(False, help="Use argument passwords"),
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
):
    """Detexcret files."""

    # Check if files need texcreting
    action_paths = []
    for p in track(paths, description="Searching for blocks to detexcret"):
        if has_blocks(TEXCRETED_BLOCK_RE, p):
            print(f"    Found in {p}")
            action_paths.append(p)
        else:
            print(f"Not found in {p}")

    if len(action_paths) == 0:
        print("Nothing to do.")
        return

    epochs: prf.Epochs = {}
    kem = False
    if security_key:
        found = [f.blob for p in action_paths for f in blocks.scan(p.read_text(encoding="utf-8"))]
        epochs, kem = prf.epochs_in(found), prf.needs_kem(found)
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

    for p in track(action_paths, description="Detexcreting"):
        if in_file:
            dst = p
        else:
            (out_dir or p.parent).mkdir(parents=True, exist_ok=True)
            dst = (out_dir or p.parent) / (p.name + ".detexcreted")
        process_texcreted_blocks(p, dst, storage_secrets, used_passwords)
        if p == dst:
            print(f"Processed {p}")
        else:
            print(f"Processed {p} -> {dst}")
