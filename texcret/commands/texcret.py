import itertools
import typing as t
from functools import lru_cache
from pathlib import Path
import re

import typer
from rich import print
from rich.progress import track

from texcret import blocks, config, passwords, prf, recipients, v3
from texcret.utils import RP_ID_OPTION, prep_secrets, has_blocks
from texcret.constants import TEXCRET_BLOCK_RE


def opens(header: v3.DocHeader, password: str) -> bool:
    try:
        return v3.unlock_doc(header, [], [password]) is not None
    except v3.KdfError:
        return False


def process_texcret_blocks(
    in_path: Path,
    out_path: Path,
    storage_secrets,
    used_passwords,
    pretty: bool,
    per_block: bool = False,
    check_passwords: t.Callable[[t.Sequence[str]], None] = lambda pws: None,
    write_secrets: t.Optional[t.Sequence[v3.Secret]] = None,
    before_new: t.Callable[[], None] = lambda: None,
    epoch: t.Optional[int] = None,
):
    """Encrypt the content inside

    {% texcret %}
    ...
    {% endtexcret %}

    blocks.

    By default the blocks share one document header (per-document, see FORMAT.md):
    an existing header in the file is reused (it must open with the loaded
    secrets/passwords), otherwise a new one is placed before the first block.
    With per_block, every block is a self-contained sealed blob.

    check_passwords gets the passwords that will be able to read the new blocks (all of
    them, or when a header is reused only the ones that open it); it raises to stop.

    write_secrets are the secrets new recipients are made from (default: all of
    storage_secrets, which otherwise only open an existing header). before_new runs
    before new recipients are made. With an epoch, a header for another one is refused.

    When write_secrets has public keys (--recipients), the new blocks always get a header of
    their own. And X-Wing keys never open a header for writing: anyone with the public keys can
    make a header that opens, knows its document key, and would read what is added to it.
    """
    if write_secrets is None:
        write_secrets = storage_secrets

    text = in_path.read_text(encoding="utf-8")
    counter = itertools.count(1)
    n_recips = len(write_secrets) + len(used_passwords)

    doc: t.Optional[v3.Doc] = None
    old_header: t.Optional[blocks.Found] = None
    if not per_block:
        headers = [f for f in blocks.scan(text) if f.is_header]
        distinct = {f.blob for f in headers}
        if any(isinstance(s, v3.PublicKey) for s in write_secrets):
            headers, distinct = [], set()
        if len(distinct) > 1:
            raise ValueError(f"{in_path} has {len(distinct)} different document headers; use --per-block (or --recipients)")
        if headers:
            old_header = headers[0]
            opening = [s for s in storage_secrets if not isinstance(s, v3.KemKey)]
            doc = v3.unlock_doc(old_header.obj, opening, used_passwords)
            if doc is None:
                raise ValueError(
                    f"{in_path} has a document header none of the loaded epoch keys, secrets or passwords opens; "
                    "use --recipients (new blocks get their own header) or --per-block, or `texcret rotate` it first"
                )
            supported = sum(r.supported for r in old_header.obj.recipients)
            if supported != n_recips:
                typer.secho(
                    f"Warning: new blocks keep the document's {supported} existing recipient(s), "
                    f"not the {n_recips} loaded now. To change who can read {in_path}, "
                    "`texcret rotate` it.",
                    fg="yellow",
                )
            recips = old_header.obj.recipients
            old_epochs = {r.epoch for r in recips if r.epoch is not None}
            if epoch is not None and old_epochs - {epoch}:
                raise ValueError(
                    f"its document header is for epoch {', '.join(map(str, sorted(old_epochs)))}, not "
                    f"{epoch}; `texcret rotate` it, or pass --epoch"
                )
            hashes = {r.cred_hash for r in recips if r.epoch is not None}
            left_out = {s.cred_hash for s in write_secrets if isinstance(s, v3.PrfKey)} - hashes
            if left_out:
                typer.secho(
                    f"WARNING: {len(left_out)} loaded credential(s) are not in {in_path}'s document header and "
                    "will NOT open the new blocks. To add them, `texcret rotate` the file.",
                    fg="red",
                )
            opening_pws = [p for p in used_passwords if opens(old_header.obj, p)]
            if len(opening_pws) < len(used_passwords):
                typer.secho(
                    f"WARNING: {len(used_passwords) - len(opening_pws)} loaded password(s) are not in {in_path}'s "
                    "document header and will NOT open the new blocks. To add them, `texcret rotate` the file.",
                    fg="red",
                )
            check_passwords(opening_pws)
            if any(isinstance(r.kdf, v3.Pbkdf2) for r in old_header.obj.recipients):
                typer.secho(
                    f"WARNING: {in_path}'s document header has a PBKDF2 password recipient from before Argon2id. "
                    "New blocks are only as safe as that password, and its strength can't be checked here. "
                    "To re-wrap it, `texcret rotate` the file.",
                    fg="red",
                )
        else:
            check_passwords(used_passwords)
            before_new()
            doc = v3.Doc.new(write_secrets, used_passwords)
    else:
        check_passwords(used_passwords)
        before_new()
    new_ids = set()

    def repl(match: re.Match):
        n = next(counter)
        pt = match.group(1).encode(encoding="utf-8")
        if doc is None:
            blob = v3.seal(pt, "---", write_secrets, used_passwords)
            print(f"[green]✓[/green] Texcreted block #{n} ({len(pt)} bytes, recipients={n_recips})")
        else:
            block_id, blob = doc.seal_block(pt)
            new_ids.add(block_id)
            print(f"[green]✓[/green] Texcreted block #{n} ({len(pt)} bytes)")
        return blocks.to_markdown(blob, pretty)

    new_text = TEXCRET_BLOCK_RE.sub(repl, text)

    if doc is not None and new_ids:
        # Manifest: this document's blocks in file order. Old blocks count only if the
        # header already listed them, so stale or copied blocks never become valid.
        mine = [f for f in blocks.scan(new_text) if f.is_doc_block and f.obj.doc_id == doc.doc_id]
        if not new_ids <= {f.obj.block_id for f in mine}:
            # e.g. prose with a start marker and no end marker, before a block
            raise ValueError("a [Texcret start] marker without its end is in the way of a new block")
        manifest = []
        for f in mine:
            if f.obj.block_id in new_ids or f.obj.block_id in doc.block_ids:
                manifest.append(f.obj.block_id)
            else:
                typer.secho(
                    "Warning: a block claims this document but isn't in its header; "
                    "it stays undecryptable",
                    fg="yellow",
                )
        header_md = blocks.to_markdown(doc.header(manifest), pretty)
        if old_header is not None:
            # replace every (identical) copy of the old header
            for f in reversed([f for f in blocks.scan(new_text) if f.blob == old_header.blob]):
                m = f.match
                new_text = new_text[: m.start()] + header_md + new_text[m.end() :]
            print(f"[green]✓[/green] Updated the document header ({len(manifest)} blocks)")
        else:
            at = mine[0].match.start()
            new_text = new_text[:at] + header_md + new_text[at:]
            print(
                f"[green]✓[/green] Added a document header ({len(manifest)} blocks, recipients={n_recips})"
            )

    out_path.write_text(new_text, encoding="utf-8")


def texcret(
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
    rp_id: str = RP_ID_OPTION,
    epoch: int = typer.Option(
        None, min=0, max=2**32 - 1, help=f"Current epoch: PRF keys to encrypt for (default: texcret.toml, then {prf.DEFAULT_EPOCH})"
    ),
    pretty: bool = typer.Option(True, help="Produce a pretty-looking base64"),
    per_block: bool = typer.Option(
        False,
        "--per-block/--per-document",
        help="Make every block self-contained instead of sharing one document header",
    ),
    recipients_file: Path = typer.Option(
        None,
        "--recipients",
        exists=True,
        dir_okay=False,
        readable=True,
        help="File of public keys to encrypt for (default: from texcret.toml). Alone, it needs no stored secrets, password or security key",
    ),
    recipients_fingerprint: str = typer.Option(
        None,
        "--recipients-fingerprint",
        help="Refuse to encrypt unless the --recipients keys have this fingerprint (printed when encrypting)",
    ),
    allow_weak_password: bool = typer.Option(
        False, "--allow-weak-password", help="Encrypt even for passwords that fail the strength (or --hibp) check; loud warning"
    ),
    hibp: bool = typer.Option(
        False, "--hibp", help="Also refuse passwords found in Have I Been Pwned (sends a 5-hex-digit SHA-1 prefix)"
    ),
    config_file: Path = config.CONFIG_OPTION,
    no_config: bool = config.NO_CONFIG_OPTION,
):
    """Texcretize files."""

    # first, so that a changed recipients file is noticed even when nothing needs encrypting
    try:
        epoch, recipients_file = config.resolve(config_file, no_config, epoch, recipients_file)
        public_keys = recipients.prepare(recipients_file, recipients_fingerprint, typer.echo)
    except ValueError as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(11) from None

    # Check if files need texcreting
    action_paths = []
    for p in track(paths, description="Searching for blocks to texcret"):
        if has_blocks(TEXCRET_BLOCK_RE, p):
            print(f"    Found in {p}")
            action_paths.append(p)
        else:
            print(f"Not found in {p}")

    if len(action_paths) == 0:
        print("Nothing to do.")
        return

    # an existing header may need other epochs than the current one to open
    epochs: prf.Epochs = {epoch: None}
    if security_key:
        headers = [f.blob for p in action_paths for f in blocks.scan(p.read_text(encoding="utf-8")) if f.is_header]
        epochs = {**prf.epochs_in(headers), epoch: None}
    storage_secrets, used_passwords = [], []
    if not recipients.alone(recipients_file, password, security_key):
        (storage_secrets, used_passwords) = prep_secrets(
            origin,
            password,
            use_arg_passwords=arg_passwords,
            force_secrets=force_secrets,
            allow_external_password_cache=allow_external_password_cache,
            reset_external_cache=reset_external_cache,
            security_key=security_key,
            rp_id=rp_id,
            epochs=epochs,
        )
    write_secrets = prf.writers(storage_secrets, epoch) + public_keys

    @lru_cache(maxsize=1)
    def before_new():  # only says who is left out when new recipients are made
        prf.writers(storage_secrets, epoch, warn=lambda m: typer.secho(m, fg="red"))

    @lru_cache(maxsize=None)  # each set of passwords once per run
    def check(pws: t.Tuple[str, ...]):
        if pws and not passwords.gate(
            pws, allow_weak=allow_weak_password, hibp=hibp, echo=lambda m: typer.secho(m, fg="red")
        ):
            raise typer.Exit(12)

    skipped = False
    for p in track(action_paths, description="Texcreting"):
        if in_file:
            dst = p
        else:
            (out_dir or p.parent).mkdir(parents=True, exist_ok=True)
            dst = (out_dir or p.parent) / (p.name + ".texcreted")
        try:
            process_texcret_blocks(
                p, dst, storage_secrets, used_passwords, pretty=pretty, per_block=per_block,
                check_passwords=lambda pws: check(tuple(pws)),
                write_secrets=write_secrets,
                before_new=before_new,
                epoch=epoch,
            )
        except ValueError as e:
            typer.secho(f"Skipped {p}: {e}", fg="red")
            skipped = True
            continue
        if p == dst:
            print(f"Processed {p}")
        else:
            print(f"Processed {p} -> {dst}")
    if skipped:  # plaintext was left behind: a pre-commit hook must notice
        raise typer.Exit(13)
