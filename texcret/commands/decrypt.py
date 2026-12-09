import typing as t
from pathlib import Path

import typer
from rich import print
from rich.progress import track

from texcret import prf
from texcret.utils import RP_ID_OPTION, open_blob, prep_secrets


def decrypt(
    paths: t.List[Path] = typer.Argument(..., exists=True, readable=True),
    origin: str = typer.Option("https://localhost", help="Secrerts origin"),
    out_dir: Path = typer.Option(None, help="Output dir (default: alongside input)"),
    password: t.List[str] = typer.Option(None, help="Try password(s); '-' to prompt"),
    arg_passwords: bool = typer.Option(False, help="Use argument passwords"),
    force_secrets: bool = typer.Option(True, help="Continue only if secrets opened"),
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
):
    """Decrypt files."""
    blobs = [p.read_bytes() for p in paths] if security_key else []
    epochs, kem = prf.epochs_in(blobs), prf.needs_kem(blobs)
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

    for encp in track(paths, description="Decrypting"):
        try:
            res = open_blob(encp.read_bytes(), storage_secrets, used_passwords)
        except ValueError as e:
            typer.secho(f"Can't decrypt {encp.name}: {e}", fg="red")
            continue
        if res is None:
            typer.secho(
                f"Failed to unwrap key for {encp.name} (no matching secret).", fg="red"
            )
            continue
        name, pt = res

        # The name comes from the header (unauthenticated in v2, and in v3 chosen by
        # whoever encrypted): never let it pick a directory. Keep only the last component.
        safe_name = Path(name.replace("\\", "/")).name
        if safe_name in ("", ".", "..") or "\x00" in safe_name:
            typer.secho(f"Refusing unsafe file name {name!r} in {encp.name}", fg="red")
            continue
        if safe_name != name:
            typer.secho(f"Header file name {name!r} sanitised to {safe_name!r}", fg="yellow")
        dst = (out_dir or encp.parent) / safe_name
        if dst.is_symlink():
            typer.secho(f"Refusing to write through symlink {dst}", fg="red")
            continue
        if dst.exists() and any(dst.samefile(p) for p in paths if p.exists()):
            typer.secho(f"Refusing to overwrite input file {dst}", fg="red")
            continue
        dst.write_bytes(pt)
        print(f"[green]✓[/green] {encp} -> {dst}")
