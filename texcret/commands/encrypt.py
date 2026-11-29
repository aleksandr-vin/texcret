import typing as t
from pathlib import Path

import typer
from rich import print
from rich.progress import track

from texcret import v3
from texcret.utils import prep_secrets


def encrypt(
    paths: t.List[Path] = typer.Argument(..., exists=True, readable=True),
    origin: str = typer.Option("https://localhost", help="Secrerts origin"),
    out_dir: Path = typer.Option(None, help="Output dir (default: alongside input)"),
    password: t.List[str] = typer.Option(None, help="Password(s); '-' to prompt"),
    arg_passwords: bool = typer.Option(False, help="Use argument passwords"),
    force_secrets: bool = typer.Option(True, help="Continue only if secrets opened"),
    allow_external_password_cache: bool = typer.Option(
        True, help="Allow external password cache (if pinentry is available)"
    ),
    reset_external_cache: bool = typer.Option(
        False, help="Reset external password cache (if pinentry is available)"
    ),
):
    """Encrypt files."""
    (storage_secrets, used_passwords) = prep_secrets(
        origin,
        password,
        use_arg_passwords=arg_passwords,
        force_secrets=force_secrets,
        allow_external_password_cache=allow_external_password_cache,
        reset_external_cache=reset_external_cache,
    )

    if not storage_secrets and not used_passwords:
        typer.secho("No secrets or passwords to encrypt for.", fg="red")
        raise typer.Exit(11)

    for p in track(paths, description="Encrypting"):
        blob = v3.seal(p.read_bytes(), p.name, storage_secrets, used_passwords)
        (out_dir or p.parent).mkdir(parents=True, exist_ok=True)
        dst = (out_dir or p.parent) / (p.name + ".enc")
        dst.write_bytes(blob)
        n = len(storage_secrets) + len(used_passwords)
        print(f"[green]✓[/green] {p} -> {dst}  (recipients={n})")
