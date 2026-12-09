import typing as t
from pathlib import Path

import typer
from rich import print
from rich.progress import track

from texcret import config, passwords, prf, recipients, v3
from texcret.utils import RP_ID_OPTION, prep_secrets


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
    security_key: bool = typer.Option(
        False, "--security-key", help="Also use this origin's PRF credentials on the plugged-in security key"
    ),
    rp_id: str = RP_ID_OPTION,
    epoch: int = typer.Option(
        None, min=0, max=2**32 - 1, help=f"Current epoch: PRF keys to encrypt for (default: texcret.toml, then {prf.DEFAULT_EPOCH})"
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
    """Encrypt files."""
    try:
        epoch, recipients_file = config.resolve(config_file, no_config, epoch, recipients_file)
        public_keys = recipients.prepare(recipients_file, recipients_fingerprint, typer.echo)
    except ValueError as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(11) from None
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
            epochs={epoch: None},
        )
    write_secrets = prf.writers(storage_secrets, epoch, warn=lambda m: typer.secho(m, fg="red")) + public_keys

    if not write_secrets and not used_passwords:
        typer.secho(f"No PRF keys (epoch {epoch}) or passwords to encrypt for.", fg="red")
        raise typer.Exit(11)

    if used_passwords and not passwords.gate(
        used_passwords, allow_weak=allow_weak_password, hibp=hibp, echo=lambda m: typer.secho(m, fg="red")
    ):
        raise typer.Exit(12)

    for p in track(paths, description="Encrypting"):
        try:
            blob = v3.seal(p.read_bytes(), p.name, write_secrets, used_passwords)
        except ValueError as e:
            typer.secho(f"Can't encrypt {p}: {e}", fg="red")
            raise typer.Exit(13) from None
        (out_dir or p.parent).mkdir(parents=True, exist_ok=True)
        dst = (out_dir or p.parent) / (p.name + ".enc")
        dst.write_bytes(blob)
        n = len(write_secrets) + len(used_passwords)
        print(f"[green]✓[/green] {p} -> {dst}  (recipients={n})")
