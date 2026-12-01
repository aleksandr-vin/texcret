import typer

from texcret import prf, recipients, v3, xwing


def public_key(
    origin: str = typer.Option("https://localhost", help="Origin the credential was registered on"),
):
    """Print the public key(s) of the plugged-in security key, for a recipients file."""
    try:
        seeds = [k for k in prf.read_security_key(origin, {}, say=lambda m: typer.echo(m, err=True), kem=True)
                 if isinstance(k, v3.KemKey)]
    except prf.PrfError as e:
        typer.secho(str(e), fg="red", err=True)
        raise typer.Exit(11) from None
    for k in seeds[::2]:  # every second one is the twice-hashed variant, which only reads
        typer.echo(recipients.to_text(xwing.public_key(k.seed)) + f" # {k.id.hex()}")
