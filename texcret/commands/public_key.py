import typer

from texcret import prf, recipients, v3, xwing
from texcret.utils import RP_ID_OPTION


def public_key(
    origin: str = typer.Option("https://localhost", help="Origin the credential was registered on"),
    rp_id: str = RP_ID_OPTION,
):
    """Print the public key(s) of the plugged-in security key, for a recipients file (one per credential)."""
    try:
        keys = prf.read_security_key(origin, {}, say=lambda m: typer.echo(m, err=True), kem=True, rp_id=rp_id)
    except prf.PrfError as e:
        typer.secho(str(e), fg="red", err=True)
        raise typer.Exit(11) from None
    for k in (k for k in keys if isinstance(k, v3.KemKey) and not k.read_only):
        typer.echo(recipients.to_text(xwing.public_key(k.seed)) + f" # {k.id.hex()}")
