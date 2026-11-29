import typer

from texcret import passwords


def gen_passphrase(
    words: int = typer.Option(passwords.DEFAULT_WORDS, min=4, max=64, help="Number of words"),
    separator: str = typer.Option("-", help="Between words"),
):
    """Print a random passphrase (EFF large wordlist, about 12.9 bits a word)."""
    typer.echo(passwords.gen_passphrase(words, separator))
