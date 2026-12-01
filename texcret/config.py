"""texcret.toml (#7): the current epoch and recipients file, so that every run uses the same ones."""

import tomllib
import typing as t
from dataclasses import dataclass
from pathlib import Path

import typer

from . import prf

NAME = "texcret.toml"
CONFIG_OPTION = typer.Option(
    None, "--config", exists=True, dir_okay=False, readable=True,
    help=f"Config file (default: {NAME} here or above, up to the root of the git repository)",
)
NO_CONFIG_OPTION = typer.Option(False, "--no-config", help=f"Ignore {NAME}")


@dataclass(frozen=True)
class Config:
    path: t.Optional[Path] = None
    epoch: t.Optional[int] = None
    recipients: t.Optional[Path] = None


def load(path: Path) -> Config:
    """ValueError if it is not exactly what we understand: a mistyped key must not change who can read."""
    try:
        data = tomllib.loads(path.read_bytes().decode("utf-8-sig"))
    except (OSError, ValueError) as e:  # TOMLDecodeError and UnicodeDecodeError are ValueErrors
        raise ValueError(f"{path}: can't be read ({e})") from None
    unknown = set(data) - {"epoch", "recipients"}
    if unknown:
        raise ValueError(f"{path}: unknown setting {', '.join(map(repr, sorted(unknown)))} (known: epoch, recipients)")
    epoch, recipients = data.get("epoch"), data.get("recipients")
    if epoch is not None and (type(epoch) is not int or not 0 <= epoch < 2**32):
        raise ValueError(f"{path}: epoch must be a whole number, 0 to {2**32 - 1}")
    if recipients is not None:
        if not isinstance(recipients, str) or not recipients:
            raise ValueError(f"{path}: recipients must be a file name")
        recipients = path.parent / recipients
        if not recipients.is_file():
            raise ValueError(f"{path}: recipients file {recipients} not found")
    return Config(path, epoch, recipients)


def find(start: Path) -> t.Optional[Path]:
    """texcret.toml in `start`, or above it within the same git repository (never outside one)."""
    start = start.resolve()
    dirs = [start, *start.parents]
    root = next((i for i, d in enumerate(dirs) if (d / ".git").exists()), 0)
    return next((d / NAME for d in dirs[: root + 1] if (d / NAME).is_file()), None)


def resolve(
    path: t.Optional[Path], no_config: bool, epoch: t.Optional[int], recipients: t.Optional[Path]
) -> t.Tuple[int, t.Optional[Path]]:
    """(epoch, recipients file): the command line first, then texcret.toml, then the defaults."""
    if path and no_config:
        raise ValueError("--config and --no-config don't go together")
    path = path or (None if no_config else find(Path.cwd()))
    cfg = load(path) if path else Config()
    if cfg.path:
        typer.echo(f"Using {cfg.path}")
    if epoch is None:
        epoch = prf.DEFAULT_EPOCH if cfg.epoch is None else cfg.epoch
    return epoch, recipients or cfg.recipients
