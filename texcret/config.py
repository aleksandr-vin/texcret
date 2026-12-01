"""texcret.toml (#7): the current epoch and recipients file, so that every run uses the same ones."""

import os
import tomllib
import typing as t
from dataclasses import dataclass
from pathlib import Path

import typer

from . import prf
from .display import shown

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
    except (OSError, ValueError, RecursionError) as e:  # TOMLDecodeError and UnicodeDecodeError are ValueErrors
        raise ValueError(f"{shown(path)}: can't be read ({str(e)!r})") from None
    unknown = set(data) - {"epoch", "recipients"}
    if unknown:
        raise ValueError(f"{shown(path)}: unknown setting {', '.join(map(repr, sorted(unknown)))} (known: epoch, recipients)")
    epoch, recipients = data.get("epoch"), data.get("recipients")
    if epoch is not None and (type(epoch) is not int or not 0 <= epoch < 2**32):
        raise ValueError(f"{shown(path)}: epoch must be a whole number, 0 to {2**32 - 1}")
    if recipients is not None:
        if not isinstance(recipients, str) or not recipients:
            raise ValueError(f"{shown(path)}: recipients must be a file name")
        name, recipients = recipients, path.parent / recipients
        try:
            ok = recipients.is_file()
        except (OSError, ValueError):  # too long, or a NUL
            ok = False
        if not ok:
            raise ValueError(f"{shown(path)}: recipients file {name!r} not found")
    return Config(path, epoch, recipients)


def _check_owner(path: Path) -> None:
    """Like git's safe.directory: a config another user left (in /tmp, say) must not pick our readers."""
    if hasattr(os, "geteuid") and path.lstat().st_uid not in (os.geteuid(), 0):
        raise ValueError(f"{shown(path)} belongs to another user; pass --config FILE to use a {NAME} anyway, or --no-config")


def find(start: Path) -> t.Optional[Path]:
    """texcret.toml in `start`, or above it within the same git repository (never outside one).
    ValueError if there is one that can't be trusted or isn't a file."""
    start = start.resolve()
    dirs = [start, *start.parents]
    root = next((i for i, d in enumerate(dirs) if os.path.lexists(d / ".git")), 0)
    for i, d in enumerate(dirs[: root + 1]):
        path = d / NAME
        if os.path.lexists(path):
            if not path.is_file():
                raise ValueError(f"{shown(path)} is not a file")
            _check_owner(path)
            if i:
                _check_owner(dirs[root] / ".git")
            return path
    return None


def resolve(
    path: t.Optional[Path], no_config: bool, epoch: t.Optional[int], recipients: t.Optional[Path]
) -> t.Tuple[int, t.Optional[Path]]:
    """(epoch, recipients file): the command line first, then texcret.toml, then the defaults."""
    if path and no_config:
        raise ValueError("--config and --no-config don't go together")
    named = path is not None
    try:
        path = path or (None if no_config else find(Path.cwd()))
    except OSError as e:
        raise ValueError(f"can't look for {NAME} ({type(e).__name__}); pass --config or --no-config") from None
    cfg = load(path) if path else Config()
    if cfg.recipients and not recipients and not named:
        _check_owner(cfg.recipients)
        _check_owner(cfg.recipients.resolve())
    if cfg.path:
        typer.echo(f"Using {shown(cfg.path)}")
    if epoch is None:
        epoch = prf.DEFAULT_EPOCH if cfg.epoch is None else cfg.epoch
    return epoch, recipients or cfg.recipients
