"""Checked-in curated desktop recipe definitions.

Curated recipes are ordinary strict recipe files under ``images/curated``.
Loading never accepts arbitrary paths, symlinks or traversal. The
``security-lab-desktop`` definition is validated metadata for a future VM
builder; the container builder, pipeline, bundler and loader refuse VM
profiles.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .errors import ConfigError
from .recipe import Recipe, load_recipe_file

CURATED_NAME_PATTERN = re.compile(r'^[a-z][a-z0-9-]{0,63}$')


def curated_recipes_dir() -> Path:
    return Path(__file__).resolve().parent.parent / 'curated'


def load_curated_recipe(
    name: str,
    *,
    curated_dir: str | os.PathLike[str] | None = None,
) -> Recipe:
    if not isinstance(name, str) or not CURATED_NAME_PATTERN.match(name):
        raise ConfigError('Curated recipe name must be a lowercase name such as starter-desktop.')
    root = Path(curated_dir) if curated_dir is not None else curated_recipes_dir()
    if root.is_symlink() or not root.is_dir():
        raise ConfigError('Curated recipe directory must be a real directory.')
    path = root / f'{name}.json'
    if path.is_symlink():
        raise ConfigError('Curated recipe path must be a regular file, not a symlink.')
    if not path.is_file():
        raise ConfigError(f'Curated recipe {name!r} is not checked in.')
    return load_recipe_file(path, allowed_root=root)


def list_curated_recipes(*, curated_dir: str | os.PathLike[str] | None = None) -> list[str]:
    root = Path(curated_dir) if curated_dir is not None else curated_recipes_dir()
    if root.is_symlink() or not root.is_dir():
        raise ConfigError('Curated recipe directory must be a real directory.')
    names: list[str] = []
    for entry in sorted(root.iterdir()):
        if entry.is_symlink() or not entry.is_file() or entry.suffix != '.json':
            continue
        name = entry.stem
        if CURATED_NAME_PATTERN.match(name):
            names.append(name)
    return names
