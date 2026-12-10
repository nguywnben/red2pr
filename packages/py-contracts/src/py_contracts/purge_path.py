"""Canonical owned-root purge-path validation shared by the CLI and control plane.

Single implementation (PAND-35 dedupe): the operator CLI and the control-plane
operations module previously carried divergent copies. Both now delegate here.
Pure stdlib; no runtime-app imports.
"""

from __future__ import annotations

import os
from pathlib import Path


class UnsafePurgePath(ValueError):
    """Reject purge targets that can escape configured Red2PR-owned roots."""


def validate_owned_purge_path(target: Path, owned_roots: tuple[Path, ...]) -> Path:
    """Resolve a purge target without following a symlink escape; reject roots and parents.

    The target itself may be an owned root (an explicit purge of that root),
    but filesystem roots, the home directory, and its parents are never valid
    purge targets. Any symlink component (including the target itself) is
    rejected before resolution.
    """
    raw = Path(os.path.abspath(target))
    cursor = Path(raw.anchor)
    for part in raw.parts[1:]:
        cursor = cursor / part
        if cursor.is_symlink():
            raise UnsafePurgePath("Purge target contains a symlink component.")
    resolved = raw.resolve(strict=False)
    home = Path.home().resolve(strict=False)
    for root in owned_roots:
        owned_root = root.resolve(strict=False)
        if resolved == owned_root or resolved.is_relative_to(owned_root):
            if resolved == Path(resolved.anchor) or resolved == home or resolved in home.parents:
                raise UnsafePurgePath("Purge target may not be a filesystem or home root.")
            return resolved
    raise UnsafePurgePath("Purge target is outside configured Red2PR data directories.")
