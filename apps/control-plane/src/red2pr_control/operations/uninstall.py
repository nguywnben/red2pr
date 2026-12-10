"""Data-preserving uninstall path validation (SEC-035).

Delegates to the canonical `py_contracts.purge_path` implementation shared
with the operator CLI (PAND-35); this module preserves the existing
control-plane import surface only.
"""

from __future__ import annotations

from pathlib import Path

from py_contracts.purge_path import UnsafePurgePath, validate_owned_purge_path

__all__ = ["UnsafePurgePath", "validate_purge_path"]


def validate_purge_path(target: Path, *, owned_roots: tuple[Path, ...]) -> Path:
    """Resolve a purge target without following a symlink escape; reject roots and parents."""
    return validate_owned_purge_path(target, owned_roots)
