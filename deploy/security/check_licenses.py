#!/usr/bin/env python3
"""Enforce the Red2PR license allowlist over dependency SBOM/license data.

Inputs are the machine-readable inventories the CI supply-chain job
produces: Syft CycloneDX SBOMs (``--syft-sbom``, repeatable) for the
Python production venv and ``pnpm licenses`` JSON reports
(``--pnpm-licenses``, repeatable) for the JS workspaces. Every package
license must be in ``deploy/security/license_allowlist.json`` (directly,
via a documented alias, or via a package-scoped exception with a
rationale); anything else — including a missing license declaration on
a real package component — fails closed.

License policy: permissive licenses only, plus explicitly named
weak-copyleft exceptions for packages whose license text was verified
in the shipped artifact (see the allowlist file). SPDX expressions are
evaluated atom-by-atom (strictest reading for both AND and OR).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-+]*")
_OPERATORS = {"AND", "OR", "WITH"}


def license_atoms(value: str) -> list[str]:
    """Split an SPDX expression or bare license string into atoms."""
    return [token for token in _TOKEN_RE.findall(value) if token not in _OPERATORS]


class Allowlist:
    def __init__(self, data: dict[str, Any]) -> None:
        self.allowed: set[str] = set(data.get("allowed", []))
        self.aliases: dict[str, str] = dict(data.get("aliases", {}))
        self.exceptions: dict[tuple[str, str], str] = {}
        for entry in data.get("exceptions", []):
            package = str(entry["package"])
            license_id = str(entry["license"])
            rationale = str(entry.get("rationale", "")).strip()
            if not rationale:
                raise ValueError(f"exception for {package}/{license_id} lacks a rationale")
            self.exceptions[(package, license_id)] = rationale

    def is_allowed(self, package: str, license_id: str) -> bool:
        if (package, license_id) in self.exceptions:
            return True
        canonical = self.aliases.get(license_id, license_id)
        return canonical in self.allowed


def sbom_packages(path: Path) -> list[tuple[str, str, list[str]]]:
    """(name, version, license strings) for real packages in a CycloneDX SBOM.

    Components without a package URL are file-level cataloger noise
    (dist-info files, source files) and carry no license identity; they
    are skipped. A real package with no license field yields an empty
    license list, which the caller treats as a violation.
    """
    document = json.loads(path.read_text(encoding="utf-8"))
    packages: list[tuple[str, str, list[str]]] = []
    for component in document.get("components", []):
        if not str(component.get("purl", "")).startswith("pkg:"):
            continue
        licenses: list[str] = []
        for entry in component.get("licenses") or []:
            if "expression" in entry:
                licenses.append(str(entry["expression"]))
            elif "license" in entry:
                license_obj = entry["license"]
                licenses.append(str(license_obj.get("id") or license_obj.get("name") or ""))
        packages.append(
            (str(component.get("name", "")), str(component.get("version", "")), licenses)
        )
    return packages


def pnpm_packages(path: Path) -> list[tuple[str, str, list[str]]]:
    """(name, version, license strings) from a `pnpm licenses list --json` report."""
    document = json.loads(path.read_text(encoding="utf-8"))
    packages: list[tuple[str, str, list[str]]] = []
    for license_id, entries in document.items():
        for entry in entries:
            for version in entry.get("versions", []):
                packages.append((str(entry["name"]), str(version), [str(license_id)]))
    return packages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=Path("deploy/security/license_allowlist.json"),
        help="license allowlist JSON",
    )
    parser.add_argument(
        "--syft-sbom", action="append", type=Path, default=[], help="CycloneDX SBOM (repeatable)"
    )
    parser.add_argument(
        "--pnpm-licenses",
        action="append",
        type=Path,
        default=[],
        help="pnpm licenses JSON report (repeatable)",
    )
    args = parser.parse_args(argv)
    try:
        allowlist = Allowlist(json.loads(args.allowlist.read_text(encoding="utf-8")))
        inventories: list[tuple[str, list[tuple[str, str, list[str]]]]] = []
        for sbom_path in args.syft_sbom:
            inventories.append((f"syft:{sbom_path}", sbom_packages(sbom_path)))
        for report_path in args.pnpm_licenses:
            inventories.append((f"pnpm:{report_path}", pnpm_packages(report_path)))
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"license check rejected input: {exc}", file=sys.stderr)
        return 2

    violations: list[str] = []
    checked = 0
    for source, packages in inventories:
        for name, version, licenses in packages:
            checked += 1
            atoms: list[str] = []
            for value in licenses:
                atoms.extend(license_atoms(value))
            if not atoms:
                violations.append(f"{source}: {name}@{version} declares no license")
                continue
            for atom in atoms:
                if not allowlist.is_allowed(name, atom):
                    violations.append(f"{source}: {name}@{version} license {atom!r} not allowed")
    if violations:
        print("License allowlist violations:", file=sys.stderr)
        for violation in sorted(set(violations)):
            print(f"  {violation}", file=sys.stderr)
        return 1
    print(
        f"License allowlist OK: {checked} packages checked across {len(inventories)} inventories."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
