"""Fail-closed release-tier resolution for ``release.yml`` (PAND-148, D1=A).

Resolves the release tier for one exact tag from two declarations that
must agree before the weaker Standard tier may be selected:

- ``docs/33_RELEASE_EVIDENCE_LEDGER.md`` (the evidence ledger at the
  tagged tree), and
- ``.github/release-notes/<tag>.md`` (the target release notes).

Declaration grammar (line-anchored, case-sensitive): a line whose first
non-space content (allowing one markdown bullet/quote marker and an
optional opening backtick) is ``release_tier: <value>``. ``<value>``
must be exactly ``standard`` or ``rc``. A declaration line that also
mentions ``v<semver>`` tag tokens applies only when the tag being
released is among them; declarations for other tags are ignored. Prose
mentions mid-sentence never count.

Resolution rule (anti-downgrade, fail-closed):

- both files declare ``standard`` for this tag -> ``standard``;
- exactly one file declares ``standard`` for this tag -> REFUSE
  (partial declaration is a misconfiguration, never a silent
  downgrade; a missing notes file counts as undeclared);
- anything else (both ``rc``, one ``rc``, neither declares) -> ``rc``;
- conflicting applicable declarations in one file, or a value outside
  ``{standard, rc}``, or a missing ledger -> REFUSE.

The default is therefore the literal auditor ``--mode rc``; the
Standard tier (auditor ``--mode standard``, which never emits
``PRODUCTION_READY``) is reachable only on a unanimous declaration.

Usage:
    python3 deploy/security/release_tier.py --tag v1.1.0

Prints the resolved tier (``rc`` or ``standard``) on stdout; refusals
print ``Refusing release: ...`` on stderr and exit 1. Stdlib-only and
offline, like the readiness auditor it feeds.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

VALID_TIERS = ("standard", "rc")
LEDGER_PATH = Path("docs/33_RELEASE_EVIDENCE_LEDGER.md")
NOTES_DIR = Path(".github/release-notes")
# Strict v<semver> tag shape, mirroring release.yml resolve-tag.
TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
_TAG_TOKEN_RE = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?")
# Line-anchored: optional leading spaces, one bullet/quote marker, one
# optional backtick, then the declaration. Mid-sentence prose never matches.
_DECL_RE = re.compile(r"^\s*(?:[-*>]\s*)?`?release_tier:\s*`?(?P<value>[A-Za-z][A-Za-z0-9_-]*)`?")


class TierDeclarationError(ValueError):
    """A tier declaration is conflicting, invalid, or partial (refuse)."""


def declared_tier(text: str, tag: str, source: str) -> str | None:
    """Tier declared for ``tag`` in one file, or None when undeclared for it.

    Raises TierDeclarationError on conflicting applicable declarations
    or a value outside ``VALID_TIERS``.
    """
    found: set[str] = set()
    for line in text.splitlines():
        match = _DECL_RE.match(line)
        if match is None:
            continue
        mentions = _TAG_TOKEN_RE.findall(line)
        if mentions and tag not in mentions:
            continue  # declared for a different tag; not applicable here
        value = match.group("value")
        if value not in VALID_TIERS:
            raise TierDeclarationError(
                f"{source} declares invalid release_tier {value!r} for {tag}; "
                f"expected one of {', '.join(VALID_TIERS)}"
            )
        found.add(value)
    if len(found) > 1:
        raise TierDeclarationError(
            f"{source} declares conflicting release_tier values "
            f"({', '.join(sorted(found))}) for {tag}"
        )
    return found.pop() if found else None


def resolve_tier(ledger_text: str, notes_text: str | None, tag: str) -> str:
    """Resolve the release tier for ``tag`` from ledger + notes contents.

    ``notes_text=None`` means the release-notes file for this tag does
    not exist (counts as undeclared). Raises TierDeclarationError when
    exactly one side declares ``standard`` (partial declaration).
    """
    ledger = declared_tier(ledger_text, tag, "evidence ledger")
    notes = declared_tier(notes_text, tag, "release notes") if notes_text is not None else None
    if (ledger == "standard") != (notes == "standard"):
        raise TierDeclarationError(
            f"release_tier: standard for {tag} is declared in only one of "
            "the evidence ledger and the release notes; refusing to "
            "downgrade (declare standard in both files or in neither)"
        )
    if ledger == "standard":
        return "standard"
    return "rc"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="exact release tag, e.g. v1.1.0")
    parser.add_argument(
        "--ledger",
        default=str(LEDGER_PATH),
        help=f"evidence ledger path (default {LEDGER_PATH})",
    )
    parser.add_argument(
        "--notes",
        default=None,
        help=f"release notes path (default {NOTES_DIR}/<tag>.md)",
    )
    args = parser.parse_args(argv)
    if TAG_RE.fullmatch(args.tag) is None:
        print(f"Refusing release: tag {args.tag!r} is not a strict v<semver> tag", file=sys.stderr)
        return 1
    try:
        ledger_text = Path(args.ledger).read_text(encoding="utf-8")
    except OSError as exc:
        print(
            f"Refusing release: cannot read evidence ledger {args.ledger}: {exc}",
            file=sys.stderr,
        )
        return 1

    notes_path = Path(args.notes) if args.notes else NOTES_DIR / f"{args.tag}.md"
    notes_text = notes_path.read_text(encoding="utf-8") if notes_path.is_file() else None
    try:
        tier = resolve_tier(ledger_text, notes_text, args.tag)
    except TierDeclarationError as exc:
        print(f"Refusing release: {exc}", file=sys.stderr)
        return 1
    print(tier)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
