"""Fail-closed release-tier resolution for ``release.yml`` (PAND-148, D1=A).

Resolves the release tier for one exact tag from two declarations that
must agree before the weaker Standard tier may be selected:

- ``docs/33_RELEASE_EVIDENCE_LEDGER.md`` (the evidence ledger at the
  tagged tree), and
- ``.github/release-notes/<tag>.md`` (the target release notes; the
  filename itself is the exact-tag scope).

Declarations are recognized only outside fenced code blocks, HTML
comments, and indented code, on lines starting (after at most three
spaces and one markdown bullet/quote marker) with ``release_tier:``.
The value must be exactly ``standard`` or ``rc``, terminated by space,
backtick, or ``.,;:)]`` punctuation (a value glued to other characters
is not a declaration). Tag tokens must be whole ``v<semver>`` tokens
with token boundaries. The ledger declaration MUST carry the exact
tag being released; a release-notes declaration may omit the tag (the
filename scopes it) but if it mentions tags, the exact tag must be
among them. A line carrying more than one ``release_tier:`` key is
refused outright. Prose examples in fences/comments/indented code and
mid-sentence mentions never count — a pre-tag template copied from an
older release therefore cannot mint a Standard tier for a new tag.

Resolution rule (anti-downgrade, fail-closed):

- ledger declares ``standard`` for this tag AND notes declare
  ``standard`` (scoped as above) -> ``standard``;
- exactly one side declares ``standard`` for this tag -> REFUSE
  (a missing notes file counts as undeclared);
- anything else (both ``rc``, one ``rc``, neither declares) -> ``rc``;
- conflicting applicable declarations, a value outside
  ``{standard, rc}``, a multi-declaration line, a missing/unreadable
  or symlinked ledger/notes input -> REFUSE.

The default is therefore the literal auditor ``--mode rc``; the
Standard tier (auditor ``--mode standard``, which never emits
``PRODUCTION_READY``) is reachable only on a unanimous, exact-tag
declaration in both files.

Usage:
    python3 deploy/security/release_tier.py --tag v1.1.0

Prints the resolved tier (``rc`` or ``standard``) on stdout; refusals
print ``Refusing release: ...`` on stderr and exit 1. Inputs are the
canonical in-tree paths only, read without following symlinks.
Stdlib-only and offline, like the readiness auditor it feeds.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
import sys
from pathlib import Path

VALID_TIERS = ("standard", "rc")
LEDGER_PATH = Path("docs/33_RELEASE_EVIDENCE_LEDGER.md")
NOTES_DIR = Path(".github/release-notes")
# Strict v<semver> tag shape, mirroring release.yml resolve-tag.
TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
# Whole-token tag mentions: not glued to identifier/dash characters on
# either side, and not a dotted suffix such as the ".md" of a path.
_TAG_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?![A-Za-z0-9_-]|\.[A-Za-z0-9])"
)
# Line-anchored declaration: <=3 leading spaces, one optional
# bullet/quote marker, optional opening backtick, the key, the value,
# then a boundary (end of line or space/backtick/punctuation).
_DECL_LINE_RE = re.compile(
    r"^ {0,3}(?:[-*>]\s*)?`?release_tier:\s*`?(?P<value>[A-Za-z][A-Za-z0-9_-]*)`?"
    r"(?=$|[\s`.,;:)\]])"
)
_DECL_KEY_RE = re.compile(r"release_tier\s*:")


class TierDeclarationError(ValueError):
    """A tier declaration is conflicting, invalid, or partial (refuse)."""


def _declarable_lines(text: str) -> list[str]:
    """Lines outside fenced code, HTML comments, and indented code.

    Over-stripping is safe here (a missed declaration resolves to the
    stricter tier or refuses), while under-stripping could mint a
    Standard tier from documentation examples.
    """
    lines: list[str] = []
    in_fence = False
    fence_marker = ""
    in_comment = False
    for raw in text.splitlines():
        stripped = raw.lstrip()
        if not in_comment:
            for marker in ("```", "~~~"):
                if stripped.startswith(marker):
                    if in_fence and fence_marker == marker:
                        in_fence = False
                        fence_marker = ""
                    elif not in_fence:
                        in_fence = True
                        fence_marker = marker
                    break
            if in_fence:
                continue
        if raw.startswith(("\t", "    ")):
            continue  # indented code block
        cleaned = ""
        pos = 0
        while pos < len(raw):
            if in_comment:
                end = raw.find("-->", pos)
                if end == -1:
                    pos = len(raw)
                    break
                in_comment = False
                pos = end + 3
            else:
                start = raw.find("<!--", pos)
                if start == -1:
                    cleaned += raw[pos:]
                    break
                cleaned += raw[pos:start]
                in_comment = True
                pos = start + 4
        lines.append(cleaned)
    return lines


def declared_tier(text: str, tag: str, source: str, *, require_tag_token: bool) -> str | None:
    """Tier declared for ``tag`` in one file, or None when undeclared for it.

    With ``require_tag_token`` (the ledger) a declaration line must
    carry the exact tag as a whole token. Otherwise (the notes, whose
    filename scopes the tag) a tagless declaration applies, while a
    line mentioning only other tags does not. Raises
    TierDeclarationError on multi-declaration lines, conflicting
    applicable declarations, or a value outside ``VALID_TIERS``.
    """
    found: set[str] = set()
    for line in _declarable_lines(text):
        if len(_DECL_KEY_RE.findall(line)) > 1:
            raise TierDeclarationError(
                f"{source} carries multiple release_tier declarations on one line for {tag}"
            )
        match = _DECL_LINE_RE.match(line)
        if match is None:
            continue
        mentions = _TAG_TOKEN_RE.findall(line)
        if require_tag_token:
            if tag not in mentions:
                continue  # ledger declarations bind to one exact tag only
        elif mentions and tag not in mentions:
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
    ledger = declared_tier(ledger_text, tag, "evidence ledger", require_tag_token=True)
    notes = (
        declared_tier(notes_text, tag, "release notes", require_tag_token=False)
        if notes_text is not None
        else None
    )
    if (ledger == "standard") != (notes == "standard"):
        raise TierDeclarationError(
            f"release_tier: standard for {tag} is declared in only one of "
            "the evidence ledger and the release notes; refusing to "
            "downgrade (declare standard in both files or in neither)"
        )
    if ledger == "standard":
        return "standard"
    return "rc"


def _read_no_follow(path: Path) -> str:
    """Read a regular file without following symlinks (fail-closed)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, encoding="utf-8") as handle:
        return handle.read()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="exact release tag, e.g. v1.1.0")
    args = parser.parse_args(argv)
    if TAG_RE.fullmatch(args.tag) is None:
        print(f"Refusing release: tag {args.tag!r} is not a strict v<semver> tag", file=sys.stderr)
        return 1
    try:
        ledger_text = _read_no_follow(LEDGER_PATH)
    except (OSError, UnicodeDecodeError) as exc:
        print(
            f"Refusing release: cannot read evidence ledger {LEDGER_PATH}: {exc}",
            file=sys.stderr,
        )
        return 1
    notes_path = NOTES_DIR / f"{args.tag}.md"
    try:
        notes_stat = notes_path.lstat()
    except OSError:
        notes_text: str | None = None
    else:
        if stat.S_ISLNK(notes_stat.st_mode):
            print(
                f"Refusing release: release notes {notes_path} is a symlink; "
                "the two-source tier rule requires a regular file",
                file=sys.stderr,
            )
            return 1
        try:
            notes_text = _read_no_follow(notes_path)
        except (OSError, UnicodeDecodeError) as exc:
            print(
                f"Refusing release: cannot read release notes {notes_path}: {exc}",
                file=sys.stderr,
            )
            return 1
    try:
        tier = resolve_tier(ledger_text, notes_text, args.tag)
    except TierDeclarationError as exc:
        print(f"Refusing release: {exc}", file=sys.stderr)
        return 1
    print(tier)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
