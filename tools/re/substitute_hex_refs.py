"""Substitute opaque `$XXXX` hex refs with semantic names in annotation prose.

For every `$XXXX` reference inside annotation summary / notes / callers /
inputs / outputs / clobbers / values fields where the address has a known
semantic name (derived from annotations.toml self-naming convention +
SEED_LANDMARKS + EQUATE_LABELS + memory.toml labels), replace the
hex with the name. Preserve indexed suffixes (`,X` / `,Y` → uppercase).

Two modes:
  --check (default): exit 0 if no pending substitutions; exit 1 with a
    listing of pending substitutions otherwise. Use in CI / `make verify`.
  --apply: rewrite tools/re/annotations.toml in place with the
    substitutions applied. Also deduplicates `name name` and `name (name)`
    artifacts that result when the original prose already mentioned the
    name alongside the hex.

`evidence` and `internal_notes` fields are skipped (they contain literal
CLI commands and historical narrative where the hex is meaningful).
"""

from __future__ import annotations

import re
import sys

from tools.re.emit_defmon_source import (
    extract_annotation_labels,
    image_labels,
    load_annotations,
    load_refuted_addresses,
)
from tools.re.substitute import ANNOTATIONS, PROSE_FIELDS, Finder, run

# Match $XXXX with optional ,X / ,Y indexed suffix. The trailing \b
# guard ensures we don't eat into longer hex tokens (8-digit hashes
# etc.). The (?![0-9A-Fa-f]) negative lookahead handles the case
# `$XXXX5` where the trailing 5 is meaningful and shouldn't fuse.
_HEX_REF_RE = re.compile(r"\$([0-9A-Fa-f]{4})(?![0-9A-Fa-f])((?:,[XYxy])?)")


def build_addr_to_name() -> dict[int, str]:
    """``{address: name}``: the curated tables first, then annotation names.
    Refuted addresses are no labels."""
    named = extract_annotation_labels(load_annotations(ANNOTATIONS)) | image_labels()
    refuted = load_refuted_addresses(ANNOTATIONS)
    return {addr: name for addr, name in named.items() if addr not in refuted}


def finder(names: dict[int, str]) -> Finder:
    """Finds the refs to named addresses, keeping an index suffix."""

    def find(line: str) -> list[tuple[int, int, str]]:
        return [
            (*m.span(), names[int(m[1], 16)] + m[2].upper())
            for m in _HEX_REF_RE.finditer(line)
            if int(m[1], 16) in names
        ]

    return find


def main(argv: list[str] | None = None) -> int:
    """Check or rewrite the annotations."""
    return run("substitute_hex_refs", PROSE_FIELDS, finder(build_addr_to_name()), argv)


if __name__ == "__main__":
    sys.exit(main())
