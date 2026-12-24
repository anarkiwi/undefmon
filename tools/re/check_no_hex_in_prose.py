"""Lint: annotation prose names addresses by label, never as ``$XXXX``.

``evidence`` and ``internal_notes`` may quote addresses. Named addresses are
rewritten by ``tools.re.substitute_hex_refs --apply``; the rest need a label.
"""

from __future__ import annotations

import re
import sys

from tools.re.emit_defmon_source import load_annotations
from tools.re.substitute import ANNOTATIONS, Hit, prose, report

_HEX_RE = re.compile(r"\$[0-9A-Fa-f]{4}(?![0-9A-Fa-f])")


def find_hex_hits(annotations: dict[int, dict]) -> list[Hit]:
    """The prose fields holding a 4-digit hex address."""
    return [
        Hit(address, field, text, sorted(set(found)))
        for address, field, text in prose(annotations)
        if (found := _HEX_RE.findall(text))
    ]


def main(argv: list[str] | None = None) -> int:
    """Check the annotations."""
    hits = find_hex_hits(load_annotations(ANNOTATIONS))
    return report("check_no_hex_in_prose", "$XXXX addresses", hits, argv)


if __name__ == "__main__":
    sys.exit(main())
