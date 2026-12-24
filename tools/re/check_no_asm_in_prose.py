"""Lint: annotation roles describe code in words, without 6502 mnemonics.

Mnemonics match in upper case only, so "and" is a word. Instruction-level detail
belongs in ``notes``.
"""

from __future__ import annotations

import re
import sys

from tools.re.dasm6502 import OPS
from tools.re.emit_defmon_source import load_annotations
from tools.re.substitute import ANNOTATIONS, Hit, prose, report

_MNEMONIC_RE = re.compile(rf"\b(?:{'|'.join({name for name, _, _ in OPS.values()})})\b")


def find_mnemonic_hits(annotations: dict[int, dict]) -> list[Hit]:
    """The roles holding a mnemonic."""
    return [
        Hit(address, field, text, sorted(set(found)))
        for address, field, text in prose(annotations)
        if field == "role" and (found := _MNEMONIC_RE.findall(text))
    ]


def main(argv: list[str] | None = None) -> int:
    """Check the annotations."""
    hits = find_mnemonic_hits(load_annotations(ANNOTATIONS))
    return report("check_no_asm_in_prose", "6502 mnemonics", hits, argv)


if __name__ == "__main__":
    sys.exit(main())
