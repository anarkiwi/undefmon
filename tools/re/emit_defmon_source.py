"""Write ``defmon.asm``: the static image disassembled, analysed and documented by
``dejennings`` with the annotations."""

from __future__ import annotations

import argparse
from pathlib import Path

import dejennings

from tools.re import decoder


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=decoder.ROOT / "defmon.asm")
    args = ap.parse_args(argv)
    listing, notes = decoder.load_listing(), decoder.project()
    found = dejennings.analyse(listing, notes, [decoder.LOAD_ADDR], progress=True)
    known = dejennings.explain(listing, notes, decoder.names(), found)
    text = dejennings.source(listing, dialect="kickass", project=notes, known=known)
    args.out.write_text(text, encoding="utf-8")
    print(f"wrote {args.out}: {len(listing.insns)} instructions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
