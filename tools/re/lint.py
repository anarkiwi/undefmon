"""Check the annotations against ``checks.toml``, each other, the image and its code.

``--apply`` rewrites addresses and values the prose cites in hex as their names;
``--profile`` reports how much of the image is code, buffers and documented data."""

from __future__ import annotations

import argparse

import dejennings
from dejennings.info import profile, profile_text

from tools.re import decoder

NOTES = ("notes", "internal_notes")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--profile", action="store_true")
    args = ap.parse_args(argv)
    notes, names = decoder.project(), decoder.names()
    if args.apply:
        text = decoder.ANNOTATIONS.read_text("utf-8")
        decoder.ANNOTATIONS.write_text(notes.renamed(text, names), encoding="utf-8")
        return 0
    listing = decoder.load_listing()
    if args.profile:
        print(profile_text(profile(listing, notes, noted=NOTES)), end="")
        return 0
    found = dejennings.analyse(listing, notes, [decoder.LOAD_ADDR])
    problems = notes.check(listing, names, found.code.constants())
    print("\n".join([*problems, f"{len(problems)} problems"]))
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
