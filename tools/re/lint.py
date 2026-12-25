"""Check the annotations against ``checks.toml``, each other, the image and its code.

``--apply`` rewrites addresses and values the prose cites in hex as their names;
``--profile`` reports how much of the image is code, buffers and documented data."""

from __future__ import annotations

import argparse

import dejennings

from tools.re import decoder


def profile(listing: dejennings.Listing, notes: dejennings.Project) -> str:
    """The bytes of each sort, and the largest data without notes of any kind."""
    spans = dejennings.data_spans(listing, notes.entries)
    held = {(lo, hi): int((listing.mem[lo:hi] != 0).sum()) for lo, hi in spans}
    bare = {
        span: n
        for span, n in held.items()
        if n and not notes.entries.get(span[0], {}).keys() & {"notes", "internal_notes"}
    }
    total = decoder.END_ADDR_EXCL - decoder.LOAD_ADDR
    data, filled = sum(hi - lo for lo, hi in spans), sum(held.values())
    sorts = {
        "instructions": total - data,
        "zero data": data - filled,
        "data with notes": filled - sum(bare.values()),
        "data without notes": sum(bare.values()),
    }
    rows = [f"{n:6d} B {n / total:6.1%}  {sort}" for sort, n in sorts.items()]
    for (lo, hi), n in sorted(bare.items(), key=lambda kv: -kv[1])[:20]:
        name = notes.entries.get(lo, {}).get("name", "")
        rows.append(f"  ${lo:04X}-${hi - 1:04X} {n:5d} B  {name}")
    return "\n".join(rows)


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
        print(profile(listing, notes))
        return 0
    found = dejennings.analyse(listing, notes, [decoder.LOAD_ADDR])
    problems = notes.check(listing, names, found.code.constants())
    print("\n".join([*problems, f"{len(problems)} problems"]))
    return int(bool(problems))


if __name__ == "__main__":
    raise SystemExit(main())
