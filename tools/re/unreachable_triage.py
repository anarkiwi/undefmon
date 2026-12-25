"""Triage the instructions no path of calls, jumps, branches or fall-through leads to
from the annotated addresses:

  - ``smc_io_band``: in the RAM under the I/O area, or a patched ``JSR``/``JMP``;
  - ``data_xref_only``: only data bytes that read as an instruction refer to it;
  - ``reachable_referrer``: reached code refers to it, so a computed jump or a
    table may lead there: a candidate entry point;
  - ``transitively_unreachable``: only unreached code refers to it;
  - ``isolated``: nothing refers to it.

The roots are those no unreached code leads to, by how many instructions each
leads to in turn. A report, not a gate."""

from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter
from collections.abc import Collection

import dejennings
from dejennings.graph import walk

from tools.re import decoder

BUCKETS = (
    "smc_io_band",
    "data_xref_only",
    "reachable_referrer",
    "transitively_unreachable",
    "isolated",
)


def classify(
    listing: dejennings.Listing, roots: Collection[int], patched: Collection[int]
) -> tuple[dict[int, str], list[tuple[int, int]]]:
    """``{address: bucket}`` of the instructions not reached from ``roots``, and
    ``(instructions led to, root)`` of their roots, largest first."""
    lost = listing.insns.keys() - dejennings.reachable(listing, roots)
    refs = dejennings.callers(listing)
    buckets, leads = {}, {}
    inner = set()
    for pc in sorted(lost):
        kinds = {ref.pc: ref.kind for ref in refs.get(pc, ()) if ref.kind != "fall"}
        sources = {at for at, kind in kinds.items() if kind != "apparent"}
        if pc in decoder.RAM_UNDER_IO or pc in patched:
            buckets[pc] = "smc_io_band"
        elif sources - lost:
            buckets[pc] = "reachable_referrer"
        elif sources:
            buckets[pc] = "transitively_unreachable"
        else:
            buckets[pc] = "data_xref_only" if kinds else "isolated"
        for source in sources & lost:
            leads.setdefault(source, []).append(pc)
            inner.add(pc)
    sizes = [(len(walk(leads, [root])), root) for root in lost - inner]
    return buckets, sorted(sizes, reverse=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sample", type=int, default=12, help="rows of each list")
    args = ap.parse_args(argv)
    notes, listing = decoder.project(), decoder.load_listing()
    entries = notes.entries
    buckets, roots = classify(listing, entries, notes.table("smc_dispatch"))
    starts = sorted(entries)

    def region(pc: int) -> str:
        at = bisect_right(starts, pc)
        return entries[starts[at - 1]]["name"] if at else "?"

    print(f"unreachable: {len(buckets)} of {len(listing.insns)} instructions")
    counts = Counter(buckets.values())
    for bucket in BUCKETS:
        print(f"  {counts[bucket]:5d}  {bucket}")
        found = [pc for pc, sort in buckets.items() if sort == bucket]
        for pc in found[: args.sample]:
            print(f"         ${pc:04X} in {region(pc)}")
    print("regions with the most:")
    for name, n in Counter(map(region, buckets)).most_common(args.sample):
        print(f"  {n:5d}  {name}")
    print("roots by the instructions they lead to:")
    for n, root in roots[: args.sample]:
        print(f"  {n:5d}  ${root:04X} in {region(root)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
