"""Assemble ``defmon.asm`` and compare it with the static image."""

from __future__ import annotations

import argparse
from pathlib import Path

import dejennings
from jennings import kickass

from tools.re.decoder import END_ADDR_EXCL, LOAD_ADDR, ROOT, STATIC_BIN


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--static", type=Path, default=STATIC_BIN)
    ap.add_argument("--source", type=Path, default=ROOT / "defmon.asm")
    args = ap.parse_args(argv)
    body = args.static.read_bytes()[LOAD_ADDR:END_ADDR_EXCL]
    want = dejennings.load_bytes(body, base=LOAD_ADDR)
    source = kickass.Kick(args.source.read_text("utf-8"), str(args.source)).run()
    start, data = source.image()
    found = dejennings.differences(dejennings.load_bytes(data, base=start), want)
    for at, *held in found[:20]:
        has, wants = ("nothing" if b is None else f"${b:02X}" for b in held)
        print(f"  ${at:04X}: {has}, the image holds {wants}")
    print(f"{len(found)} differing bytes")
    return int(bool(found))


if __name__ == "__main__":
    raise SystemExit(main())
