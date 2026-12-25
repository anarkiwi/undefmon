"""Compare the PRG Kick Assembler makes of ``defmon.asm`` with the static image."""

from __future__ import annotations

import argparse
from pathlib import Path

import dejennings

from tools.re.decoder import END_ADDR_EXCL, LOAD_ADDR, STATIC_BIN


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--static", type=Path, default=STATIC_BIN)
    ap.add_argument("--reassembled", type=Path, required=True)
    args = ap.parse_args(argv)
    body = args.static.read_bytes()[LOAD_ADDR:END_ADDR_EXCL]
    want = dejennings.load_bytes(body, base=LOAD_ADDR)
    got = dejennings.load(args.reassembled, kind="prg")
    found = dejennings.differences(got, want)
    for at, *held in found[:20]:
        has, wants = ("nothing" if b is None else f"${b:02X}" for b in held)
        print(f"  ${at:04X}: {has}, the image holds {wants}")
    print(f"{len(found)} differing bytes")
    return int(bool(found))


if __name__ == "__main__":
    raise SystemExit(main())
