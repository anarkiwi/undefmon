"""Reproduce artefacts/defmon-static.bin from the verified defMON disk image."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

import pydexomizer
from vagrant_moses import media

from tools.fixtures import ensure_disk

ARTEFACTS = Path(__file__).resolve().parent.parent / "artefacts"
DISK = ARTEFACTS / "defmon-20201008.d64"
STATIC_BIN = ARTEFACTS / "defmon-static.bin"
PROGRAM = "DEFMON-20201008"
STATIC_SHA = "bc78644c5597a91b86df54aabcc6fbc76ccedf5bf0f3ddc63ac475dc6527b329"


def unpack(disk: Path, program: str = PROGRAM) -> bytes:
    """The 64K memory image of the Exomizer-packed ``program`` on ``disk``."""
    (packed,) = (
        file.data for file in media.read_disk(disk.read_bytes()) if file.name == program
    )
    sfx = pydexomizer.decrunch_sfx(packed)
    image = bytearray(0x10000)
    image[sfx.start : sfx.start + len(sfx.data)] = sfx.data
    return bytes(image)


def main(argv: list[str] | None = None) -> int:
    """Write the static memory image after checking its digest."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--disk", type=Path, default=DISK)
    ap.add_argument("--out", type=Path, default=STATIC_BIN)
    args = ap.parse_args(argv)

    ensure_disk(args.disk, DISK.name)
    image = unpack(args.disk)
    digest = hashlib.sha256(image).hexdigest()
    if digest != STATIC_SHA:
        raise SystemExit(f"static image sha mismatch: {digest}, expected {STATIC_SHA}")
    args.out.write_bytes(image)
    print(f"wrote {args.out} ({len(image)} bytes)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
