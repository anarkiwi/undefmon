"""Reproduce artefacts/defmon-static.bin from the verified defMON disk image."""

from __future__ import annotations

import argparse
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from fixturecache.manifest import digest

from .d64 import extract_prg
from .fixtures import ensure_disk

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTEFACTS = REPO_ROOT / "artefacts"

D64_PATH = ARTEFACTS / "defmon-20201008.d64"
PACKED_PRG = ARTEFACTS / "defmon-packed.prg"
STATIC_PRG = ARTEFACTS / "defmon-static.prg"
STATIC_BIN = ARTEFACTS / "defmon-static.bin"

PRG_NAME = "DEFMON-20201008"

EXPECTED_STATIC_BIN_SHA = (
    "bc78644c5597a91b86df54aabcc6fbc76ccedf5bf0f3ddc63ac475dc6527b329"
)


def extract_packed_prg() -> None:
    """Extract the compressed program from the disk."""
    if PACKED_PRG.is_file():
        return
    PACKED_PRG.write_bytes(extract_prg(D64_PATH, PRG_NAME))


def run_desfx(exomizer_bin: str) -> None:
    """Unpack the self-extracting PRG with Exomizer."""
    if STATIC_PRG.is_file():
        return
    cmd = [exomizer_bin, "desfx", "-q", "-o", str(STATIC_PRG), str(PACKED_PRG)]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise SystemExit(
            f"exomizer desfx failed (rc={result.returncode})\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )


def flatten_to_bin() -> None:
    """Place the program at its declared load address."""
    data = STATIC_PRG.read_bytes()
    load_addr = struct.unpack("<H", data[:2])[0]
    body = data[2:]
    end_addr = load_addr + len(body)
    if end_addr > 0x10000:
        raise SystemExit(
            f"PRG body overflows 64K: load=${load_addr:04X} body={len(body)}"
        )
    flat = bytearray(0x10000)
    flat[load_addr:end_addr] = body
    STATIC_BIN.write_bytes(bytes(flat))


def main() -> int:
    """Build the static memory image and check its digest."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--exomizer",
        default=shutil.which("exomizer") or "exomizer",
        help="path to exomizer binary (default: PATH lookup)",
    )
    ap.add_argument(
        "--force",
        action="store_true",
        help="rebuild from verified fixtures even if outputs already exist",
    )
    args = ap.parse_args()

    if args.force:
        for path in (D64_PATH, PACKED_PRG, STATIC_PRG, STATIC_BIN):
            path.unlink(missing_ok=True)

    if STATIC_BIN.is_file() and digest(STATIC_BIN) == EXPECTED_STATIC_BIN_SHA:
        print(f"{STATIC_BIN} already up to date", file=sys.stderr)
        return 0

    ensure_disk(D64_PATH, D64_PATH.name)
    extract_packed_prg()
    run_desfx(args.exomizer)
    flatten_to_bin()

    got = digest(STATIC_BIN)
    if got != EXPECTED_STATIC_BIN_SHA:
        raise SystemExit(
            f"{STATIC_BIN.name} sha mismatch: got {got}, "
            f"expected {EXPECTED_STATIC_BIN_SHA}"
        )
    print(f"wrote {STATIC_BIN} ({STATIC_BIN.stat().st_size} bytes)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
