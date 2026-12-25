"""Debug defMON with its recovered names: ``jennings-handler``'s debugger on a machine that
``defmon-driver`` has taken to an editor screen.

    python3 -m tools.debug                                # commands from stdin
    python3 -m tools.debug --tune 4 --screen sidtab --do "break raster_irq_entry; run; back 3"
    python3 -m tools.debug --names build/defmon.json      # write the names, for
        # jennings-handler dis defmon.prg --annotations build/defmon.json
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from defmon_driver.tune_manifest import TUNES
from defmon_driver.tune_navigation import cursor_load_tune
from jennings_handler import debug, live
from jennings_handler.session import Session

from tools.emulator import DRIVE, END_ADDR_EXCL, LOAD_ADDR, session, wait_disk_idle
from tools.fixtures import ensure_disk
from tools.re.callgraph import ANNOTATIONS
from tools.re.emit_defmon_source import extract_annotation_labels, load_annotations
from tools.re.memory import load_labels, load_segments
from tools.sweep import DEFAULT_BIN, DEFAULT_D64, SCREENS, editor_screens


def names() -> live.Notes:
    """The curated names, the roles of the code and the data segments, one that another
    starts inside ending there."""
    annotations = load_annotations(ANNOTATIONS)
    segments = load_segments()
    starts = [row["start"] for row in segments[1:]] + [0x10000]
    return live.ram_notes(
        load_labels() | extract_annotation_labels(annotations),
        {
            address: " ".join(entry["role"].split())
            for address, entry in annotations.items()
            if entry.get("role") and LOAD_ADDR <= address < END_ADDR_EXCL
        },
        [
            (row["start"], min(row["end_excl"], following), "bytes")
            for row, following in zip(segments, starts)
        ],
    )


def main(argv: list[str] | None = None) -> int:
    """Command line entry point."""
    tunes = {tune.dir_index: tune for tune in TUNES}
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--d64", type=Path, default=DEFAULT_D64)
    ap.add_argument("--tune", type=int, choices=tunes, metavar="DIR_INDEX")
    ap.add_argument("--screen", choices=SCREENS, default=SCREENS[0])
    ap.add_argument("--names", type=Path, metavar="FILE", help="write the names only")
    debug.console_options(ap)
    args = ap.parse_args(argv)
    if args.names:
        names().save(args.names)
        return 0
    if not args.d64.is_file():
        ensure_disk(args.d64, DEFAULT_D64.name)
    with (
        tempfile.TemporaryDirectory(prefix="defmon-") as workdir,
        session(args.bin.read_bytes(), args.d64) as (driver, _),
    ):
        if args.tune is not None:
            cursor_load_tune(driver, tunes[args.tune])
            wait_disk_idle(driver)
        for command in editor_screens(driver)[args.screen]:
            command()
        if not args.annotations:
            args.annotations = Path(workdir) / "names.json"
            names().save(args.annotations)
        return debug.console(Session(driver.bm.m, drives=[(DRIVE, "1541")]), args)


if __name__ == "__main__":
    sys.exit(main())
