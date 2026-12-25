"""The static image, its annotations and which of its bytes are instructions.

``dejennings`` descends from the ``[entry]`` names and the executed addresses
in the sweep's trace; executed code wins over anything decoded across it."""

from __future__ import annotations

import dataclasses
import functools
import json
from collections.abc import Iterable
from pathlib import Path

import dejennings
from dejennings.project import Project
from vagrant_moses import regnames

LOAD_ADDR = 0x0800
END_ADDR_EXCL = 0xE787
RAM_UNDER_IO = range(0xD000, 0xE000)
# The CPU port, the load end, the text colour, the RAM vectors, the screen, the VIC and the
# SIDs but for the registers of the second that defMON has code at, the CIAs and
# colour RAM, the KERNAL's jump table and the CPU vectors.
MACHINE = (
    range(0x0000, 0x0002),
    range(0x00AE, 0x00B0),
    range(0x0286, 0x0287),
    range(0x0314, 0x031A),
    range(0x0400, 0x0401),
    range(0xD000, 0xD519),
    range(0xD800, 0xDE00),
    range(0xFF81, 0x10000),
)
IO_PORT = 0x35

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
ANNOTATIONS = HERE / "annotations.toml"
TABLES = ("memory", "names", "layout", "checks")
STATIC_BIN = ROOT / "artefacts" / "defmon-static.bin"
ENTRYPOINTS = ROOT / "trace" / "entrypoints.json"


@functools.cache
def project() -> Project:
    """The curated annotations."""
    return Project.load(ANNOTATIONS, *(HERE / f"{name}.toml" for name in TABLES))


@functools.cache
def names() -> dict[int, str]:
    """``{address: name}``, the machine's own over those of the annotations."""
    machine = regnames.names(("kernal",), {0xD400: "SID", 0xD500: "SID2"})
    return project().names(
        {at: name for at, name in machine.items() if any(at in run for run in MACHINE)}
    )


def load_executed(trace: Path) -> frozenset[int]:
    """The executed addresses in a sweep trace."""
    return frozenset(int(pc, 16) for pc in json.loads(trace.read_text("utf-8"))["pcs"])


def disassemble(
    mem: bytes, entries: Iterable[int], executed: frozenset[int]
) -> dejennings.Listing:
    """The code of ``mem`` reachable from ``entries`` and ``executed``."""
    starts = {pc for pc in entries if LOAD_ADDR <= pc < END_ADDR_EXCL}
    listing = dejennings.descend(
        dejennings.load_bytes(mem[LOAD_ADDR:END_ADDR_EXCL], base=LOAD_ADDR),
        dict.fromkeys(starts, "seed"),
        oracle=dejennings.Oracle(executed=executed),
        ports={pc: IO_PORT for pc in starts if pc not in RAM_UNDER_IO},
        resolve=False,
        prune=False,
    )
    return dataclasses.replace(listing, insns=listing.primary(), overlaps={})


@functools.cache
def load_listing(
    static_bin: Path = STATIC_BIN, trace: Path = ENTRYPOINTS
) -> dejennings.Listing:
    """The static image disassembled from the curated entry points and ``trace``."""
    entries = project().table("entry")
    return disassemble(static_bin.read_bytes(), entries, load_executed(trace))
