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
from dejennings.project import Project, address

LOAD_ADDR = 0x0800
END_ADDR_EXCL = 0xE787
RAM_UNDER_IO = range(0xD000, 0xE000)
IO_PORT = 0x35

HERE = Path(__file__).parent
ROOT = HERE.parents[1]
ANNOTATIONS = HERE / "annotations.toml"
TABLES = ("memory", "names", "layout", "checks", "hardware")
STATIC_BIN = ROOT / "artefacts" / "defmon-static.bin"
ENTRYPOINTS = ROOT / "trace" / "entrypoints.json"


@functools.cache
def project() -> Project:
    """The curated annotations."""
    return Project.load(ANNOTATIONS, *(HERE / f"{name}.toml" for name in TABLES))


@functools.cache
def names() -> dict[int, str]:
    """``{address: name}``, those of the hardware over those of the annotations."""
    known = project().raw["hardware"]
    return project().names({address(at): name for at, name in known.items()})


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
