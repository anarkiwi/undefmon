"""The static image, its annotations and which of its bytes are instructions.

``dejennings`` descends from the ``[entry]`` names and the executed addresses
in the sweep's trace; executed code wins over anything decoded across it."""

from __future__ import annotations

import dataclasses
import functools
import json
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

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


class Image(NamedTuple):
    """A 64K memory image, ``{address: (mnemonic, mode, length)}`` of its
    instructions, and the addresses of their operand bytes."""

    mem: bytes
    instr_at: dict[int, tuple[str, str, int]]
    consumed: set[int]


@functools.cache
def project() -> Project:
    """The curated annotations."""
    return Project.load(ANNOTATIONS, *(HERE / f"{name}.toml" for name in TABLES))


@functools.cache
def names() -> dict[int, str]:
    """``{address: name}``, those of the hardware over those of the annotations."""
    known = project().raw["hardware"]
    return project().names({address(at): name for at, name in known.items()})


def load_annotations(path: Path = ANNOTATIONS) -> dict[int, dict]:
    """``{address: fields}`` of the annotations in one file."""
    return Project.load(path).entries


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


def image_of(listing: dejennings.Listing) -> Image:
    """The instructions of ``listing``."""
    code = listing.insns
    return Image(
        listing.mem.tobytes(),
        {pc: code[pc].shape() for pc in sorted(code)},
        {at for pc, insn in code.items() for at in range(pc + 1, insn.end)},
    )


def load_image(static_bin: Path = STATIC_BIN, trace: Path = ENTRYPOINTS) -> Image:
    """The instructions of :func:`load_listing`."""
    return image_of(load_listing(static_bin, trace))


def operand_bytes(mem: bytes, pc: int, size: int) -> tuple[int, int]:
    """The two operand bytes of the ``size``-byte instruction at ``pc``, absent
    ones as 0."""
    return mem[pc + 1] if size >= 2 else 0, mem[pc + 2] if size >= 3 else 0


def fixed_operand(mode: str, p1: int, p2: int) -> int | None:
    """The one address an unindexed operand names, else None."""
    if mode == "abs":
        return p1 | (p2 << 8)
    return p1 if mode == "zp" else None
