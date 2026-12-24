"""Which bytes of the static image are instructions.

``dejennings`` descends from the curated entry points and the executed addresses
in the sweep's trace; executed code wins over anything decoded across it."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

import dejennings

from tools.re.dasm6502 import OPS

LOAD_ADDR = 0x0800
END_ADDR_EXCL = 0xE787
# BRK, RTI, JMP abs, RTS, JMP (ind)
ENDS_FLOW = frozenset({0x00, 0x40, 0x4C, 0x60, 0x6C})
RAM_UNDER_IO = range(0xD000, 0xE000)
# The CPU port value defMON runs with: I/O and RAM, no ROM.
IO_PORT = 0x35


class Image(NamedTuple):
    """A 64K memory image, ``{address: (mnemonic, mode, length)}`` of its
    instructions, and the addresses of their operand bytes."""

    mem: bytes
    instr_at: dict[int, tuple[str, str, int]]
    consumed: set[int]


def load_executed(trace: Path) -> frozenset[int]:
    """The executed addresses in a sweep trace."""
    return frozenset(int(pc, 16) for pc in json.loads(trace.read_text("utf-8"))["pcs"])


def decode(mem: bytes, entries: Iterable[int], executed: frozenset[int]) -> Image:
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
    instr_at = {pc: OPS[mem[pc]] for pc in sorted(listing.primary())}
    consumed = {pc + n for pc, (_, _, size) in instr_at.items() for n in range(1, size)}
    return Image(mem, instr_at, consumed)


def straight_line(
    mem: bytes, instr_at: dict[int, tuple[str, str, int]], start: int, limit: int
) -> list[int]:
    """Up to ``limit`` consecutive instructions from ``start``, ending with the
    first that never falls through."""
    pcs: list[int] = []
    pc = start
    while pc in instr_at and len(pcs) < limit:
        pcs.append(pc)
        if mem[pc] in ENDS_FLOW:
            break
        pc += instr_at[pc][2]
    return pcs
