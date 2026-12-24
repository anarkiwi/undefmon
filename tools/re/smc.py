"""Self-modified instructions of the static image.

``cloudchaymber.vsa.smc`` follows the whole program and gives, for every byte
of code, the stores that may write it and the values each stores. An
instruction is patched when a store names one of its bytes alone. A store
through an index or a pointer has no single target and is left to the curated
``[smc_dispatch]``, ``[smc_branch]`` and ``[smc_opcode]`` sections of
``annotations.toml``.

$D000-$DFFF is I/O to every store outside that range: the image maps its RAM
only while code there runs, or through ``jsr_with_ram_helper``.
"""

from __future__ import annotations

import tomllib
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import NamedTuple

import numpy as np
from cloudchaymber import isa
from cloudchaymber.vsa import smc
from cloudchaymber.vsa.smc import SmcMap

IO = range(0xD000, 0xE000)
#: The KERNAL's IRQ and NMI vectors in RAM.
RAM_VECTORS = (0x0314, 0x0318)
_JSR, _JMP = 0x20, 0x4C


class Catalogue(NamedTuple):
    """Patched instructions by address: call and jump operands, branch offsets
    and opcodes, in the shape the emitter renders."""

    dispatch: dict[int, dict]
    branch: dict[int, dict]
    opcode: dict[int, dict]


def _address(text: str) -> int:
    return int(text.removeprefix("$"), 16)


def _curated(raw: Mapping, section: str) -> dict[int, dict]:
    """One section of the annotations with its addresses as integers."""
    return {
        _address(key): {
            "description": body.get("description", ""),
            "patch_sources": [_address(pc) for pc in body.get("patch_sources", ())],
            "candidate_opcodes": list(body.get("candidate_opcodes", ())),
            "targets": [
                {
                    "addr": _address(target["addr"]),
                    "name": target.get("name", ""),
                    "context": target.get("context", ""),
                }
                for target in body.get("targets", ())
            ],
        }
        for key, body in raw.get(section, {}).items()
    }


def analysis(
    mem: bytes,
    instr_at: Mapping[int, tuple],
    entries: Collection[int] = (),
    progress: bool = False,
) -> SmcMap:
    """What the instructions ``instr_at``, run from ``entries``, store over themselves."""
    code = np.zeros(len(mem), bool)
    code[list(instr_at)] = True
    return smc.analyze(
        np.frombuffer(mem, np.uint8),
        entries,
        code=code,
        unmapped={pc: ((IO.start, IO.stop),) for pc in instr_at if pc not in IO},
        stores={},
        widen=True,
        vectors=smc.VECTORS + RAM_VECTORS,
        progress=progress,
    )


def patches(found: SmcMap) -> dict[int, set[int]]:
    """``{address: stores}`` for every code byte some store names alone."""
    named = {
        address: {pc for pc, exact in cell.writers.items() if exact}
        for address, cell in found.cells.items()
    }
    return {address: stores for address, stores in named.items() if stores}


def _candidates(found: SmcMap, stores: Collection[int]) -> set[str]:
    """Mnemonics of the opcodes ``stores`` put there, leaving out a store of any value."""
    values = [found.writers[pc].values for pc in stores]
    return {isa.mnemonic(op) for ops in values if len(ops) < 0x100 for op in ops}


def catalogue(
    found: SmcMap,
    mem: bytes,
    instr_at: Mapping[int, tuple],
    annotations: Path | None = None,
) -> Catalogue:
    """The patched instructions of ``found`` merged with the curated ones."""
    raw = tomllib.loads(annotations.read_text("utf-8")) if annotations else {}
    sites = patches(found)
    none: set[int] = set()

    def merge(section: str, stores: dict[int, set[int]]) -> dict[int, dict]:
        curated = _curated(raw, section)
        out = {}
        for pc in sorted(stores.keys() | curated.keys()):
            entry = curated.get(pc) or {"description": "", "targets": []}
            sources = stores.get(pc, none) | set(entry.get("patch_sources", ()))
            out[pc] = {**entry, "patch_sources": sorted(sources)}
        return out

    dispatch, branch, opcode = {}, {}, {}
    for pc in instr_at:
        if mem[pc] in (_JSR, _JMP):
            if named := sites.get(pc + 1, none) | sites.get(pc + 2, none):
                dispatch[pc] = named
        elif isa.is_branch(mem[pc]) and pc + 1 in sites:
            branch[pc] = sites[pc + 1]
        if pc in sites:
            opcode[pc] = sites[pc]

    flips = merge("smc_opcode", opcode)
    for pc, entry in flips.items():
        current = isa.mnemonic(mem[pc])
        entry["candidate_opcodes"] = entry.get("candidate_opcodes") or sorted(
            _candidates(found, opcode.get(pc, ())) - {current}
        )
        entry["current_mnem"] = current
        entry["inconclusive"] = not entry["candidate_opcodes"]
    return Catalogue(
        merge("smc_dispatch", dispatch), merge("smc_branch", branch), flips
    )
