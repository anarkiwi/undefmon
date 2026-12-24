"""Self-modified instructions of the static image.

An instruction is patched when a store in the image names one of its bytes as
an absolute or zero-page operand. Stores the image reaches only through an
index or a pointer have no single target and are left to the curated
``[smc_dispatch]``, ``[smc_branch]`` and ``[smc_opcode]`` sections of
``annotations.toml``.

$D000-$DFFF is I/O to every store outside that range: the image maps its RAM
only while code there runs, or through ``jsr_with_ram_helper``.
"""

from __future__ import annotations

import tomllib
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import NamedTuple

from cloudchaymber import isa
from cloudchaymber.flow import semantics

IO = range(0xD000, 0xE000)
_JSR, _JMP = 0x20, 0x4C
_IMMEDIATE_LOADS = {"A": 0xA9, "X": 0xA2, "Y": 0xA0}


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


def store_sites(mem: bytes, instr_at: Mapping[int, tuple]) -> dict[int, set[int]]:
    """``{address: stores}`` for every store or read-modify-write with a fixed
    target in RAM."""
    sites = defaultdict(set)
    for pc in instr_at:
        op = mem[pc]
        if isa.mode(op) not in ("abs", "zp") or not (
            isa.is_store(op) or isa.is_rmw(op)
        ):
            continue
        target = int.from_bytes(mem[pc + 1 : pc + isa.length(op)], "little")
        if target not in IO or pc in IO:
            sites[target].add(pc)
    return sites


def _stored_opcode(mem: bytes, instr_at: Mapping[int, tuple], store: int) -> str | None:
    """Mnemonic of the immediate the straight-line code before ``store`` last loads
    into the register it stores."""
    register = isa.mnemonic(mem[store])[-1]
    pc = store
    while True:
        before = (pc - n for n in (1, 2, 3))
        pc = next(
            (p for p in before if p in instr_at and p + isa.length(mem[p]) == pc), None
        )
        if pc is None:
            return None
        if mem[pc] == _IMMEDIATE_LOADS.get(register):
            return isa.mnemonic(mem[pc + 1])
        effect = semantics.role(mem[pc])
        if register in effect.writes or effect.ctrl[0] != "next":
            return None


def catalogue(
    mem: bytes, instr_at: Mapping[int, tuple], annotations: Path | None = None
) -> Catalogue:
    """The patched instructions found in ``mem`` merged with the curated ones."""
    raw = tomllib.loads(annotations.read_text("utf-8")) if annotations else {}
    sites = store_sites(mem, instr_at)
    none: set[int] = set()

    def merge(section: str, found: dict[int, set[int]]) -> dict[int, dict]:
        curated = _curated(raw, section)
        out = {}
        for pc in sorted(found.keys() | curated.keys()):
            entry = curated.get(pc) or {"description": "", "targets": []}
            sources = found.get(pc, none) | set(entry.get("patch_sources", ()))
            out[pc] = {**entry, "patch_sources": sorted(sources)}
        return out

    dispatch, branch, opcode = {}, {}, {}
    for pc in instr_at:
        if mem[pc] in (_JSR, _JMP):
            if stores := sites.get(pc + 1, none) | sites.get(pc + 2, none):
                dispatch[pc] = stores
        elif isa.is_branch(mem[pc]) and pc + 1 in sites:
            branch[pc] = sites[pc + 1]
        if pc in sites:
            opcode[pc] = sites[pc]

    flips = merge("smc_opcode", opcode)
    for pc, entry in flips.items():
        current = isa.mnemonic(mem[pc])
        found = {_stored_opcode(mem, instr_at, store) for store in opcode.get(pc, ())}
        entry["candidate_opcodes"] = entry.get("candidate_opcodes") or sorted(
            found - {None, current}
        )
        entry["current_mnem"] = current
        entry["inconclusive"] = not entry["candidate_opcodes"]
    return Catalogue(
        merge("smc_dispatch", dispatch), merge("smc_branch", branch), flips
    )
