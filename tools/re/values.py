"""What the image's compares test and its stores write, by reaching definitions.

``cloudchaymber.flow.conditions.Definitions`` gives the value of each register at
each instruction as an expression; ``register_inputs`` annotations state what the
registers hold on entry to a function.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping
from typing import NamedTuple

from cloudchaymber.flow.conditions import Definitions

from tools.re.dasm6502 import fixed_operand, operand_bytes
from tools.re.decoder import Image

_COMPARES = {"CMP": "A", "CPX": "X", "CPY": "Y"}
_STORES = {"STA": "A", "STX": "X", "STY": "Y"}
_TRANSFERS = {"TAX": "A", "TAY": "A", "TXA": "X", "TYA": "Y"}
_FIXED = ("abs", "zp")
_ALL_BITS = 0xFF


class Constant(NamedTuple):
    """The immediate at ``pc``, ``value``, meets the variable at ``address``: the
    instruction at ``site`` stores it there, or compares it with the bits ``mask``
    of what was loaded from it."""

    pc: int
    value: int
    address: int
    site: int
    mask: int = _ALL_BITS


def definitions(
    image: Image,
    targets: Mapping[int, dict],
    patches: Collection[int],
    inputs: Mapping[int, Mapping[str, int]] | None = None,
) -> Definitions:
    """The definitions of ``image``. ``targets`` are the catalogued patched transfers,
    ``patches`` the bytes of code some store names, and ``inputs`` ``{function:
    {register: variable}}``."""
    return Definitions(
        image.mem,
        image.instr_at,
        patched=patches,
        jumps={
            pc: [target["addr"] for target in entry["targets"]]
            for pc, entry in targets.items()
            if entry.get("targets")
        },
        given={
            pc: {reg.upper(): ("load", "abs", at, None) for reg, at in regs.items()}
            for pc, regs in (inputs or {}).items()
        },
    )


def _loaded(expr: tuple) -> Iterator[tuple[int | None, int]]:
    """``(variable, mask)`` of each value ``expr`` may be, None where it is no variable."""
    mask = _ALL_BITS
    while expr[0] == "&" and expr[2][0] == "const":
        expr, mask = expr[1], mask & expr[2][1]
    if expr[0] == "any":
        for part in expr[1:]:
            yield from ((at, mask & bits) for at, bits in _loaded(part))
    else:
        yield expr[2] if expr[0] == "load" and expr[1] in _FIXED else None, mask


def compared(code: Definitions, image: Image) -> Iterator[Constant]:
    """The immediates compared with a variable, whichever way control came."""
    for pc, (mnemonic, mode, _) in image.instr_at.items():
        if mode == "imm" and mnemonic in _COMPARES and pc + 1 not in code.patched:
            found = set(_loaded(code.value(pc, _COMPARES[mnemonic])))
            if None not in {at for at, _ in found}:
                for at, mask in found:
                    yield Constant(pc, image.mem[pc + 1], at, pc, mask)


def _immediates(code: Definitions, image: Image, pc: int, register: str) -> set[int]:
    """The immediate loads whose value ``register`` may hold at ``pc``."""
    out, seen, todo = set(), set(), [(pc, register)]
    while todo:
        at = todo.pop()
        if at in seen:
            continue
        seen.add(at)
        for source in code.reach(*at):
            mnemonic, mode, _ = image.instr_at.get(source, ("", "", 0))
            if mnemonic in _TRANSFERS:
                todo.append((source, _TRANSFERS[mnemonic]))
            elif mode == "imm" and mnemonic in ("LDA", "LDX", "LDY"):
                out.add(source)
    return {source for source in out if source + 1 not in code.patched}


def stored(code: Definitions, image: Image) -> Iterator[Constant]:
    """The immediates stored in a variable."""
    for pc, (mnemonic, mode, size) in image.instr_at.items():
        if mnemonic in _STORES and mode in _FIXED:
            at = fixed_operand(mode, *operand_bytes(image.mem, pc, size))
            for source in _immediates(code, image, pc, _STORES[mnemonic]):
                yield Constant(source, image.mem[source + 1], at, pc)


def written(code: Definitions, image: Image) -> dict[int, int]:
    """``{store: byte}`` of the stores that always write one constant."""
    values = {
        pc: code.value(pc, _STORES[mnemonic])
        for pc, (mnemonic, _, _) in image.instr_at.items()
        if mnemonic in _STORES
    }
    return {pc: expr[1] for pc, expr in values.items() if expr[0] == "const"}


def names(
    code: Definitions, image: Image, enums: Mapping[int, Mapping[int, str]]
) -> dict[int, str]:
    """``{instruction: name}`` of the immediates that are one named value of the
    variables they meet, whole."""
    found: dict[int, set[str | None]] = {}
    for constant in (*compared(code, image), *stored(code, image)):
        if constant.address in enums and constant.mask == _ALL_BITS:
            name = enums[constant.address].get(constant.value)
            found.setdefault(constant.pc, set()).add(name)
    return {
        pc: name
        for pc, given in found.items()
        if len(given) == 1
        for name in given
        if name
    }
