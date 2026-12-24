"""What each conditional branch tests, in words.

``cloudchaymber.flow.conditions`` gives the comparison behind every branch as
expressions; ``Prose`` names their variables and constants."""

from __future__ import annotations

import operator
from collections.abc import Callable, Collection, Mapping

from cloudchaymber.flow.conditions import Condition, conditions

from tools.re.decoder import Image

ZERO = ("const", 0)
_INFIX = {"+": "+", "-": "−", "&": "&", "|": "|", "^": "^", "<<": "<<", ">>": ">>"}
_COMPARED = {
    "==": "{} was {}?",
    "!=": "{} was not {}?",
    "<": "{} was below {}?",
    ">=": "{} was {} or above?",
}
_HOLDS = {
    "==": operator.eq,
    "!=": operator.ne,
    "<": operator.lt,
    ">=": operator.ge,
}
_BITS = {0x80: 7, 0x40: 6}
_RETURNED = {
    "C": ("carry set", "carry clear"),
    "Z": ("zero", "non-zero"),
    "N": ("negative", "non-negative"),
    "V": ("overflow set", "overflow clear"),
}
_ALTERNATIVES = 3


def tests(
    image: Image, targets: Mapping[int, dict], patches: Mapping[int, Collection[int]]
) -> dict[int, Condition]:
    """``{branch: condition}`` of the branches one instruction sets the flag for.
    ``targets`` are the catalogued patched transfers and ``patches`` the stores
    that name each byte of code."""
    found = conditions(
        image.mem,
        image.instr_at,
        patched=patches,
        jumps={
            pc: [target["addr"] for target in entry["targets"]]
            for pc, entry in targets.items()
            if entry.get("targets")
        },
    )
    return {pc: of[0] for pc, of in found.items() if len(of) == 1}


def fold(expr: tuple) -> tuple:
    """``expr`` with runs of constant steps added up and neutral masks dropped."""
    if expr[0] in ("const", "load", "in", "reg", "set", "call", "pull"):
        return expr
    kind, *args = expr[0], *(fold(arg) for arg in expr[1:])
    if kind in "+-" and len(args) == 2 and args[1][0] == "const":
        base, step = args[0], args[1][1] if kind == "+" else -args[1][1]
        if base[0] in "+-" and len(base) == 3 and base[2][0] == "const":
            step += base[2][1] if base[0] == "+" else -base[2][1]
            base = base[1]
        step = (step + 0x80) % 0x100 - 0x80
        if step == 0:
            return base
        return ("+" if step > 0 else "-", base, ("const", abs(step)))
    if kind == "&" and args[1] == ("const", 0xFF):
        return args[0]
    if kind == "any" and len(set(args)) == 1:
        return args[0]
    return (kind, *args)


def counter(expr: tuple) -> str | None:
    """The register an expression that depends on its own last value steps."""
    if expr[0] == "reg":
        return expr[1]
    if expr[0] in ("const", "load", "in", "set", "call", "pull"):
        return None
    return next(filter(None, map(counter, expr[1:])), None)


class Prose:
    """Words for conditions: ``name`` gives an address its label, ``enums`` a
    variable's named values, ``inputs(branch)`` the variables the registers hold on
    entry to the function around it."""

    def __init__(
        self,
        name: Callable[[int], str],
        enums: Mapping[int, Mapping[int, str]],
        inputs: Callable[[int], Mapping[str, int]],
    ):
        self.name, self.enums, self.inputs = name, enums, inputs

    def variable(self, expr: tuple, pc: int) -> int | None:
        """The address of the variable ``expr`` is, if it is just one."""
        if expr[0] == "load" and expr[1] in ("abs", "zp"):
            return expr[2]
        if expr[0] == "in":
            return self.inputs(pc).get(expr[1].lower())
        return None

    def constant(self, test: Condition, pc: int) -> tuple[int, int] | None:
        """``(variable, value)`` of a test of a variable against a constant."""
        address = self.variable(fold(test.left), pc)
        if address is None or test.right[0] != "const":
            return None
        return address, test.right[1]

    def text(self, expr: tuple, pc: int) -> str:
        """``expr`` as an operand."""
        kind, *args = expr
        address = self.variable(expr, pc)
        if address is not None:
            return self.name(address)
        if kind == "const":
            return f"${args[0]:02X}"
        if kind == "load":
            mode, at, site = args
            if at is None:
                return f"memory through {self.name(site + 1)}"
            base = self.name(at)
            return {"indy": f"({base}),Y", "indx": f"({base},X)"}.get(
                mode, f"{base},{mode[-1].upper()}"
            )
        if kind in ("in", "reg", "set"):
            return "carry" if args[0] == "C" else args[0]
        if kind == "call":
            return f"{self.callee(expr)}->{args[1]}"
        if kind == "pull":
            return "pulled byte"
        if kind == "any":
            either = " or ".join(self.text(arg, pc) for arg in args)
            return counter(expr) or f"({either})"
        if kind in ("ADC", "SBC"):
            return self.sum(kind, args, pc)
        if kind in _INFIX:
            left, right = (self.text(arg, pc) for arg in args)
            if args[1][0] == "const" and kind not in "&|^":
                right = str(args[1][1])
            return f"({left} {_INFIX[kind]} {right})"
        return f"{kind.lower()}({', '.join(self.text(arg, pc) for arg in args)})"

    def sum(self, kind: str, args: list[tuple], pc: int) -> str:
        """An addition or subtraction with its carry."""
        left, right, carry = args
        sign, neutral = ("+", 0) if kind == "ADC" else ("−", 1)
        words = f"{self.text(left, pc)} {sign} {self.text(right, pc)}"
        if carry == ("const", 1 - neutral):
            words += f" {sign} 1"
        elif carry != ("const", neutral):
            words += " with carry"
        return f"({words})"

    def callee(self, expr: tuple) -> str:
        """The name of the routine a call's result comes from."""
        return "callee" if expr[1] is None else self.name(expr[1])

    def complex(self, expr: tuple) -> bool:
        """Whether ``expr`` has more alternatives than words would help with."""
        if expr[0] in ("const", "load", "in", "reg", "set", "call", "pull"):
            return False
        if expr[0] == "any" and counter(expr):
            return False
        return (expr[0] == "any" and len(expr) - 1 > _ALTERNATIVES) or any(
            map(self.complex, expr[1:])
        )

    def test(self, test: Condition, pc: int) -> str | None:
        """The condition for the branch at ``pc``, or None where it says nothing."""
        left, right = fold(test.left), fold(test.right)
        if left[0] == right[0] == "const":
            holds = _HOLDS[test.relation](left[1], right[1])
            return f"{'always' if holds else 'never'} taken"
        if self.complex(left) or self.complex(right):
            return None
        if right == ZERO and test.relation in ("==", "!="):
            return self.against_zero(left, test.relation == "!=", pc)
        value = None
        if known := self.constant(test, pc):
            value = self.enums.get(known[0], {}).get(known[1])
        return _COMPARED[test.relation].format(
            self.text(left, pc), value or self.text(right, pc)
        )

    def against_zero(self, left: tuple, held: bool, pc: int) -> str:
        """A test for zero (``held``: non-zero), a bit or a flag."""
        kind, *args = left
        if kind == "call" and args[1] in _RETURNED:
            return f"{self.callee(left)} returned {_RETURNED[args[1]][not held]}?"
        if kind == "carry" and args[0][0] in ("ADC", "SBC"):
            words = self.sum(args[0][0], list(args[0][1:]), pc)[1:-1]
            carried = "carried" if args[0][0] == "ADC" else "did not borrow"
            other = "did not carry" if args[0][0] == "ADC" else "borrowed"
            return f"{words} {carried if held else other}?"
        if kind == "&" and args[1][0] == "const" and args[1][1] in _BITS:
            bit, of = _BITS[args[1][1]], args[0]
            while of[0] == "<<" and of[2] == ("const", 1) and bit:
                bit, of = bit - 1, of[1]
            state = "set" if held else "clear"
            return f"{self.text(of, pc)} had bit {bit} {state}?"
        address = self.variable(left, pc)
        zero = self.enums.get(address, {}).get(0) if address is not None else None
        words = f"{self.text(left, pc)} was"
        if zero:
            return f"{words}{' not' if held else ''} {zero}?"
        return f"{words} {'non-zero' if held else 'zero'}?"


def cascades(
    tested: Mapping[int, Condition], prose: Prose, image: Image
) -> dict[int, dict]:
    """Runs of at least three consecutive branches comparing one variable for
    equality with different constants, by the address of the first comparison."""
    out: dict[int, dict] = {}
    run: list[tuple[int, int, int]] = []

    def close() -> None:
        if len(run) >= 3:
            branch, variable, _ = run[0]
            taken = [_taken(image.mem, pc) for pc, _, _ in run]
            fall = [pc + 2 for pc, _, _ in run]
            equal = tested[branch].relation == "=="
            out[tested[branch].setter or branch] = {
                "var_addr": variable,
                "cases": [
                    {"value": value, "branch_pc": pc, "handler_pc": handler}
                    for (pc, _, value), handler in zip(run, taken if equal else fall)
                ],
                "default_pc": (fall if equal else taken)[-1],
            }
        run.clear()

    for pc in sorted(pc for pc in image.instr_at if image.instr_at[pc][1] == "rel"):
        test = tested.get(pc)
        known = prose.constant(test, pc) if test else None
        if test is None or known is None or test.relation not in ("==", "!="):
            close()
            continue
        if run and (
            known[0] != run[0][1]
            or test.relation != tested[run[0][0]].relation
            or known[1] in {value for _, _, value in run}
        ):
            close()
        run.append((pc, *known))
    close()
    return out


def _taken(mem: bytes, pc: int) -> int:
    return pc + 2 + (mem[pc + 1] ^ 0x80) - 0x80
