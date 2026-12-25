"""Write ``defmon.asm``: the static image disassembled and documented by ``dejennings``
with the annotations and with what the analyses of this package derive from the code."""

from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import NamedTuple

import dejennings
from cloudchaymber.flow.conditions import Definitions
from dejennings.document import Known, numbered
from vagrant_moses import regnames

from tools.re import branches, decoder, reg_effects, smc, values

# SID mirrors past the second SID, where defMON uses the RAM instead.
_SID_MIRRORS = range(0xD520, 0xD800)


class Analysis(NamedTuple):
    """The image's instructions, its patched ones and its definitions."""

    image: decoder.Image
    patched: smc.Catalogue
    code: Definitions


def analyse(listing: dejennings.Listing, progress: bool = False) -> Analysis:
    """The program-wide analyses of ``listing``."""
    image, notes = decoder.image_of(listing), decoder.project()
    entry = [decoder.LOAD_ADDR]
    found = smc.analysis(image.mem, image.instr_at, entry, progress=progress)
    patched = smc.catalogue(found, image.mem, image.instr_at, decoder.ANNOTATIONS)
    inputs = notes.register_inputs()
    patches = smc.patches(found)
    code = values.definitions(image, patched.dispatch, patches, inputs)
    return Analysis(image, patched, code)


def _place(names: Mapping[int, str], blocks: Mapping[int, str], at: int) -> str:
    """The name of ``at``, else its offset in the function before it."""
    starts = sorted(blocks)
    if at in names or not (k := bisect_right(starts, at)):
        return names.get(at, f"${at:04X}")
    return f"{blocks[starts[k - 1]]}_${at - starts[k - 1]:X}"


def _switch(names: Mapping[int, str], enum: Mapping[int, str], found: dict) -> list:
    """A run of compares as a table of its cases."""
    cases = [
        (f"case {enum.get(case['value'], f'${case['value']:02X}'):<22}", at)
        for case in found["cases"]
        for at in [case["handler_pc"]]
    ]
    variable = names.get(found["var_addr"], f"${found['var_addr']:04X}")
    return [
        f"─── switch ({variable}) — {len(cases)} cases ───",
        *(
            f"    {arm} → {names.get(at, f'${at:04X}')}"
            for arm, at in [*cases, (f"{'default':<27}", found["default_pc"])]
        ),
    ]


def _effects(image: decoder.Image) -> dict[int, dict[str, str]]:
    """The registers each function takes, returns and clobbers, where that is certain."""
    dispatch = reg_effects.smc_dispatch_targets(decoder.ANNOTATIONS)
    functions = reg_effects.function_entries(decoder.ANNOTATIONS)
    found = reg_effects.analyze(image.mem, image.instr_at, functions, dispatch)
    return {
        int(at[1:], 16): {
            "inputs": ", ".join(effects["inputs"]),
            "outputs": ", ".join(effects["outputs"]),
            "registers_clobbered": ", ".join(effects["clobbers"])
            or "none (preserves A/X/Y)",
        }
        for at, effects in found.items()
        if not effects["uncertain"]
    }


def known(listing: dejennings.Listing, analysis: Analysis) -> Known:
    """What the analyses add to the annotations."""
    image, patched, code = analysis
    notes, names = decoder.project(), decoder.names()
    enums = notes.value_names()
    blocks = {a: e["name"] for a, e in notes.entries.items() if a in image.instr_at}
    prose = branches.Prose(lambda at: _place(names, blocks, at), enums)
    tested = branches.tests(code)
    conditions = {pc: prose.test(test) for pc, test in tested.items()}
    conditions |= {pc: b["condition"] for pc, b in notes.table("branch").items()}
    beside = defaultdict(list, {pc: [text] for pc, text in conditions.items() if text})
    for pc, value in values.written(code, image).items():
        insn = listing.insns[pc]
        if insn.mode.startswith("abs") and insn.ref not in _SID_MIRRORS:
            if said := regnames.describe(insn.ref, value):
                name = names.get(insn.ref, f"${insn.ref:04X}")
                beside[pc].append(f"; {name} := {said}")
    immediates = values.names(code, image, enums)
    immediates |= {pc: body["name"] for pc, body in notes.table("imm").items()}
    targets = numbered(listing, names, blocks)
    return Known(
        names=names,
        immediates=immediates,
        above={
            pc: _switch(targets, enums.get(found["var_addr"], {}), found)
            for pc, found in branches.cascades(tested, prose, image).items()
        },
        beside=beside,
        facts=_effects(image),
        patches={f"smc_{table}": at for table, at in patched._asdict().items()},
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=decoder.ROOT / "defmon.asm")
    args = ap.parse_args(argv)
    listing = decoder.load_listing()
    facts = known(listing, analyse(listing, progress=True))
    text = dejennings.source(
        listing, dialect="kickass", project=decoder.project(), known=facts
    )
    args.out.write_text(text, encoding="utf-8")
    print(f"wrote {args.out}: {len(listing.insns)} instructions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
