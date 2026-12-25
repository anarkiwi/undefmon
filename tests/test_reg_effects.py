"""The register effects of functions, as the listing's headers need them."""

from pathlib import Path

import pytest

from images import program
from tools.re import reg_effects

STATIC_BIN = Path(__file__).resolve().parent.parent / "artefacts" / "defmon-static.bin"
CALLER, CALLEE = 0x1000, 0x2000


def effects(parts, dispatch=None):
    """The effects of the function at each address of ``parts``."""
    image = program(parts)
    return reg_effects.analyze(image.mem, image.instr_at, parts.keys(), dispatch)


def test_registers_pass_through_calls():
    """A caller needs what its callee reads and loses what it writes; the callee
    returns the register the caller reads back, not its scratch."""
    found = effects({CALLER: "200020 8d0004 60", CALLEE: "a8 a200 b90030 60"})
    assert found["$1000"] == {
        "clobbers": "AXY",
        "inputs": "A",
        "outputs": "",
        "direct": "",
        "uncertain": False,
        "callees": ["$2000"],
    }
    assert (found["$2000"]["direct"], found["$2000"]["outputs"]) == ("AXY", "A")


@pytest.mark.parametrize(
    "code, inputs, clobbers",
    [("20d5ff 60", "AXY", "AXY"), ("a901 20d2ff 60", "", "A")],
)
def test_kernal_calls_have_their_documented_effects(code, inputs, clobbers):
    """LOAD takes and changes every register; CHROUT only reads A."""
    found = effects({CALLER: code})["$1000"]
    assert (found["inputs"], found["clobbers"]) == (inputs, clobbers)
    assert not found["uncertain"]


@pytest.mark.parametrize(
    "dispatch, uncertain, clobbers",
    [
        (None, True, "AXY"),
        ({CALLER: {CALLEE}}, False, "Y"),
        ({CALLER: {CALLEE, 0x9999}}, True, "AXY"),
    ],
)
def test_patched_call(dispatch, uncertain, clobbers):
    """A patched call has its catalogued targets' effects, if all of them are code."""
    found = effects({CALLER: "20ffff 60", CALLEE: "a000 60"}, dispatch)["$1000"]
    assert (found["uncertain"], found["clobbers"]) == (uncertain, clobbers)


def test_the_image():
    """Every function with an instruction is analysed, and what one returns it wrote."""
    mem, starts, functions, _ = reg_effects.load(
        STATIC_BIN, reg_effects.ENTRYPOINTS, reg_effects.ANNOTATIONS
    )
    dispatch = reg_effects.smc_dispatch_targets(reg_effects.ANNOTATIONS)
    found = reg_effects.analyze(mem, starts, functions, dispatch)
    assert len(found) == len(functions & starts.keys())
    for effect in found.values():
        assert set(effect["outputs"]) <= set(effect["clobbers"]) <= set("AXY")
