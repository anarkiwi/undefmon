"""The constants that meet variables, and the names and lint made from them."""

import pytest
from dejennings.project import Project

from images import program
from tools.re import lint, smc, values
from tools.re.emit_defmon_source import Analysis
from tools.re.values import Constant

ORG = 0x1000
MODE, FLAGS = 0x2000, 0x2001
ENUMS = {MODE: {0: "OFF", 2: "EDIT"}, FLAGS: {2: "DIRTY"}}


def analysed(code):
    """The definitions of ``code`` at ``ORG`` and its image."""
    image = program({ORG: code})
    patches = smc.patches(smc.analysis(image.mem, image.instr_at, [ORG]))
    return values.definitions(image, {}, patches), image


@pytest.mark.parametrize(
    "code, expected",
    [
        ("ad0020 c902", [Constant(ORG + 3, 2, MODE, ORG + 3)]),
        ("ad0020 290f c902", [Constant(ORG + 5, 2, MODE, ORG + 5, 0x0F)]),
        ("ad0020 aa e002", [Constant(ORG + 4, 2, MODE, ORG + 4)]),
        (
            "ad0020 d003 ad0120 c902",
            [Constant(ORG + 8, 2, MODE, ORG + 8), Constant(ORG + 8, 2, FLAGS, ORG + 8)],
        ),
        ("ad0020 d002 a901 c902", []),
        ("bd0020 c902", []),
        ("ad0020 6901 c902", []),
    ],
)
def test_compared(code, expected):
    """A compare tests a variable only if every value that reaches it is one."""
    assert sorted(values.compared(*analysed(code))) == expected


def test_a_patched_operand_is_no_constant():
    """Neither a compare nor a load whose immediate is stored over counts."""
    code, image = analysed("8d0a10 8c0c10 ad0020 c902 a902 8d0020")
    assert not list(values.compared(code, image))
    assert not list(values.stored(code, image))
    assert ORG + 13 not in values.written(code, image)


def test_stored_follows_transfers_and_joins():
    """Each load that may reach a store counts; only a sole constant is what it writes."""
    code, image = analysed("a200 ad0120 f002 a202 8a 8d0020 8c0120")
    assert sorted(values.stored(code, image)) == [
        Constant(ORG, 0, MODE, ORG + 10),
        Constant(ORG + 7, 2, MODE, ORG + 10),
    ]
    assert not values.written(code, image)
    assert values.written(*analysed("a202 8a 8d0020")) == {ORG + 3: 2}


def test_names_need_one_meaning():
    """An immediate is named when every variable it meets agrees, unmasked."""
    assert values.names(*analysed("a902 8d0020"), ENUMS) == {ORG: "EDIT"}
    assert values.names(*analysed("a902 8d0020 8d0120"), ENUMS) == {}
    assert values.names(*analysed("a903 8d0020"), ENUMS) == {}
    assert values.names(*analysed("ad0020 2902 c902"), ENUMS) == {}


@pytest.mark.parametrize(
    "kind, code, wrong",
    [
        ("exhaustive", "ad0020 c902", ""),
        ("exhaustive", "ad0020 c903", "cmp mode, #$03 is not"),
        ("exhaustive", "ad0020 2901 c901", "cmp mode & $01, #$01 is not"),
        ("exhaustive", "a905 8d0020", "sta mode, #$05 is not"),
        ("flagset", "ad0020 c906", ""),
        ("flagset", "ad0020 c908", "cmp mode, #$08 is not"),
        ("open", "ad0020 c909", ""),
        ("open", "ad0020 2901 c902", "cmp mode & $01, #$02 is not"),
    ],
)
def test_enum_lint(kind, code, wrong):
    """The lint reports the values a variable of each kind cannot hold."""
    entry = {"name": "mode", "values_kind": kind, "values": {"$02": "A", "$04": "B"}}
    notes = Project({"region": {f"${MODE:04X}": entry}})
    given, image = analysed(code)
    empty = smc.Catalogue({}, {}, {})
    found = list(lint.impossible(Analysis(image, empty, given), notes))
    assert len(found) == bool(wrong)
    assert all(wrong in line for line in found)
