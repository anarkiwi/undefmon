"""Branch conditions in words, over small programs."""

import pytest

from images import program
from tools.re import branches, smc, values

ORG = 0x1000
NAMES = {0x2000: "mode", 0x2001: "count", 0x3000: "helper"}
ENUMS = {0x2000: {0: "MODE_OFF", 2: "MODE_EDIT"}}
LDA_MODE = "ad0020"


def conditions_of(code: str, calls: str = "", inputs=None):
    """The conditions of ``code`` at ``ORG`` with ``calls`` at $3000, no transfer of
    it catalogued, and its image."""
    image = program({ORG: code, 0x3000: calls})
    patches = smc.patches(smc.analysis(image.mem, image.instr_at))
    return branches.tests(values.definitions(image, {}, patches, inputs)), image


PROSE = branches.Prose(lambda at: NAMES.get(at, f"${at:04X}"), ENUMS)


@pytest.mark.parametrize(
    "code, words",
    [
        ("c902 f000", "mode was MODE_EDIT?"),
        ("c907 d000", "mode was not $07?"),
        ("c907 9000", "mode was below $07?"),
        ("cd0120 b000", "mode was count or above?"),
        ("f000", "mode was MODE_OFF?"),
        ("d000", "mode was not MODE_OFF?"),
        ("3000", "mode had bit 7 set?"),
        ("0a 1000", "mode had bit 6 clear?"),
        ("0a b000", "mode had bit 7 set?"),
        ("2904 f000", "(mode & $04) was zero?"),
        ("18 6905 9000", "mode + $05 did not carry?"),
        ("38 e905 b000", "mode − $05 did not borrow?"),
        ("38 6905 b000", "mode + $05 + 1 carried?"),
        ("18 6d0120 c909 f000", "(mode + count) was $09?"),
        ("aa e8 e8 e004 f000", "(mode + 2) was $04?"),
        ("aa e8 ca f000", "mode was MODE_OFF?"),
        ("200030 b000", "helper returned carry set?"),
        ("200030 c901 f000", "helper->A was $01?"),
        ("a901 d000", "always taken"),
        ("a900 d000", "never taken"),
        ("b1fb f000", "($00FB),Y was zero?"),
        ("bd0120 f000", "count,X was zero?"),
    ],
)
def test_words(code, words):
    """The last branch of the code after ``LDA mode``."""
    found, _ = conditions_of(LDA_MODE + code, "ad0120 38 60")
    assert PROSE.test(found[max(pc for pc in found if pc < 0x3000)]) == words


def test_register_inputs_name_the_variable():
    """A register the function is entered with stands for its declared variable."""
    found, _ = conditions_of("c002 f000", inputs={ORG: {"y": 0x2000}})
    assert PROSE.test(found[ORG + 2]) == "mode was MODE_EDIT?"
    found, _ = conditions_of("c002 f000")
    assert PROSE.test(found[ORG + 2]) == "Y was $02?"


def test_loop_counter_is_its_register():
    """A value the loop steps has no one origin."""
    found, _ = conditions_of("a205 ca d0fd")
    assert PROSE.test(found[ORG + 3]) == "(X − 1) was non-zero?"


def test_patched_immediate_is_a_variable():
    """An operand some store writes is not a constant."""
    found, _ = conditions_of("8d0410 a900 f000")
    assert PROSE.test(found[ORG + 5]) == "$1004 was zero?"


@pytest.mark.parametrize("opcode, first", [("f0", "taken"), ("d0", "fall")])
def test_cascade(opcode, first):
    """Three comparisons of one variable form a switch."""
    arm = opcode + "10"
    found, image = conditions_of(f"{LDA_MODE} c901 {arm} c902 {arm} c903 {arm}")
    entry = branches.cascades(found, PROSE, image)[ORG + 3]
    pcs = [ORG + 5, ORG + 9, ORG + 13]
    ends = {"taken": [pc + 0x12 for pc in pcs], "fall": [pc + 2 for pc in pcs]}
    assert entry["var_addr"] == 0x2000
    assert [case["value"] for case in entry["cases"]] == [1, 2, 3]
    assert [case["handler_pc"] for case in entry["cases"]] == ends[first]
    other = "fall" if first == "taken" else "taken"
    assert entry["default_pc"] == ends[other][-1]


@pytest.mark.parametrize(
    "code",
    [
        "c901 f010 c902 f010",
        "c901 f010 c902 d010 c903 f010",
        "c901 f010 c902 f010 c901 f010",
    ],
)
def test_no_cascade(code):
    """Two arms, mixed tests or a repeated value do not form a switch."""
    found, image = conditions_of(LDA_MODE + code)
    assert not branches.cascades(found, PROSE, image)
