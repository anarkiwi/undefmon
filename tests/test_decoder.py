"""Decoding the static image."""

import pytest

from tools.re import decoder


def decode(mem, entries, executed):
    """The instructions of ``mem`` reached from ``entries`` and ``executed``."""
    return decoder.image_of(decoder.disassemble(mem, entries, executed))


def test_executed_code_wins_over_a_false_decode():
    """An entry decoded across an executed address does not swallow it."""
    mem = bytearray(0x10000)
    mem[0x0FFF:0x1004] = bytes.fromhex("ad4c001060")
    image = decode(bytes(mem), [0x0FFF], frozenset({0x1000}))
    assert image.instr_at[0x1000] == ("JMP", "abs", 3)
    assert image.consumed >= {0x1001, 0x1002}


def test_entries_outside_the_image_are_ignored():
    """Hardware and zero-page labels are no code."""
    image = decode(bytes(0x10000), [0x00BA, 0xFFD2], frozenset())
    assert not image.instr_at and not image.consumed


@pytest.fixture(name="image", scope="module")
def fixture_image():
    """The committed trace's view of the static image."""
    return decoder.load_image()


def test_every_executed_address_is_an_instruction(image):
    """Nothing the machine ran is published as data or as an operand."""
    executed = decoder.load_executed(decoder.ENTRYPOINTS)
    assert executed <= image.instr_at.keys()
    assert not executed & image.consumed


def test_no_code_inside_data_segments(image):
    """Only the RAM under the I/O area mixes code and data."""
    for extent in decoder.project().extents():
        if extent.start != decoder.RAM_UNDER_IO.start:
            assert not image.instr_at.keys() & set(extent.cells()), extent.name


def test_names_come_from_every_table():
    """Hardware names give way to curated tables and win over the annotations."""
    names = decoder.names()
    assert names[0x1F00] == "pattern_bank"
    assert names[0x7167] == "ui_mode"
    assert names[0xD004] == "VIC_SP2_X"
    assert names[0xD000] == "ram_under_io"
