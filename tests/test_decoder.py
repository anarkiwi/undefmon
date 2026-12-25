"""Decoding the static image."""

from tools.re import decoder


def test_executed_code_wins_over_a_false_decode():
    """An entry decoded across an executed address does not swallow it."""
    mem = bytearray(0x10000)
    mem[0x0FFF:0x1004] = bytes.fromhex("ad4c001060")
    listing = decoder.disassemble(bytes(mem), [0x0FFF], frozenset({0x1000}))
    assert not listing.insns.keys() & {0x0FFF, 0x1001, 0x1002}
    assert listing.insns[0x1000].shape() == ("JMP", "abs", 3)


def test_entries_outside_the_image_are_ignored():
    """Hardware and zero-page labels are no code."""
    assert not decoder.disassemble(bytes(0x10000), [0xBA, 0xFFD2], frozenset()).insns


def test_every_executed_address_is_an_instruction():
    """Nothing the machine ran is published as data or as an operand."""
    executed = decoder.load_executed(decoder.ENTRYPOINTS)
    code = decoder.load_listing().insns
    assert executed <= code.keys()
    operands = {at for pc, insn in code.items() for at in range(pc + 1, insn.end)}
    assert not executed & operands


def test_no_code_inside_data_segments():
    """Only the RAM under the I/O area mixes code and data."""
    code = decoder.load_listing().insns.keys()
    for extent in decoder.project().extents():
        if extent.start != decoder.RAM_UNDER_IO.start:
            assert not code & set(extent.cells()), extent.name


def test_names_come_from_every_table():
    """Hardware names give way to curated tables and win over the annotations."""
    names = decoder.names()
    assert names[0x1F00] == "pattern_bank"
    assert names[0x7167] == "ui_mode"
    assert names[0xD004] == "VIC_SP2_X"
    assert names[0xD000] == "ram_under_io"
