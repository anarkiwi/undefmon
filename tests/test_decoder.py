"""Decoding the static image."""

from pathlib import Path

import pytest

from tools.re import decoder, memory
from tools.re.emit_defmon_source import load_image

ROOT = Path(__file__).resolve().parent.parent
TRACE = ROOT / "trace" / "entrypoints.json"
STATIC_BIN = ROOT / "artefacts" / "defmon-static.bin"


def test_executed_code_wins_over_a_false_decode():
    """An entry decoded across an executed address does not swallow it."""
    mem = bytearray(0x10000)
    mem[0x0FFF:0x1004] = bytes.fromhex("ad4c001060")
    image = decoder.decode(bytes(mem), [0x0FFF], frozenset({0x1000}))
    assert image.instr_at[0x1000] == ("JMP", "abs", 3)
    assert image.consumed >= {0x1001, 0x1002}


def test_entries_outside_the_image_are_ignored():
    """Hardware and zero-page labels are no code."""
    image = decoder.decode(bytes(0x10000), [0x00BA, 0xFFD2], frozenset())
    assert not image.instr_at and not image.consumed


@pytest.fixture(name="image", scope="module")
def fixture_image():
    """The committed trace's view of the static image."""
    return load_image(STATIC_BIN, TRACE)


def test_every_executed_address_is_an_instruction(image):
    """Nothing the machine ran is published as data or as an operand."""
    executed = decoder.load_executed(TRACE)
    assert executed <= image.instr_at.keys()
    assert not executed & image.consumed


def test_no_code_inside_data_segments(image):
    """Only the RAM under the I/O area mixes code and data."""
    for segment in memory.load_segments():
        if segment["start"] != decoder.RAM_UNDER_IO.start:
            span = range(segment["start"], segment["end_excl"])
            assert not [pc for pc in image.instr_at if pc in span], segment["name"]


def test_memory_labels_name_segments_and_state():
    """Both tables of memory.toml become labels."""
    labels = memory.load_labels()
    assert labels[0x1F00] == "pattern_bank"
    assert labels[0x7167] == "ui_mode"
