"""Unit tests for the opcode table and operands emit_defmon_source uses."""

import unittest

from tools.re.dasm6502 import OPS, emit_instruction


class TestOpsTable(unittest.TestCase):
    def test_known_opcodes(self):
        cases = {
            0x00: ("BRK", "impl", 1),
            0xA9: ("LDA", "imm", 2),
            0xEA: ("NOP", "impl", 1),
            0x4C: ("JMP", "abs", 3),
            0x6C: ("JMP", "ind", 3),
            0x60: ("RTS", "impl", 1),
            0x20: ("JSR", "abs", 3),
            0xD0: ("BNE", "rel", 2),
            0xF0: ("BEQ", "rel", 2),
            0x8D: ("STA", "abs", 3),
        }
        for opcode, expected in cases.items():
            self.assertEqual(OPS[opcode], expected, f"opcode ${opcode:02X}")

    def test_lengths_are_one_to_three(self):
        for opcode, (_, _, length) in OPS.items():
            self.assertIn(length, (1, 2, 3), f"opcode ${opcode:02X} length {length}")

    def test_modes_are_known(self):
        valid_modes = {
            "impl",
            "imm",
            "zp",
            "zpx",
            "zpy",
            "indx",
            "indy",
            "abs",
            "absx",
            "absy",
            "ind",
            "rel",
            "acc",
        }
        for opcode, (_, mode, _) in OPS.items():
            self.assertIn(mode, valid_modes, f"opcode ${opcode:02X} mode {mode}")


class TestEmitInstruction(unittest.TestCase):
    def test_immediate(self):
        self.assertEqual(emit_instruction("imm", 0x42, 0, 0x0800), "#$42")

    def test_absolute_no_label(self):
        self.assertEqual(emit_instruction("abs", 0x00, 0x10, 0x0800), "$1000")

    def test_absolute_with_label(self):
        out = emit_instruction(
            "abs", 0x00, 0x10, 0x0800, labels={0x1000: "player_init"}
        )
        self.assertEqual(out, "player_init")

    def test_relative_branch_forward(self):
        self.assertEqual(emit_instruction("rel", 0x0E, 0, 0x0800), "$0810")

    def test_relative_branch_backward(self):
        self.assertEqual(emit_instruction("rel", 0xFE, 0, 0x0800), "$0800")

    def test_zero_page(self):
        self.assertEqual(emit_instruction("zp", 0xFB, 0, 0x0800), "$FB")

    def test_bank_aware_io_referrer_sees_overlay(self):
        """A normal (I/O-mapped) referrer to an address inside a RAM-banked
        routine's code gets the COLOR_RAM overlay label, not the code label."""
        out = emit_instruction(
            "abs",
            0x4C,
            0xD9,
            0x923D,
            labels={0xD94C: "ram_screen_repaint.l_3"},
            anchor_spans=[(0xD800, 0xDC00, "COLOR_RAM")],
            bank_ram=False,
            ram_banked_ranges=[(0xD92A, 0xD9C8)],
        )
        self.assertEqual(out, "COLOR_RAM + $14C")

    def test_bank_aware_ram_referrer_sees_code(self):
        """A RAM-banked referrer to the same address gets the code label."""
        out = emit_instruction(
            "abs",
            0x4C,
            0xD9,
            0xD940,
            labels={0xD94C: "ram_screen_repaint.l_3"},
            anchor_spans=[(0xD800, 0xDC00, "COLOR_RAM")],
            bank_ram=True,
            ram_banked_ranges=[(0xD92A, 0xD9C8)],
        )
        self.assertEqual(out, "ram_screen_repaint.l_3")

    def test_bank_aware_named_colorram_row_preserved(self):
        """A named colour-RAM row outside any RAM-banked range keeps its
        label even for a normal referrer (the override is range-scoped)."""
        out = emit_instruction(
            "absx",
            0x18,
            0xD9,
            0xAAFB,
            labels={0xD918: "color_ram_row07"},
            anchor_spans=[(0xD800, 0xDC00, "COLOR_RAM")],
            bank_ram=False,
            ram_banked_ranges=[(0xD92A, 0xD9C8)],
        )
        self.assertEqual(out, "color_ram_row07,x")

    def test_every_addressing_mode(self):
        """Labels name words and zero-page bytes, inside each mode's syntax."""
        labels = {0x1012: "word", 0x12: "byte"}
        expected = {
            "abs": "word",
            "absx": "word,x",
            "absy": "word,y",
            "ind": "(word)",
            "zp": "byte",
            "zpx": "byte,x",
            "zpy": "byte,y",
            "indx": "(byte,x)",
            "indy": "(byte),y",
        }
        for mode, text in expected.items():
            self.assertEqual(emit_instruction(mode, 0x12, 0x10, 0x0800, labels), text)

    def test_implicit(self):
        self.assertEqual(emit_instruction("impl", 0, 0, 0x0800), "")

    def test_accumulator_is_bare(self):
        self.assertEqual(emit_instruction("acc", 0, 0, 0x0800), "")


if __name__ == "__main__":
    unittest.main()
