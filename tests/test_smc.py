"""Finding self-modified instructions."""

from images import image_of
from tools.re import smc
from tools.re.dasm6502 import OPS


def decoded(code: dict[int, bytes]):
    """``(image, instructions)`` of straight-line ``code`` at its addresses."""
    mem, instr_at = image_of(code), {}
    for address, data in code.items():
        pc = address
        while pc < address + len(data):
            instr_at[pc] = OPS[mem[pc]]
            pc += instr_at[pc][2]
    return mem, instr_at


def catalogued(mem, instr_at, notes=None):
    """The catalogue of a program entered wherever nothing flows in."""
    return smc.catalogue(smc.analysis(mem, instr_at), mem, instr_at, notes)


def test_patched_call_branch_and_opcode():
    """Stores to an operand, an offset and an opcode land in their own tables."""
    mem, instr_at = decoded(
        {
            0x1000: bytes.fromhex("200020 d010 0a"),
            0x2000: bytes.fromhex("a9ea 8e0010 8d0510 8d0410 8c0210"),
        }
    )
    found = catalogued(mem, instr_at)
    assert {pc: e["patch_sources"] for pc, e in found.dispatch.items()} == {
        0x1000: [0x200B]
    }
    assert {pc: e["patch_sources"] for pc, e in found.branch.items()} == {
        0x1003: [0x2008]
    }
    assert found.opcode[0x1005]["candidate_opcodes"] == ["NOP"]
    assert found.opcode[0x1005]["current_mnem"] == "ASL"
    assert found.opcode[0x1000]["inconclusive"]


def test_stored_opcode_is_the_last_load_of_that_register():
    """A register overwritten between the load and the store hides the value."""
    mem, instr_at = decoded(
        {0x1000: bytes.fromhex("0a"), 0x2000: bytes.fromhex("a9ea 8a 8d0010")}
    )
    assert catalogued(mem, instr_at).opcode[0x1000]["inconclusive"]


def test_stored_opcode_of_every_path():
    """Each value that reaches the store is a candidate."""
    mem, instr_at = decoded(
        {
            0x1000: bytes.fromhex("0a"),
            0x2000: bytes.fromhex("a24c c000 f002 a28e 8e0010"),
        }
    )
    entry = catalogued(mem, instr_at).opcode[0x1000]
    assert entry["candidate_opcodes"] == ["JMP", "STX"]


def test_io_stores_patch_nothing_from_outside():
    """A store to $Dxxx is an I/O write unless code under the I/O area makes it."""
    code = {0xD400: bytes.fromhex("0a"), 0x1000: bytes.fromhex("8d00d4")}
    assert not catalogued(*decoded(code)).opcode
    code[0xD500] = bytes.fromhex("8d00d4")
    assert catalogued(*decoded(code)).opcode[0xD400]["patch_sources"] == [0xD500]


def test_indexed_stores_have_no_single_host():
    """An indexed store names a range, so it marks no instruction."""
    mem, instr_at = decoded({0x1000: b"\x0a", 0x2000: bytes.fromhex("9d0010")})
    assert catalogued(mem, instr_at) == smc.Catalogue({}, {}, {})


def test_curated_entries_merge(tmp_path):
    """Curated sources join the found ones and curated opcodes win."""
    notes = tmp_path / "a.toml"
    notes.write_text(
        '[smc_opcode."$1000"]\ndescription = "d"\npatch_sources = ["$3000"]\n'
        'candidate_opcodes = ["JMP"]\n'
        'targets = [{ addr = "$1234", name = "n" }]\n'
    )
    mem, instr_at = decoded({0x1000: b"\x0a", 0x2000: bytes.fromhex("a9ea8d0010")})
    entry = catalogued(mem, instr_at, notes).opcode[0x1000]
    assert entry["patch_sources"] == [0x2002, 0x3000]
    assert entry["candidate_opcodes"] == ["JMP"]
    assert entry["targets"] == [{"addr": 0x1234, "name": "n", "context": ""}]
