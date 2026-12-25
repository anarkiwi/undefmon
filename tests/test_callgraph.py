"""The static call graph over small programs."""

from jennings.acme import assemble

from images import image_of
from tools.re import callgraph
from tools.re.dasm6502 import OPS

START = 0x1000


def graph_of(code, starts, seeds=(START,)):
    """The graph of the source ``code`` at ``START`` with instructions at ``starts``."""
    data, _ = assemble(f"*=${START:x}\n {code}", "6510")
    mem = image_of({START: data})
    consumed = {pc + n for pc in starts for n in range(1, OPS[mem[pc]][2])}
    return callgraph.build(mem, set(starts), consumed, seeds=set(seeds))


def test_reachable_follows_calls_jumps_branches_and_returns():
    """Everything but the routine nothing leads to is reached."""
    code = "jsr $100a: bne $1008: jmp $100b: nop: rts: rts: rts: rts"
    starts = {0x1000, 0x1003, 0x1005, 0x1008, 0x1009, 0x100A, 0x100B, 0x100C}
    graph = graph_of(code, starts)
    assert graph.reachable == starts - {0x100C}
    assert graph.code_in == {0x100A: [0x1000], 0x1008: [0x1003], 0x100B: [0x1005]}
    assert graph.fall_through_in == {0x1003: 0x1000, 0x1005: 0x1003, 0x1009: 0x1008}


def test_indirect_jump_refers_to_its_vector_but_does_not_run_it():
    """``JMP ($1003)`` reads the vector; the byte there is not its successor."""
    graph = graph_of("jmp ($1003): rts", {0x1000, 0x1003})
    assert graph.code_in == {0x1003: [0x1000]}
    assert graph.reachable == {0x1000}


def test_data_that_reads_as_an_instruction_is_only_an_apparent_edge():
    """Data bytes refer; operand bytes and undocumented opcodes do not."""
    graph = graph_of("lda $1020: rts: jmp $1000: slo $1003", {0x1000, 0x1003})
    assert graph.apparent_in_from_data[0x1000] == [0x1004]
    assert 0x1003 not in graph.apparent_in_from_data
    assert 0x1001 not in sum(graph.apparent_in_from_data.values(), [])
    assert graph.code_in == {0x1020: [0x1000]}
