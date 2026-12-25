"""Static call graph for the defMON image.

The graph distinguishes two kinds of inbound edges to any address:

  - ``code_in``  — source PC is a confirmed code-start (an address the
                   emitter classified as the start of an instruction).
                   These are real callers / readers / writers.

  - ``apparent_in_from_data``
                 — source PC is a byte inside a data span that *happens*
                   to decode as an opcode whose operand resolves to the
                   target, such as screen data that reads as a jump.

A node with ``code_in == [] and apparent_in_from_data != []`` is
unreachable through code edges but xref-visible — i.e. the canonical
"Unreachable: only inbound reference is a data byte inside <name>."
case, which the emitter renders.

Reachability seeds default to every address with a ``[function]`` entry
in ``annotations.toml`` plus the hardware vectors at ``$FFFA`` / ``$FFFE``
and the soft-IRQ/NMI vector writers at ``$0314`` / ``$0318``. A code-start
is ``reachable`` iff a path of code edges from any seed reaches it.

Patched operands, computed JMPs and jump tables contribute no edges of their
own; see ``tools/re/smc.py`` for the patched instructions.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path

import networkx as nx
from dejennings.decode import as_image, decode

from tools.re.decoder import ENDS_FLOW
from tools.re.emit_defmon_source import (
    END_ADDR_EXCL,
    LOAD_ADDR,
    extract_annotation_labels,
    image_labels,
    load_annotations,
    load_image,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ENTRYPOINTS = REPO_ROOT / "trace" / "entrypoints.json"
ANNOTATIONS = REPO_ROOT / "tools" / "re" / "annotations.toml"
STATIC_BIN = REPO_ROOT / "artefacts" / "defmon-static.bin"

_WORD_MODES = frozenset({"abs", "absx", "absy", "ind", "rel"})


@dataclass
class CallGraph:
    """Static graph keyed by 16-bit address."""

    code_starts: set[int]
    consumed: set[int]
    # target -> [src_pc, ...]
    code_in: dict[int, list[int]] = field(default_factory=dict)
    apparent_in_from_data: dict[int, list[int]] = field(default_factory=dict)
    # target -> predecessor PC (fall-through is unique per target — there is
    # at most one instruction immediately before any given code-start).
    fall_through_in: dict[int, int] = field(default_factory=dict)
    # reachability
    seeds: set[int] = field(default_factory=set)
    reachable: set[int] = field(default_factory=set)

    def to_json_obj(self, labels: dict[int, str] | None = None) -> dict:
        labels = labels or {}

        def fmt_addr(addr: int) -> str:
            name = labels.get(addr)
            return f"${addr:04X}" + (f" {name}" if name else "")

        def fmt_edges(d: dict[int, list[int]]) -> dict:
            return {
                f"${addr:04X}": {
                    "label": labels.get(addr),
                    "sources": [fmt_addr(pc) for pc in sorted(set(srcs))],
                }
                for addr, srcs in sorted(d.items())
                if srcs
            }

        fall_through = {
            f"${addr:04X}": {
                "label": labels.get(addr),
                "source": fmt_addr(src),
            }
            for addr, src in sorted(self.fall_through_in.items())
        }
        return {
            "load_address": LOAD_ADDR,
            "end_address_excl": END_ADDR_EXCL,
            "code_start_count": len(self.code_starts),
            "code_in": fmt_edges(self.code_in),
            "apparent_in_from_data": fmt_edges(self.apparent_in_from_data),
            "fall_through_in": fall_through,
            "reachable_count": len(self.reachable),
            "unreachable_code_starts": sorted(
                fmt_addr(pc) for pc in (self.code_starts - self.reachable)
            ),
        }


def build(
    mem: bytes,
    code_starts: set[int],
    consumed: set[int],
    start: int = LOAD_ADDR,
    end_excl: int = END_ADDR_EXCL,
    seeds: set[int] | None = None,
) -> CallGraph:
    """Build the static call graph.

    ``code_starts`` is the set of accepted instruction PCs (from
    ``load_image()``). ``consumed`` is the set of operand bytes occupied
    by those instructions. Everything else in [start, end_excl) is
    considered a data byte.
    """
    graph = CallGraph(code_starts=set(code_starts), consumed=set(consumed))
    image = as_image(mem)
    insns = {}
    for pc in range(start, end_excl):
        insn = decode(image, pc)
        if insn.mn == "JAM" or insn.end > end_excl:
            continue
        code = pc in graph.code_starts
        if code:
            insns[pc] = insn
            if insn.end in graph.code_starts and insn.op not in ENDS_FLOW:
                graph.fall_through_in[insn.end] = pc
        elif pc in graph.consumed or insn.illegal:
            continue
        if insn.mode not in _WORD_MODES or not start <= insn.ref < end_excl:
            continue
        edges = graph.code_in if code else graph.apparent_in_from_data
        edges.setdefault(insn.ref, []).append(pc)

    graph.seeds = {s for s in seeds or () if start <= s < end_excl}
    flow = nx.DiGraph()
    flow.add_nodes_from(insns)
    flow.add_edges_from(
        (pc, to)
        for pc, insn in insns.items()
        for to in (insn.target, *(to for _, to in insn.succ))
        if to in insns
    )
    graph.reachable.update(*nx.bfs_layers(flow, graph.seeds & insns.keys()))
    return graph


def default_seeds(annotations: dict[int, dict]) -> set[int]:
    """Seed addresses for reachability analysis.

    Uses (a) every address with a ``[function]`` entry in
    ``annotations.toml`` (proxy for "named entry point") and
    (b) the standard hardware/IRQ vector reads at $FFFA/$FFFE.

    ``[function]`` is a reasonable proxy because the hand-curated
    function catalog represents the things humans have identified as
    entry points worth naming. Anything truly orphaned won't be in
    there and won't be a seed.
    """
    seeds: set[int] = set()
    for addr in annotations:
        seeds.add(addr)
    seeds |= {0xFFFA, 0xFFFE}
    return seeds


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--bin", type=Path, default=STATIC_BIN)
    ap.add_argument("--entrypoints", type=Path, default=ENTRYPOINTS)
    ap.add_argument("--annotations", type=Path, default=ANNOTATIONS)
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "build" / "callgraph.json")
    args = ap.parse_args(argv)

    mem, instr_at, consumed = load_image(args.bin, args.entrypoints)
    code_starts = set(instr_at.keys())

    annotations = load_annotations(args.annotations)
    labels = extract_annotation_labels(annotations) | image_labels()
    rs_seeds = default_seeds(annotations)

    graph = build(mem, code_starts, consumed, seeds=rs_seeds)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(graph.to_json_obj(labels), indent=2))

    n_code_in = sum(len(v) for v in graph.code_in.values())
    n_app_in = sum(len(v) for v in graph.apparent_in_from_data.values())
    n_dead_app = sum(
        1
        for tgt in graph.code_starts
        if not graph.code_in.get(tgt) and graph.apparent_in_from_data.get(tgt)
    )
    n_unreachable = len(graph.code_starts - graph.reachable)
    n_fall_through = len(graph.fall_through_in)
    n_recoverable = sum(
        1 for tgt in graph.fall_through_in if not graph.code_in.get(tgt)
    )
    print(f"callgraph: wrote {args.out}")
    print(f"  code-starts         = {len(graph.code_starts)}")
    print(f"  real code edges     = {n_code_in}")
    print(f"  apparent edges      = {n_app_in}  (from data bytes)")
    print(
        f"  fall-through edges  = {n_fall_through}  "
        f"({n_recoverable} otherwise have no code_in)"
    )
    print(f"  code-starts with ONLY apparent inbounds = {n_dead_app}")
    print(f"  unreachable from {len(graph.seeds)} seeds = {n_unreachable}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
