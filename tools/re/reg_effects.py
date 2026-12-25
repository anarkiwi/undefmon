"""Per-function register effects: clobbers, inputs and outputs over A/X/Y.

``cloudchaymber.flow.interfaces`` derives them for every ``[function]`` entry
from the decoded instructions, through the routines each calls:

  - ``clobbers``: the registers it may write;
  - ``inputs``: those some path reads before writing them;
  - ``outputs``: those it writes on every path to a return and some caller
    then reads, so scratch and passed-through values are left out.

Calls into the KERNAL jump table have their documented effects
(``vagrant_moses.kernal.CALL_REGISTERS``): defMON makes them with the ROM
banked in. A patched ``JSR``/``JMP`` has the targets its ``[smc_dispatch]``
annotation lists, when all of them are code. A function that reaches any other
transfer of unknown target is ``uncertain`` and takes and clobbers A, X and Y.

The output is a build artifact like ``callgraph.json``; ``--report`` prints a
summary instead.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from collections import Counter
from collections.abc import Collection, Mapping
from pathlib import Path

from cloudchaymber.flow.interfaces import interfaces
from vagrant_moses import kernal

from tools.re.emit_defmon_source import load_annotations, load_image

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_BIN = REPO_ROOT / "artefacts" / "defmon-static.bin"
ENTRYPOINTS = REPO_ROOT / "trace" / "entrypoints.json"
ANNOTATIONS = REPO_ROOT / "tools" / "re" / "annotations.toml"


def analyze(
    mem: bytes,
    instr_at: Mapping[int, tuple],
    functions: Collection[int],
    dispatch: Mapping[int, Collection[int]] | None = None,
) -> dict[str, dict]:
    """The register effects of ``functions`` over the instructions ``instr_at``;
    ``dispatch`` gives the targets of patched transfers."""
    entries = sorted(instr_at.keys() & functions)
    found = interfaces(
        mem, instr_at, entries, jumps=dispatch, known=kernal.CALL_REGISTERS
    )
    return {
        f"${entry:04X}": {
            "clobbers": "".join(sorted(found[entry].clobbers)),
            "inputs": "".join(sorted(found[entry].inputs)),
            "outputs": "".join(sorted(found[entry].outputs)),
            "direct": "".join(sorted(found[entry].direct)),
            "uncertain": not found[entry].certain,
            "callees": [f"${callee:04X}" for callee in found[entry].callees],
        }
        for entry in entries
    }


def function_entries(ann_path: Path) -> frozenset[int]:
    raw = tomllib.loads(ann_path.read_text())
    out: set[int] = set()
    for key in raw.get("function", {}):
        try:
            out.add(int(str(key).lstrip("$"), 16))
        except ValueError:
            pass
    return frozenset(out)


def smc_dispatch_targets(ann_path: Path) -> dict[int, frozenset[int]]:
    """Map each ``[smc_dispatch]`` site address to its enumerated target
    entries. Sites with no recorded targets (e.g. the jsr_with_ram_helper
    trampoline, whose target the caller passes in at runtime) are omitted —
    they stay opaque and the function remains conservatively uncertain."""
    raw = tomllib.loads(ann_path.read_text())
    out: dict[int, frozenset[int]] = {}
    for site, body in raw.get("smc_dispatch", {}).items():
        tgts = body.get("targets") or []
        addrs = frozenset(int(t["addr"].lstrip("$"), 16) for t in tgts if "addr" in t)
        if addrs:
            out[int(str(site).lstrip("$"), 16)] = addrs
    return out


def load(bin_path: Path, entry_path: Path, ann_path: Path):
    mem, instr_at, _ = load_image(bin_path, entry_path)
    ann = load_annotations(ann_path)
    fn_entries = function_entries(ann_path)
    return mem, instr_at, fn_entries, ann


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", default=str(STATIC_BIN))
    ap.add_argument("--entrypoints", default=str(ENTRYPOINTS))
    ap.add_argument("--annotations", default=str(ANNOTATIONS))
    ap.add_argument("--out", default=str(REPO_ROOT / "build" / "reg_effects.json"))
    ap.add_argument(
        "--report",
        action="store_true",
        help="print a summary instead of writing the artifact",
    )
    args = ap.parse_args(argv)

    mem, instr_at, fn_entries, ann = load(
        Path(args.bin), Path(args.entrypoints), Path(args.annotations)
    )
    smc = smc_dispatch_targets(Path(args.annotations))
    facts = analyze(mem, instr_at, fn_entries, smc)

    if args.report:
        print(f"functions analysed: {len(facts)}")
        for field in ("clobbers", "inputs", "outputs"):
            dist = Counter(v[field] or "(none)" for v in facts.values())
            print(f"  {field} distribution:")
            for combo, n in sorted(dist.items(), key=lambda x: (-x[1], x[0])):
                print(f"    {combo:6s} {n}")
        # Cross-check only registers_clobbered (a clean A/X/Y reg-list).
        # The hand `inputs` field is free prose ("A = palette index"), not
        # a reg-set, so a char-extraction comparison there is meaningless.
        mism = []
        n_hand = 0
        for k, v in facts.items():
            hand = ann.get(int(k.lstrip("$"), 16), {}).get("registers_clobbered")
            if isinstance(hand, str) and hand:
                n_hand += 1
                hand_set = "".join(sorted(c for c in hand.upper() if c in "AXY"))
                if hand_set and hand_set != v["clobbers"]:
                    mism.append(
                        (
                            k,
                            ann.get(int(k.lstrip("$"), 16), {}).get("name", ""),
                            hand_set,
                            v["clobbers"],
                        )
                    )
        print(
            f"\nhand-annotated registers_clobbered checked: {n_hand}; "
            f"mismatches vs derived: {len(mism)}"
        )
        for k, nm, h, d in mism[:20]:
            print(f"  {k} {nm}: hand={h or '∅'} derived={d or '∅'}")
        return 0

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
    print(f"reg_effects: wrote {out} ({len(facts)} functions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
