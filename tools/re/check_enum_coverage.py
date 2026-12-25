"""Verify gate: every $XX literal cited alongside or compared against
an enum variable must be reachable per that variable's declared
``values`` set.

A region/function annotation declares a structured enum:

    [region."$7167"]
    name = "ui_mode"

    [region."$7167".values]
    "$01" = "seqED"
    "$02" = "seqLIST"
    "$04" = "sidTAB"
    "$20" = "secondary_disk_mode (NOT visible menu)"

…with optional ``values_kind`` ∈ {exhaustive (default), flagset, open}:

    exhaustive — only declared values are valid
    flagset    — any OR-combination of declared single-bit values is valid
    open       — declared values are documentation only (no checks)

Two coverage passes:

1. **Prose**. Walk every annotation field, find ``varname (==|=|set
   to|is|→) $XX`` patterns, verify ``$XX`` is reachable.

2. **Code**. Every immediate the static image compares with an enum
   variable, or stores in one (``tools.re.values``), must be a value
   the variable can hold: for a comparison after ``and #imm``, a value
   of ``var & imm``.

``$00`` is universally allowed (the C64 "unset" / "cleared" sentinel).

Exits 1 with a per-violation listing; exits 0 otherwise.
"""

from __future__ import annotations

import argparse
import re
import sys
from functools import reduce
from operator import or_
from pathlib import Path

from cloudchaymber.flow.conditions import Definitions

from tools.re import smc, values
from tools.re.decoder import LOAD_ADDR, Image
from tools.re.emit_defmon_source import (
    load_annotations,
    load_image,
    load_register_inputs,
)
from tools.re.substitute import PROSE_FIELDS

REPO_ROOT = Path(__file__).resolve().parents[2]
ANNOTATIONS = REPO_ROOT / "tools" / "re" / "annotations.toml"
STATIC_BIN = REPO_ROOT / "artefacts" / "defmon-static.bin"
ENTRYPOINTS = REPO_ROOT / "trace" / "entrypoints.json"


def _collect_enum_vars(ann_map: dict) -> dict[str, dict]:
    """Return ``{varname: {"addr": int, "kind": str, "values": dict}}``.

    Only entries with a structured (dict) ``values`` field qualify.
    Variables with kind ``open`` are excluded from coverage checks but
    kept in the index so other linters can see them.
    """
    out: dict[str, dict] = {}
    for addr, body in ann_map.items():
        v = body.get("values")
        if not isinstance(v, dict) or not v:
            continue
        name = body.get("name")
        if not isinstance(name, str) or not name:
            continue
        out[name] = {
            "addr": addr,
            "kind": body.get("values_kind", "exhaustive"),
            "values": v,
        }
    return out


def _parse_keys(values_dict: dict) -> list[int]:
    out: list[int] = []
    for k in values_dict:
        if isinstance(k, str) and k.startswith("$"):
            try:
                out.append(int(k.lstrip("$"), 16))
            except ValueError:
                continue
    return out


def _reachable(val: int, kind: str, declared: list[int], mask: int = 0xFFFF) -> bool:
    """Can ``var & mask`` be ``val`` for an enum variable of ``kind``? Zero, a
    cleared variable, always can."""
    if val & ~mask:
        return False
    if val == 0 or kind not in ("exhaustive", "flagset"):
        return True
    if kind == "exhaustive":
        return val in {d & mask for d in declared}
    return val & ~reduce(or_, declared, 0) == 0


def _ref_regex(varname: str) -> re.Pattern[str]:
    """Pattern matching ``<varname> [==|=|set to|is] $XX`` (with the
    literal captured)."""
    return re.compile(
        rf"\b{re.escape(varname)}\b"
        r"\s*(?:==|=|:|is set to|is|set to|<-|←|→)\s*"
        r"\$([0-9A-Fa-f]{1,4})\b",
        re.IGNORECASE,
    )


def find_violations(ann_map: dict) -> list[str]:
    enum_vars = _collect_enum_vars(ann_map)
    if not enum_vars:
        return []
    var_patterns = {name: _ref_regex(name) for name in enum_vars}
    var_declared = {
        name: _parse_keys(info["values"]) for name, info in enum_vars.items()
    }

    out: list[str] = []
    for addr, body in sorted(ann_map.items()):
        addr_text = f"${addr:04X}"
        for field in PROSE_FIELDS:
            v = body.get(field)
            if not isinstance(v, str) or not v:
                continue
            for var_name, pat in var_patterns.items():
                kind = enum_vars[var_name]["kind"]
                if kind == "open":
                    continue
                declared = var_declared[var_name]
                for m in pat.finditer(v):
                    lit_text = m.group(1)
                    lit = int(lit_text, 16)
                    if _reachable(lit, kind, declared):
                        continue
                    out.append(
                        f"{addr_text}.{field}: `{var_name} … ${lit_text.upper()}` "
                        f"unreachable (kind={kind}, declared="
                        f"{sorted(f'${d:02X}' for d in declared)})"
                    )
    return out


def find_code_violations(
    code: Definitions, image: Image, enum_vars: dict[str, dict]
) -> list[str]:
    """The immediates ``image`` compares with or stores in an enum variable that it
    cannot hold, formatted."""
    enums = {info["addr"]: (name, info) for name, info in enum_vars.items()}
    out = []
    for constant in (*values.compared(code, image), *values.stored(code, image)):
        if constant.address not in enums:
            continue
        name, info = enums[constant.address]
        declared = _parse_keys(info["values"])
        if _reachable(constant.value, info["kind"], declared, constant.mask):
            continue
        masked = "" if constant.mask == 0xFF else f" & ${constant.mask:02X}"
        out.append(
            f"${constant.site:04X}: {image.instr_at[constant.site][0].lower()} "
            f"{name}{masked}, #${constant.value:02X} unreachable "
            f"(kind={info['kind']}, declared="
            f"{sorted(f'${d:02X}' for d in declared)})"
        )
    return sorted(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--annotations", type=Path, default=ANNOTATIONS)
    ap.add_argument(
        "--bin",
        type=Path,
        default=STATIC_BIN,
        help="Static image binary for the code-side pass.",
    )
    ap.add_argument(
        "--entrypoints",
        type=Path,
        default=ENTRYPOINTS,
        help="Executed PCs (code-start oracle) for the " "code-side pass.",
    )
    ap.add_argument("--max-show", type=int, default=30)
    ap.add_argument(
        "--no-prose", action="store_true", help="Skip the prose-side coverage check."
    )
    ap.add_argument(
        "--no-code", action="store_true", help="Skip the code-side coverage check."
    )
    args = ap.parse_args(argv)

    ann_map = load_annotations(args.annotations)
    enum_vars = _collect_enum_vars(ann_map)
    n_vars = sum(
        1 for v in enum_vars.values() if v["kind"] in ("exhaustive", "flagset")
    )

    prose_violations: list[str] = []
    if not args.no_prose:
        prose_violations = find_violations(ann_map)

    code_violations: list[str] = []
    if not args.no_code and args.bin.is_file():
        image = Image(*load_image(args.bin, args.entrypoints))
        found = smc.analysis(image.mem, image.instr_at, [LOAD_ADDR])
        catalogue = smc.catalogue(found, image.mem, image.instr_at, args.annotations)
        code = values.definitions(
            image, catalogue.dispatch, smc.patches(found), load_register_inputs(ann_map)
        )
        code_violations = find_code_violations(code, image, enum_vars)

    all_violations = prose_violations + code_violations
    if all_violations:
        print(
            f"check_enum_coverage: "
            f"{len(prose_violations)} prose + "
            f"{len(code_violations)} code = "
            f"{len(all_violations)} violations across "
            f"{n_vars} checked enum variables",
            file=sys.stderr,
        )
        for v in all_violations[: args.max_show]:
            print(f"  {v}", file=sys.stderr)
        if len(all_violations) > args.max_show:
            print(f"  … +{len(all_violations) - args.max_show} more", file=sys.stderr)
        return 1
    print(
        f"check_enum_coverage: OK — {n_vars} structured enum variables, "
        f"all prose + code references reachable."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
