"""Minimal 6502 disassembler for defMON RE work.

The opcode table is ``cloudchaymber.isa``'s. Output is one line per
instruction. Branch + jump targets are computed and shown in operand. Address
labels are emitted from a caller-supplied label dict.

Usage as library:
    from tools.re.dasm6502 import disassemble
    for line in disassemble(mem, start, end_excl, labels={0x0B8B: "irq_main"}):
        print(line)

Usage as CLI:
    python3 -m tools.re.dasm6502 --bin artefacts/defmon-static.bin --start 0xB8B --len 200
"""

from __future__ import annotations

import argparse
import bisect
from pathlib import Path

from cloudchaymber import isa

# Kick Assembler's names for the undocumented opcodes other assemblers call
# LXA and SBX.
_KICKASS_NAMES = {"LXA": "LAX", "SBX": "AXS"}

#: ``{opcode: (mnemonic, addressing mode, length)}`` for every opcode that does
#: not stop the CPU, modes as ``cloudchaymber.isa`` names them.
OPS: dict[int, tuple[str, str, int]] = {
    op: (_KICKASS_NAMES.get(name, name), isa.mode(op), isa.length(op))
    for op, name in enumerate(map(isa.mnemonic, range(256)))
    if name != "JAM"
}

# Duplicate-encoding undocumented opcodes whose canonical mnemonic
# (`anc`/`sbc`) assembles to the OTHER encoding ($0B/$E9). Kick Assembler
# provides `anc2`/`sbc2` to reproduce these exact bytes; the emitter uses
# this map to pick the right mnemonic for them.
KICKASS_DUP_MNEMONICS = {0x2B: "anc2", 0xEB: "sbc2"}


# Operand suffix per addressing mode.
def fmt_operand(
    mode: str, p1: int, p2: int, pc: int, labels: dict[int, str]
) -> tuple[str, int | None]:
    """Returns (text, target_addr_or_None). target is set for abs/abx/aby/ind/rel
    so callers can build cross-references."""

    def lbl(addr: int) -> str:
        return labels.get(addr, f"${addr:04X}")

    if mode == "impl":
        return "", None
    if mode == "imm":
        return f"#${p1:02X}", None
    if mode == "zp":
        return f"${p1:02X}", p1
    if mode == "zpx":
        return f"${p1:02X},X", None
    if mode == "zpy":
        return f"${p1:02X},Y", None
    if mode == "indx":
        return f"(${p1:02X},X)", None
    if mode == "indy":
        return f"(${p1:02X}),Y", None
    if mode == "abs":
        addr = p1 | (p2 << 8)
        return lbl(addr), addr
    if mode == "absx":
        addr = p1 | (p2 << 8)
        return f"{lbl(addr)},X", addr
    if mode == "absy":
        addr = p1 | (p2 << 8)
        return f"{lbl(addr)},Y", addr
    if mode == "ind":
        addr = p1 | (p2 << 8)
        return f"({lbl(addr)})", addr
    if mode == "rel":
        # relative branch: target = pc + 2 + signed(p1)
        off = p1 if p1 < 0x80 else p1 - 256
        target = (pc + 2 + off) & 0xFFFF
        return lbl(target), target
    if mode == "acc":
        return "A", None
    return "?", None


def render_struct_offset(seg: dict, addr: int) -> str | None:
    """Render an address inside a struct-typed data segment as an
    assembler expression. Two modes:

    1. **Dotted-instance form** (preferred). When the segment carries
       an ``instances`` list of ``(name, addr)`` tuples — one entry per
       array element — the result is ``<instance>.<field>`` or
       ``<instance> + $<offset>`` when the field is unnamed. Backed by
       a ``.struct`` + per-instance ``.virtual`` / ``.dstruct`` emission
       in defmon.asm, so the dotted suffixes resolve at assemble time.

    2. **Flat-equate form** (legacy). For segments without
       ``instances`` the result is the prior
       ``<seg> + N*Container_size + N*Element_size + Element_<field>``
       expression — backed by the STRUCT EQUATES equate block.

    Returns None if the segment has no struct metadata or the element
    size is missing.

    Examples (dotted-instance form):
    * voice_record_v0/v1/v2 at $1019/$104A/$107B with element_size=$31.
      Address $1058 → element_idx 1, field_offset $0E (freq_lo) →
      ``voice_record_v1.freq_lo``.
    * sid2_voice_record_v0/v1/v2 at $C819/$C84A/$C87B. Address $C825
      → element_idx 0, field_offset $0C (pw_hi) →
      ``sid2_voice_record_v0.pw_hi``.

    Examples (flat-equate fallback):
    * pattern_bank at $1F00, ``Pattern[128]`` of ``PatternStep[32]``.
      Address $1F87 → ``pattern_bank + 1*Pattern_size +
      1*PatternStep_size + PatternStep_note``.
    """
    struct = seg.get("struct")
    if not struct:
        return None
    container = struct.get("container") or None
    element = struct.get("element", {})
    element_size = element.get("size")
    if not element_size:
        return None
    offset = addr - seg["start"]
    if container and container.get("size"):
        container_idx, inner = divmod(offset, container["size"])
    else:
        container_idx = 0
        inner = offset
    element_idx, field_offset = divmod(inner, element_size)
    field_name = None
    for f in element.get("fields", []):
        if f.get("offset") == field_offset:
            field_name = f.get("name")
            break
    instances = seg.get("instances")
    if instances and container_idx == 0 and 0 <= element_idx < len(instances):
        inst_name, _inst_addr = instances[element_idx]
        if field_offset == 0:
            return inst_name
        if field_name is not None:
            return f"{inst_name}.{field_name}"
        return f"{inst_name} + ${field_offset:02X}"
    parts: list[str] = []
    if container_idx and container:
        parts.append(f"{container_idx}*{container['name']}_size")
    if element_idx:
        parts.append(f"{element_idx}*{element['name']}_size")
    if field_offset:
        if field_name is not None:
            parts.append(f"{element['name']}_{field_name}")
        else:
            parts.append(f"${field_offset:02X}")
    if not parts:
        return seg["name"]
    return f"{seg['name']} + " + " + ".join(parts)


def emit_instruction(
    mode: str,
    p1: int,
    p2: int,
    pc: int,
    labels: dict[int, str] | None = None,
    imm_subs: dict[int, str] | None = None,
    branch_operand_override: dict[int, str] | None = None,
    struct_segments: list[dict] | None = None,
    name_spans: list[tuple[int, int, str]] | None = None,
    anchor_spans: list[tuple[int, int, str]] | None = None,
    bank_ram: bool = False,
    ram_banked_ranges: list[tuple[int, int]] | None = None,
) -> str:
    """Format a 6502 instruction operand.

    The operand syntax (``#$NN``, ``$NNNN``, ``($NN),y`` …) is identical
    across assemblers; this returns just the operand text and the caller
    supplies the mnemonic. defMON's image never encodes an ABS-mode
    instruction whose operand falls in the zero page, so no explicit
    addressing-mode width force is emitted — the round-trip check is the
    authoritative guard if that ever changes.

    ``struct_segments`` — list of segment dicts (start/end_excl/name/
    struct) for data regions with a defined struct layout. When an
    ABS/ABX/ABY/IND operand falls inside one of these ranges AND no
    explicit label exists at the exact byte, the operand is rendered as
    a struct field expression (see ``render_struct_offset``). Hand-
    curated labels in ``labels`` always win — the struct expression is
    a fallback for the long tail of intra-segment addresses.

    ``name_spans`` — sorted list of ``(start, end_excl, name)`` triples
    derived from the annotation catalogue ([function] + [region] entries
    with a ``name`` field). Fallback for ABS-mode operands whose target
    falls inside an annotated span but doesn't land on a named byte:
    rendered as ``name + $offset`` so SMC-operand-byte writes like
    ``sta $11A2`` surface as ``sta v0_gate_n_branch + $01``.

    ``anchor_spans`` — sorted list of ``(start, end_excl, name)`` triples
    for hardware/system RAM regions (COLOR_RAM at $D800, SCREEN_RAM at
    $0400, ...). Checked BEFORE ``name_spans``: an ABS write to $D823
    renders as ``COLOR_RAM + $23`` (the colour cell at row 0 col 35)
    rather than falling through to any static-image annotation that
    nominally spans that address (defMON's load-time PSID template at
    $D7F8..$D8FC overlaps the colour-RAM overlay numerically; runtime
    semantics are always the hardware overlay there).

    Returns just the operand text (mnemonic is the caller's job).
    """
    labels = labels or {}
    struct_segments = struct_segments or []
    name_spans = name_spans or []
    anchor_spans = anchor_spans or []

    def _struct_label(addr: int) -> str | None:
        for seg in struct_segments:
            if seg["start"] <= addr < seg["end_excl"]:
                return render_struct_offset(seg, addr)
        return None

    def _lookup_span(spans: list[tuple[int, int, str]], addr: int) -> str | None:
        idx = bisect.bisect_right([s[0] for s in spans], addr) - 1
        if idx < 0:
            return None
        start, end_excl, name = spans[idx]
        if not start <= addr < end_excl:
            return None
        # Kick Assembler is case-sensitive, so an anchor reference must use
        # the exact spelling of the equate emitted at its base. When a
        # label is defined there that differs only in case (e.g. the
        # `screen_ram` equate vs the `SCREEN_RAM` anchor span), defer to
        # the defined label so the reference resolves.
        base = labels.get(start)
        if base is not None and base.lower() == name.lower():
            name = base
        offset = addr - start
        return name if offset == 0 else f"{name} + ${offset:02X}"

    def lbl(addr: int) -> str:
        # Bank-aware overlay resolution: a target address that lives inside a
        # RAM-banked routine's code (``ram_banked_ranges``) is RAM/code only
        # when the *referrer* also runs RAM-banked. A normal (I/O-mapped)
        # referrer sees that same address as the hardware overlay, so prefer
        # the anchor label (COLOR_RAM, ...) over the RAM-view code label.
        # Addresses outside those ranges (named colour-RAM rows, real I/O
        # registers) keep their normal label order.
        in_overlay = 0xD800 <= addr < 0xDC00
        if not bank_ram and ram_banked_ranges:
            for _s, _e in ram_banked_ranges:
                if _s <= addr < _e:
                    anchor_text = _lookup_span(anchor_spans, addr)
                    if anchor_text is not None:
                        return anchor_text
                    break
        if addr in labels:
            return labels[addr]
        struct_text = _struct_label(addr)
        if struct_text is not None:
            return struct_text
        # A RAM-banked referrer into the colour-RAM overlay addresses RAM,
        # not the COLOR_RAM hardware cells — skip the anchor so the operand
        # reads as a RAM name/hex rather than a misleading COLOR_RAM + $off.
        if not (in_overlay and bank_ram):
            anchor_text = _lookup_span(anchor_spans, addr)
            if anchor_text is not None:
                return anchor_text
        span_text = _lookup_span(name_spans, addr)
        if span_text is not None:
            return span_text
        return f"${addr:04X}"

    def lbl_zp(addr: int) -> str:
        return labels.get(addr, f"${addr:02X}")

    if mode == "impl":
        return ""
    if mode == "imm":
        if imm_subs and pc in imm_subs:
            return f"#{imm_subs[pc]}"
        return f"#${p1:02X}"
    if mode == "zp":
        return lbl_zp(p1)
    if mode == "zpx":
        return f"{lbl_zp(p1)},x"
    if mode == "zpy":
        return f"{lbl_zp(p1)},y"
    if mode == "indx":
        return f"({lbl_zp(p1)},x)"
    if mode == "indy":
        return f"({lbl_zp(p1)}),y"
    if mode == "abs":
        addr = p1 | (p2 << 8)
        return f"{lbl(addr)}"
    if mode == "absx":
        addr = p1 | (p2 << 8)
        return f"{lbl(addr)},x"
    if mode == "absy":
        addr = p1 | (p2 << 8)
        return f"{lbl(addr)},y"
    if mode == "ind":
        addr = p1 | (p2 << 8)
        return f"({lbl(addr)})"
    if mode == "rel":
        if branch_operand_override and pc in branch_operand_override:
            return branch_operand_override[pc]
        off = p1 if p1 < 0x80 else p1 - 256
        target = (pc + 2 + off) & 0xFFFF
        return lbl(target)
    if mode == "acc":
        # Kick Assembler uses the bare mnemonic for accumulator mode
        # (`lsr`, not `lsr a` — the latter parses `a` as a symbol).
        return ""
    return "?"


def operand_bytes(mem: bytes, pc: int, size: int) -> tuple[int, int]:
    """The two operand bytes of the ``size``-byte instruction at ``pc``, absent
    ones as 0."""
    return mem[pc + 1] if size >= 2 else 0, mem[pc + 2] if size >= 3 else 0


def fixed_operand(mode: str, p1: int, p2: int) -> int | None:
    """The one address an unindexed operand names, else None."""
    if mode == "abs":
        return p1 | (p2 << 8)
    return p1 if mode == "zp" else None


def disassemble(
    mem: bytes,
    start: int,
    end: int,
    labels: dict[int, str] | None = None,
    stop_on_rts: bool = False,
):
    """Yield disassembly lines from [start, end)."""
    labels = labels or {}
    pc = start
    while pc < end:
        op = mem[pc]
        if op not in OPS:
            yield f"  {pc:04X}  {op:02X}                    ??? .byte ${op:02X}"
            pc += 1
            continue
        mnem, mode, n = OPS[op]
        p1, p2 = operand_bytes(mem, pc, n)
        operand_text, _target = fmt_operand(mode, p1, p2, pc, labels)
        bytes_text = " ".join(f"{mem[pc + i]:02X}" for i in range(n))
        label_text = labels.get(pc, "")
        yield f"  {pc:04X}  {bytes_text:<10}  {mnem} {operand_text:<14}  {label_text}"
        pc += n
        if stop_on_rts and mnem in ("RTS", "RTI", "JMP"):
            break


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default="artefacts/defmon-static.bin")
    ap.add_argument("--start", type=lambda s: int(s, 0), required=True)
    ap.add_argument("--len", dest="length", type=lambda s: int(s, 0), default=64)
    ap.add_argument("--stop-rts", action="store_true")
    args = ap.parse_args(argv)

    mem = Path(args.bin).read_bytes()
    end = min(args.start + args.length, 0x10000)
    for line in disassemble(mem, args.start, end, stop_on_rts=args.stop_rts):
        print(line)


if __name__ == "__main__":
    main()
