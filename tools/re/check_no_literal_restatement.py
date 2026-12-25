"""Find sentences in a function's ``notes`` that only retell its instructions.

A sentence of nothing but verbs of action, names the function's operands show, and
glue words is ``pure`` restatement; one of three such verbs and two such names among
other words is ``heavy``. Lists them; ``--fail`` exits 1 if there are any."""

from __future__ import annotations

import argparse
import re
from collections.abc import Collection

import dejennings

from tools.re import decoder

LITERAL_VERBS = frozenset("""
    copies copy copying reads read reading writes write writing loads load loading
    stores store storing calls call calling jsr jsrs jumps jump jumping jmp jmps
    branches branch branching bcc bcs beq bne bmi bpl bvc bvs increments increment
    incrementing inc incs decrements decrement decrementing dec decs saves save
    saving restores restore restoring pushes push pushing pops pop popping transfers
    transfer transferring shifts shift shifting compares compare comparing ands ors
    eors anding oring eoring falls exits exit returns return returning lda ldx ldy
    sta stx sty adc sbc cmp cpx cpy tay tax tya txa tsx txs pha pla php plp clc sec
    cli sei asl lsr rol ror bit rts rti
    """.split())
GLUE_WORDS = frozenset("""
    the a an of to from into via with in at on off and or then next first last for
    by this that is are was were be been being it its them their these those as so
    out up down through x y z s lo hi lo/hi p1 p2 ptr carry flag byte bytes word
    value register operand operands instruction instructions code address addresses
    low high block loop tail head start end row col step stride pair page frame no
    yes true false n m k all each every any some result results current previous
    next-
    """.split())
CONTENT_INDICATORS = re.compile(
    r"\b(?:because|since|so\s+that|in\s+order\s+to|in\s+order\s+for|"
    r"to\s+(?:prevent|allow|ensure|avoid|guarantee|skip|reset|recover|"
    r"trigger|enter|exit|preserve|mark|signal|indicate|mean|represent|"
    r"keep|stop|start|defer|short[- ]circuit|emulate|implement|model|"
    r"protect|isolate|distinguish|differentiate)|"
    r"shared|preserves|preserved|fallback|fall[- ]?through|"
    r"represents?|indicates?|means|signals?|signaling|signalling|"
    r"acts?\s+as|used\s+by|used\s+to|written\s+by|read\s+by|"
    r"prefix|suffix|marker|sentinel|magic|"
    r"layout|format|encoding|scheme|invariant|protocol|"
    r"never|always|only|"
    r"reset|cleared|primed|"
    r"because\s+of|due\s+to|driven\s+by|controlled\s+by|gated\s+by|"
    r"semantics?|meaning|purpose|rationale|"
    r"unlike|whereas|but|however|except|"
    r"identical\s+to|equivalent\s+to|analogous\s+to|"
    r"caller|callers|callee|callees|"
    r"convention|contract|guarantee|"
    r"the\s+only|the\s+one|the\s+sole|"
    r"safe\s+to|unsafe\s+to|"
    r"must|should|cannot|won['']t|do(?:es)?\s+not|doesn['']t|"
    r"\$\d|\#\$"
    r")\b",
    re.IGNORECASE,
)

_BULLETS = re.compile(r"\bSequence:[ \t]*\n(?:[ \t]*-\s.*\n?|[ \t]+\S.*\n?)*")
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z])")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_/+\-]*")


def sentences(notes: str) -> list[str]:
    """The sentences of ``notes`` outside its bulleted ``Sequence:``."""
    parts = _SENTENCE.split(_BULLETS.sub("\n", notes).strip())
    return [part.strip() for part in parts if part.strip()]


def operands(listing: dejennings.Listing, names: dict[int, str], pc: int) -> set[str]:
    """The names the instructions that run on from ``pc`` refer to."""
    out = set()
    while pc in listing.insns:
        insn, pc = listing.insns[pc], listing.insns[pc].end
        if insn.mode != "imm" and insn.ref in names:
            out.add(names[insn.ref])
        if not any(to == pc for _, to in insn.succ):
            break
    return out


def classify_sentence(sentence: str, shown: Collection[str]) -> str | None:
    """``pure``, ``heavy`` or None for a sentence, ``shown`` the operands' names."""
    words = _WORD.findall(sentence)
    verbs = sum(word.lower() in LITERAL_VERBS for word in words)
    rest = [word for word in words if word.lower() not in LITERAL_VERBS]
    labels = sum(word in shown for word in rest)
    other = [w for w in rest if w not in shown and w.lower() not in GLUE_WORDS]
    if not verbs or not labels:
        return None
    if not CONTENT_INDICATORS.search(sentence) and len(other) <= 1:
        return "pure"
    return "heavy" if verbs >= 3 and labels >= 2 else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fail", action="store_true", help="exit 1 if there are any")
    args = ap.parse_args(argv)
    listing, names = decoder.load_listing(), decoder.names()
    found = [
        (kind, pc, sentence)
        for pc, body in sorted(decoder.project().entries.items())
        if pc in listing.insns and body.get("notes")
        for shown in [operands(listing, names, pc)]
        for sentence in sentences(body["notes"])
        if (kind := classify_sentence(sentence, shown))
    ]
    for kind, pc, sentence in sorted(found, reverse=True):
        print(f"{kind} ${pc:04X} {names[pc]}: {' '.join(sentence.split())[:180]}")
    print(f"{len(found)} sentences retell the code")
    return int(args.fail and bool(found))


if __name__ == "__main__":
    raise SystemExit(main())
