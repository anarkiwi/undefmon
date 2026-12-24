"""Rewriting tokens of the annotations' prose fields, for the
``substitute_*_refs`` lints."""

from __future__ import annotations

import argparse
import re
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import NamedTuple

ANNOTATIONS = Path(__file__).with_name("annotations.toml")

PROSE_FIELDS = (
    "role",
    "notes",
    "callers",
    "inputs",
    "outputs",
    "registers_clobbered",
    "variables_changed",
    "values",
)

_SECTION_RE = re.compile(r'^\[((?:function|region)\."\$[0-9A-Fa-f]{4}")\]\s*$')
_FIELD_RE = re.compile(r"^([a-z_]+)\s*=\s*(.*)$")

# ``(line) -> [(start, end, replacement), ...]``, left to right.
Finder = Callable[[str], list[tuple[int, int, str]]]


class Pending(NamedTuple):
    """One token to replace."""

    line: int
    section: str
    field: str
    before: str
    after: str


class Hit(NamedTuple):
    """A prose field and the banned tokens in it."""

    address: int
    field: str
    text: str
    tokens: list[str]


def prose(annotations: dict[int, dict]) -> Iterator[tuple[int, str, str]]:
    """``(address, field, text)`` of every filled prose field, by address."""
    for address, body in sorted(annotations.items()):
        for field in PROSE_FIELDS:
            text = body.get(field)
            if isinstance(text, str) and text:
                yield address, field, text


def fields(text: str) -> Iterator[tuple[str, str, str | None]]:
    """``(line, section, field)`` for each line; ``field`` is None outside a value."""
    section, field, multiline = "(none)", None, False
    for line in text.split("\n"):
        if header := _SECTION_RE.match(line):
            section, field, multiline = f"[{header[1]}]", None, False
        elif multiline:
            multiline = '"""' not in line
        else:
            match = _FIELD_RE.match(line)
            field = match[1] if match else None
            multiline = bool(match) and match[2].count('"""') == 1
        yield line, section, field


def substitute(
    text: str, names: Iterable[str], find: Finder
) -> tuple[str, list[Pending]]:
    """``text`` with every token ``find`` names replaced in the fields ``names``."""
    lines, pending = [], []
    for number, (line, section, field) in enumerate(fields(text), start=1):
        found = find(line) if field in names else []
        pending += [
            Pending(number, section, field, line[start:end], after)
            for start, end, after in found
        ]
        for start, end, after in reversed(found):
            line = line[:start] + after + line[end:]
        lines.append(line)
    return "\n".join(lines), pending


def report(name: str, banned: str, hits: list[Hit], argv: list[str] | None) -> int:
    """The command line of a lint: list the prose holding ``banned`` tokens."""
    ap = argparse.ArgumentParser(prog=name)
    ap.add_argument("--max-show", type=int, default=20)
    args = ap.parse_args(argv)
    print(f"{name}: {len(hits)} prose fields contain {banned}")
    for hit in hits[: args.max_show]:
        excerpt = hit.text[:200].replace("\n", " ")
        print(f"  ${hit.address:04X}.{hit.field}: {', '.join(hit.tokens)}")
        print(f"    {excerpt}")
    return int(bool(hits))


def run(name: str, names: Iterable[str], find: Finder, argv: list[str] | None) -> int:
    """The command line: list the pending replacements, or apply them."""
    ap = argparse.ArgumentParser(prog=name)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="the default: only list")
    mode.add_argument("--apply", action="store_true", help="rewrite the annotations")
    ap.add_argument("--max-show", type=int, default=20)
    args = ap.parse_args(argv)

    text, pending = substitute(ANNOTATIONS.read_text("utf-8"), names, find)
    if args.apply:
        ANNOTATIONS.write_text(text, encoding="utf-8")
        print(f"{name}: applied {len(pending)} substitutions")
        return 0
    print(f"{name}: {len(pending)} pending substitutions in {ANNOTATIONS.name}")
    for item in pending[: args.max_show]:
        print(
            f"  line {item.line} {item.section} .{item.field}: "
            f"{item.before} -> {item.after}"
        )
    if pending:
        print(f"Run `python3 -m tools.re.{name} --apply` to fix.")
    return int(bool(pending))
