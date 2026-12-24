"""Substitute opaque `$XX` byte refs with enum constants in annotation prose.

For every two-digit `$XX` reference inside annotation prose where the
surrounding context (same line / same multiline-notes chunk) unambiguously
identifies which value_names enum to use, replace the hex byte with the
corresponding symbolic constant. The canonical enum mapping lives in the
matching `[region."$XXXX".value_names]` block — this tool just propagates
the symbol up into every prose mention.

Context-detection rule: scan each prose line for any enum-bound variable
name (the `name` field of a region that carries a `[...].value_names]`
block). When exactly one such variable is mentioned in a line, substitute
`$XX` byte refs in that line against its enum. When zero or more than one
are mentioned, leave the line alone — the substitution would be ambiguous.

Sibling of `substitute_hex_refs.py`, which handles 4-digit address refs.

Two modes:
  --check (default): exit 0 if no pending substitutions; exit 1 with a
    listing otherwise. Use in CI / `make verify`.
  --apply: rewrite tools/re/annotations.toml in place.

`evidence` and `internal_notes` fields are skipped (literal CLI commands
and historical narrative where the raw byte is meaningful).
"""

from __future__ import annotations

import re
import sys
import tomllib

from tools.re.substitute import ANNOTATIONS, PROSE_FIELDS, Finder, run

SUB_FIELDS = [field for field in PROSE_FIELDS if field != "values"]

# A bare 2-digit `$XX` byte ref, NOT part of a larger 4+-digit hex token.
# Negative lookbehind/lookahead keep `$0801` and `$XXXX5` from matching.
_BYTE_REF_RE = re.compile(r"(?<![0-9A-Fa-f$])\$([0-9A-Fa-f]{2})(?![0-9A-Fa-f])")


def build_enum_map() -> dict[str, dict[int, str]]:
    """Load every region's `value_names` enum and key by variable name.

    Returned shape: ``{var_name: {byte_value: enum_constant_name}}``.

    Variables without a value_names block are skipped — there's no enum
    to substitute against. Regions whose `name` field collides with
    another region's are kept (the enum mapping per name still wins
    because TOML parses them as separate keys).
    """
    raw = tomllib.loads(ANNOTATIONS.read_text("utf-8"))
    regions = raw.get("region", {})
    out: dict[str, dict[int, str]] = {}
    for _addr_key, body in regions.items():
        if not isinstance(body, dict):
            continue
        name = body.get("name")
        vn = body.get("value_names")
        if not isinstance(name, str) or not isinstance(vn, dict):
            continue
        mapping: dict[int, str] = {}
        for hex_key, const in vn.items():
            if not isinstance(hex_key, str) or not isinstance(const, str):
                continue
            try:
                byte = int(hex_key.lstrip("$"), 16)
            except ValueError:
                continue
            mapping[byte] = const
        if mapping:
            out[name] = mapping
    return out


def _context_var(line: str, enum_vars: list[str]) -> str | None:
    """Return the single value_names-bound variable mentioned in ``line``,
    or None when zero or multiple are mentioned. Whole-word match keeps
    `super_cmd_flags` from also matching `super_cmd_flag_mask` etc."""
    mentioned: set[str] = set()
    for var in enum_vars:
        if re.search(rf"\b{re.escape(var)}\b", line):
            mentioned.add(var)
    if len(mentioned) == 1:
        return next(iter(mentioned))
    return None


def finder(enum_map: dict[str, dict[int, str]]) -> Finder:
    """Finds the byte refs on lines whose one enum variable names their value."""
    names = sorted(enum_map, key=len, reverse=True)

    def find(line: str) -> list[tuple[int, int, str]]:
        constants = enum_map.get(_context_var(line, names), {})
        return [
            (*m.span(), constants[int(m[1], 16)])
            for m in _BYTE_REF_RE.finditer(line)
            if int(m[1], 16) in constants
        ]

    return find


def main(argv: list[str] | None = None) -> int:
    """Check or rewrite the annotations."""
    return run("substitute_byte_refs", SUB_FIELDS, finder(build_enum_map()), argv)


if __name__ == "__main__":
    sys.exit(main())
