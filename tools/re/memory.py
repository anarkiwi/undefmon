"""The static image's data segments, record layouts and state variables.

``memory.toml`` is the curated source; a segment's ``struct`` describes the
records laid over it (``element``, optionally nested in a ``container``)."""

from __future__ import annotations

import tomllib
from pathlib import Path

MEMORY = Path(__file__).with_name("memory.toml")


def _address(text: str) -> int:
    return int(text.removeprefix("$"), 16)


def load_segments(path: Path = MEMORY) -> list[dict]:
    """The data segments by start address, ``start``/``end_excl`` as integers."""
    segments = [
        {
            **segment,
            "start": _address(segment["start"]),
            "end_excl": _address(segment["end_excl"]),
        }
        for segment in tomllib.loads(path.read_text("utf-8"))["segment"]
    ]
    return sorted(segments, key=lambda segment: segment["start"])


def load_labels(path: Path = MEMORY) -> dict[int, str]:
    """``{address: name}`` of the state variables and the segments."""
    raw = tomllib.loads(path.read_text("utf-8"))
    return {_address(row["start"]): row["name"] for row in raw["segment"]} | {
        _address(row["addr"]): row["name"] for row in raw["state"]
    }
