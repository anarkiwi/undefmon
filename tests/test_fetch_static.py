"""The static image comes from the pinned release disk."""

import pytest

from tools import fetch_static


def test_fetch_checks_the_digest(tmp_path, monkeypatch):
    """The disk's program unpacks to the pinned image and nothing else is written."""
    out = tmp_path / "static.bin"
    args = ["--disk", str(tmp_path / fetch_static.DISK.name), "--out", str(out)]
    assert not fetch_static.main(args)
    assert out.stat().st_size == 0x10000
    out.unlink()
    monkeypatch.setattr(fetch_static, "STATIC_SHA", "0")
    with pytest.raises(SystemExit):
        fetch_static.main(args)
    assert not out.exists()
