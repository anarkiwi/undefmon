"""The committed defmon.asm is what the emitter writes, and assembles back."""

from pathlib import Path

import pytest

from tools import roundtrip_check
from tools.re import emit_defmon_source

ROOT = Path(__file__).resolve().parent.parent
DEFMON_ASM = ROOT / "defmon.asm"
STATIC_BIN = ROOT / "artefacts" / "defmon-static.bin"


def test_emit_reproduces_defmon_asm(tmp_path):
    """The source is rebuilt from the committed inputs."""
    out = tmp_path / "defmon.asm"
    assert not emit_defmon_source.main(["--out", str(out)])
    assert out.read_bytes() == DEFMON_ASM.read_bytes(), "re-run `make`"


def test_defmon_asm_assembles_to_the_image():
    """defmon.asm assembles to the static image."""
    assert roundtrip_check.main(["--static", str(STATIC_BIN)]) == 0


@pytest.mark.parametrize(
    "old, new",
    [("*=$0800", "*=$0801"), ("lda  #$9B", "lda  #$9C"), ("ldx  #$FF", "nop")],
)
def test_roundtrip_check(tmp_path, old, new):
    """A wrong address, byte or length fails."""
    text = DEFMON_ASM.read_text("utf-8")
    assert old in text
    source = tmp_path / "x.asm"
    source.write_text(text.replace(old, new, 1), "utf-8")
    args = ["--static", str(STATIC_BIN), "--source", str(source)]
    assert roundtrip_check.main(args) == 1
