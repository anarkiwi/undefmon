"""The committed defmon.asm is what the emitter writes, and assembles back."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tools import roundtrip_check
from tools.re import dasm6502, emit_defmon_source

ROOT = Path(__file__).resolve().parent.parent
DEFMON_ASM = ROOT / "defmon.asm"
STATIC_BIN = ROOT / "artefacts" / "defmon-static.bin"
KICKASS_JAR = Path(os.environ.get("KICKASS_JAR", "/usr/local/kickass/KickAss.jar"))
JAVA = os.environ.get("JAVA", "java")


def test_emit_reproduces_defmon_asm(tmp_path):
    """The source is rebuilt from the committed inputs."""
    out = tmp_path / "defmon.asm"
    assert not emit_defmon_source.main(["--out", str(out)])
    assert out.read_bytes() == DEFMON_ASM.read_bytes(), "re-run `make`"


def test_bytes_only_has_no_instructions(tmp_path, capsys):
    """The raw dump of the image carries data alone."""
    out = tmp_path / "bytes.asm"
    args = ["--bytes-only", "--annotations", "", "--out", str(out)]
    assert not emit_defmon_source.main(args)
    assert "instructions = 0 " in capsys.readouterr().out


@pytest.mark.skipif(
    not (shutil.which(JAVA) and KICKASS_JAR.is_file()),
    reason="needs java and KICKASS_JAR",
)
def test_defmon_asm_assembles_to_the_image(tmp_path):
    """Kick Assembler rebuilds the static image from defmon.asm."""
    source = shutil.copy(DEFMON_ASM, tmp_path)
    rebuilt = tmp_path / "defmon.prg"
    subprocess.run(
        [JAVA, "-jar", KICKASS_JAR, source, "-o", rebuilt],
        cwd=tmp_path,
        check=True,
        capture_output=True,
    )
    args = ["--static", str(STATIC_BIN), "--reassembled", str(rebuilt)]
    assert roundtrip_check.main(args) == 0


@pytest.mark.parametrize(
    "header, change, status",
    [
        (b"\x00\x08", 0, 0),
        (b"\x00\x08", 1, 1),
        (b"\x01\x08", 0, 1),
        (b"", 0, 1),
    ],
)
def test_roundtrip_check(tmp_path, header, change, status):
    """Only the right address, length and bytes pass."""
    body = bytearray(STATIC_BIN.read_bytes()[0x0800:0xE787])
    body[5] ^= change
    prg = tmp_path / "x.prg"
    prg.write_bytes(header + body)
    args = ["--static", str(STATIC_BIN), "--reassembled", str(prg)]
    assert roundtrip_check.main(args) == status


def test_disassembler_command(capsys):
    """The command prints up to the first return."""
    dasm6502.main(
        ["--bin", str(STATIC_BIN), "--start", "0xB4B8", "--len", "64", "--stop-rts"]
    )
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split()[:5] == ["B4B8", "A9", "8F", "LDA", "#$8F"]
    assert lines[-1].split() == ["B4C0", "60", "RTS"]
