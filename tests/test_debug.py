"""The debugger on a running defMON."""

from jennings_handler import live

from tools import debug

UI_MODE, SIDTAB = 0x7167, 4


def test_debugs_an_editor_screen_by_name(capsys):
    """The session starts on the screen, with names, roles, data and the drive."""
    commands = (
        "print cpu(@ui_mode); dis pat_base_lo 1; cpu 8; regs; cpu c64; "
        "break raster_irq_entry; run"
    )
    assert debug.main(["--screen", "sidtab", "--do", commands]) == 0
    out = capsys.readouterr().out
    assert f"\n{SIDTAB} ${SIDTAB:X}\n" in out
    assert ".byte" in out.split("> dis pat_base_lo 1")[1].splitlines()[1]
    assert "drive 8 A=" in out
    stop = out.split("> run")[1]
    assert "break $0B8B" in stop and "raster_irq_entry:  ; Raster-IRQ entry" in stop


def test_names_file(tmp_path):
    """The names written are those ``jennings-handler`` reads back."""
    path = tmp_path / "names.json"
    assert debug.main(["--names", str(path)]) == 0
    names, comments, regions = live.ram_annotations(path)
    assert names[UI_MODE] == "ui_mode"
    assert comments[0x0B8B][0].startswith("Raster-IRQ entry")
    ends = [region.end for region in regions]
    assert all(end <= region.start for end, region in zip(ends, regions[1:]))
