"""The annotation lints pass on the committed annotations and refuse bad ones."""

import pytest
from dejennings.project import Project

from tools.re import decoder, lint

GOOD = {"name": "voice_init", "role": "Sets up a voice."}


def test_annotations_have_no_problems(capsys):
    """The committed annotations agree with the rules, the image and its code."""
    assert lint.main([]) == 0
    assert capsys.readouterr().out == "0 problems\n"


def test_profile_adds_up(capsys):
    """Every byte of the image is of one sort, none of them unexplained."""
    assert lint.main(["--profile"]) == 0
    rows = [line.split() for line in capsys.readouterr().out.splitlines()]
    assert sum(int(row[0]) for row in rows) == 0xE787 - 0x0800
    assert rows[-1][0] == "0"


def test_nothing_is_left_to_rename(monkeypatch, tmp_path):
    """Applying the names leaves the committed file and names a cited address."""
    copy = tmp_path / "annotations.toml"
    text = decoder.ANNOTATIONS.read_text("utf-8")
    monkeypatch.setattr(decoder, "ANNOTATIONS", copy)
    copy.write_text(text + '\n[function."$E786"]\nrole = "Sets $7167."\n', "utf-8")
    assert lint.main(["--apply"]) == 0
    assert copy.read_text("utf-8").removeprefix(text).endswith('Sets ui_mode."\n')


@pytest.mark.parametrize(
    "change, complaint",
    [
        ({"name": "REFUTED_voice"}, ".name"),
        ({"name": "voice_INIT"}, ".name"),
        ({"name": "v" * 65}, ".name"),
        ({"role": "Sets up a voice"}, ".role"),
        ({"role": "Sets it up. " * 20}, ".role"),
        ({"summary": "old"}, ".summary: unknown field"),
        ({"role": "Perhaps a loader."}, "speculation: 'Perhaps'"),
        ({"notes": "Runs LDA."}, ""),
        ({"role": "Runs LDA."}, "mnemonic in a role: 'LDA'"),
        ({"notes": "Reads $1234."}, "address without a name: '$1234'"),
        ({"evidence": "Perhaps, says $1234."}, ""),
        ({"name": "VIC_SP0X"}, ""),
        ({"name": "disk_menu_R_seqED"}, ""),
    ],
)
def test_rules(change, complaint):
    """Each rule of ``checks.toml`` names the field that breaks it."""
    rules = {key: decoder.project().raw[key] for key in ("check", "ban")}
    found = Project({**rules, "function": {"$1000": GOOD | change}}).check()
    assert len(found) == bool(complaint), found
    assert all(complaint in line for line in found)
