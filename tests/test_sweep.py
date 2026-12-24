"""The sweep's aggregation, and defMON running under it."""

import json
from concurrent.futures import ProcessPoolExecutor
from multiprocessing import get_context
from pathlib import Path

import numpy as np
import pytest

from images import image_of
from tools import emulator, sweep
from tools.emulator import Recorder, ram_fetches

STATIC_BIN = Path(__file__).resolve().parent.parent / "artefacts" / "defmon-static.bin"
SLIDE, PAGE_CROSSED = 0x1469, 0xBE6B
NOP, JSR, JMP, STA = 0xEA, 0x20, 0x4C, 0x8D

HISTORY = np.dtype([("pc", "<u2"), ("mapping", "u1"), ("bytes", "u1", 3)])


def test_ram_fetches_follow_the_cpu_port():
    """ROM and I/O areas count only when the port maps RAM there."""
    pc = np.array([0x0800, 0xA000, 0xA000, 0xD000, 0xD000, 0xE000, 0xE000])
    port = np.array([7, 7, 6, 5, 4, 7, 5])
    expected = [True, False, True, False, True, False, True]
    assert ram_fetches(pc, port).tolist() == expected


def test_recorder_keeps_image_code_and_patched_targets():
    """Fetches outside the image's RAM are dropped; a changed operand is a target."""
    image = image_of({0x0900: bytes((JSR, 0x00, 0x10)), 0x0903: bytes((JMP, 0, 9))})
    recorder = Recorder(image)
    history = np.array(
        [
            (0x0900, 5, (JSR, 0x34, 0x12)),
            (0x0903, 5, (JMP, 0x00, 0x09)),
            (0xE000, 7, (NOP, 0, 0)),
            (0x0400, 5, (NOP, 0, 0)),
        ],
        HISTORY,
    )
    recorder.add(history)
    assert recorder.take().tolist() == [0x0900, 0x0903]
    assert recorder.dispatch == {0x0900: {0x1234}}
    assert recorder.take().size == 0


def test_spans_join_adjacent_instructions():
    """A run ends where the next address is not the following instruction."""
    image = image_of({0x0900: bytes((STA, 0, 4, NOP, NOP))})
    assert sweep.spans(image, [0x0904, 0x0900, 0x0903, 0x0910]) == [
        "0900-0904",
        "0910-0910",
    ]


def test_aggregate():
    """Addresses count the actions that ran them; only bare names become commands."""
    image = image_of({0x0900: bytes((NOP, NOP))})
    trace = sweep.aggregate(
        image,
        [
            sweep.TuneSweep("a", {"boot": [0x0900], "seqed/x": [0x0901]}, {9: {3}}),
            sweep.TuneSweep("b", {"boot": [0x0900, 0x0901]}, {9: {2}}),
        ],
    )
    assert trace["tunes"] == ["a", "b"]
    assert trace["action_count"] == 3
    assert trace["pcs"] == {"0x0900": 2, "0x0901": 2}
    assert trace["dispatch"] == {"0x0009": ["0x0002", "0x0003"]}
    assert trace["commands"] == {"boot": ["0900-0901"]}


def test_unknown_tune_is_refused():
    """A directory index with no tune stops the run before it starts."""
    with pytest.raises(SystemExit):
        sweep.main(["--tune", "99"])


@pytest.fixture(name="booted", scope="module")
def fixture_booted():
    """defMON at its first screen, with no disk."""
    with emulator.session(STATIC_BIN.read_bytes()) as session:
        yield session


def test_boot_runs_the_cold_start(booted):
    """The recorder sees the image's entry point and its main loop."""
    driver, recorder, clock = booted
    clock.sleep(0.1)
    executed = set(recorder.take().tolist())
    assert {0x0800, 0x092C} <= executed
    assert driver.screen().contains("VOC0")


@pytest.mark.parametrize(
    "screen, mode, chip",
    [("seqed", 1, 0), ("seqlist", 2, 0), ("sidtab", 4, 0), ("seqed_sid2", 1, 1)],
)
def test_editor_screens(booted, screen, mode, chip):
    """Each screen's commands lead to its mode and leave the parent machine alone."""
    driver, _, clock = booted
    parent = clock.monitor
    with clock.branch(driver):
        for command in sweep.editor_screens(driver)[screen]:
            command()
        clock.sleep(sweep.SETTLE)
        ram = driver.bm.m.ram
        assert (ram[0x7167], ram[0x7171]) == (mode, chip)
    assert driver.bm is clock.monitor is parent


def test_cursor_edges(booted):
    """The cursor reaches the voice and step each edge names."""
    driver, _, clock = booted
    steps = {"seqed_first_step": 0, "seqed_last_step": sweep.STEPS - 1}
    edges = sweep.cursor_edges(driver)
    for name, last in steps.items():
        with clock.branch(driver):
            for command in edges[name]:
                command()
            assert driver.bm.m.ram[sweep.STEP_CURSOR] == last


def test_a_tune_and_a_key_scan_reproduce_the_trace():
    """The committed trace holds what a tune and a key scan execute, disk code
    included, and they reach the slide and the page crossing they are for."""
    image = STATIC_BIN.read_bytes()
    disk = sweep.DEFAULT_D64
    sweep.ensure_disk(disk, disk.name)
    with ProcessPoolExecutor(2, get_context("spawn")) as pool:
        tune = pool.submit(sweep.sweep_tune, image, disk, 4, ["seqlist"])
        keys = pool.submit(sweep.scan_keys, image, "8580", ["sidtab_page_end"], [])
        sweeps = [tune.result(), keys.result()]
    assert SLIDE in sweeps[0].actions["seqed/slide"]
    assert PAGE_CROSSED in sweeps[1].actions["sidtab_page_end/keys"]
    found = sweep.aggregate(image, sweeps)
    committed = json.loads(sweep.DEFAULT_OUT.read_text("utf-8"))
    assert found["pcs"].keys() <= committed["pcs"].keys()
    unswept = set(sweep.SCREENS) - {"seqlist"}
    assert committed["commands"].keys() - found["commands"].keys() == unswept
    for site, targets in found["dispatch"].items():
        assert set(targets) <= set(committed["dispatch"][site])
