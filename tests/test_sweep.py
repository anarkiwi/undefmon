"""The sweep's aggregation, and defMON running under it."""

import json
from concurrent.futures import ProcessPoolExecutor
from multiprocessing import get_context
from pathlib import Path

import pytest
from vagrant_moses import Machine
from vagrant_moses.monitor import EmuMon

from tools import emulator, sweep

STATIC_BIN = Path(__file__).resolve().parent.parent / "artefacts" / "defmon-static.bin"
SLIDE, PAGE_CROSSED = 0x1469, 0xBE6B
NOP, JSR, JMP, STA, RTS = 0xEA, 0x20, 0x4C, 0x8D, 0x60


def image_of(*code: int) -> bytes:
    """A 64K image holding ``code`` at $0900."""
    return (bytes(0x0900) + bytes(code)).ljust(0x10000, b"\0")


def test_the_log_gives_image_code_and_patched_targets():
    """What ran outside the image is dropped; a changed JSR or JMP operand is a target."""
    image = image_of(JSR, 0x00, 0x10, JMP, 0x06, 0x09, STA, 0x00, 0x04)
    machine = Machine(backend="native")
    machine.ram[:] = image
    machine.ram[0x0400:0x0403] = bytes((JMP, 0x00, 0x09))
    machine.ram[0x0901:0x0903] = b"\x34\x12"
    machine.ram[0x0907] = 1
    machine.ram[0x1234] = RTS
    monitor = EmuMon(machine)
    log = monitor.record()
    machine.resume(0x0400)
    monitor.run_until_pc(0x0909, 1)
    ran = emulator.executed(log).tolist()
    assert ran == [0x0900, 0x0903, 0x0906, 0x1234]
    assert emulator.dispatched(log, image) == {0x0900: {0x1234}}
    assert emulator.executed(log).size == 0


def test_spans_join_adjacent_instructions():
    """A run ends where the next address is not the following instruction."""
    image = image_of(STA, 0, 4, NOP, NOP)
    assert sweep.spans(image, [0x0904, 0x0900, 0x0903, 0x0910]) == [
        "0900-0904",
        "0910-0910",
    ]


def test_aggregate():
    """Addresses count the actions that ran them; only bare names become commands."""
    image = image_of(NOP, NOP)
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
    driver, log = booted
    driver.clock.sleep(0.1)
    executed = set(log.take().tolist())
    assert {0x0800, 0x092C} <= executed
    assert driver.screen().contains("VOC0")


@pytest.mark.parametrize(
    "screen, mode, chip",
    [("seqed", 1, 0), ("seqlist", 2, 0), ("sidtab", 4, 0), ("seqed_sid2", 1, 1)],
)
def test_editor_screens(booted, screen, mode, chip):
    """Each screen's commands lead to its mode and leave the parent machine alone."""
    driver, _ = booted
    parent = driver.bm
    with emulator.branch(driver):
        for command in sweep.editor_screens(driver)[screen]:
            command()
        driver.clock.sleep(sweep.SETTLE)
        ram = driver.bm.m.ram
        assert (ram[0x7167], ram[0x7171]) == (mode, chip)
    assert driver.bm is parent


def test_cursor_edges(booted):
    """The cursor reaches the voice and step each edge names."""
    driver, _ = booted
    steps = {"seqed_first_step": 0, "seqed_last_step": sweep.STEPS - 1}
    edges = sweep.cursor_edges(driver)
    for name, last in steps.items():
        with emulator.branch(driver):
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
