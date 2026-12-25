"""Run defMON on vagrant-moses' C64 and record the code it executes.

``session`` boots the static image on a cycle-exact machine with a 1541 and
yields a ``defmon_driver`` front end for it. The driver's waits run the machine,
so a session's result depends only on its inputs.
"""

from __future__ import annotations

import shutil
import tempfile
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import numpy as np
from defmon_driver import defmon
from vagrant_moses import Machine, NativeSid, kernal, memmap, roms
from vagrant_moses.monitor import EmuMon, MachineClock
from vagrant_moses.runlog import RunLog

LOAD_ADDR = 0x0800
END_ADDR_EXCL = 0xE787
CURRENT_DEVICE = 0xBA
DRIVE = 8
# Emulated seconds per second the driver waits: its waits assume a warped emulator.
WARP = 5
_JSR, _JMP = 0x20, 0x4C


def executed(log: RunLog) -> np.ndarray:
    """The image addresses executed since the last call, ascending."""
    pcs = log.take()
    return pcs[(pcs >= LOAD_ADDR) & (pcs < END_ADDR_EXCL)]


def dispatched(log: RunLog, image: bytes) -> dict[int, set[int]]:
    """The targets that the patched operands of the image's JSRs and JMPs took."""
    rows, found = log.patched(image), defaultdict(set)
    for pc, (op, low, high) in zip(rows["pc"].tolist(), rows["bytes"].tolist()):
        if op in (_JSR, _JMP) and LOAD_ADDR <= pc < END_ADDR_EXCL:
            found[pc].add(low | high << 8)
    return dict(found)


@contextmanager
def branch(driver: defmon.Defmon) -> Iterator[None]:
    """Run the body on a copy of ``driver``'s machine, its log shared, then return to the
    original."""
    monitor = driver.bm
    driver.bm = monitor.clone()
    driver.bm.on_run = monitor.on_run
    try:
        yield
    finally:
        driver.bm = monitor


@contextmanager
def session(
    image: bytes, disk: Path | None = None, sid: str = "6581"
) -> Iterator[tuple[defmon.Defmon, RunLog]]:
    """defMON at its first editor screen, with a scratch copy of ``disk``, if
    any, in drive 8.

    ``image`` is the 64K static image. It is entered through its own cold start,
    which tells the ``sid`` models apart.
    The log holds the boot's coverage."""
    sids = {memmap.SID_BASE: NativeSid(sid)}
    machine = kernal.boot(Machine(sids=sids, roms=roms.load_roms(), backend="native"))
    machine.ram[LOAD_ADDR:END_ADDR_EXCL] = image[LOAD_ADDR:END_ADDR_EXCL]
    machine.ram[CURRENT_DEVICE] = DRIVE
    monitor = EmuMon(machine)
    monitor.clock = MachineClock(monitor, WARP)
    with tempfile.TemporaryDirectory(prefix="defmon-") as workdir:
        if disk is not None:
            copy = Path(workdir) / disk.name
            shutil.copyfile(disk, copy)
            monitor.attach_drive(str(copy), DRIVE)
        kernal.type_text(machine, f"SYS{LOAD_ADDR}\r")
        monitor.run_until_pc(LOAD_ADDR, 10)
        log = monitor.record()
        driver = defmon.Defmon(monitor)
        driver.wait_for_screen_text("VOC0", timeout=30)
        yield driver, log
