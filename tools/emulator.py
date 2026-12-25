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
from vagrant_moses.cartridge import chips_at
from vagrant_moses.machine import ACCESS_CHIPS
from vagrant_moses.monitor import EmuMon, MachineClock

LOAD_ADDR = 0x0800
END_ADDR_EXCL = 0xE787
CURRENT_DEVICE = 0xBA
DRIVE = 8
# Emulated seconds per second the driver waits: its waits assume a warped emulator.
WARP = 5
# The 1541's drive-mechanics port and its spindle motor bit.
MECHANICS_PORT, MOTOR = 0x1C00, 0x04
DISK_TIMEOUT = 60
_RAM = ACCESS_CHIPS.index("ram")
_JSR, _JMP = 0x20, 0x4C


class Recorder:
    """The image addresses executed, and the targets patched JSR/JMP operands took."""

    def __init__(self, image: bytes) -> None:
        self.image = np.frombuffer(image, np.uint8)
        self.executed = np.zeros(0x10000, bool)
        self.dispatch: dict[int, set[int]] = defaultdict(set)

    def __call__(self, machine: Machine) -> None:
        """Record what ``machine`` ran since its history was last read."""
        self.add(machine.history_array())
        if machine.jammed:
            raise RuntimeError(f"CPU jammed at ${machine.mpu.pc:04X}")

    def add(self, history: np.ndarray) -> None:
        """Record the instructions of a ``Machine.history_array``."""
        pc = history["pc"].astype(np.int64)
        keep = (pc >= LOAD_ADDR) & (pc < END_ADDR_EXCL)
        keep &= chips_at(pc, history["mapping"]) == _RAM
        pc, code = pc[keep], history["bytes"][keep].astype(np.int64)
        self.executed[pc] = True
        jump = np.isin(code[:, 0], (_JSR, _JMP)) & (pc < END_ADDR_EXCL - 2)
        pc, target = pc[jump], code[jump, 1] | code[jump, 2] << 8
        static = self.image[pc + 1] | self.image[pc + 2].astype(np.int64) << 8
        moved = target != static
        for site, dst in np.unique(np.stack((pc[moved], target[moved]), 1), axis=0):
            self.dispatch[int(site)].add(int(dst))

    def take(self) -> np.ndarray:
        """The executed addresses since the last call, ascending."""
        pcs = np.flatnonzero(self.executed)
        self.executed[:] = False
        return pcs


@contextmanager
def branch(driver: defmon.Defmon) -> Iterator[None]:
    """Run the body on a copy of ``driver``'s machine, then return to the original."""
    monitor = driver.bm
    driver.bm = monitor.clone()
    try:
        yield
    finally:
        driver.bm = monitor


def wait_disk_idle(driver: defmon.Defmon) -> None:
    """Run until the drive's DOS has stopped the motor after its last access."""
    clock = driver.clock
    end = clock.monotonic() + DISK_TIMEOUT
    while driver.bm.m.drive_read(DRIVE, MECHANICS_PORT, 1)[0] & MOTOR:
        if clock.monotonic() >= end:
            raise TimeoutError("the drive did not become idle")
        clock.sleep(0.1)


@contextmanager
def session(
    image: bytes, disk: Path | None = None, sid: str = "6581"
) -> Iterator[tuple[defmon.Defmon, Recorder]]:
    """defMON at its first editor screen, with a scratch copy of ``disk``, if
    any, in drive 8.

    ``image`` is the 64K static image. It is entered through its own cold start,
    which tells the ``sid`` models apart.
    The recorder holds the boot's coverage."""
    sids = {memmap.SID_BASE: NativeSid(sid)}
    machine = kernal.boot(Machine(sids=sids, roms=roms.load_roms(), backend="native"))
    machine.ram[LOAD_ADDR:END_ADDR_EXCL] = image[LOAD_ADDR:END_ADDR_EXCL]
    machine.ram[CURRENT_DEVICE] = DRIVE
    monitor = EmuMon(machine)
    monitor.clock = MachineClock(monitor, WARP)
    recorder = Recorder(image)
    with tempfile.TemporaryDirectory(prefix="defmon-") as workdir:
        if disk is not None:
            copy = Path(workdir) / disk.name
            shutil.copyfile(disk, copy)
            monitor.attach_drive(str(copy), DRIVE)
        kernal.type_text(machine, f"SYS{LOAD_ADDR}\r")
        monitor.run_until_pc(LOAD_ADDR, 10)
        machine.history_array()
        monitor.on_run = recorder
        driver = defmon.Defmon(monitor)
        driver.wait_for_screen_text("VOC0", timeout=30)
        yield driver, recorder
