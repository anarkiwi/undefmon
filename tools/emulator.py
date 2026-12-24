"""Run defMON on vagrant-moses' C64 and record the code it executes.

``session`` boots the static image on a cycle-exact machine with a 1541 and
yields a ``defmon_driver`` front end for it. The driver waits with its
monitor's clock; ``EmulatedTime`` is one that runs the machine, so a session's
result depends only on its inputs.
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
from vagrant_moses.monitor import EmuMon

LOAD_ADDR = 0x0800
END_ADDR_EXCL = 0xE787
CURRENT_DEVICE = 0xBA
DRIVE = 8
# Emulated seconds per second the driver waits: its waits assume a warped emulator.
WARP = 5
# The 1541's drive-mechanics port and its spindle motor bit.
MECHANICS_PORT, MOTOR = 0x1C00, 0x04
DISK_TIMEOUT = 60
# Cycles between history reads; the monitor's ring holds more instructions than this.
_CHUNK = 100_000
_JSR, _JMP = 0x20, 0x4C


def ram_fetches(pc: np.ndarray, port: np.ndarray) -> np.ndarray:
    """Whether each fetch at ``pc`` under CPU port bits ``port`` came from RAM."""
    return np.select(
        [pc >= 0xE000, pc >= 0xD000, (pc >= 0xA000) & (pc < 0xC000)],
        [(port & 2) == 0, (port & 3) == 0, (port & 3) != 3],
        True,
    )


class Recorder:
    """The image addresses executed, and the targets patched JSR/JMP operands took."""

    def __init__(self, image: bytes) -> None:
        self.image = np.frombuffer(image, np.uint8)
        self.executed = np.zeros(0x10000, bool)
        self.dispatch: dict[int, set[int]] = defaultdict(set)

    def add(self, history: np.ndarray) -> None:
        """Record the instructions of a ``Machine.history_array``."""
        pc = history["pc"].astype(np.int64)
        keep = (pc >= LOAD_ADDR) & (pc < END_ADDR_EXCL)
        keep &= ram_fetches(pc, history["mapping"] & 7)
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


class EmulatedTime:
    """The clock of a monitor whose waits run its machine."""

    def __init__(self, monitor: EmuMon, recorder: Recorder) -> None:
        self.monitor = monitor
        self.recorder = recorder
        monitor.clock = self

    def monotonic(self) -> float:
        """Driver seconds since power-on."""
        return self.monitor.m.cycle / memmap.PAL.clock_hz / WARP

    def sleep(self, seconds: float) -> None:
        """Run the machine for ``seconds`` of driver time."""
        machine = self.monitor.m
        end = machine.cycle + max(1, int(seconds * memmap.PAL.clock_hz * WARP))
        while machine.cycle < end:
            # pylint: disable-next=protected-access
            self.monitor._run_to(min(end, machine.cycle + _CHUNK))
            self.recorder.add(machine.history_array())
            if machine.jammed:
                raise RuntimeError(f"CPU jammed at ${machine.mpu.pc:04X}")

    @contextmanager
    def branch(self, driver: defmon.Defmon) -> Iterator[None]:
        """Run the body on a copy of the machine, then return to the original."""
        monitor = self.monitor
        self.monitor = driver.bm = monitor.clone()
        self.monitor.clock = self
        try:
            yield
        finally:
            self.monitor = driver.bm = monitor

    def wait_disk_idle(self) -> None:
        """Run until the drive's DOS has stopped the motor after its last access."""
        machine = self.monitor.m
        end = self.monotonic() + DISK_TIMEOUT
        while machine.drive_read(DRIVE, MECHANICS_PORT, 1)[0] & MOTOR:
            if self.monotonic() >= end:
                raise TimeoutError("the drive did not become idle")
            self.sleep(0.1)


@contextmanager
def session(
    image: bytes, disk: Path | None = None, sid: str = "6581"
) -> Iterator[tuple[defmon.Defmon, Recorder, EmulatedTime]]:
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
    recorder = Recorder(image)
    clock = EmulatedTime(monitor, recorder)
    with tempfile.TemporaryDirectory(prefix="defmon-") as workdir:
        if disk is not None:
            copy = Path(workdir) / disk.name
            shutil.copyfile(disk, copy)
            monitor.attach_drive(str(copy), DRIVE)
        kernal.type_text(machine, f"SYS{LOAD_ADDR}\r")
        monitor.run_until_pc(LOAD_ADDR, 10)
        machine.history_array()
        driver = defmon.Defmon(monitor)
        driver.wait_for_screen_text("VOC0", timeout=30)
        yield driver, recorder, clock
