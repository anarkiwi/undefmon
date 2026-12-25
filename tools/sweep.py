"""Record the code defMON executes over its tunes and commands.

Each example tune is loaded from the release disk on an emulated C64
(``tools.emulator``). Every documented editor command then runs from each editor
screen on its own copy of the machine, followed by every disk command. A key
scan presses each key of the matrix, alone and with each modifier, on every
editor screen. The executed addresses of the image, and the targets its patched
``JSR``/``JMP`` operands hold, are written to ``trace/entrypoints.json``.

    python3 -m tools.sweep                      # all tunes
    python3 -m tools.sweep --tune 4 --tune 5    # by directory index
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from itertools import combinations, product
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

import numpy as np
from cloudchaymber import masks
from cloudchaymber.flow.graph import instruction_bytes
from tqdm import tqdm

from tools.fixtures import ensure_disk

if TYPE_CHECKING:
    from defmon_driver.defmon import Defmon

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = REPO_ROOT / "artefacts" / "defmon-static.bin"
DEFAULT_D64 = REPO_ROOT / "artefacts" / "defmon-withtunes.d64"
DEFAULT_OUT = REPO_ROOT / "trace" / "entrypoints.json"
SETTLE = 0.1
PLAY = 12
VOICE_CURSOR, STEP_CURSOR, STEPS = 0x71CD, 0x71D2, 32
SIDS = ("6581", "8580")
SCREENS = ("seqed", "seqlist", "sidtab", "seqed_sid2")
EDGES = ("seqed_first_step", "seqed_last_step", "sidtab_page_end")
MODIFIERS = ("LSHIFT", "CTRL", "CBM")
FRAMES_HELD, FRAMES_AFTER = 5, 15
# Longer than the 12 scans before a held key repeats.
FRAMES_REPEATED = 20
# The sidTAB row each voice plays next, the cursor steps to the slide column, and
# the row whose successor lies past a page boundary.
NEXT_ROWS, SLIDE_COLUMN, PAGE_END_ROW = (0x1382, 0x13B3, 0x13E4), 10, 17


class TuneSweep(NamedTuple):
    """One tune's executed addresses per action and its dispatch targets."""

    tune: str
    actions: dict[str, list[int]]
    dispatch: dict[int, set[int]]


def editor_screens(driver: Defmon) -> dict[str, tuple[Callable[[], object], ...]]:
    """``{screen: commands entering it from seqED}``; the player is stopped first, so
    a command that toggles it runs both ways."""
    stop, sidtab = driver.stop_playback, driver.enter_sidtab
    return {
        "seqed": (stop,),
        "seqlist": (stop, driver.toggle_seqed_seqlist),
        "sidtab": (stop, sidtab),
        "seqed_sid2": (
            stop,
            sidtab,
            driver.toggle_stereo,
            driver.switch_sid_chip,
            driver.ensure_seqed,
        ),
    }


def cursor_edges(driver: Defmon) -> dict[str, tuple[Callable[[], object], ...]]:
    """``{screen: commands}`` putting the seqED cursor where a step wraps, on the
    second and third voices, and the sidTAB cursor where the next row is on
    another page."""

    def walk(key: str, address: int, value: int) -> None:
        for _ in range(STEPS):
            if driver.bm.mem_get(address, address)[0] == value:
                return
            driver.tap(key)
        raise RuntimeError(f"${address:04X} did not reach ${value:02X}")

    voice = partial(walk, "CRSRLR", VOICE_CURSOR)
    step = partial(walk, "CRSRUD", STEP_CURSOR)
    return {
        "seqed_first_step": (partial(voice, 0x0E), partial(step, 0)),
        "seqed_last_step": (partial(voice, 0x17), partial(step, STEPS - 1)),
        "sidtab_page_end": (
            driver.stop_playback,
            driver.enter_sidtab,
            partial(driver.cursor_down, PAGE_END_ROW),
        ),
    }


def slide_playing_row(driver: Defmon) -> None:
    """Play the tune with an upward slide in the sidTAB row a voice is about to play."""
    driver.play_from_start()
    driver.clock.sleep(1)
    row = max(driver.bm.mem_get(at, at)[0] for at in NEXT_ROWS)
    driver.stop_playback()
    driver.enter_sidtab()
    driver.cursor_down(row)
    driver.cursor_right(SLIDE_COLUMN)
    driver.type_hex_byte(0x40)
    driver.play_from_start()
    driver.clock.sleep(1)


def undocumented(driver: Defmon) -> dict[str, tuple[Callable[[], object], ...]]:
    """``{name: commands}`` that no documented command stands for: keys held until they
    repeat, then with another modifier, a super command on the seqLIST's third voice,
    and disk commands on the directory's header line."""
    from vagrant_moses import memmap  # pylint: disable=import-outside-toplevel

    frame = memmap.PAL.cycles_per_frame

    def hold(key: str) -> None:
        with driver.bm.held(key):
            driver.bm.run_cycles(frame * FRAMES_REPEATED)
            with driver.bm.held("LSHIFT"):
                driver.bm.run_cycles(frame * FRAMES_HELD)

    return {
        "seqed/hold_cursor": (partial(hold, "CRSRUD"),),
        "seqed/hold_letter": (partial(hold, "A"),),
        "seqlist/third_voice": (
            driver.toggle_seqed_seqlist,
            partial(driver.cursor_right, 4),
            driver.super_steps_4,
        ),
        "disk_menu/header_line": (
            driver.open_disk_menu,
            partial(driver.tap, "RETURN"),
            partial(driver.tap, "LSHIFT", "S"),
            driver.disk_pack_song,
            partial(driver.tap, "N"),
        ),
    }


def sweep_tune(
    image: bytes, disk: Path, dir_index: int, screens: Collection[str] = SCREENS
) -> TuneSweep:
    """Run every documented command on the tune at ``dir_index``, from each of
    ``screens`` and in one session."""
    # pylint: disable=import-outside-toplevel
    from defmon_driver.tune_manifest import TUNES
    from defmon_driver.tune_navigation import cursor_load_tune, state_reset

    from tools.emulator import DRIVE, IMAGE, branch, session

    tune = next(t for t in TUNES if t.dir_index == dir_index)
    actions = {}
    with session(image, disk) as (driver, log):

        def finish(name: str) -> None:
            driver.clock.sleep(SETTLE)
            driver.bm.wait_drive_idle(DRIVE)
            actions[name] = log.take(*IMAGE).tolist()

        finish("boot")
        cursor_load_tune(driver, tune)
        finish("load_tune")
        with branch(driver):
            driver.play_from_start()
            driver.clock.sleep(PLAY)
            finish("play")
        with branch(driver):
            slide_playing_row(driver)
            finish("seqed/slide")
        for name, commands in undocumented(driver).items():
            with branch(driver):
                for command in commands:
                    command()
                finish(name)
        entering = editor_screens(driver)
        for screen in screens:
            with branch(driver):
                for command in entering[screen]:
                    command()
                finish(screen)
                for name, action in driver.all_documented_actions():
                    with branch(driver):
                        action()
                        finish(f"{screen}/{name}")
        for name, action in driver.all_documented_actions():
            state_reset(driver)
            driver.ensure_seqed()
            action()
            finish(f"session/{name}")
        # The last leaves the program it saved running, so nothing may run after it.
        for name, action in driver.all_documented_disk_actions():
            driver.open_disk_menu()
            action()
            actions[name] = log.take(*IMAGE).tolist()
    return TuneSweep(tune.name, actions, log.dispatched(image, *IMAGE))


def scan_keys(
    image: bytes,
    sid: str,
    screens: Collection[str] = SCREENS + EDGES,
    modifiers: Collection[str] = MODIFIERS,
) -> TuneSweep:
    """Press every key with every set of ``modifiers`` on each of ``screens``, each press
    on its own copy of the machine."""
    # pylint: disable=import-outside-toplevel
    from vagrant_moses import memmap

    from tools.emulator import IMAGE, branch, session

    frame = memmap.PAL.cycles_per_frame
    modifier_sets = [
        chord for n in range(len(modifiers) + 1) for chord in combinations(modifiers, n)
    ]
    actions = {}
    with session(image, sid=sid) as (driver, log):
        log.take()
        entering = editor_screens(driver) | cursor_edges(driver)
        for screen in screens:
            with branch(driver):
                for command in entering[screen]:
                    command()
                driver.clock.sleep(SETTLE)
                for chord in modifier_sets:
                    for key in product(range(8), range(8)):
                        with branch(driver):
                            with driver.bm.held(*chord, key):
                                driver.bm.run_cycles(frame * FRAMES_HELD)
                            driver.bm.run_cycles(frame * FRAMES_AFTER)
                    name = "+".join((*chord, "keys"))
                    actions[f"{screen}/{name}"] = log.take(*IMAGE).tolist()
    return TuneSweep(f"key scan, {sid}", actions, log.dispatched(image, *IMAGE))


def spans(image: bytes, pcs: Iterable[int]) -> list[str]:
    """``pcs`` as ``"first-last"`` runs of adjacent instructions of ``image``."""
    starts = np.array(sorted(pcs), np.int64)
    runs = masks.runs(instruction_bytes(image, masks.mask(at=starts)))
    lasts = starts[np.searchsorted(starts, [lo + size for lo, size in runs]) - 1]
    return [f"{lo:04x}-{last:04x}" for (lo, _), last in zip(runs, lasts.tolist())]


def aggregate(image: bytes, sweeps: Iterable[TuneSweep]) -> dict:
    """The trace document of ``sweeps``: addresses with the number of actions that
    executed them, the targets each patched transfer took, and the code each boot,
    load, playback and disk command ran."""
    count: Counter = Counter()
    dispatch = defaultdict(set)
    commands = defaultdict(set)
    names, action_count = [], 0
    for tune, actions, targets in sweeps:
        names.append(tune)
        action_count += len(actions)
        for name, pcs in actions.items():
            count.update(pcs)
            if "/" not in name:
                commands[name].update(pcs)
        for site, dst in targets.items():
            dispatch[site] |= dst
    return {
        "schema_version": 2,
        "tunes": names,
        "action_count": action_count,
        "distinct_pcs": len(count),
        "pcs": {f"0x{pc:04x}": count[pc] for pc in sorted(count)},
        "dispatch": {
            f"0x{site:04x}": [f"0x{dst:04x}" for dst in sorted(dispatch[site])]
            for site in sorted(dispatch)
        },
        "commands": {name: spans(image, pcs) for name, pcs in commands.items()},
    }


def main(argv: list[str] | None = None) -> int:
    """Sweep the selected tunes and write the trace."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--d64", type=Path, default=DEFAULT_D64)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--tune", type=int, action="append", metavar="DIR_INDEX")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    args = ap.parse_args(argv)

    from defmon_driver.tune_manifest import (  # pylint: disable=import-outside-toplevel
        TUNES,
    )

    known = [t.dir_index for t in TUNES]
    picked = args.tune or known
    if unknown := set(picked) - set(known):
        ap.error(f"no tune at directory index {sorted(unknown)}; known: {known}")
    if not args.d64.is_file():
        ensure_disk(args.d64, DEFAULT_D64.name)
    image = args.bin.read_bytes()
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        jobs = [pool.submit(sweep_tune, image, args.d64, i) for i in picked]
        jobs += [pool.submit(scan_keys, image, sid) for sid in SIDS]
        sweeps = [job.result() for job in tqdm(jobs, unit="tune")]
    trace = aggregate(image, sweeps)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(trace, indent=1) + "\n", encoding="utf-8")
    print(
        f"wrote {args.out}: {trace['distinct_pcs']} addresses, "
        f"{trace['action_count']} actions, {len(trace['dispatch'])} patched transfers"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
