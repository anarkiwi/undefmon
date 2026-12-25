# Toolchain

`defmon.asm` is generated. Its inputs are:

| input | holds | comes from |
| --- | --- | --- |
| `artefacts/defmon-static.bin` | the unpacked 64K image, `$0800`-`$E786` (not committed) | `make fetch-static`: `vagrant-moses` reads the release disk, `pydexomizer` unpacks the program; the digest is pinned |
| `trace/entrypoints.json` | every address of the image defMON executes, and the targets of its patched calls and jumps | `make sweep` |
| `tools/re/annotations.toml` | names, prose, values, text, patched instructions | written by hand, guarded by `make lint` |
| `tools/re/memory.toml` | data segments, their record layouts, state variables | written by hand |
| `tools/re/names.toml` | names that win over the annotations', and entry points | written by hand |
| `tools/re/hardware.toml` | register, vector and KERNAL names | written by hand |
| `tools/re/layout.toml` | title, overview, headings, memory map | written by hand |
| `tools/re/checks.toml` | what names, roles and prose must look like | written by hand |

The format of the tables is `dejennings`', in its `docs/annotations.md`.

## The sweep

`tools/sweep.py` runs defMON on `vagrant-moses`, a cycle-exact C64 with a 1541, and
operates it with `defmon-driver`. `tools/emulator.py` joins the two: the driver's
waits run the machine, so a sweep gives the same trace every time.

For each example tune it runs every documented editor command from each editor
screen, then the disk commands on a scratch copy of the disk. It also plays the tune
with a slide typed into its sidTAB. A second pass presses every key with every
modifier, on every screen and where the cursor wraps or the next row is on another
page, once per SID model.

In the trace, `pcs` counts the actions that executed each address, `dispatch` holds
the targets of patched `JSR`/`JMP` operands, and `commands` lists the address ranges
each documented command executed.

## From image to source

1. `tools/re/decoder.py`: `dejennings` finds the instructions, starting from the
   named entry points and the trace. Executed code wins over a conflicting decode.
2. `tools/re/smc.py` finds the instructions the program patches: call targets,
   branch offsets and opcodes, from `cloudchaymber`'s analysis of what the whole
   program stores over its own code.
3. `tools/re/branches.py` and `reg_effects.py` derive branch conditions and
   register use. The conditions and the registers are
   `cloudchaymber`'s; `branches.py` puts the conditions in words.
4. `tools/re/values.py` finds the constants compared with or stored in each
   variable, which take the names of its declared values.
5. `tools/re/emit_defmon_source.py` hands all of it to `dejennings.source`, which
   writes `defmon.asm`.

Opcode sizes, addressing modes, register effects and data flow are `cloudchaymber`'s;
operands and control flow are decoded by `dejennings`. The effects of KERNAL calls and the
meaning of chip register values are `vagrant-moses`'.

## Debugging

`tools/debug.py` takes defMON to an editor screen, with a tune loaded if one is
named, and opens [`jennings-handler`](https://github.com/anarkiwi/jennings-handler)'s
debugger there. The curated names work wherever a command takes an address, and the
roles of the code show as comments:

    python3 -m tools.debug --tune 4 --screen sidtab \
        --do "break raster_irq_entry; run; back 3; who ui_mode"

Without `--do` or `--script` it reads commands from stdin; `help` lists them.
`--names FILE` writes the names for `jennings-handler`'s `--annotations`, to use them in
its listings.

## Checks

`make verify` regenerates `defmon.asm`, requires it to equal the committed file,
assembles it with Kick Assembler, requires the result to equal the image, and runs
the lints. CI runs the same, plus the tests, one of which sweeps a tune and
requires the committed trace to contain what it finds.

`python3 -m tools.re.lint --profile` reports how much of the image is code, buffers
and documented data; `--apply` replaces addresses and values cited in hex by their
names.

Kick Assembler is pinned to 5.25: the jar is an asset of this repo's `kickass-5.25`
release, because the upstream site refuses CI runners.
