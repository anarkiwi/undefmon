# undefmon

[`defmon.asm`](defmon.asm) is an annotated [Kick
Assembler](http://theweb.dk/KickAssembler) disassembly of
[defMON](https://defmon.vandervecken.com), the C64 music editor. It assembles
byte-for-byte to the original program. The rest of the repo generates and checks
it.

## Use

Needs Python 3.12+; `make roundtrip` also needs Java and Kick Assembler 5.25
(set `KICKASS_JAR`).

    pip install -r requirements-dev.txt
    make fetch-static    # unpack the defMON release into artefacts/
    make                 # regenerate defmon.asm
    make verify          # regenerate, compare, assemble, lint
    pytest -n auto --dist=worksteal

| target | does |
| --- | --- |
| `make lint` | checks the annotations |
| `make roundtrip` | assembles `defmon.asm` and compares the bytes |
| `make sweep` | records the code defMON executes into `trace/entrypoints.json` |
| `python3 -m tools.debug` | debugs a running defMON by the names in `defmon.asm` |
| `make callgraph`, `make reg-effects`, `make unreachable-triage` | analysis reports |

`FIXTURECACHE_DIR` shares the downloaded release between checkouts, and
`FIXTURECACHE_OFFLINE=1` forbids downloads.

## More

- [`docs/toolchain.md`](docs/toolchain.md): how `defmon.asm` is made and checked.
- [`USER_GUIDE.md`](USER_GUIDE.md): using defMON itself.
