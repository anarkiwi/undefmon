"""Synthetic memory images for the tests."""

from cloudchaymber import isa

from tools.re.decoder import Image


def image_of(code: dict[int, bytes]) -> bytes:
    """A 64K image holding ``code`` at its addresses."""
    mem = bytearray(0x10000)
    for address, data in code.items():
        mem[address : address + len(data)] = data
    return bytes(mem)


def program(parts: dict[int, str]) -> Image:
    """The instructions of the hexadecimal ``parts`` at their addresses."""
    code = {base: bytes.fromhex(text) for base, text in parts.items()}
    mem = image_of(code)
    starts = {}
    for base, data in code.items():
        pc = base
        while pc < base + len(data):
            size = isa.length(mem[pc])
            starts[pc] = (isa.mnemonic(mem[pc]), isa.mode(mem[pc]), size)
            pc += size
    return Image(mem, starts, set())
