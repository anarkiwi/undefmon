"""Synthetic memory images for the tests."""


def image_of(code: dict[int, bytes]) -> bytes:
    """A 64K image holding ``code`` at its addresses."""
    mem = bytearray(0x10000)
    for address, data in code.items():
        mem[address : address + len(data)] = data
    return bytes(mem)
