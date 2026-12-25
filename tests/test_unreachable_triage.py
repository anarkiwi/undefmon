"""Triage of unreached instructions, over a small program."""

import dejennings
from jennings.acme import assemble

from tools.re import unreachable_triage

START, IO = 0x1000, 0xD400
CODE = """
*=$1000
start    lda referred
         rts
referred nop
         rts
root     jsr inner
         rts
inner    nop
         rts
ghost    nop
         rts
         !byte $4c, <ghost, >ghost
"""


def listing_of(code):
    """The listing of every instruction of ``code`` and the address of each label."""
    data, symbols = assemble(code, "6510")
    image = dejennings.load_bytes(data, base=START)
    image.place(IO, b"\x60")
    entries = [START, IO, *symbols.values()]
    return dejennings.descend(image, entries), symbols


def test_each_bucket_and_root():
    """One unreached instruction of each sort; a root counts what it leads to."""
    listing, at = listing_of(CODE)
    buckets, roots = unreachable_triage.classify(listing, [START], ())
    assert {name: buckets.get(at[name]) for name in at} == {
        "start": None,
        "referred": "reachable_referrer",
        "root": "isolated",
        "inner": "transitively_unreachable",
        "ghost": "data_xref_only",
    }
    assert buckets[IO] == "smc_io_band"
    assert roots[0] == (2, at["root"])
    assert at["inner"] not in dict(map(reversed, roots))


def test_a_patched_call_wins_over_its_references():
    """A catalogued patched transfer is set apart whatever refers to it."""
    listing, at = listing_of(CODE)
    patched = [at["referred"]]
    buckets, _ = unreachable_triage.classify(listing, [START], patched)
    assert buckets[at["referred"]] == "smc_io_band"


def test_every_instruction_is_reachable(capsys):
    """The static image has nothing to triage."""
    assert unreachable_triage.main([]) == 0
    assert "unreachable: 0 of " in capsys.readouterr().out
