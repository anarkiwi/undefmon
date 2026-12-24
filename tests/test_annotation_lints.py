"""The annotation lints pass on the committed annotations and refuse bad ones."""

import json
from pathlib import Path

import pytest

from tools.re import (
    callgraph,
    callgraph_check,
    check_enum_coverage,
    check_no_asm_in_prose,
    check_no_hex_in_prose,
    check_no_literal_restatement,
    check_no_re_narrative,
    check_schema,
    data_region_coverage,
    substitute_byte_refs,
    substitute_hex_refs,
    unreachable_triage,
)


@pytest.fixture(name="graph", scope="module")
def fixture_graph(tmp_path_factory) -> Path:
    """The call graph of the committed trace and annotations."""
    out = tmp_path_factory.mktemp("graph") / "callgraph.json"
    assert not callgraph.main(["--out", str(out)])
    return out


@pytest.mark.parametrize(
    "lint, args",
    [
        (check_schema, []),
        (check_no_hex_in_prose, []),
        (check_no_asm_in_prose, []),
        (check_no_re_narrative, []),
        (check_no_literal_restatement, []),
        (check_enum_coverage, []),
        (substitute_hex_refs, ["--check"]),
        (substitute_byte_refs, ["--check"]),
        (data_region_coverage, []),
        (data_region_coverage, ["--profile"]),
    ],
    ids=lambda value: value.__name__ if hasattr(value, "__name__") else "".join(value),
)
def test_lint_passes(lint, args):
    """The lint exits 0."""
    assert lint.main(args) == 0


def test_callers_agree_with_the_graph(graph):
    """Caller counts in the prose are the graph's."""
    assert callgraph_check.main(["--callgraph", str(graph)]) == 0


def test_every_instruction_is_reachable(graph):
    """No instruction lacks a path from an entry point."""
    assert json.loads(graph.read_text("utf-8"))["unreachable_code_starts"] == []
    assert unreachable_triage.main(["--callgraph", str(graph)]) == 0


GOOD = {"name": "voice_init", "role": "Sets up a voice."}
VALUES = {"$01": "seqED", "$02": "seqLIST"}


@pytest.mark.parametrize(
    "change, complaint",
    [
        ({"name": None}, "missing `name`"),
        ({"name": 3}, ".name: not a string"),
        ({"name": "REFUTED_voice"}, "bad prefix"),
        ({"name": "voice-init"}, "bad shape"),
        ({"name": "voice_INIT"}, "non-conventional uppercase"),
        ({"name": "v" * 200}, "too long"),
        ({"role": None}, "missing `role`"),
        ({"role": ""}, ".role: empty"),
        ({"role": "Sets up a voice"}, "doesn't end with"),
        ({"role": "Sets up\na voice."}, "contains newline"),
        ({"role": "Sets it up. " * 20}, "sentences"),
        ({"summary": "old"}, "stale `summary`"),
        ({"values": VALUES, "values_kind": "sort"}, "values_kind: must be one of"),
        ({"values": {"1": "seqED"}}, "hex form"),
        ({"values": {}}, "empty sub-table"),
        ({"values": {"$03": "both"}, "values_kind": "flagset"}, "single-bit"),
        ({"value_names": {"$01": "SEQED"}}, "without a structured"),
        ({"values": VALUES, "value_names": {"$04": "X"}}, "no matching entry"),
        ({"values": VALUES, "value_names": {"$01": "seqed"}}, "UPPER_SNAKE_CASE"),
        (
            {"values": VALUES, "value_names": {"$01": "ED", "$02": "ED"}},
            "duplicate name",
        ),
        ({"constraints": {"do_not_reorder": True}}, "`because` is required"),
        ({"constraints": {"load_bearing_offsets": ["3"]}}, "expected '$XXXX..$YYYY'"),
        ({"constraints": {"speed": 1}}, "unknown keys"),
        ({"derived_override": "patched jump"}, "without a hand-written `callers`"),
        ({"derived_override": " ", "callers": "2 sites"}, "needs an explanation"),
        ({"inline_comments": {"0DBB": "status"}}, "uppercase hex"),
        ({"inline_comments": {"$0DBB": "a\nb"}}, "one comment line"),
    ],
)
def test_schema_refuses(change, complaint):
    """One wrong field gives a complaint naming it."""
    body = {key: value for key, value in (GOOD | change).items() if value is not None}
    found = check_schema.check_catalog({"function": {"$1000": body}})
    assert any(complaint in line for line in found), found
    assert not check_schema.check_catalog({"function": {"$1000": GOOD}})


def test_schema_refuses_catalog_fields_on_refuted_entries():
    """A refuted entry keeps its former name and the ruling, nothing else."""
    entry = {"former_name": "decoder", "ruling": "Data."}
    assert not check_schema.check_refuted({"refuted": {"$1000": entry}})
    assert len(check_schema.check_refuted({"refuted": {"$1000": GOOD}})) == 3


def test_narrative_is_reported(monkeypatch, tmp_path, capsys):
    """Tool and speculation wording in a role fails the lint; evidence may hold it."""
    annotations = tmp_path / "annotations.toml"
    monkeypatch.setattr(check_no_re_narrative, "ANNOTATIONS", annotations)
    entry = '[function."$1000"]\nname = "f"\nrole = "{}"\nevidence = "{}"\n'
    annotations.write_text(entry.format("Perhaps a loader.", ""), "utf-8")
    assert check_no_re_narrative.main([]) == 1
    assert "speculation" in capsys.readouterr().out
    annotations.write_text(entry.format("A loader.", "Perhaps."), "utf-8")
    assert check_no_re_narrative.main([]) == 0


@pytest.mark.parametrize(
    "callers, override, status",
    [("2 callers", "", 0), ("3 callers", "", 1), ("3 callers", "patched", 0)],
)
def test_caller_counts(tmp_path, callers, override, status):
    """A count other than the graph's needs a reason."""
    graph, annotations = tmp_path / "graph.json", tmp_path / "annotations.toml"
    graph.write_text(
        json.dumps({"code_in": {"$1000": {"sources": ["$2000", "$2003"]}}})
    )
    text = f'[function."$1000"]\nname = "f"\nrole = "F."\ncallers = "{callers}"\n'
    annotations.write_text(text + f'derived_override = "{override}"\n', "utf-8")
    args = ["--callgraph", str(graph), "--annotations", str(annotations)]
    assert callgraph_check.main(args) == status


def test_caller_counts_need_a_graph(tmp_path):
    """A missing graph is an error of its own."""
    assert callgraph_check.main(["--callgraph", str(tmp_path / "none.json")]) == 2
