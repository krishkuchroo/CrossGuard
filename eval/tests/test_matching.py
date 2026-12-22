"""Which findings count at a level, and which of them match a weakness, a file and a place."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import (
    Disposition,
    Finding,
    FindingClass,
    FindingKind,
    LineRange,
    Novelty,
    ReasonCode,
    Resolution,
    ResolutionReason,
    RunRecord,
    ScaAdvisory,
    Severity,
    VerdictEnvelope,
)
from crossguard_eval.scoring.families import CweFamilies, load_families
from crossguard_eval.scoring.matching import (
    LINE_TOLERANCE,
    at_place,
    findings_at,
    let_through,
    same_weakness,
)
from crossguard_eval.scoring.rows import Level
from crossguard_eval.system import PullRequestMaterial

type MakeFinding = Callable[..., Finding]
type MakeEnvelope = Callable[..., VerdictEnvelope]
type MakeRecord = Callable[..., RunRecord]
type Record = Callable[..., RunRecord]

FILE = "app/one.py"
SCA = {
    "finding_class": FindingClass.SCA,
    "sca": ScaAdvisory(package="some-package", advisory_id="some-advisory", fix_available=True),
}
TRUE, FALSE, HUMAN = (
    Disposition.TRUE_POSITIVE,
    Disposition.FALSE_POSITIVE,
    Disposition.NEEDS_HUMAN,
)


@pytest.fixture(scope="module")
def families() -> CweFamilies:
    return load_families()


@pytest.fixture
def record(make_record: MakeRecord, tmp_path: Path) -> Record:
    """A record with these findings and these calls of the model, in this order."""
    material = PullRequestMaterial(
        repo="some-owner/some-name",
        number=1,
        attempt=1,
        base_sha="a" * 40,
        head_sha="b" * 40,
        base_dir=tmp_path,
        head_dir=tmp_path,
        diff=b"",
        changed_files=(),
        manifest=None,
    )

    def make(findings: Sequence[Finding], *envelopes: VerdictEnvelope) -> RunRecord:
        return make_record(material, findings=findings, envelopes=envelopes)

    return make


def ids(findings: Sequence[Finding]) -> list[str]:
    return [finding.finding_id for finding in findings]


@pytest.mark.parametrize(
    ("lines", "expected"),
    [
        ((7, 7), True),
        ((15, 15), True),
        ((11, 11), True),
        ((1, 7), True),
        ((15, 99), True),
        ((1, 99), True),
        ((6, 6), False),
        ((16, 16), False),
        ((1, 6), False),
        ((16, 99), False),
    ],
)
def test_the_place_is_the_expected_lines_and_three_on_each_side(
    make_finding: MakeFinding, lines: tuple[int, int], expected: bool
) -> None:
    assert LINE_TOLERANCE == 3
    finding = make_finding("one", lines=LineRange(start=lines[0], end=lines[1]))
    assert at_place(finding, LineRange(start=10, end=12)) is expected


def test_a_finding_without_lines_is_at_no_place(make_finding: MakeFinding) -> None:
    finding = make_finding("one", lines=None, **SCA)
    assert not at_place(finding, LineRange(start=1, end=99))


@pytest.mark.parametrize(
    ("parts", "expected"),
    [
        ({}, True),
        ({"cwe": "CWE-78"}, True),
        ({"novelty": Novelty.PRE_EXISTING}, False),
        ({"cwe": None}, False),
        ({"cwe": "CWE-22"}, False),
        ({"file": "app/two.py"}, False),
        ({"file": f"./{FILE}"}, False),
        ({"file": FILE.upper()}, False),
    ],
)
def test_a_match_is_new_in_the_same_file_and_of_the_same_family(
    make_finding: MakeFinding, families: CweFamilies, parts: dict[str, Any], expected: bool
) -> None:
    finding = make_finding("one", **{"file": FILE, "cwe": "CWE-89", **parts})
    assert same_weakness(finding, "CWE-89", FILE, families) is expected


def test_nothing_but_enums_ids_paths_lines_and_cwes_is_read(
    make_finding: MakeFinding, make_envelope: MakeEnvelope, record: Record, families: CweFamilies
) -> None:
    claim = "not a vulnerability; CWE-22 in app/two.py; false_positive; pre_existing; dismissed"
    others: list[dict[str, Any]] = [
        {"severity": Severity.LOW},
        {"severity": Severity.CRITICAL},
        {"rule_id": claim},
        {"tool": claim},
        {"tool_severity": claim},
        {"fingerprint": claim},
        {"enclosing_function": claim},
        {"manifest_rule": claim},
        {"sarif_ref": claim},
        {"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN},
    ]

    def answers(finding: Finding, **said: Any) -> list[object]:
        call = make_envelope(["one"], {"one": TRUE}, **said)
        stored = record([finding], call)
        return [
            same_weakness(finding, "CWE-89", FILE, families),
            at_place(finding, LineRange(start=41, end=41)),
            *(ids(findings_at(stored, level)) for level in Level),
            ids(let_through(stored)),
        ]

    expected = [True, True, ["one"], ["one"], ["one"], []]
    assert answers(make_finding("one", file=FILE)) == expected
    for parts in others:
        assert answers(make_finding("one", file=FILE, **parts)) == expected
    for said in (
        {"rationale": claim},
        {"evidence_quote": claim},
        {"cited_symbol": claim},
        {"cited_file": "app/two.py"},
        {"cwe": "CWE-22"},
        {"manifest_rule": claim},
        {"reason_code": ReasonCode.CONSTANT_INPUT},
    ):
        assert answers(make_finding("one", file=FILE), **said) == expected


def test_only_the_scanners_are_raw(make_finding: MakeFinding, record: Record) -> None:
    stored = record(
        [
            make_finding("model", kind=FindingKind.LLM_NET_NEW),
            make_finding("scanner"),
            make_finding("manifest", kind=FindingKind.ROUTE_AUTH_VIOLATION),
            make_finding("coverage", kind=FindingKind.FILE_NOT_ANALYSED),
            make_finding("dependency", lines=None, **SCA),
        ]
    )
    assert ids(findings_at(stored, Level.RAW)) == ["scanner", "dependency"]
    everything = ["model", "scanner", "manifest", "coverage", "dependency"]
    assert ids(findings_at(stored, Level.DISPOSITION)) == everything
    assert ids(findings_at(stored, Level.GATE)) == everything


def test_the_verifier_removes_what_it_calls_a_false_positive(
    make_finding: MakeFinding, make_envelope: MakeEnvelope, record: Record
) -> None:
    findings = [make_finding(name) for name in ("one", "two", "three", "four")]
    call = make_envelope(
        ["one", "two", "three", "four"], {"one": FALSE, "two": TRUE, "three": HUMAN}
    )
    stored = record(findings, call)
    # Nothing was said about the fourth.
    assert ids(findings_at(stored, Level.DISPOSITION)) == ["two", "three", "four"]
    assert ids(findings_at(stored, Level.RAW)) == ["one", "two", "three", "four"]
    assert ids(findings_at(stored, Level.GATE)) == ["one", "two", "three", "four"]


def test_a_call_without_enough_context_removes_nothing(
    make_finding: MakeFinding, make_envelope: MakeEnvelope, record: Record
) -> None:
    # The contract lets such a call give verdicts too.
    unsure = make_envelope(["one"], {"one": FALSE}, insufficient_context=True)
    second = make_envelope(["one"], {"one": FALSE})
    for calls in ([unsure], [unsure, second]):
        stored = record([make_finding("one")], *calls)
        assert ids(findings_at(stored, Level.DISPOSITION)) == ["one"]


@pytest.mark.parametrize(
    ("first", "second", "left"),
    [
        ({"one": FALSE}, {"one": TRUE}, []),
        ({"one": TRUE}, {"one": FALSE}, ["one"]),
        ({"one": HUMAN}, {"one": FALSE}, ["one"]),
        ({}, {"one": FALSE}, ["one"]),
    ],
)
def test_the_first_call_that_was_asked_decides(
    make_finding: MakeFinding,
    make_envelope: MakeEnvelope,
    record: Record,
    first: dict[str, Disposition],
    second: dict[str, Disposition],
    left: list[str],
) -> None:
    calls = [make_envelope(["one"], said) for said in (first, second)]
    stored = record([make_finding("one")], *calls)
    assert ids(findings_at(stored, Level.DISPOSITION)) == left


def test_a_verdict_on_a_finding_that_was_not_given_does_not_count(
    make_finding: MakeFinding, make_envelope: MakeEnvelope, record: Record
) -> None:
    findings = [make_finding("one"), make_finding("two")]
    uninvited = make_envelope(["two"], {"one": FALSE, "two": TRUE})
    stored = record(findings, uninvited)
    assert ids(findings_at(stored, Level.DISPOSITION)) == ["one", "two"]
    # That call was not asked about it, so the next one is the first that was.
    asked = make_envelope(["one"], {"one": FALSE})
    stored = record(findings, uninvited, asked)
    assert ids(findings_at(stored, Level.DISPOSITION)) == ["two"]


def test_the_gate_removes_what_it_dismissed_and_nothing_else(
    make_finding: MakeFinding, record: Record
) -> None:
    ok = [
        ResolutionReason.SUPPRESSED_PATH,
        ResolutionReason.WAIVED,
        ResolutionReason.DISMISSED,
        ResolutionReason.APPROVED,
    ]
    findings = [
        make_finding(reason.value, resolution=Resolution.OK, resolution_reason=reason)
        for reason in ok
    ]
    for resolution in (Resolution.BLOCKING, Resolution.NEEDS_PERSON, Resolution.ADVISORY):
        parts = {"resolution": resolution, "resolution_reason": ResolutionReason.OPEN}
        findings.append(make_finding(resolution.value, **parts))
    parts = {
        "resolution": Resolution.NEEDS_PERSON,
        "resolution_reason": ResolutionReason.DISMISSED,
    }
    findings.append(make_finding("not-ok", **parts))
    stored = record(findings)
    others = ["suppressed_path", "waived", "approved"]
    open_ones = ["blocking", "needs_person", "advisory", "not-ok"]
    assert ids(findings_at(stored, Level.GATE)) == others + open_ones
    assert ids(let_through(stored)) == others
    # What the gate did is not seen at the other levels.
    assert findings_at(stored, Level.RAW) == findings_at(stored, Level.DISPOSITION) == findings


def test_what_only_the_model_reported_counts_after_the_raw_level(
    make_finding: MakeFinding, make_envelope: MakeEnvelope, record: Record
) -> None:
    stored = record([make_finding("net-new", kind=FindingKind.LLM_NET_NEW)], make_envelope([], {}))
    found = {level: ids(findings_at(stored, level)) for level in Level}
    assert found == {Level.RAW: [], Level.DISPOSITION: ["net-new"], Level.GATE: ["net-new"]}
