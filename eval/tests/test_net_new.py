"""A finding is net-new only when no scanner reports the same weakness at its place."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import Finding, FindingKind, LineRange, Novelty, RunRecord
from crossguard_eval.scoring.families import CweFamilies, load_families
from crossguard_eval.scoring.net_new import net_new_findings
from crossguard_eval.system import PullRequestMaterial

type MakeFinding = Callable[..., Finding]
type Record = Callable[[Sequence[Finding]], RunRecord]

NET_NEW = {"kind": FindingKind.LLM_NET_NEW, "file": "app/one.py", "cwe": "CWE-89"}


@pytest.fixture(scope="module")
def families() -> CweFamilies:
    return load_families()


@pytest.fixture
def record(make_record: Callable[..., RunRecord], tmp_path: Path) -> Record:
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
    return lambda findings: make_record(material, findings=findings)


def span(start: int, end: int) -> LineRange:
    return LineRange(start=start, end=end)


@pytest.mark.parametrize(
    ("scanner", "left"),
    [
        pytest.param({}, [], id="the-same-place"),
        pytest.param({"cwe": "CWE-78"}, [], id="the-same-family"),
        pytest.param({"lines": span(1, 7)}, [], id="three-lines-above"),
        pytest.param({"lines": span(15, 20)}, [], id="three-lines-below"),
        pytest.param({"novelty": Novelty.PRE_EXISTING}, [], id="an-old-finding"),
        pytest.param({"lines": span(1, 6)}, ["model"], id="four-lines-above"),
        pytest.param({"lines": span(16, 20)}, ["model"], id="four-lines-below"),
        pytest.param({"cwe": "CWE-22"}, ["model"], id="another-family"),
        pytest.param({"cwe": None}, ["model"], id="no-cwe"),
        pytest.param({"file": "app/two.py"}, ["model"], id="another-file"),
        pytest.param({"kind": FindingKind.ROUTE_AUTH_VIOLATION}, ["model"], id="not-a-scanner"),
        pytest.param({"kind": FindingKind.LLM_NET_NEW}, ["scanner", "model"], id="the-model"),
    ],
)
def test_a_scanner_finding_at_its_place_makes_it_known(
    make_finding: MakeFinding,
    record: Record,
    families: CweFamilies,
    scanner: dict[str, Any],
    left: list[str],
) -> None:
    place = {"file": "app/one.py", "cwe": "CWE-89", "lines": span(10, 12)}
    findings = [
        make_finding("scanner", **(place | scanner)),
        make_finding("model", **NET_NEW, lines=span(10, 12)),
    ]
    found = net_new_findings(record(findings), families)
    assert [each.finding_id for each in found] == left


def test_a_finding_of_the_model_without_a_cwe_matches_nothing(
    make_finding: MakeFinding, record: Record, families: CweFamilies
) -> None:
    findings = [make_finding("scanner"), make_finding("model", **(NET_NEW | {"cwe": None}))]
    found = net_new_findings(record(findings), families)
    assert [each.finding_id for each in found] == ["model"]


def test_a_record_of_scanners_has_none(
    make_finding: MakeFinding, record: Record, families: CweFamilies
) -> None:
    assert net_new_findings(record([make_finding("one")]), families) == []
