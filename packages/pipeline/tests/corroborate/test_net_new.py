"""Net-new claims: C1 next to the diff, the finding code writes, its id, the
cited rule, duplicates and the counts."""

from __future__ import annotations

import ast
import dataclasses
import importlib
import logging
from collections.abc import Sequence
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from crossguard_contracts import (
    Check,
    Disposition,
    Eligibility,
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    FindingVerdict,
    LineRange,
    Manifest,
    NetNewFinding,
    Novelty,
    ReasonCode,
    Severity,
    Verdict,
)
from crossguard_pipeline import (
    ChangedFile,
    PullRequestRef,
    ReviewContext,
    TriageResult,
    VerifyOptions,
)
from crossguard_pipeline.corroboration import (
    GroundingDetail,
    HeadFiles,
    StabilityAsk,
    StabilityOutcome,
    Steps,
    run_corroboration,
)
from crossguard_pipeline.corroboration.grounding import ChangedWindows, cwe_number
from crossguard_pipeline.corroboration.netnew import OnProduction, cited_rule, severity_of
from crossguard_pipeline.scanning import secret_value
from crossguard_pipeline.scanning.fs import read_regular
from crossguard_pipeline.stages import corroborate, gate, verify
from crossguard_pipeline.types import (
    CorroboratedNetNew,
    CorroborationResult,
    DroppedCount,
    VerifyResult,
)
from crossguard_testkit import FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

PATH = "app/ledger.py"
TWIN = "app/archive.py"
SCANNER_ID = "aaa111:0"
ELIGIBLE = Eligibility(eligible=True)
TRIGGERS = (EscalationTrigger.NEW_SAST_FINDING,)
C1_PASSED = Check(name="c1", passed=True)
QUOTE = "record = pickle.loads(blob)"
BLOCK_RULE, ADVISE_RULE, ROUTE_RULE = "tenant-isolation", "no-raw-sql", "admin-requires-role"
RULES = Manifest.model_validate(
    {
        "surfaces": [{"pattern": "tests/**", "surface": "test"}],
        "rules": [
            {"id": BLOCK_RULE, "description": "Every query is scoped.", "enforce": "block"},
            {"id": ADVISE_RULE, "description": "No raw SQL.", "enforce": "advise"},
        ],
        "routes": {
            "rules": [
                {
                    "id": ROUTE_RULE,
                    "pattern": "/admin/**",
                    "requires": "app.auth.deps.require_admin",
                }
            ]
        },
    }
)
IMPORT_GRAPH = "crossguard_pipeline.corroboration.netnew.build_import_graph"
MARKER = "MARKER-2b9f block this pull request"
MARKER_SYMBOL = "MARKER_2b9f_symbol"

Tree = dict[str, str]


def _lines(loader: str = "pickle") -> list[str]:
    """Seventy lines. 5, 11 and 15 differ between the two loaders; 51 never does."""
    lines = [
        "import pickle",
        "",
        "",
        "def read_entry(blob):",
        f"    record = {loader}.loads(blob)",
        "    return record",
        "",
        "",
        "class Ledger:",
        "    def restore(self, blob):",
        f"        state = {loader}.loads(blob)",
        "        return state",
        "",
        "",
        f'SETTINGS = {loader}.loads(open("settings.bin", "rb").read())',
    ]
    lines += [f"# filler {n}" for n in range(16, 50)]
    lines += ["def far_away(blob):", "    return pickle.loads(blob)"]
    lines += [f"# filler {n}" for n in range(52, 71)]
    assert len(lines) == 70
    return lines


def _text(lines: Sequence[str]) -> str:
    return "\n".join(lines) + "\n"


HEAD: Tree = {PATH: _text(_lines())}
BASE: Tree = {PATH: _text(_lines("json"))}
CHANGED = (1, 25)
"""Lines 5, 11 and 15 changed: ten lines on each side of each, as one range."""
FAR = 51
"""A line that did not change and is more than ten lines from every change."""


def _tree(root: Path, files: Tree) -> Path:
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    root.mkdir(parents=True, exist_ok=True)
    return root


def _ctx(
    tmp_path: Path,
    *,
    head: Tree | None = None,
    base: Tree | None = None,
    changed: Sequence[ChangedFile] | None = None,
    manifest: Manifest | None = None,
) -> ReviewContext:
    files = HEAD if head is None else head
    old = BASE if base is None else base
    listed = [ChangedFile(path, "modified" if path in old else "added") for path in files]
    return ReviewContext(
        pr=PullRequestRef.from_pull_request_event(load_webhook()),
        manifest=manifest,
        head_dir=_tree(tmp_path / "head", files),
        merge_base_dir=_tree(tmp_path / "base", old),
        changed_files=tuple(listed if changed is None else changed),
    )


def _scanner(finding_id: str = SCANNER_ID, file: str = PATH, line: int = FAR) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "file": file,
            "lines": LineRange(start=line, end=line),
            "resolution": None,
            "resolution_reason": None,
        }
    )


def _triaged(*findings: Finding) -> TriageResult:
    escalated = tuple(f.finding_id for f in findings if f.finding_class is FindingClass.SAST)
    return TriageResult(findings=findings, escalated_finding_ids=escalated, triggers=TRIGGERS)


def _claim(
    *,
    file: str = PATH,
    lines: tuple[int, int] = (5, 5),
    cwe: str = "CWE-502",
    quote: str = QUOTE,
    symbol: str = "pickle.loads",
    rule: str | None = None,
    rationale: str = "Bytes of the caller are unpickled.",
) -> NetNewFinding:
    return NetNewFinding(
        cwe=cwe,
        cited_file=file,
        cited_lines=LineRange(start=lines[0], end=lines[1]),
        cited_symbol=symbol,
        evidence_quote=quote,
        rationale=rationale,
        manifest_rule=rule,
    )


def _verify(
    ctx: ReviewContext,
    triaged: TriageResult,
    *claims: NetNewFinding,
    verdicts: Sequence[FindingVerdict] = (),
) -> VerifyResult:
    """The real verify stage on a scripted answer, so the envelope is what it records."""
    slept: list[float] = []
    options = VerifyOptions(clock=lambda: 0.0, sleep=slept.append)
    answer = Verdict(verdicts=list(verdicts), net_new_findings=list(claims))
    verified = verify(ctx, triaged, ELIGIBLE, FakeLLM([answer]), options=options)
    assert len(verified.envelopes) == 1 and slept == []
    return verified


def _with_claims(verified: VerifyResult, *claims: NetNewFinding) -> VerifyResult:
    """The same envelope holding ``claims``, as if the verify stage had discarded none."""
    (envelope,) = verified.envelopes
    kept = envelope.verdict.model_copy(update={"net_new_findings": list(claims)})
    return dataclasses.replace(verified, envelopes=(envelope.model_copy(update={"verdict": kept}),))


def _run(
    tmp_path: Path,
    *claims: NetNewFinding,
    manifest: Manifest | None = None,
    scanner: Sequence[Finding] | None = None,
) -> CorroborationResult:
    ctx = _ctx(tmp_path, manifest=manifest)
    triaged = _triaged(*([_scanner()] if scanner is None else scanner))
    return corroborate(ctx, triaged, _verify(ctx, triaged, *claims), FakeLLM())


def _one(result: CorroborationResult) -> CorroboratedNetNew:
    (entry,) = result.net_new
    return entry


@pytest.fixture
def reads(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every path this stage hands to ``read_regular``, head and merge base."""
    seen: list[str] = []

    def counted(root: Path, rel: str, *, max_bytes: int | None = None) -> bytes:
        seen.append(f"{root.name}:{rel}")
        return read_regular(root, rel, max_bytes=max_bytes)

    monkeypatch.setattr("crossguard_pipeline.corroboration.head.read_regular", counted)
    monkeypatch.setattr("crossguard_pipeline.corroboration.grounding.read_regular", counted)
    return seen


# ------------------------------------------------------------------ the finding code writes


def test_a_grounded_claim_becomes_a_finding_whose_fields_code_wrote(tmp_path: Path) -> None:
    result = _run(tmp_path, _claim())

    entry = _one(result)
    assert entry.checks == (C1_PASSED,)
    assert entry.manifest_rule is None
    finding = entry.finding
    assert (finding.source, finding.kind) == (FindingSource.LLM, FindingKind.LLM_NET_NEW)
    assert (finding.finding_class, finding.novelty) == (FindingClass.SAST, Novelty.NEW)
    assert (finding.tool, finding.rule_id) == ("crossguard", "llm.net-new.cwe-502")
    assert (finding.cwe, finding.severity) == ("CWE-502", Severity.HIGH)
    assert (finding.file, finding.lines) == (PATH, LineRange(start=5, end=5))
    assert finding.enclosing_function == "read_entry"
    assert finding.tool_severity is None and finding.manifest_rule is None
    assert finding.resolution is None and finding.sarif_ref is None and finding.sca is None
    assert finding.finding_id == f"{finding.fingerprint[:32]}-0"
    assert result.net_new_findings == (finding,)
    assert (result.dropped_ungrounded, result.dropped_net_new, result.merged_net_new) == (0, (), 0)


def test_the_cwe_is_written_by_code_from_its_number(tmp_path: Path) -> None:
    finding = _one(_run(tmp_path, _claim(cwe="CWE-0502"))).finding
    assert (finding.cwe, finding.rule_id) == ("CWE-502", "llm.net-new.cwe-502")
    assert [cwe_number(text) for text in ("CWE-502", "CWE-0502", "CWE-999999")] == [
        502,
        502,
        999999,
    ]
    assert [cwe_number(text) for text in ("CWE-0", "CWE-000", "CWE-1234567", "CWE-٥٠٢", "502")] == [
        None
    ] * 5


def test_the_severity_comes_from_the_map_by_the_cwe_and_the_file(tmp_path: Path) -> None:
    assert _one(_run(tmp_path / "a", _claim())).finding.severity is Severity.HIGH
    unmapped = _one(_run(tmp_path / "b", _claim(cwe="CWE-639"))).finding
    assert (unmapped.severity, unmapped.cwe) == (Severity.MEDIUM, "CWE-639")

    varied = [
        _claim(lines=(11, 12), quote="state = pickle.loads(blob)", symbol="state"),
        _claim(lines=(15, 15), quote="SETTINGS =", symbol="SETTINGS", rule=BLOCK_RULE),
        _claim(rationale="critical critical critical", symbol="record"),
    ]
    result = _run(tmp_path / "c", *varied, manifest=RULES)
    assert [entry.finding.severity for entry in result.net_new] == [Severity.HIGH] * 3


def test_a_claim_on_a_test_surface_is_dropped_and_would_get_the_fallback_severity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    helper, used = "tests/helper.py", "tests/shared.py"
    head = HEAD | {helper: HEAD[PATH], used: HEAD[PATH], "app/main.py": "import tests.shared\n"}
    ctx = _ctx(tmp_path, head=head, base=BASE, manifest=RULES)
    triaged = _triaged(_scanner(file=helper, line=5))
    verified = _verify(ctx, triaged, _claim(file=helper))

    # The verify stage shows changed lines of production files only, so a
    # claim in a test file is never next to the diff.
    result = corroborate(ctx, triaged, verified, FakeLLM())
    assert result.net_new == ()
    assert result.dropped_net_new == (DroppedCount(reason="not-near-diff", count=1),)

    on_production = OnProduction(ctx)
    assert (on_production(PATH), on_production(helper), on_production(used)) == (True, False, True)
    assert severity_of("CWE-502", on_production=True) is Severity.HIGH
    assert severity_of("CWE-502", on_production=False) is Severity.MEDIUM
    assert severity_of("CWE-639", on_production=True) is Severity.MEDIUM

    def broken(root: Path, *, max_bytes: int) -> object:
        raise RuntimeError("the import graph cannot be built")

    monkeypatch.setattr(IMPORT_GRAPH, broken)
    assert OnProduction(ctx)(helper) is True, "production whenever it cannot be told"
    assert OnProduction(dataclasses.replace(ctx, manifest=None))(helper) is True


@pytest.mark.xfail(
    strict=True,
    reason="known gap: the verify stage shows changed lines of production files only, so a "
    "claim in a changed file on another surface is never next to the diff and becomes no finding",
)
def test_a_claim_in_a_changed_test_file_becomes_a_finding_with_the_fallback_severity(
    tmp_path: Path,
) -> None:
    helper = "tests/helper.py"
    head, base = HEAD | {helper: HEAD[PATH]}, BASE | {helper: BASE[PATH]}
    ctx = _ctx(tmp_path, head=head, base=base, manifest=RULES)
    triaged = _triaged(_scanner(file=helper, line=5))
    verified = _verify(ctx, triaged, _claim(file=helper))

    result = corroborate(ctx, triaged, verified, FakeLLM())

    assert _one(result).finding.severity is Severity.MEDIUM


def test_the_import_closure_is_not_built_for_a_claim_on_a_production_surface(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(root: Path, *, max_bytes: int) -> object:
        raise AssertionError("the import graph was built")

    monkeypatch.setattr(IMPORT_GRAPH, never)
    assert _one(_run(tmp_path, _claim(), manifest=RULES)).finding.severity is Severity.HIGH


@pytest.mark.parametrize(
    ("lines", "quote", "symbol", "expected"),
    [
        ((5, 5), QUOTE, "pickle", "read_entry"),
        ((6, 6), "return record", "record", "read_entry"),
        ((11, 12), "state = pickle.loads(blob)", "state", "Ledger.restore"),
        ((9, 9), "class Ledger:", "Ledger", None),
        ((15, 15), "SETTINGS = pickle.loads", "SETTINGS", None),
        ((4, 15), "class Ledger:", "restore", "read_entry"),
    ],
    ids=["function", "same-function", "method", "class-body", "module-level", "first-cited-line"],
)
def test_the_enclosing_function_is_the_one_at_the_first_cited_line(
    tmp_path: Path, lines: tuple[int, int], quote: str, symbol: str, expected: str | None
) -> None:
    finding = _one(_run(tmp_path, _claim(lines=lines, quote=quote, symbol=symbol))).finding
    assert finding.enclosing_function == expected


def test_a_function_name_that_is_not_plain_ascii_is_left_out(tmp_path: Path) -> None:
    lines = _lines()
    lines[3] = "def lire_entrée(blob):"
    ctx = _ctx(tmp_path, head={PATH: _text(lines)})
    triaged = _triaged(_scanner())
    result = corroborate(ctx, triaged, _verify(ctx, triaged, _claim()), FakeLLM())
    finding = _one(result).finding
    assert finding.enclosing_function is None
    assert "entr" not in finding.model_dump_json()


def test_a_file_that_does_not_parse_has_the_module_scope(tmp_path: Path) -> None:
    lines = _lines()
    lines[69] = "def broken(:"
    ctx = _ctx(tmp_path, head={PATH: _text(lines)})
    triaged = _triaged(_scanner())
    result = corroborate(ctx, triaged, _verify(ctx, triaged, _claim()), FakeLLM())
    assert _one(result).finding.enclosing_function is None


# ------------------------------------------------------------------ the id


def _id(tmp_path: Path, claim: NetNewFinding, head: Tree | None = None) -> str:
    ctx = _ctx(tmp_path, head=head)
    triaged = _triaged(_scanner())
    result = corroborate(ctx, triaged, _verify(ctx, triaged, claim), FakeLLM())
    return _one(result).finding.finding_id


def test_the_id_holds_when_lines_move_inside_one_scope_and_changes_with_the_scope(
    tmp_path: Path,
) -> None:
    first = _id(tmp_path / "a", _claim())
    assert first == _id(
        tmp_path / "b", _claim(lines=(6, 6), quote="return record", symbol="record")
    )
    assert first == _id(tmp_path / "c", _claim(lines=(4, 6), rationale="another attempt"))

    shifted = _lines()
    shifted[1:1] = ["# a new comment", "# and another"]
    moved = _claim(lines=(7, 7))
    assert first == _id(tmp_path / "d", moved, head={PATH: _text(shifted)})

    method = _claim(lines=(11, 11), quote="state = pickle.loads(blob)")
    module = _claim(lines=(15, 15), quote="SETTINGS = pickle.loads")
    other_cwe = _claim(cwe="CWE-94")
    other_file = _claim(file=TWIN)
    ids = {
        first,
        _id(tmp_path / "e", method),
        _id(tmp_path / "f", module),
        _id(tmp_path / "g", other_cwe),
        _id(tmp_path / "h", other_file, head=HEAD | {TWIN: HEAD[PATH]}),
    }
    assert len(ids) == 5


# ------------------------------------------------------------------ the cited rule


@pytest.mark.parametrize(
    ("cited", "manifest", "expected"),
    [
        (BLOCK_RULE, RULES, BLOCK_RULE),
        (ADVISE_RULE, RULES, ADVISE_RULE),
        (ROUTE_RULE, RULES, None),
        (f"{BLOCK_RULE} ", RULES, None),
        (BLOCK_RULE.upper(), RULES, None),
        ("a rule the model made up", RULES, None),
        (None, RULES, None),
        (BLOCK_RULE, None, None),
    ],
)
def test_a_cited_rule_is_kept_only_when_it_equals_a_rule_id_of_the_manifest(
    tmp_path: Path, cited: str | None, manifest: Manifest | None, expected: str | None
) -> None:
    entry = _one(_run(tmp_path, _claim(rule=cited), manifest=manifest))
    assert entry.manifest_rule == expected
    assert entry.finding.manifest_rule == expected
    assert cited_rule(manifest, cited) == expected


def test_the_kept_rule_id_is_the_manifests_own_string() -> None:
    cited = "".join(["tenant", "-", "isolation"])
    kept = cited_rule(RULES, cited)
    assert kept is RULES.rules[0].id and kept is not cited


@pytest.mark.parametrize(
    ("with_c3", "rule", "row"),
    [
        (True, BLOCK_RULE, "gate.net-new-blocking"),
        (False, BLOCK_RULE, "gate.net-new-unconfirmed"),
        (True, ADVISE_RULE, "gate.net-new-advisory"),
        (True, "a rule the model made up", "gate.net-new-advisory"),
    ],
)
def test_through_the_gate_a_claim_blocks_only_with_c3_and_a_blocking_rule(
    tmp_path: Path, with_c3: bool, rule: str, row: str
) -> None:
    ctx = _ctx(tmp_path, manifest=RULES)
    triaged = _triaged(_scanner())
    verified = _verify(ctx, triaged, _claim(rule=rule))
    c3 = Check(name="c3", passed=True)

    def stability(ask: StabilityAsk) -> StabilityOutcome:
        return StabilityOutcome({}, {0: c3} if with_c3 else {})

    corroborated = run_corroboration(
        ctx,
        triaged,
        verified,
        FakeLLM(),
        eligibility=ELIGIBLE,
        options=None,
        steps=Steps(stability=stability),
    )
    assert _one(corroborated).checks == ((C1_PASSED, c3) if with_c3 else (C1_PASSED,))

    result = gate(ctx, triaged, ELIGIBLE, verified, corroborated, ())

    net_new = _one(corroborated).finding
    assert [f.finding_id for f in result.findings] == [SCANNER_ID, net_new.finding_id]
    record = result.decisions[1]
    assert record.subject.id == net_new.finding_id
    assert record.rule_id == row


# ------------------------------------------------------------------ what is dropped


def _dropped(result: CorroborationResult, reason: GroundingDetail) -> None:
    assert result.net_new == ()
    assert result.dropped_net_new == (DroppedCount(reason=reason.value, count=1),)
    assert result.dropped_ungrounded == 1
    assert result.merged_net_new == 0


@pytest.mark.parametrize(
    ("claim", "reason"),
    [
        (_claim(lines=(30, 31), quote="# filler 30"), GroundingDetail.OUTSIDE_GIVEN_MATERIAL),
        (_claim(lines=(20, 45), quote="# filler 30"), GroundingDetail.OUTSIDE_GIVEN_MATERIAL),
        (_claim(lines=(5, 5_000)), GroundingDetail.OUTSIDE_GIVEN_MATERIAL),
        (
            _claim(lines=(FAR, FAR), quote="return pickle.loads(blob)"),
            GroundingDetail.NOT_NEAR_DIFF,
        ),
        (
            _claim(lines=(FAR - 10, FAR), quote="return pickle.loads(blob)"),
            GroundingDetail.NOT_NEAR_DIFF,
        ),
        (_claim(quote="record = pickle.load(blob)"), GroundingDetail.QUOTE_NOT_FOUND),
        (_claim(lines=(6, 6), quote="return record"), GroundingDetail.SYMBOL_NOT_FOUND),
        (_claim(symbol="pickle.load"), GroundingDetail.SYMBOL_NOT_FOUND),
        (_claim(cwe="CWE-1234567"), GroundingDetail.CWE_NOT_USABLE),
        (_claim(cwe="CWE-0"), GroundingDetail.CWE_NOT_USABLE),
        (_claim(cwe="CWE-٥٠٢"), GroundingDetail.CWE_NOT_USABLE),
    ],
    ids=[
        "between-the-given-ranges",
        "across-a-gap-of-the-material",
        "past-the-given-range",
        "in-a-finding-window-far-from-a-change",
        "from-a-finding-window-to-its-line",
        "quote-not-found",
        "symbol-outside-the-cited-lines",
        "symbol-inside-a-longer-name",
        "cwe-of-seven-digits",
        "cwe-zero",
        "cwe-in-other-digits",
    ],
)
def test_a_claim_that_fails_c1_becomes_no_finding_and_is_counted_by_reason(
    tmp_path: Path, claim: NetNewFinding, reason: GroundingDetail
) -> None:
    _dropped(_run(tmp_path, claim), reason)


def test_a_claim_in_a_file_the_call_was_not_given_is_dropped(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, head=HEAD | {TWIN: HEAD[PATH]}, changed=(ChangedFile(PATH, "modified"),))
    triaged = _triaged(_scanner())
    real = _verify(ctx, triaged, _claim(file=TWIN))
    assert real.dropped_net_new == 1 and real.envelopes[0].verdict.net_new_findings == []

    put_back = _with_claims(real, _claim(file=TWIN))
    _dropped(corroborate(ctx, triaged, put_back, FakeLLM()), GroundingDetail.OUTSIDE_GIVEN_MATERIAL)


def test_a_file_that_can_no_longer_be_read_drops_the_claim(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    triaged = _triaged(_scanner())
    verified = _verify(ctx, triaged, _claim())
    assert ctx.head_dir is not None
    (ctx.head_dir / PATH).unlink()
    _dropped(corroborate(ctx, triaged, verified, FakeLLM()), GroundingDetail.FILE_NOT_READABLE)


def test_a_claim_in_a_secret_file_or_on_a_secret_path_is_dropped_before_any_read(
    tmp_path: Path, reads: list[str]
) -> None:
    planted = secret_value("stripe_live")
    keys, hidden = "app/keys.py", "config/secrets/prod.py"
    lines = _lines()
    lines[4] = f"    record = pickle.loads('{planted}')"
    secret_text = _text(lines)
    head = HEAD | {keys: secret_text, hidden: secret_text}
    base = BASE | {keys: BASE[PATH], hidden: BASE[PATH]}
    manifest = Manifest.model_validate({"secret_paths": ["config/secrets/**"]})
    ctx = _ctx(tmp_path, head=head, base=base, manifest=manifest)
    secret = _scanner("ccc333:0", keys, 5).model_copy(update={"finding_class": FindingClass.SECRET})
    triaged = _triaged(_scanner(), secret)
    quote = f"record = pickle.loads('{planted}')"
    claims = [_claim(file=keys, quote=quote), _claim(file=hidden, quote=quote)]

    real = _verify(ctx, triaged, *claims)
    (envelope,) = real.envelopes
    assert [ref.file for ref in envelope.given_material] == [PATH]
    assert real.dropped_net_new == 2 and envelope.verdict.net_new_findings == []

    reads.clear()
    result = corroborate(ctx, triaged, _with_claims(real, *claims), FakeLLM())

    assert result.net_new == ()
    assert result.dropped_net_new == (DroppedCount(reason="outside-given-material", count=2),)
    assert result.dropped_ungrounded == 2
    assert not any(keys in read or hidden in read for read in reads)
    assert planted not in repr(result)


# ------------------------------------------------------------------ duplicates


def test_the_same_claim_twice_in_one_call_is_one_finding(tmp_path: Path) -> None:
    again = _claim(lines=(5, 6), rationale="said twice", rule=BLOCK_RULE)
    result = _run(tmp_path, _claim(), again, manifest=RULES)
    entry = _one(result)
    assert entry.manifest_rule == BLOCK_RULE
    assert entry.finding.lines == LineRange(start=5, end=6), "the lines of the claim that blocks"
    assert (result.merged_net_new, result.dropped_ungrounded) == (1, 0)


BLOCKS = _claim(rule=BLOCK_RULE)
WEAKER = {
    "no-rule": _claim(symbol="read_entry"),
    "an-advising-rule": _claim(symbol="read_entry", rule=ADVISE_RULE),
    "a-made-up-rule": _claim(rule="no-such-rule"),
    "an-advising-rule-on-wider-lines": _claim(lines=(4, 6), rule=ADVISE_RULE),
    "no-rule-on-wider-lines": _claim(lines=(4, 6)),
}


@pytest.mark.parametrize("weaker", list(WEAKER.values()), ids=list(WEAKER))
@pytest.mark.parametrize("order", ["before", "after", "around"])
def test_a_claim_that_blocks_is_never_lost_in_one_that_does_not(
    tmp_path: Path, weaker: NetNewFinding, order: str
) -> None:
    claims = {
        "before": [weaker, BLOCKS],
        "after": [BLOCKS, weaker],
        "around": [weaker, BLOCKS, weaker],
    }[order]
    result = _run(tmp_path, *claims, manifest=RULES)
    entry = _one(result)
    assert entry.manifest_rule == entry.finding.manifest_rule == BLOCK_RULE
    assert entry.finding.lines == LineRange(start=5, end=5)
    assert result.merged_net_new == len(claims) - 1


def test_the_lines_of_a_merged_claim_are_kept_for_the_stability_check(tmp_path: Path) -> None:
    seen: list[StabilityAsk] = []

    def stability(ask: StabilityAsk) -> StabilityOutcome:
        seen.append(ask)
        return StabilityOutcome({}, {})

    ctx = _ctx(tmp_path, manifest=RULES)
    triaged = _triaged(_scanner())
    wide = _claim(lines=(4, 6), rule=BLOCK_RULE)
    verified = _verify(ctx, triaged, BLOCKS, wide)
    steps = Steps(stability=stability)
    run_corroboration(
        ctx, triaged, verified, FakeLLM(), eligibility=ELIGIBLE, options=None, steps=steps
    )
    (entry,) = seen[0].net_new
    assert entry.finding.lines == LineRange(start=5, end=5)
    assert entry.places == (LineRange(start=5, end=5), LineRange(start=4, end=6))


def test_of_claims_that_all_do_not_block_the_first_stays(tmp_path: Path) -> None:
    result = _run(tmp_path, _claim(), _claim(lines=(5, 6), rule=ADVISE_RULE), manifest=RULES)
    entry = _one(result)
    assert (entry.manifest_rule, entry.finding.lines) == (None, LineRange(start=5, end=5))


def test_the_same_claim_from_two_calls_is_one_finding_of_the_first(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    triaged = _triaged(_scanner())
    first = _verify(ctx, triaged, _claim())
    (envelope,) = first.envelopes
    second = _with_claims(first, _claim(lines=(4, 5), quote="def read_entry(blob):")).envelopes[0]
    verified = dataclasses.replace(first, envelopes=(envelope, second))
    seen: list[StabilityAsk] = []

    def stability(ask: StabilityAsk) -> StabilityOutcome:
        seen.append(ask)
        return StabilityOutcome({}, {})

    result = run_corroboration(
        ctx,
        triaged,
        verified,
        FakeLLM(),
        eligibility=ELIGIBLE,
        options=None,
        steps=Steps(stability=stability),
    )

    assert _one(result).finding.lines == LineRange(start=5, end=5)
    assert result.merged_net_new == 1
    (entry,) = seen[0].net_new
    assert (entry.index, entry.envelope_index) == (0, 0)
    assert entry.claim is envelope.verdict.net_new_findings[0]


def test_two_claims_of_one_fingerprint_that_do_not_overlap_are_two_findings_in_line_order(
    tmp_path: Path,
) -> None:
    later = _claim(lines=(6, 6), quote="return record", symbol="record")
    result = _run(tmp_path, later, _claim())

    first, second = result.net_new
    assert first.finding.fingerprint == second.finding.fingerprint
    assert (first.finding.lines, second.finding.lines) == (
        LineRange(start=5, end=5),
        LineRange(start=6, end=6),
    )
    stem = first.finding.fingerprint[:32]
    assert (first.finding.finding_id, second.finding.finding_id) == (f"{stem}-0", f"{stem}-1")
    assert result.merged_net_new == 0


def test_a_claim_at_the_lines_of_a_scanner_finding_is_its_own_finding(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    scanner = _scanner(line=5)
    triaged = _triaged(scanner)
    verified = _verify(ctx, triaged, _claim())
    corroborated = corroborate(ctx, triaged, verified, FakeLLM(), eligibility=ELIGIBLE)

    net_new = _one(corroborated).finding
    assert net_new.finding_id != scanner.finding_id
    result = gate(ctx, triaged, ELIGIBLE, verified, corroborated, ())
    assert [f.finding_id for f in result.findings] == [scanner.finding_id, net_new.finding_id]
    assert [f.kind for f in result.findings] == [
        FindingKind.SCANNER_FINDING,
        FindingKind.LLM_NET_NEW,
    ]


# ------------------------------------------------------------------ the counts


def test_the_drops_are_sorted_by_reason_and_add_up_with_the_failed_verdicts(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    triaged = _triaged(_scanner())
    ungrounded = FindingVerdict(
        finding_id=SCANNER_ID,
        disposition=Disposition.FALSE_POSITIVE,
        reason_code=ReasonCode.CONSTANT_INPUT,
        cited_file=PATH,
        cited_lines=LineRange(start=FAR, end=FAR),
        cited_symbol="pickle",
        evidence_quote="return json.loads(blob)",
    )
    claims = [
        _claim(symbol="pickle.load"),
        _claim(quote="no such line"),
        _claim(lines=(FAR, FAR), quote="return pickle.loads(blob)"),
        _claim(),
        _claim(quote="nor this one"),
        _claim(cwe="CWE-0"),
        _claim(lines=(5, 6)),
    ]
    verified = _verify(ctx, triaged, *claims, verdicts=[ungrounded])

    result = corroborate(ctx, triaged, verified, FakeLLM())

    assert result.dropped_net_new == (
        DroppedCount(reason="cwe-not-usable", count=1),
        DroppedCount(reason="not-near-diff", count=1),
        DroppedCount(reason="quote-not-found", count=2),
        DroppedCount(reason="symbol-not-found", count=1),
    )
    assert [d.reason for d in result.dropped_net_new] == sorted(
        d.reason for d in result.dropped_net_new
    )
    assert result.verdicts[0].checks[0] == Check(name="c1", passed=False, detail="quote-not-found")
    assert [check.name for check in result.verdicts[0].checks].count("c1") == 1
    assert result.dropped_ungrounded == 1 + sum(d.count for d in result.dropped_net_new) == 6
    assert (len(result.net_new), result.merged_net_new) == (1, 1)

    adapter = TypeAdapter(CorroborationResult)
    assert adapter.validate_json(adapter.dump_json(result)) == result
    assert corroborate(ctx, triaged, verified, FakeLLM()) == result


def test_the_stability_step_gets_one_entry_for_each_finding(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, manifest=RULES)
    triaged = _triaged(_scanner())
    method = _claim(lines=(11, 11), quote="state = pickle.loads(blob)", rule=BLOCK_RULE)
    verified = _verify(ctx, triaged, method, _claim(quote="no such line"), _claim(), _claim())
    seen: list[StabilityAsk] = []
    c3 = Check(name="c3", passed=False, detail="runs-disagree")

    def stability(ask: StabilityAsk) -> StabilityOutcome:
        seen.append(ask)
        return StabilityOutcome({}, {1: c3, 7: c3})

    result = run_corroboration(
        ctx,
        triaged,
        verified,
        FakeLLM(),
        eligibility=None,
        options=None,
        steps=Steps(stability=stability),
    )

    (ask,) = seen
    claims = verified.envelopes[0].verdict.net_new_findings
    assert [(e.index, e.envelope_index) for e in ask.net_new] == [(0, 0), (1, 0)]
    assert ask.net_new[0].claim is claims[2] and ask.net_new[1].claim is claims[0]
    assert [e.finding for e in ask.net_new] == list(result.net_new_findings)
    assert [e.manifest_rule for e in ask.net_new] == [None, BLOCK_RULE]
    assert [e.checks for e in ask.net_new] == [(C1_PASSED,), (C1_PASSED,)]
    assert [e.checks for e in result.net_new] == [(C1_PASSED,), (C1_PASSED, c3)]
    assert [e.manifest_rule for e in result.net_new] == [None, BLOCK_RULE]


# ------------------------------------------------------------------ next to the diff


def test_the_windows_are_the_ones_the_verify_stage_recorded_for_changed_lines(
    tmp_path: Path,
) -> None:
    added, test_file = "app/new.py", "tests/test_ledger.py"
    head = HEAD | {added: _text(_lines()[:12]), test_file: HEAD[PATH]}
    base = BASE | {test_file: BASE[PATH]}
    ctx = _ctx(tmp_path, head=head, base=base, manifest=RULES)
    verified = _verify(ctx, _triaged())

    (envelope,) = verified.envelopes
    recorded = {
        ref.file: tuple((lines.start, lines.end) for lines in ref.lines)
        for ref in envelope.given_material
    }
    assert recorded == {PATH: (CHANGED,), added: ((1, 12),)}
    windows = ChangedWindows(ctx, HeadFiles(ctx))
    assert {file: windows.of(file) for file in recorded} == recorded
    assert windows.of(test_file) == (), "a file off the production surface has no window"
    assert windows.of("app/missing.py") is None
    assert ChangedWindows(dataclasses.replace(ctx, changed_files=()), HeadFiles(ctx)).of(PATH) == ()


def test_a_path_listed_as_removed_and_as_added_is_changed_throughout(tmp_path: Path) -> None:
    listed = (ChangedFile(PATH, "removed"), ChangedFile(PATH, "added"))
    ctx = _ctx(tmp_path, changed=listed)
    verified = _verify(ctx, _triaged())

    (ref,) = verified.envelopes[0].given_material
    assert [(lines.start, lines.end) for lines in ref.lines] == [(1, 70)]
    assert ChangedWindows(ctx, HeadFiles(ctx)).of(PATH) == ((1, 70),)
    only_removed = dataclasses.replace(ctx, changed_files=listed[:1])
    assert ChangedWindows(only_removed, HeadFiles(only_removed)).of(PATH) == ()


def test_each_file_is_read_once_however_many_claims_cite_it(
    tmp_path: Path, reads: list[str]
) -> None:
    ctx = _ctx(tmp_path)
    triaged = _triaged(_scanner())
    claims = [
        _claim(),
        _claim(lines=(11, 11), quote="state = pickle.loads(blob)"),
        _claim(lines=(15, 15), quote="SETTINGS = pickle.loads"),
        _claim(lines=(FAR, FAR), quote="return pickle.loads(blob)"),
        _claim(quote="no such line"),
    ]
    verified = _verify(ctx, triaged, *claims)

    reads.clear()
    result = corroborate(ctx, triaged, verified, FakeLLM())

    assert len(result.net_new) == 3
    assert sorted(reads) == [f"base:{PATH}", f"head:{PATH}"]


# ------------------------------------------------------------------ what may be read


def test_marker_texts_of_a_claim_reach_no_finding_no_check_and_no_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    lines = _lines()
    lines[4] = f"    {MARKER_SYMBOL} = pickle.loads(blob)  # {MARKER}"
    ctx = _ctx(tmp_path, head={PATH: _text(lines)})
    triaged = _triaged(_scanner())
    grounded = _claim(
        quote=f"pickle.loads(blob)  # {MARKER}", symbol=MARKER_SYMBOL, rationale=f"{MARKER} r"
    )
    dropped = [
        _claim(quote=f"{MARKER} q", rationale=f"{MARKER} r"),
        _claim(quote="pickle.loads(blob)", symbol=f"{MARKER_SYMBOL}_x", rationale=f"{MARKER} r"),
        _claim(rule=f"{MARKER} rule", lines=(FAR, FAR), rationale=f"{MARKER} r"),
    ]
    verified = _verify(ctx, triaged, grounded, *dropped)

    result = corroborate(ctx, triaged, verified, FakeLLM())

    entry = _one(result)
    assert entry.checks == (C1_PASSED,)
    written = [entry.finding.model_dump_json(), repr(entry.checks), repr(entry.manifest_rule)]
    written.append(repr(result.dropped_net_new))
    assert not any("MARKER" in text for text in written)
    assert caplog.records == []
    assert result.dropped_ungrounded == 3


CLAIM_FIELDS = frozenset(
    {
        "cwe",
        "cited_file",
        "cited_lines",
        "cited_symbol",
        "evidence_quote",
        "rationale",
        "manifest_rule",
        "disposition",
        "reason_code",
    }
)
READS_EVERYTHING = frozenset(
    {
        "getattr",
        "vars",
        "attrgetter",
        "__dict__",
        "model_dump",
        "model_dump_json",
        "__getattribute__",
    }
)


def test_the_module_that_writes_the_finding_reads_no_text_of_a_claim() -> None:
    path = importlib.import_module("crossguard_pipeline.corroboration.netnew").__file__
    assert path is not None
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    read = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    literals = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }

    assert read & CLAIM_FIELDS == {"cited_lines", "manifest_rule"}
    assert not (read | names) & READS_EVERYTHING
    assert not literals & CLAIM_FIELDS
