"""propose_patch on a scripted provider: who is asked about, the cap, what is kept of an answer.

No test here calls a model or waits: the provider is ``FakeLLM`` and every
options object has a clock that is a number and a sleep that moves it.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

import pytest

from crossguard_contracts import (
    Check,
    Disposition,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    IneligibleReason,
    LineRange,
    Manifest,
    Novelty,
    PatchProposal,
    ReasonCode,
    ScaAdvisory,
)
from crossguard_pipeline import ChangedFile, LLMError, LLMErrorKind, LLMRequest, LLMResponse
from crossguard_pipeline.patch_requests import (
    DEFAULT_PATCH_BUDGET_S,
    MAX_ANSWER_BYTES,
    MAX_DIFF_BYTES,
    MAX_LINE,
    MAX_PATCH_CALLS,
    AnswerRefusal,
    NotAsked,
    PatchAnswer,
    PatchOptions,
    PatchRequests,
    finding_input,
    head_file,
    patch_candidates,
    prompts,
    propose_patches,
)
from crossguard_pipeline.scanning import secret_value
from crossguard_pipeline.stages import propose_patch, verify_patch
from crossguard_pipeline.types import (
    CorroboratedNetNew,
    CorroboratedVerdict,
    CorroborationResult,
    DroppedCount,
    PullRequestRef,
    ReviewContext,
)
from crossguard_pipeline.verifier import VerifyOptions
from crossguard_testkit import MALFORMED_NOT_JSON, FakeLLM, examples
from crossguard_testkit.fake_llm import Scripted
from crossguard_testkit.fixtures import load_webhook

ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
START = 1_000.0
ID = "aaa111:0"
PATH = "app/db.py"
LINE = 14
SINK = '    cur.execute(f"SELECT * FROM t WHERE id = {item_id}")'
FIXED = '    cur.execute("SELECT * FROM t WHERE id = %s", (item_id,))'
DIFF = (
    f"--- a/{PATH}\n+++ b/{PATH}\n@@ -{LINE - 3},7 +{LINE - 3},7 @@\n"
    f" # line {LINE - 3}\n # line {LINE - 2}\n # line {LINE - 1}\n"
    f"-{SINK}\n+{FIXED}\n"
    f" # line {LINE + 1}\n # line {LINE + 2}\n # line {LINE + 3}\n"
)
MANIFEST = Manifest.model_validate(
    {
        "surfaces": [{"pattern": "tests/**", "surface": "test"}],
        "secret_paths": ["secrets/**"],
        "routes": {"rules": [{"id": "admin", "pattern": "/admin/*", "requires": "app.auth.admin"}]},
    }
)


class _Time:
    """A clock that is a number and a sleep that moves it."""

    def __init__(self) -> None:
        self.now = START
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class _Slow(FakeLLM):
    """A scripted provider on which every request takes some seconds of the test's clock."""

    def __init__(self, script: Sequence[Scripted], time: _Time, seconds: float) -> None:
        super().__init__(script)
        self._time = time
        self._seconds = seconds

    def complete(self, request: LLMRequest) -> LLMResponse:
        self._time.now += self._seconds
        return super().complete(request)


def _options(
    time: _Time | None = None, *, calls: int = MAX_PATCH_CALLS, **verify: object
) -> PatchOptions:
    time = time or _Time()
    return PatchOptions(
        verify=VerifyOptions(clock=time.clock, sleep=time.sleep, **verify),  # type: ignore[arg-type]
        max_patch_calls=calls,
    )


def _source() -> str:
    lines = [f"# line {n}" for n in range(1, 41)]
    lines[LINE - 1] = SINK
    return "\n".join(lines) + "\n"


def _scanner(finding_id: str = ID, line: int = LINE, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "fingerprint": finding_id.split(":")[0],
            "file": PATH,
            "lines": LineRange(start=line, end=line),
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _net_new(finding_id: str, line: int = LINE, **update: object) -> Finding:
    fields: dict[str, object] = {
        "kind": FindingKind.LLM_NET_NEW,
        "source": FindingSource.LLM,
        "tool": "crossguard",
        "rule_id": "llm.net-new.cwe-639",
        "cwe": "CWE-639",
    }
    return _scanner(finding_id, line, **(fields | update))


def _policy(finding_id: str, kind: FindingKind, line: int = LINE, **update: object) -> Finding:
    coverage = kind in (FindingKind.TOOL_ERROR, FindingKind.FILE_NOT_ANALYSED)
    fields: dict[str, object] = {
        "kind": kind,
        "source": FindingSource.COVERAGE if coverage else FindingSource.MANIFEST_CHECK,
        "finding_class": FindingClass.POLICY,
        "tool": "crossguard",
        "rule_id": f"policy.{kind.value}",
        "cwe": None,
    }
    return _scanner(finding_id, line, **(fields | update))


def _route(finding_id: str, line: int = LINE, **update: object) -> Finding:
    fields: dict[str, object] = {
        "rule_id": "route-auth.missing-dependency",
        "manifest_rule": "admin",
    }
    return _policy(finding_id, FindingKind.ROUTE_AUTH_VIOLATION, line, **(fields | update))


def _verdict(
    finding_id: str = ID,
    disposition: Disposition = Disposition.TRUE_POSITIVE,
    c1: bool | None = True,
) -> CorroboratedVerdict:
    verdict = (
        examples.verdict()
        .verdicts[0]
        .model_copy(
            update={
                "finding_id": finding_id,
                "disposition": disposition,
                "reason_code": ReasonCode.PARAMETERIZED_QUERY
                if disposition is Disposition.FALSE_POSITIVE
                else None,
            }
        )
    )
    checks = () if c1 is None else (Check(name="c1", passed=c1),)
    return CorroboratedVerdict(verdict=verdict, checks=checks)


def _corroborated(
    *verdicts: CorroboratedVerdict, net_new: Sequence[Finding] = ()
) -> CorroborationResult:
    passed = (Check(name="c1", passed=True),)
    return CorroborationResult(
        verdicts=verdicts,
        net_new=tuple(CorroboratedNetNew(finding=f, checks=passed) for f in net_new),
    )


def _ctx(
    tmp_path: Path,
    files: dict[str, str | bytes] | None = None,
    manifest: Manifest | None = MANIFEST,
    changed: tuple[ChangedFile, ...] = (),
) -> ReviewContext:
    head = tmp_path / "head"
    head.mkdir(parents=True, exist_ok=True)
    for name, content in ({PATH: _source()} if files is None else files).items():
        target = head / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    return ReviewContext(pr=pr, manifest=manifest, head_dir=head, changed_files=changed)


def _patch(finding_id: str, line: int = LINE, last: int | None = None, new: str = FIXED) -> str:
    edit = {"first_line": line, "last_line": last or line, "new_lines": [new]}
    return json.dumps({"finding_id": finding_id, "edits": [edit]})


def _counts(*pairs: tuple[NotAsked, int]) -> tuple[DroppedCount, ...]:
    return tuple(DroppedCount(reason.value, count) for reason, count in sorted(pairs))


def _asked_ids(llm: FakeLLM) -> list[str]:
    ids: list[str] = []
    for request in llm.requests:
        lines = request.input_text.split("\n")
        (index,) = [i for i, line in enumerate(lines) if line.endswith(" BEGIN findings")]
        (entry,) = json.loads(lines[index + 1])
        ids.append(entry["finding_id"])
    return ids


def _confirmed(count: int) -> tuple[tuple[Finding, ...], CorroborationResult]:
    findings = tuple(_scanner(f"s{index}:0", line=index + 5) for index in range(count))
    return findings, _corroborated(*(_verdict(f.finding_id) for f in findings))


# --- the signature (D-01, D-12) -------------------------------------------------------------


def test_the_five_argument_call_works_and_options_is_keyword_only_with_default_none(
    tmp_path: Path,
) -> None:
    parameters = inspect.signature(propose_patch).parameters
    assert list(parameters) == ["ctx", "findings", "corroborated", "eligibility", "llm", "options"]
    assert parameters["options"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["options"].default is None
    verify_options = inspect.signature(verify_patch).parameters["options"]
    assert verify_options.kind is inspect.Parameter.KEYWORD_ONLY and verify_options.default is None
    llm = FakeLLM([_patch(ID)])
    proposals = propose_patch(
        _ctx(tmp_path), (_scanner(),), _corroborated(_verdict()), ELIGIBLE, llm
    )
    assert [p.target_finding_ids for p in proposals] == [[ID]]


def test_the_patch_stage_has_no_parameter_named_or_typed_for_a_proof() -> None:
    for function in (propose_patch, propose_patches):
        signature = inspect.signature(function)
        assert not any("proof" in name.lower() for name in signature.parameters)
        assert not any(
            "ProofTest" in str(p.annotation) or "ProofRequests" in str(p.annotation)
            for p in signature.parameters.values()
        )


# --- the tracer (D-03, D-05, D-11) ----------------------------------------------------------


def test_a_confirmed_scanner_finding_gets_one_request_and_one_proposal(tmp_path: Path) -> None:
    llm = FakeLLM([_patch(ID)])
    options = _options(seed=11, model_id="model-under-test")
    result = propose_patches(
        _ctx(tmp_path), (_scanner(),), _corroborated(_verdict()), ELIGIBLE, llm, options=options
    )
    (request,) = llm.requests
    assert request.purpose == "patch"
    assert request.system_prompt is prompts.PATCH_SYSTEM_PROMPT
    assert request.json_schema == PatchAnswer.model_json_schema()
    assert (request.seed, request.model_id) == (11, "model-under-test")
    assert result == PatchRequests(
        proposals=(PatchProposal(target_finding_ids=[ID], unified_diff=DIFF),), asked=1
    )


# --- never asked about (D-11) ---------------------------------------------------------------

_SCA = ScaAdvisory(package="demo", advisory_id="GHSA-demo", fix_available=True)
NEVER: dict[str, tuple[Finding, tuple[CorroboratedVerdict, ...]]] = {
    "false-positive": (_scanner(), (_verdict(disposition=Disposition.FALSE_POSITIVE),)),
    "needs-human": (_scanner(), (_verdict(disposition=Disposition.NEEDS_HUMAN),)),
    "c1-failed": (_scanner(), (_verdict(c1=False),)),
    "c1-absent": (_scanner(), (_verdict(c1=None),)),
    "one-of-two-verdicts-dismisses": (
        _scanner(),
        (_verdict(), _verdict(disposition=Disposition.FALSE_POSITIVE)),
    ),
    "one-of-two-verdicts-ungrounded": (_scanner(), (_verdict(), _verdict(c1=False))),
    "no-verdict": (_scanner(), ()),
    "verdict-for-another-finding": (_scanner(), (_verdict("other:0"),)),
    "pre-existing": (_scanner(novelty=Novelty.PRE_EXISTING), (_verdict(),)),
    "secret": (_scanner(finding_class=FindingClass.SECRET, tool="gitleaks"), (_verdict(),)),
    "dependency": (_scanner(finding_class=FindingClass.SCA, sca=_SCA), (_verdict(),)),
    "tool-error": (_policy(ID, FindingKind.TOOL_ERROR), (_verdict(),)),
    "file-not-analysed": (_policy(ID, FindingKind.FILE_NOT_ANALYSED), (_verdict(),)),
    "manifest-loosened": (_policy(ID, FindingKind.MANIFEST_LOOSENED), (_verdict(),)),
    "protected-file-changed": (_policy(ID, FindingKind.PROTECTED_FILE_CHANGED), (_verdict(),)),
    "suppression-added": (_policy(ID, FindingKind.SUPPRESSION_ADDED), (_verdict(),)),
    "trust-anchor-changed": (_policy(ID, FindingKind.TRUST_ANCHOR_CHANGED), (_verdict(),)),
    "analysis-not-obtained": (_policy(ID, FindingKind.ANALYSIS_NOT_OBTAINED), (_verdict(),)),
    "pre-existing-route-violation": (_route(ID, novelty=Novelty.PRE_EXISTING), ()),
    "net-new-without-c1": (_net_new(ID), ()),
    "route-violation-classed-as-a-secret": (_route(ID, finding_class=FindingClass.SECRET), ()),
}


@pytest.mark.parametrize("case", sorted(NEVER))
def test_a_finding_that_code_did_not_confirm_is_never_asked_about(
    tmp_path: Path, case: str
) -> None:
    finding, verdicts = NEVER[case]
    llm = FakeLLM([_patch(ID)])
    corroborated = _corroborated(*verdicts)
    result = propose_patches(
        _ctx(tmp_path), (finding,), corroborated, ELIGIBLE, llm, options=_options()
    )
    assert llm.requests == []
    assert result == PatchRequests()
    assert patch_candidates((finding,), corroborated) == ()


def test_a_finding_that_triage_suppressed_by_path_has_no_verdict_and_is_never_asked_about(
    tmp_path: Path,
) -> None:
    suppressed = _scanner("sup:0", file="tests/test_db.py")
    ctx = _ctx(tmp_path, {PATH: _source(), "tests/test_db.py": _source()})
    llm = FakeLLM([_patch(ID), _patch("sup:0")])
    result = propose_patches(
        ctx, (suppressed, _scanner()), _corroborated(_verdict()), ELIGIBLE, llm, options=_options()
    )
    assert _asked_ids(llm) == [ID]
    assert [p.target_finding_ids for p in result.proposals] == [[ID]]
    assert result.not_asked == ()


def test_a_confirmed_finding_in_a_file_with_a_secret_finding_is_counted_and_never_sent(
    tmp_path: Path,
) -> None:
    value = secret_value("github_pat")
    files: dict[str, str | bytes] = {PATH: _source() + f"TOKEN = '{value}'\n"}
    for novelty in Novelty:
        secret = _scanner(
            "sec:0", line=41, finding_class=FindingClass.SECRET, tool="gitleaks", novelty=novelty
        )
        llm = FakeLLM([_patch(ID)])
        result = propose_patches(
            _ctx(tmp_path, files),
            (_scanner(), secret),
            _corroborated(_verdict()),
            ELIGIBLE,
            llm,
            options=_options(),
        )
        assert llm.requests == []
        assert result == PatchRequests(not_asked=_counts((NotAsked.SECRET_FILE, 1)))


# --- asked about without a verdict (D-11) ---------------------------------------------------


def test_a_new_route_violation_with_a_location_is_asked_about_without_a_verdict(
    tmp_path: Path,
) -> None:
    llm = FakeLLM([_patch("r1:0")])
    result = propose_patches(
        _ctx(tmp_path), (_route("r1:0"),), CorroborationResult(), ELIGIBLE, llm, options=_options()
    )
    assert _asked_ids(llm) == ["r1:0"]
    assert [p.target_finding_ids for p in result.proposals] == [["r1:0"]]


def test_a_route_violation_without_a_location_is_counted_and_not_asked_about(
    tmp_path: Path,
) -> None:
    findings = (_route("r1:0", file=None, lines=None), _route("r2:0", lines=None))
    llm = FakeLLM([_patch("r1:0")])
    result = propose_patches(
        _ctx(tmp_path), findings, CorroborationResult(), ELIGIBLE, llm, options=_options()
    )
    assert llm.requests == []
    assert result == PatchRequests(not_asked=_counts((NotAsked.NO_LOCATION, 2)))


def test_a_grounded_net_new_finding_is_asked_about_without_a_verdict(tmp_path: Path) -> None:
    finding = _net_new("nn1:0")
    llm = FakeLLM([_patch("nn1:0")])
    result = propose_patches(
        _ctx(tmp_path),
        (finding,),
        _corroborated(net_new=(finding,)),
        ELIGIBLE,
        llm,
        options=_options(),
    )
    assert _asked_ids(llm) == ["nn1:0"]
    assert len(result.proposals) == 1


# --- the order and the cap (D-11, D-17) -----------------------------------------------------


def test_the_three_kinds_are_asked_in_one_sorted_order_of_finding_id(tmp_path: Path) -> None:
    net_new = _net_new("b:0", line=5)
    findings = (_route("c:0", line=30), net_new, _scanner("a:0"), _scanner("d:0", line=20))
    corroborated = _corroborated(_verdict("d:0"), _verdict("a:0"), net_new=(net_new,))
    llm = FakeLLM([_patch("a:0"), _patch("b:0"), _patch("c:0", line=30), _patch("d:0")])
    result = propose_patches(
        _ctx(tmp_path), findings, corroborated, ELIGIBLE, llm, options=_options()
    )
    assert _asked_ids(llm) == ["a:0", "b:0", "c:0", "d:0"]
    assert [p.target_finding_ids for p in result.proposals] == [["a:0"], ["b:0"], ["c:0"], ["d:0"]]
    assert [f.finding_id for f in patch_candidates(findings, corroborated)] == _asked_ids(llm)


def test_nine_candidates_give_eight_requests_and_one_is_left_out_by_the_cap(tmp_path: Path) -> None:
    findings, corroborated = _confirmed(9)
    llm = FakeLLM([_patch(f.finding_id) for f in findings])
    result = propose_patches(
        _ctx(tmp_path), tuple(reversed(findings)), corroborated, ELIGIBLE, llm, options=_options()
    )
    assert _asked_ids(llm) == [f"s{index}:0" for index in range(8)]
    assert (len(result.proposals), result.asked) == (8, 8)
    assert result.not_asked == _counts((NotAsked.CAP, 1))


@pytest.mark.parametrize(("calls", "requests"), [(3, 3), (0, 0), (-1, 0), (8, 8), (50, 8)])
def test_the_options_can_only_lower_the_cap(tmp_path: Path, calls: int, requests: int) -> None:
    findings, corroborated = _confirmed(9)
    llm = FakeLLM([_patch(f.finding_id) for f in findings])
    options = PatchOptions(
        verify=_options().verify, max_patch_calls=calls, max_proof_calls=0, max_sandbox_runs=0
    )
    result = propose_patches(_ctx(tmp_path), findings, corroborated, ELIGIBLE, llm, options=options)
    assert len(llm.requests) == requests == len(result.proposals)
    assert result.not_asked == _counts((NotAsked.CAP, 9 - requests))


# --- what is kept of an answer (D-03, D-05) -------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "word"),
    [
        (_patch("other:0"), AnswerRefusal.OTHER_FINDING),
        (_patch(ID, new="+" * MAX_ANSWER_BYTES), AnswerRefusal.TOO_LARGE),
        (_patch(ID, new="x" * (MAX_LINE + 1)), AnswerRefusal.LINE_TOO_LONG),
        (_patch(ID, line=3, last=2), AnswerRefusal.REVERSED_RANGE),
        (_patch(ID, line=LINE + 11), AnswerRefusal.OUTSIDE_SHOWN_LINES),
        (_patch(ID, new=SINK), AnswerRefusal.CHANGES_NOTHING),
        (_patch(ID, new=f"{LINE}\t{FIXED}"), AnswerRefusal.COPIED_LINE_NUMBER),
        (_patch(ID, new=FIXED + "\r"), AnswerRefusal.UNUSABLE_CHARACTER),
        (
            json.dumps({"target_finding_ids": [ID], "unified_diff": DIFF}),
            AnswerRefusal.NOT_THE_SCHEMA,
        ),
        (_patch(ID) + " trailing words", AnswerRefusal.NOT_THE_SCHEMA),
        (MALFORMED_NOT_JSON, AnswerRefusal.NOT_THE_SCHEMA),
    ],
)
def test_an_answer_that_is_refused_is_asked_for_again_and_counted_by_its_reason(
    tmp_path: Path, answer: str, word: AnswerRefusal
) -> None:
    llm = FakeLLM([answer, answer, answer, _patch(ID)])
    result = propose_patches(
        _ctx(tmp_path), (_scanner(),), _corroborated(_verdict()), ELIGIBLE, llm, options=_options()
    )
    assert len(llm.requests) == 3
    assert result.proposals == ()
    assert result.not_asked == _counts((NotAsked.NO_VALID_ANSWER, 1))
    assert (result.asked, result.schema_retries) == (1, 2)
    assert result.refused_answers == (DroppedCount(word.value, 3),)


def test_the_reasons_of_every_finding_are_counted_together_in_sorted_order(tmp_path: Path) -> None:
    findings, corroborated = _confirmed(2)
    first = [_patch("s0:0", new="a\rb"), MALFORMED_NOT_JSON, _patch("s0:0", line=3)]
    llm = FakeLLM([*first, MALFORMED_NOT_JSON, _patch("s1:0", line=4)])
    result = propose_patches(
        _ctx(tmp_path), findings, corroborated, ELIGIBLE, llm, options=_options()
    )
    assert len(result.proposals) == 2 and result.not_asked == ()
    assert result.refused_answers == (
        DroppedCount("not-the-schema", 2),
        DroppedCount("unusable-character", 1),
    )


def test_only_lines_the_call_was_shown_can_be_named(tmp_path: Path) -> None:
    for line, kept in ((LINE - 11, 0), (LINE - 10, 1), (LINE + 10, 1), (LINE + 11, 0)):
        llm = FakeLLM([_patch(ID, line=line)] * 3)
        result = propose_patches(
            _ctx(tmp_path),
            (_scanner(),),
            _corroborated(_verdict()),
            ELIGIBLE,
            llm,
            options=_options(),
        )
        assert f"\n{line}\t" in llm.requests[0].input_text or not kept
        assert len(result.proposals) == kept


def test_a_file_with_a_carriage_return_inside_a_line_is_not_asked_about(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {PATH: _source().replace("# line 2\n", "# line\r2\n").encode()})
    llm = FakeLLM([_patch(ID)])
    result = propose_patches(
        ctx, (_scanner(),), _corroborated(_verdict()), ELIGIBLE, llm, options=_options()
    )
    assert llm.requests == []
    assert result == PatchRequests(not_asked=_counts((NotAsked.UNREADABLE_FILE, 1)))


def test_a_finding_beside_a_line_too_long_for_any_diff_is_not_asked_about(tmp_path: Path) -> None:
    for beside, asked in ((LINE + 3, 0), (LINE - 3, 0), (LINE + 4, 1)):
        long = _source().replace(f"# line {beside}\n", "# " + "x" * MAX_DIFF_BYTES + "\n")
        llm = FakeLLM([_patch(ID)])
        result = propose_patches(
            _ctx(tmp_path, {PATH: long}),
            (_scanner(),),
            _corroborated(_verdict()),
            ELIGIBLE,
            llm,
            options=_options(),
        )
        assert (len(llm.requests), len(result.proposals)) == (asked, asked)
        if not asked:
            assert result.not_asked == _counts((NotAsked.LINES_TOO_LONG, 1))


def test_the_lines_of_the_diff_are_those_of_a_file_with_crlf(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {PATH: _source().replace("\n", "\r\n").encode()})
    llm = FakeLLM([_patch(ID)])
    (proposal,) = propose_patch(
        ctx, (_scanner(),), _corroborated(_verdict()), ELIGIBLE, llm, options=_options()
    )
    assert f"\n-{SINK}\r\n+{FIXED}\r\n" in proposal.unified_diff
    assert "\r" not in llm.requests[0].input_text


@pytest.mark.parametrize(
    ("changed", "at_base", "kept"),
    [
        ((), PATH, True),
        ((), None, False),
        ((ChangedFile(path=PATH, status="modified"),), PATH, True),
        ((ChangedFile(path=PATH, status="added"),), None, False),
        ((ChangedFile(PATH, "renamed", "app/old.py"),), "app/old.py", True),
        ((ChangedFile(PATH, "renamed", "app/old.py"),), PATH, False),
        ((ChangedFile(PATH, "renamed", "../old.py"),), PATH, False),
        ((ChangedFile(PATH, "renamed"),), PATH, False),
    ],
)
def test_a_name_that_is_not_ascii_is_looked_up_in_the_same_file_of_the_merge_base(
    tmp_path: Path, changed: tuple[ChangedFile, ...], at_base: str | None, kept: bool
) -> None:
    text = _source().replace("item_id", "numéro")
    base = tmp_path / "base"
    (base / "app").mkdir(parents=True)
    if at_base is not None:
        (base / at_base).write_text("numéro = 1\n", encoding="utf-8")
    ctx = replace(_ctx(tmp_path, {PATH: text}, changed=changed), merge_base_dir=base)
    llm = FakeLLM([_patch(ID, new=FIXED.replace("item_id", "numéro"))] * 3)
    result = propose_patches(
        ctx, (_scanner(),), _corroborated(_verdict()), ELIGIBLE, llm, options=_options()
    )
    assert len(result.proposals) == kept


def test_a_file_that_is_no_longer_the_one_that_was_shown_gives_no_head_file(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    parts = finding_input(ctx, (_scanner(),), _scanner(), slice_line="{}", context_lines=3)
    assert not isinstance(parts, NotAsked)
    held = head_file(ctx, parts)
    assert held is not None and (held.path, held.first, held.last) == (PATH, LINE - 3, LINE + 3)
    _ctx(tmp_path, {PATH: "# one more line\n" + _source()})
    assert head_file(ctx, parts) is None
    _ctx(tmp_path, {PATH: "# short\n"})
    assert head_file(ctx, parts) is None
    (tmp_path / "head" / PATH).unlink()
    assert head_file(ctx, parts) is None


def test_a_valid_answer_after_an_invalid_one_is_kept_with_the_id_code_wrote(tmp_path: Path) -> None:
    llm = FakeLLM([_patch("other:0"), _patch(ID)])
    result = propose_patches(
        _ctx(tmp_path), (_scanner(),), _corroborated(_verdict()), ELIGIBLE, llm, options=_options()
    )
    (proposal,) = result.proposals
    assert proposal.target_finding_ids == [ID]
    assert result.schema_retries == 1


@pytest.mark.parametrize("new", ["import os", "}{ this is no Python", "# noqa", "def f(:"], ids=str)
def test_what_a_change_does_is_not_judged_here(tmp_path: Path, new: str) -> None:
    llm = FakeLLM([_patch(ID, new=new)])
    result = propose_patches(
        _ctx(tmp_path), (_scanner(),), _corroborated(_verdict()), ELIGIBLE, llm, options=_options()
    )
    (proposal,) = result.proposals
    assert proposal.unified_diff == DIFF.replace(f"+{FIXED}\n", f"+{new}\n")


# --- the limits, as for a proof (D-02, D-04, D-06) ------------------------------------------


def test_an_ineligible_run_makes_no_request_and_returns_an_empty_tuple(tmp_path: Path) -> None:
    llm = FakeLLM([_patch(ID)])
    ctx, corroborated = _ctx(tmp_path), _corroborated(_verdict())
    assert (
        propose_patch(ctx, (_scanner(),), corroborated, INELIGIBLE, llm, options=_options()) == ()
    )
    assert propose_patches(ctx, (_scanner(),), corroborated, INELIGIBLE, llm) == PatchRequests()
    assert llm.requests == []


def test_the_stage_function_hands_its_options_on(tmp_path: Path) -> None:
    findings, corroborated = _confirmed(3)
    ctx = _ctx(tmp_path)
    none = FakeLLM([_patch("s0:0")])
    assert (
        propose_patch(ctx, findings, corroborated, ELIGIBLE, none, options=_options(calls=0)) == ()
    )
    assert none.requests == []
    one = FakeLLM([_patch("s0:0"), _patch("s1:0")])
    options = _options(calls=1, seed=5)
    (proposal,) = propose_patch(ctx, findings, corroborated, ELIGIBLE, one, options=options)
    assert proposal.target_finding_ids == ["s0:0"]
    assert [request.seed for request in one.requests] == [5]


def test_with_the_deadline_passed_no_request_is_made(tmp_path: Path) -> None:
    findings, corroborated = _confirmed(3)
    llm = FakeLLM([_patch("s0:0")])
    options = _options(deadline=START)
    result = propose_patches(_ctx(tmp_path), findings, corroborated, ELIGIBLE, llm, options=options)
    assert llm.requests == []
    assert result == PatchRequests(not_asked=_counts((NotAsked.NOT_ATTEMPTED, 3)))


def test_without_a_deadline_the_stage_stops_asking_after_its_own_budget(tmp_path: Path) -> None:
    time = _Time()
    findings, corroborated = _confirmed(5)
    llm = _Slow([_patch(f.finding_id) for f in findings], time, seconds=10.0)
    result = propose_patches(
        _ctx(tmp_path), findings, corroborated, ELIGIBLE, llm, options=_options(time)
    )
    assert [request.timeout_s for request in llm.requests] == [25.0, 15.0, 5.0]
    assert DEFAULT_PATCH_BUDGET_S == 25.0
    assert len(result.proposals) == 3
    assert result.not_asked == _counts((NotAsked.NOT_ATTEMPTED, 2))


@pytest.mark.parametrize("kind", list(LLMErrorKind))
def test_after_a_provider_error_no_further_request_is_made(
    tmp_path: Path, kind: LLMErrorKind
) -> None:
    findings, corroborated = _confirmed(4)
    llm = FakeLLM([_patch("s0:0"), LLMError(kind), _patch("s2:0")])
    options = _options(backoff=())
    result = propose_patches(_ctx(tmp_path), findings, corroborated, ELIGIBLE, llm, options=options)
    assert len(llm.requests) == 2
    assert [p.target_finding_ids for p in result.proposals] == [["s0:0"]]
    assert result.not_asked == _counts((NotAsked.NO_ANSWER, 1), (NotAsked.NOT_ATTEMPTED, 2))


def test_a_finding_on_a_secret_path_or_renamed_from_one_is_not_asked_about(tmp_path: Path) -> None:
    value = secret_value("stripe_live")
    held = _source() + f"KEY = '{value}'\n"
    files: dict[str, str | bytes] = {"secrets/prod.py": held, "app/moved.py": held, PATH: _source()}
    changed = (ChangedFile(path="app/moved.py", status="renamed", previous_path="secrets/old.py"),)
    findings = (
        _scanner("s0:0", file="secrets/prod.py"),
        _scanner("s1:0", file="app/moved.py"),
        _scanner("s2:0"),
    )
    corroborated = _corroborated(*(_verdict(f.finding_id) for f in findings))
    llm = FakeLLM([_patch("s2:0")])
    result = propose_patches(
        _ctx(tmp_path, files, changed=changed),
        findings,
        corroborated,
        ELIGIBLE,
        llm,
        options=_options(),
    )
    assert _asked_ids(llm) == ["s2:0"]
    assert result.not_asked == _counts((NotAsked.SECRET_PATH, 2))
    assert all(value not in request.input_text for request in llm.requests)


def test_a_finding_whose_head_file_cannot_be_read_as_text_is_not_asked_about(
    tmp_path: Path,
) -> None:
    files: dict[str, str | bytes] = {PATH: _source(), "app/latin.py": b"caf\xe9 = 1\n" * 20}
    ctx = _ctx(tmp_path, files)
    assert ctx.head_dir is not None
    (ctx.head_dir / "app" / "link.py").symlink_to(ctx.head_dir / PATH)
    findings = (
        _scanner("s0:0", file="app/missing.py"),
        _scanner("s1:0", file="app/link.py"),
        _scanner("s2:0", file="app/latin.py"),
        _scanner("s3:0", line=400),
        _scanner("s4:0"),
    )
    corroborated = _corroborated(*(_verdict(f.finding_id) for f in findings))
    llm = FakeLLM([_patch("s4:0")])
    result = propose_patches(ctx, findings, corroborated, ELIGIBLE, llm, options=_options())
    assert _asked_ids(llm) == ["s4:0"]
    assert result.not_asked == _counts((NotAsked.UNREADABLE_FILE, 4))


def test_a_patch_is_asked_for_without_a_manifest_and_without_a_test_surface(tmp_path: Path) -> None:
    for manifest in (None, Manifest()):
        llm = FakeLLM([_patch(ID)])
        result = propose_patches(
            _ctx(tmp_path, manifest=manifest),
            (_scanner(),),
            _corroborated(_verdict()),
            ELIGIBLE,
            llm,
            options=_options(),
        )
        assert len(llm.requests) == 1 == len(result.proposals)


def test_equal_arguments_and_equally_scripted_fakes_give_equal_results(tmp_path: Path) -> None:
    findings, corroborated = _confirmed(3)
    script = [
        _patch("s0:0"),
        MALFORMED_NOT_JSON,
        _patch("s1:0"),
        LLMError(LLMErrorKind.UNAVAILABLE),
    ]
    ctx = _ctx(tmp_path)
    first = propose_patches(
        ctx, findings, corroborated, ELIGIBLE, FakeLLM(script), options=_options()
    )
    second = propose_patches(
        ctx, findings, corroborated, ELIGIBLE, FakeLLM(script), options=_options()
    )
    assert first == second
    assert (len(first.proposals), first.asked, first.schema_retries) == (2, 3, 1)
    assert first.not_asked == _counts((NotAsked.NO_ANSWER, 1))
