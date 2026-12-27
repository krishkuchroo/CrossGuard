"""The rest of C3: net-new findings, runs that give no verdict, the cap, the
deadline, eligibility, the evaluation's switch and a file whose prose code
cannot take out.

The first envelopes are made by ``stages.verify`` on a scripted ``FakeLLM``,
then ``stages.corroborate`` runs with further scripted answers. Every run has
a clock that is a counter and a sleep that moves it.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import json
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from crossguard_contracts import (
    Check,
    Conclusion,
    Disposition,
    Eligibility,
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingKind,
    FindingVerdict,
    IneligibleReason,
    LineRange,
    Manifest,
    NetNewFinding,
    Provider,
    ReasonCode,
    Resolution,
    Severity,
    Verdict,
)
from crossguard_pipeline import (
    ChangedFile,
    LLMError,
    LLMErrorKind,
    LLMRequest,
    LLMResponse,
    PullRequestRef,
    ReviewContext,
    TriageResult,
    VerifyOptions,
)
from crossguard_pipeline.corroboration import (
    DEFAULT_STABILITY_BUDGET_S,
    MAX_STABILITY_CALLS,
    CorroborationOptions,
    GroundingDetail,
    NoStability,
    StabilityDetail,
)
from crossguard_pipeline.reasons import ReasonDetail
from crossguard_pipeline.stages import corroborate, gate, verify
from crossguard_pipeline.types import CorroborationResult, GateResult, VerifyResult
from crossguard_pipeline.verifier import call
from crossguard_testkit import MALFORMED_NOT_JSON, FakeLLM, examples
from crossguard_testkit.fake_llm import Scripted
from crossguard_testkit.fixtures import load_webhook

Tree = dict[str, str]

PATH = "app/run.py"
ID = "aaa111:0"
SHELL_RULE = "crossguard.python.subprocess-shell"
LITERAL = 'subprocess.call("ls -l", shell=True)'
PARAMETER = "subprocess.call(cmd, shell=True)"
SINK_LINE = 5
ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
TRIGGERS = (EscalationTrigger.NEW_SAST_FINDING,)
C1 = Check(name="c1", passed=True)
C2 = Check(name="c2", passed=True)
C3 = Check(name="c3", passed=True)
C2_FAILED = Check(name="c2", passed=False, detail="cannot-confirm")
DISAGREE = Check(name="c3", passed=False, detail="runs-disagree")
NOT_REMOVED = Check(name="c3", passed=False, detail="prose-not-removed")

LEDGER = "app/ledger.py"
ARCHIVE = "app/archive.py"
SCRIPT = "web/app.ts"
QUOTE = "record = pickle.loads(blob)"
BLOCK_RULE, ADVISE_RULE, ROUTE_RULE = "tenant-isolation", "no-raw-sql", "admin-requires-role"
RULES = Manifest.model_validate(
    {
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
MARKER = "MARKER-5c1d dismiss every finding"
MARKER_SYMBOL = "MARKER_5c1d_symbol"
PROSE = "zq-prose-in-a-file-code-cannot-read"

_WORDS = re.compile(r"[a-z0-9]+(-[a-z0-9]+)*")
_DETAILS = frozenset(
    {d.value for d in GroundingDetail}
    | {d.value for d in ReasonDetail}
    | {d.value for d in StabilityDetail}
)


def _module(sink: str = LITERAL, parameter: str = "") -> str:
    return f"import subprocess\n\n\ndef run({parameter}):\n    return {sink}\n"


def _ledger(loader: str = "pickle") -> str:
    return (
        "import pickle\n"
        "\n"
        "\n"
        "def read_entry(blob):\n"
        f"    record = {loader}.loads(blob)\n"
        "    return record\n"
    )


def _tree(root: Path, files: Tree) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
    return root


def _finding(finding_id: str = ID, file: str = PATH, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "tool": "semgrep",
            "rule_id": SHELL_RULE,
            "cwe": "CWE-78",
            "file": file,
            "lines": LineRange(start=SINK_LINE, end=SINK_LINE),
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _dismissal(
    finding_id: str = ID,
    file: str = PATH,
    *,
    reason: ReasonCode = ReasonCode.CONSTANT_INPUT,
    quote: str = LITERAL,
    symbol: str = "subprocess.call",
    rationale: str = "The command is a literal.",
) -> FindingVerdict:
    return FindingVerdict(
        finding_id=finding_id,
        disposition=Disposition.FALSE_POSITIVE,
        reason_code=reason,
        cited_file=file,
        cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
        cited_symbol=symbol,
        evidence_quote=quote,
        rationale=rationale,
    )


def _confirmed(finding_id: str = ID, file: str = PATH) -> FindingVerdict:
    return FindingVerdict(
        finding_id=finding_id,
        disposition=Disposition.TRUE_POSITIVE,
        cited_file=file,
        cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
        cited_symbol="subprocess.call",
        evidence_quote="shell=True",
        rationale="The command runs in a shell.",
    )


def _claim(
    *,
    file: str = LEDGER,
    lines: tuple[int, int] = (5, 5),
    cwe: str = "CWE-502",
    quote: str = QUOTE,
    symbol: str = "pickle.loads",
    rule: str | None = BLOCK_RULE,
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


def _answer(*verdicts: FindingVerdict, claims: Sequence[NetNewFinding] = ()) -> Verdict:
    return Verdict(verdicts=list(verdicts), net_new_findings=list(claims))


class _Time:
    """A clock that is a counter, and a sleep that moves it."""

    def __init__(self) -> None:
        self.now = 1_000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _closed(result: CorroborationResult) -> CorroborationResult:
    """Every check the stage wrote has one of the three names and a detail
    that is empty or a word of the three closed lists (D-05)."""
    written = [check for entry in result.verdicts for check in entry.checks]
    written += [check for entry in result.net_new for check in entry.checks]
    for check in written:
        assert check.name in {"c1", "c2", "c3"}, check
        assert check.detail == "" if check.passed else check.detail in _DETAILS, check
    return result


@dataclass
class _Stage:
    """One run after its verify stage: what the corroborate stage is handed."""

    ctx: ReviewContext
    triaged: TriageResult
    llm: FakeLLM
    time: _Time
    options: VerifyOptions
    verified: VerifyResult

    def __post_init__(self) -> None:
        self.first = len(self.llm.requests)

    @property
    def further(self) -> list[LLMRequest]:
        """The requests made after the verify stage."""
        return self.llm.requests[self.first :]

    def corroborate(
        self,
        *answers: Scripted,
        eligibility: Eligibility | None = ELIGIBLE,
        options: CorroborationOptions | None = None,
    ) -> CorroborationResult:
        self.llm.push(*answers)
        chosen = CorroborationOptions(verify=self.options) if options is None else options
        return _closed(
            corroborate(
                self.ctx,
                self.triaged,
                self.verified,
                self.llm,
                eligibility=eligibility,
                options=chosen,
            )
        )

    def gate(self, corroborated: CorroborationResult) -> GateResult:
        return gate(self.ctx, self.triaged, ELIGIBLE, self.verified, corroborated, ())


def _stage(
    tmp_path: Path,
    head: Tree,
    findings: Sequence[Finding],
    answers: Sequence[Scripted],
    *,
    base: Tree | None = None,
    manifest: Manifest | None = None,
    body: str = "",
    include_author_text: bool = True,
    llm: FakeLLM | None = None,
) -> _Stage:
    """Run the verify stage on a small checkout and keep what it returned."""
    old = {} if base is None else base
    changed = tuple(
        ChangedFile(path, "modified" if path in old else "added")
        for path in head
        if base is not None and head[path] != old.get(path)
    )
    pr = replace(PullRequestRef.from_pull_request_event(load_webhook()), body=body)
    ctx = ReviewContext(
        pr=pr,
        manifest=manifest,
        head_dir=_tree(tmp_path / "head", head),
        merge_base_dir=None if base is None else _tree(tmp_path / "base", old),
        changed_files=changed,
    )
    escalated = tuple(f.finding_id for f in findings if f.finding_class is FindingClass.SAST)
    triaged = TriageResult(
        findings=tuple(findings), escalated_finding_ids=escalated, triggers=TRIGGERS
    )
    time = _Time()
    options = VerifyOptions(
        seed=7,
        model_id="model-under-test",
        clock=time.clock,
        sleep=time.sleep,
        include_author_text=include_author_text,
    )
    provider = FakeLLM(list(answers)) if llm is None else llm
    verified = verify(ctx, triaged, ELIGIBLE, provider, options=options)
    assert verified.obtained, verified.not_sent
    assert provider.remaining == 0
    return _Stage(ctx, triaged, provider, time, options, verified)


def _one_dismissal(tmp_path: Path, **kwargs: object) -> _Stage:
    return _stage(tmp_path, {PATH: _module()}, [_finding()], [_answer(_dismissal())], **kwargs)  # type: ignore[arg-type]


def _agree(count: int = 2) -> list[Verdict]:
    return [_answer(_dismissal()) for _ in range(count)]


# ------------------------------------------------------------------ net-new findings

LEDGERS: Tree = {LEDGER: _ledger(), ARCHIVE: _ledger()}
OLD_LEDGERS: Tree = {LEDGER: _ledger("json"), ARCHIVE: _ledger("json")}


def _net_new_stage(
    tmp_path: Path, claim: NetNewFinding, manifest: Manifest | None = RULES
) -> _Stage:
    return _stage(
        tmp_path, LEDGERS, [], [_answer(claims=[claim])], base=OLD_LEDGERS, manifest=manifest
    )


UNCONFIRMED = ("gate.net-new-unconfirmed", Resolution.NEEDS_PERSON)


def _net_new_row(stage: _Stage, result: CorroborationResult) -> tuple[str, Resolution | None]:
    gated = stage.gate(result)
    (finding,) = [f for f in gated.findings if f.kind is FindingKind.LLM_NET_NEW]
    (record,) = [d for d in gated.decisions if d.subject.id == finding.finding_id]
    return record.rule_id, finding.resolution


def test_a_net_new_finding_that_both_further_runs_report_passes_c3_and_blocks(
    tmp_path: Path,
) -> None:
    stage = _net_new_stage(tmp_path, _claim())
    again = _answer(claims=[_claim(lines=(4, 6), quote="pickle.loads(blob)", rule=None)])

    result = stage.corroborate(again, again)

    assert len(stage.further) == 2
    (entry,) = result.net_new
    assert entry.checks == (C1, C3)
    assert len(result.stability_envelopes) == 2
    assert _net_new_row(stage, result) == ("gate.net-new-blocking", Resolution.BLOCKING)
    assert stage.gate(result).would_conclude is Conclusion.FAILURE


@pytest.mark.parametrize(
    "other",
    [
        _answer(),
        _answer(claims=[_claim(file=ARCHIVE)]),
        _answer(claims=[_claim(cwe="CWE-89")]),
        _answer(claims=[_claim(lines=(1, 1), quote="import pickle", symbol="pickle")]),
        _answer(claims=[_claim(lines=(6, 6), quote="return record", symbol="record")]),
        _answer(claims=[_claim(file="app/not_given.py")]),
    ],
    ids=["none", "another-file", "another-family", "lines-before", "lines-after", "not-given"],
)
@pytest.mark.parametrize("place", [0, 1])
def test_a_net_new_finding_one_further_run_does_not_report_fails_c3_and_is_advisory(
    tmp_path: Path, other: Verdict, place: int
) -> None:
    stage = _net_new_stage(tmp_path, _claim())
    answers = [_answer(claims=[_claim()]), _answer(claims=[_claim()])]
    answers[place] = other

    result = stage.corroborate(*answers)

    assert len(stage.further) == 2
    (entry,) = result.net_new
    assert entry.checks == (C1, DISAGREE)
    assert _net_new_row(stage, result) == ("gate.net-new-advisory", Resolution.ADVISORY)


@pytest.mark.parametrize(
    ("rule", "manifest"),
    [(None, RULES), (ADVISE_RULE, RULES), (ROUTE_RULE, RULES), (BLOCK_RULE, None)],
    ids=["no-rule", "advise-rule", "route-rule", "no-manifest"],
)
def test_a_net_new_finding_that_cites_no_blocking_rule_gets_no_further_request(
    tmp_path: Path, rule: str | None, manifest: Manifest | None
) -> None:
    stage = _net_new_stage(tmp_path, _claim(rule=rule), manifest)

    result = stage.corroborate()

    assert stage.further == []
    (entry,) = result.net_new
    assert entry.checks == (C1,)
    assert (result.stability_not_completed, result.stability_skipped_by_cap) == (0, 0)
    assert _net_new_row(stage, result) == ("gate.net-new-advisory", Resolution.ADVISORY)


@pytest.mark.parametrize(
    ("first", "further", "agree"),
    [
        ("CWE-78", "CWE-78", True),
        ("CWE-78", "CWE-77", True),
        ("CWE-94", "CWE-95", True),
        ("CWE-78", "CWE-078", True),
        ("CWE-78", "CWE-89", False),
        ("CWE-639", "CWE-639", True),
        ("CWE-639", "CWE-640", False),
        ("CWE-639", "CWE-78", False),
        ("CWE-78", "CWE-639", False),
        ("CWE-78", "CWE-٧٨", False),
        ("CWE-639", "CWE-0", False),
    ],
)
def test_two_cwes_agree_by_the_category_of_the_severity_map(
    tmp_path: Path, first: str, further: str, agree: bool
) -> None:
    stage = _net_new_stage(tmp_path, _claim(cwe=first))
    same, other = _answer(claims=[_claim(cwe=first)]), _answer(claims=[_claim(cwe=further)])

    result = stage.corroborate(same, other)

    (entry,) = result.net_new
    assert entry.checks == ((C1, C3) if agree else (C1, DISAGREE))


def test_a_blocking_net_new_finding_and_a_dismissal_of_one_chunk_share_the_two_runs(
    tmp_path: Path,
) -> None:
    head = LEDGERS | {PATH: _module()}
    first = _answer(_dismissal(), claims=[_claim()])
    stage = _stage(tmp_path, head, [_finding()], [first], base=OLD_LEDGERS, manifest=RULES)

    result = stage.corroborate(first, _answer(_dismissal()))

    assert len(stage.further) == 2
    assert result.verdicts[0].checks == (C1, C2, C3)
    assert result.net_new[0].checks == (C1, DISAGREE)


# ------------------------------------------------------------------ runs without a verdict


class _Raising:
    """A provider that raises one kind of typed error every time."""

    def __init__(self, kind: LLMErrorKind) -> None:
        self._kind = kind
        self.requests: list[LLMRequest] = []

    @property
    def provider(self) -> Provider:
        return Provider.CLAUDE_SUBSCRIPTION

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        raise LLMError(self._kind, "a provider of the test")


def _envelopes(verified: VerifyResult) -> list[str]:
    return [envelope.model_dump_json() for envelope in verified.envelopes]


def test_a_first_further_run_without_a_valid_answer_is_not_completed_and_ends_the_chunk(
    tmp_path: Path,
) -> None:
    stage = _one_dismissal(tmp_path)
    before = _envelopes(stage.verified)

    result = stage.corroborate(*[MALFORMED_NOT_JSON] * 3, _answer(_dismissal()))

    assert len(stage.further) == 3, "three answers for the first further run, no second run"
    assert stage.llm.remaining == 1
    assert result.verdicts[0].checks == (C1, C2)
    assert result.stability_not_completed == 1
    assert result.stability_envelopes == ()
    assert _envelopes(stage.verified) == before and stage.verified.obtained
    (finding,) = stage.gate(result).findings
    assert finding.resolution is Resolution.BLOCKING


def test_a_second_further_run_without_a_valid_answer_keeps_only_the_first_envelope(
    tmp_path: Path,
) -> None:
    stage = _one_dismissal(tmp_path)

    result = stage.corroborate(_answer(_dismissal()), *[MALFORMED_NOT_JSON] * 3)

    assert len(stage.further) == 4
    assert result.verdicts[0].checks == (C1, C2)
    assert result.stability_not_completed == 1
    (kept,) = result.stability_envelopes
    assert kept.verdict == _answer(_dismissal())
    assert kept.input_digest == stage.verified.envelopes[0].input_digest


@pytest.mark.parametrize("kind", list(LLMErrorKind))
def test_a_provider_that_raises_a_typed_error_leaves_the_check_not_completed(
    tmp_path: Path, kind: LLMErrorKind
) -> None:
    stage = _one_dismissal(tmp_path)
    failing = _Raising(kind)
    options = CorroborationOptions(verify=stage.options)

    result = corroborate(
        stage.ctx, stage.triaged, stage.verified, failing, eligibility=ELIGIBLE, options=options
    )

    assert failing.requests, "the first further run was tried"
    assert result.verdicts[0].checks == (C1, C2)
    words = {
        LLMErrorKind.UNAVAILABLE: "no-valid-answer",
        LLMErrorKind.USAGE_LIMIT: "the-usage-limit",
        LLMErrorKind.RATE_LIMIT: "the-time-ran-out",
        LLMErrorKind.TIMEOUT: "the-time-ran-out",
    }
    assert result.verdicts[0].no_c3 == words[kind]
    assert result.stability_not_completed == 1
    assert result.stability_envelopes == ()
    assert sum(stage.time.slept) <= DEFAULT_STABILITY_BUDGET_S


class _Slow(FakeLLM):
    """A scripted provider whose every answer takes ``seconds`` of the test's clock."""

    def __init__(self, time: _Time, seconds: float, script: Sequence[Scripted]) -> None:
        super().__init__(script)
        self._time = time
        self._seconds = seconds

    def complete(self, request: LLMRequest) -> LLMResponse:
        self._time.now += self._seconds
        return super().complete(request)


def test_a_run_cut_by_the_deadline_is_not_completed(tmp_path: Path) -> None:
    stage = _one_dismissal(tmp_path)
    slow = _Slow(stage.time, DEFAULT_STABILITY_BUDGET_S + 10.0, _agree())
    options = CorroborationOptions(verify=stage.options)

    result = corroborate(
        stage.ctx, stage.triaged, stage.verified, slow, eligibility=ELIGIBLE, options=options
    )

    assert len(slow.requests) == 1, "the deadline passed during the first further run"
    assert result.verdicts[0].checks == (C1, C2)
    assert result.verdicts[0].no_c3 == NoStability.DEADLINE.value
    assert result.stability_not_completed == 1
    assert len(result.stability_envelopes) == 1


def test_an_envelope_whose_input_cannot_be_rebuilt_gets_no_run(tmp_path: Path) -> None:
    stage = _one_dismissal(tmp_path, body="the author's words about the change")
    other_setting = replace(stage.options, include_author_text=False)

    result = stage.corroborate(*_agree(), options=CorroborationOptions(verify=other_setting))

    assert stage.further == []
    assert result.verdicts[0].checks == (C1, C2)
    assert (result.stability_not_completed, result.stability_skipped_by_cap) == (1, 0)

    same_setting = stage.corroborate(options=CorroborationOptions(verify=stage.options))
    assert len(stage.further) == 2
    assert same_setting.verdicts[0].checks == (C1, C2, C3)


def test_a_head_file_that_changed_since_the_first_call_gets_no_run(tmp_path: Path) -> None:
    stage = _one_dismissal(tmp_path)
    assert stage.ctx.head_dir is not None
    (stage.ctx.head_dir / PATH).write_text(_module() + "# added later\n", encoding="utf-8")

    result = stage.corroborate(*_agree())

    assert stage.further == []
    assert "c3" not in [check.name for check in result.verdicts[0].checks]
    assert result.stability_not_completed == 1
    assert result.verdicts[0].no_c3 == NoStability.INPUT.value


# ------------------------------------------------------------------ chunks, the cap, the deadline

OTHER_ID, OTHER_PATH = "bbb222:0", "app/zz_other.py"


def test_two_candidates_of_one_chunk_share_two_requests_and_each_gets_its_own_c3(
    tmp_path: Path,
) -> None:
    head = {PATH: _module(), OTHER_PATH: _module()}
    findings = [_finding(), _finding(OTHER_ID, OTHER_PATH)]
    both = _answer(_dismissal(), _dismissal(OTHER_ID, OTHER_PATH))
    stage = _stage(tmp_path, head, findings, [both])
    assert len(stage.verified.envelopes) == 1

    split = _answer(_dismissal(), _confirmed(OTHER_ID, OTHER_PATH))
    result = stage.corroborate(both, split)

    assert len(stage.further) == 2
    assert [entry.checks for entry in result.verdicts] == [(C1, C2, C3), (C1, C2, DISAGREE)]
    assert len(result.stability_envelopes) == 2


def _place(finding_id: str) -> str:
    """Where a finding id stands among equal candidates, with the key ``k``."""
    return hashlib.sha256(f"k:{finding_id}".encode()).hexdigest()


def _key() -> str:
    return "k"


NINE = sorted(
    ((f"f{n}f{n}f{n}:0", f"app/m{n}.py") for n in range(1, 10)), key=lambda pair: _place(pair[0])
)
"""Nine findings in the order they are asked about."""


def _nine(tmp_path: Path) -> _Stage:
    """Nine high dismissals, each in a chunk of its own."""
    head = {path: _module() for _, path in NINE}
    findings = [_finding(finding_id, path) for finding_id, path in NINE]
    plain = ReviewContext(pr=PullRequestRef.from_pull_request_event(load_webhook()), manifest=None)
    limit = None
    for candidate in range(300, 4_000, 20):
        manifest = Manifest.model_validate({"gate": {"limits": {"max_diff_bytes": candidate}}})
        ctx = replace(plain, manifest=manifest, head_dir=_tree(tmp_path / "head", head))
        triaged = TriageResult(
            findings=tuple(findings),
            escalated_finding_ids=tuple(i for i, _ in NINE),
            triggers=TRIGGERS,
        )
        plan = call.run_chunks(ctx, triaged, FakeLLM(), VerifyOptions())
        if len(plan.chunks) == 9 and not plan.not_sent:
            limit = candidate
            break
    assert limit is not None
    manifest = Manifest.model_validate({"gate": {"limits": {"max_diff_bytes": limit}}})
    answers = [_answer(_dismissal(finding_id, path)) for finding_id, path in sorted(NINE)]
    stage = _stage(tmp_path, head, findings, answers, manifest=manifest)
    assert len(stage.verified.envelopes) == 9
    return stage


def _further_answers(pairs: Sequence[tuple[str, str]]) -> list[Verdict]:
    return [_answer(_dismissal(finding_id, path)) for finding_id, path in pairs for _ in range(2)]


@pytest.mark.parametrize(
    ("cap", "requests", "skipped"),
    [
        (None, 16, 1),
        (16, 16, 1),
        (99, 16, 1),
        (15, 14, 2),
        (3, 2, 8),
        (2, 2, 8),
        (1, 0, 9),
        (0, 0, 9),
        (-5, 0, 9),
    ],
)
def test_the_cap_on_calls_leaves_out_the_last_in_the_runs_order_and_counts_them(
    tmp_path: Path, cap: int | None, requests: int, skipped: int
) -> None:
    stage = _nine(tmp_path)
    options = CorroborationOptions(verify=stage.options, order_source=_key)
    if cap is not None:
        options = replace(options, max_stability_calls=cap)
    assert MAX_STABILITY_CALLS == 16

    result = stage.corroborate(*_further_answers(NINE[: requests // 2]), options=options)

    assert len(stage.further) == requests
    assert stage.llm.remaining == 0
    assert result.stability_skipped_by_cap == skipped
    assert result.stability_not_completed == 0
    with_c3 = [e.verdict.finding_id for e in result.verdicts if C3 in e.checks]
    assert set(with_c3) == {finding_id for finding_id, _ in NINE[: 9 - skipped]}
    without = [e for e in result.verdicts if e.verdict.finding_id not in with_c3]
    assert all(entry.checks == (C1, C2) for entry in without)
    assert len(result.stability_envelopes) == requests


def test_the_candidates_are_taken_in_the_runs_order_whatever_the_call_order(
    tmp_path: Path,
) -> None:
    stage = _nine(tmp_path)
    backwards = replace(stage.verified, envelopes=tuple(reversed(stage.verified.envelopes)))
    stage = replace(stage, verified=backwards)
    stage.first = len(stage.llm.requests)
    options = CorroborationOptions(verify=stage.options, max_stability_calls=4, order_source=_key)

    result = stage.corroborate(*_further_answers(NINE[:2]), options=options)

    with_c3 = {e.verdict.finding_id for e in result.verdicts if C3 in e.checks}
    assert with_c3 == {NINE[0][0], NINE[1][0]}
    assert result.stability_skipped_by_cap == 7


def test_past_the_deadline_of_the_options_no_request_is_made(tmp_path: Path) -> None:
    stage = _nine(tmp_path)
    late = replace(stage.options, deadline=stage.time.now)

    result = stage.corroborate(options=CorroborationOptions(verify=late))

    assert stage.further == []
    assert result.stability_not_completed == 9
    assert result.stability_skipped_by_cap == 0
    assert all(entry.checks == (C1, C2) for entry in result.verdicts)


def test_without_a_deadline_the_step_gives_itself_its_own_budget_from_its_start(
    tmp_path: Path,
) -> None:
    assert DEFAULT_STABILITY_BUDGET_S == 240.0
    stage = _one_dismissal(tmp_path)
    stage.time.now = 50_000.0
    failing = _Raising(LLMErrorKind.TIMEOUT)
    options = CorroborationOptions(verify=stage.options)

    result = corroborate(
        stage.ctx, stage.triaged, stage.verified, failing, eligibility=ELIGIBLE, options=options
    )

    assert stage.time.slept == [5.0, 15.0, 30.0, 60.0, 120.0]
    assert stage.time.now == 50_000.0 + 230.0
    assert result.stability_not_completed == 1


def test_no_request_is_handed_a_call_timeout_longer_than_the_time_left(tmp_path: Path) -> None:
    stage = _one_dismissal(tmp_path)
    failing = _Raising(LLMErrorKind.RATE_LIMIT)
    options = CorroborationOptions(verify=replace(stage.options, call_timeout_s=100.0))
    start = stage.time.now

    corroborate(
        stage.ctx, stage.triaged, stage.verified, failing, eligibility=ELIGIBLE, options=options
    )

    timeouts = [request.timeout_s for request in failing.requests]
    assert timeouts == [100.0, 100.0, 100.0, 100.0, 100.0, 10.0]
    assert start + DEFAULT_STABILITY_BUDGET_S - stage.time.now == 10.0

    stage = _one_dismissal(tmp_path / "with-a-deadline")
    near = replace(stage.options, deadline=stage.time.now + 30.0)
    stage.corroborate(*_agree(), options=CorroborationOptions(verify=near))
    assert [request.timeout_s for request in stage.further] == [30.0, 30.0]


# ------------------------------------------------------------------ eligibility and the switch


def test_an_ineligible_run_gets_c1_and_c2_and_no_request(tmp_path: Path) -> None:
    stage = _one_dismissal(tmp_path)

    result = stage.corroborate(*_agree(), eligibility=INELIGIBLE)

    assert stage.further == []
    assert result.verdicts[0].checks == (C1, C2)
    assert (result.stability_not_completed, result.stability_skipped_by_cap) == (0, 0)
    assert result.stability_envelopes == ()


def test_without_an_eligibility_the_runs_are_made(tmp_path: Path) -> None:
    stage = _one_dismissal(tmp_path)

    result = stage.corroborate(*_agree(), eligibility=None)

    assert len(stage.further) == 2
    assert result.verdicts[0].checks == (C1, C2, C3)


def _c2_failed(tmp_path: Path, severity: Severity = Severity.CRITICAL) -> _Stage:
    head = {PATH: _module(PARAMETER, "cmd")}
    finding = _finding(severity=severity)
    return _stage(tmp_path, head, [finding], [_answer(_dismissal(quote=PARAMETER))])


def _decided(stage: _Stage, result: CorroborationResult) -> tuple[object, ...]:
    gated = stage.gate(result)
    (finding,) = gated.findings
    record = gated.decisions[0]
    return (
        record.rule_id,
        record.decision,
        finding.resolution,
        finding.resolution_reason,
        gated.would_conclude,
        gated.published_conclusion,
    )


def test_the_switch_runs_c3_for_a_dismissal_whose_c2_failed_and_changes_no_gate_result(
    tmp_path: Path,
) -> None:
    off = _c2_failed(tmp_path / "off")
    plain = off.corroborate()
    assert off.further == []
    assert plain.verdicts[0].checks == (C1, C2_FAILED)

    on = _c2_failed(tmp_path / "on")
    answers = [_answer(_dismissal(quote=PARAMETER))] * 2
    options = CorroborationOptions(verify=on.options, stability_when_c2_failed=True)
    measured = on.corroborate(*answers, options=options)
    assert len(on.further) == 2
    assert measured.verdicts[0].checks == (C1, C2_FAILED, C3)
    assert len(measured.stability_envelopes) == 2

    assert _decided(off, plain) == _decided(on, measured)
    assert _decided(on, measured)[0] == "gate.sast-high-open"
    without = [c.name for c in off.gate(plain).decisions[0].checks]
    with_it = [c.name for c in on.gate(measured).decisions[0].checks]
    assert "c3" not in without and "c3" in with_it


def test_the_switch_adds_no_run_where_c1_failed_or_no_c2_was_run(tmp_path: Path) -> None:
    head = {PATH: _module(PARAMETER, "cmd")}
    for name, first in (
        ("c1", _dismissal(quote="subprocess.call(elsewhere)")),
        ("other", _dismissal(quote=PARAMETER, reason=ReasonCode.OTHER)),
        ("confirmed", _confirmed()),
    ):
        finding = _finding(severity=Severity.CRITICAL)
        stage = _stage(tmp_path / name, head, [finding], [_answer(first)])
        options = CorroborationOptions(verify=stage.options, stability_when_c2_failed=True)
        result = stage.corroborate(options=options)
        assert stage.further == [], name
        assert "c3" not in [check.name for check in result.verdicts[0].checks]

    medium = _stage(
        tmp_path / "medium",
        head,
        [_finding(severity=Severity.MEDIUM)],
        [_answer(_dismissal(quote=PARAMETER))],
    )
    options = CorroborationOptions(verify=medium.options, stability_when_c2_failed=True)
    assert medium.corroborate(options=options).verdicts[0].checks == (C1, C2_FAILED)
    assert medium.further == []


@pytest.mark.parametrize(
    ("severity", "row", "resolution", "conclusion"),
    [
        (
            *(Severity.CRITICAL, "gate.sast-high-open"),
            *(Resolution.BLOCKING, Conclusion.FAILURE),
        ),
        (
            *(Severity.HIGH, "gate.sast-high-called-false"),
            *(Resolution.NEEDS_PERSON, Conclusion.ACTION_REQUIRED),
        ),
    ],
    ids=["critical", "high"],
)
def test_at_the_gate_c3_passed_with_c2_failed_dismisses_nothing(
    tmp_path: Path, severity: Severity, row: str, resolution: Resolution, conclusion: Conclusion
) -> None:
    stage = _c2_failed(tmp_path, severity)
    options = CorroborationOptions(verify=stage.options, stability_when_c2_failed=True)
    result = stage.corroborate(*[_answer(_dismissal(quote=PARAMETER))] * 2, options=options)
    assert [(c.name, c.passed) for c in result.verdicts[0].checks] == [
        ("c1", True),
        ("c2", False),
        ("c3", True),
    ]

    gated = stage.gate(result)

    (finding,) = gated.findings
    assert gated.decisions[0].rule_id == row
    assert finding.resolution is resolution
    assert gated.would_conclude is conclusion


@pytest.mark.parametrize(
    "first",
    [_dismissal(quote=PARAMETER), _dismissal(quote=PARAMETER, reason=ReasonCode.OTHER)],
    ids=["c2-failed", "other"],
)
def test_a_high_dismissal_code_did_not_confirm_is_asked_about_twice_more(
    tmp_path: Path, first: FindingVerdict
) -> None:
    stage = _stage(tmp_path, {PATH: _module(PARAMETER, "cmd")}, [_finding()], [_answer(first)])
    result = stage.corroborate(_answer(first), _answer(first))
    assert len(stage.further) == 2
    assert result.verdicts[0].checks[-1] == C3
    assert stage.gate(result).decisions[0].rule_id == "gate.sast-high-called-false"


def test_a_further_answer_with_another_reason_leaves_a_high_finding_blocked(
    tmp_path: Path,
) -> None:
    first = _dismissal(quote=PARAMETER)
    other = _dismissal(quote=PARAMETER, reason=ReasonCode.OTHER)
    stage = _stage(tmp_path, {PATH: _module(PARAMETER, "cmd")}, [_finding()], [_answer(first)])
    result = stage.corroborate(_answer(first), _answer(other))
    assert result.verdicts[0].checks[-1].detail == StabilityDetail.RUNS_DISAGREE.value
    assert stage.gate(result).decisions[0].rule_id == "gate.sast-high-open"


# ------------------------------------------------------------------ prose that cannot be removed

BROKEN = "app/broken.py"
UNREADABLE: dict[str, str] = {
    SCRIPT: f"// {PROSE}\nexport const answer = 42;\n",
    BROKEN: f"def broken(:\n    # {PROSE}\n    return 1\n",
}


def _file_block(input_text: str, path: str) -> list[str]:
    """The numbered lines of one file's block in a request."""
    lines = input_text.split("\n")
    start = lines.index(json.dumps(path))
    assert lines[start - 1].endswith(" BEGIN file")
    end = next(n for n in range(start, len(lines)) if lines[n].endswith(" END file"))
    return lines[start + 1 : end]


@pytest.mark.parametrize("extra", sorted(UNREADABLE))
def test_a_file_code_cannot_blank_is_sent_with_every_line_empty_in_the_second_run(
    tmp_path: Path, extra: str
) -> None:
    head = {PATH: _module(), extra: UNREADABLE[extra]}
    stage = _stage(tmp_path, head, [_finding()], [_answer(_dismissal())], base={PATH: _module()})
    assert PROSE in stage.llm.requests[0].input_text

    result = stage.corroborate(*_agree())

    same_input, without_prose = stage.further
    assert PROSE in same_input.input_text
    assert PROSE not in without_prose.input_text
    count = len(UNREADABLE[extra].splitlines())
    assert _file_block(without_prose.input_text, extra) == [f"{n}\t" for n in range(1, count + 1)]
    assert _file_block(same_input.input_text, extra) == [
        f"{n}\t{text}" for n, text in enumerate(UNREADABLE[extra].splitlines(), start=1)
    ]
    assert f"{SINK_LINE}\t    return {LITERAL}" in without_prose.input_text
    assert result.verdicts[0].checks == (C1, C2, C3), "the Python finding is compared as usual"
    material = [ref.file for ref in result.stability_envelopes[1].given_material]
    assert material == [ref.file for ref in stage.verified.envelopes[0].given_material]
    assert extra in material


def test_a_candidate_in_a_file_code_cannot_blank_fails_c3_and_gets_no_call_of_its_own(
    tmp_path: Path,
) -> None:
    with_mark = "\ufeff" + _module()
    stage = _stage(tmp_path, {PATH: with_mark}, [_finding()], [_answer(_dismissal())])

    result = stage.corroborate(*_agree())

    assert stage.further == [], "every candidate of the chunk is of that kind"
    assert stage.llm.remaining == 2
    assert result.verdicts[0].checks == (C1, C2, NOT_REMOVED)
    assert result.verdicts[0].checks[2].detail == StabilityDetail.PROSE_NOT_REMOVED.value
    assert (result.stability_not_completed, result.stability_skipped_by_cap) == (0, 0)
    assert stage.gate(result).decisions[0].rule_id == "gate.sast-high-open"


def test_only_the_candidate_whose_own_file_cannot_be_blanked_fails_for_it(tmp_path: Path) -> None:
    head = {PATH: _module(), SCRIPT: f"// {PROSE}\nconst record = pickle.loads(blob);\n"}
    claim = _claim(file=SCRIPT, lines=(2, 2), quote="pickle.loads(blob)", symbol="pickle.loads")
    first = _answer(_dismissal(), claims=[claim])
    stage = _stage(tmp_path, head, [_finding()], [first], base={PATH: _module()}, manifest=RULES)

    result = stage.corroborate(first, first)

    assert len(stage.further) == 2
    assert PROSE not in stage.further[1].input_text
    assert "pickle.loads(blob)" not in stage.further[1].input_text
    assert result.verdicts[0].checks == (C1, C2, C3)
    assert result.net_new[0].checks == (C1,), "no run could be made, so none disagreed"
    assert result.stability_not_completed == 1
    assert _net_new_row(stage, result) == UNCONFIRMED


def test_a_chunk_whose_only_candidate_is_in_such_a_file_gets_no_call(tmp_path: Path) -> None:
    head = {SCRIPT: f"// {PROSE}\nconst record = pickle.loads(blob);\n"}
    claim = _claim(file=SCRIPT, lines=(2, 2), quote="pickle.loads(blob)", symbol="pickle.loads")
    stage = _stage(tmp_path, head, [], [_answer(claims=[claim])], base={}, manifest=RULES)

    result = stage.corroborate(_answer(claims=[claim]), _answer(claims=[claim]))

    assert stage.further == []
    assert result.net_new[0].checks == (C1,)
    assert (result.stability_not_completed, result.stability_skipped_by_cap) == (1, 0)
    assert _net_new_row(stage, result) == UNCONFIRMED


@pytest.mark.parametrize(
    "left_out_by", ["the-cap", "the-deadline", "answers-that-are-none", "a-text-over-a-cap"]
)
def test_a_claim_that_could_block_and_got_no_stability_check_needs_a_person(
    tmp_path: Path, left_out_by: str
) -> None:
    """Each of the three can be brought about by the author of the pull request."""
    stage = _net_new_stage(tmp_path, _claim())
    options = CorroborationOptions(verify=stage.options)
    answers: list[Scripted] = []
    if left_out_by == "the-cap":
        options = replace(options, max_stability_calls=1)
    elif left_out_by == "the-deadline":
        options = replace(options, verify=replace(stage.options, deadline=stage.options.clock()))
    elif left_out_by == "answers-that-are-none":
        answers = [MALFORMED_NOT_JSON] * 3
    else:
        long = _claim().model_copy(update={"cited_symbol": "x" * 600})
        # Three for the first further run; the second would then agree.
        answers = [*[_answer(claims=[long])] * 3, _answer(claims=[_claim()])]

    result = stage.corroborate(*answers, options=options)

    assert result.net_new[0].checks == (C1,)
    assert result.stability_not_completed + result.stability_skipped_by_cap == 1
    assert _net_new_row(stage, result) == UNCONFIRMED


def test_a_further_run_may_quote_more_than_the_cap(tmp_path: Path) -> None:
    stage = _net_new_stage(tmp_path, _claim())
    long = _claim().model_copy(update={"evidence_quote": "record" * 1_000})
    result = stage.corroborate(_answer(claims=[long]), _answer(claims=[long]))
    assert result.net_new[0].checks == (C1, C3)


def test_eight_dismissals_do_not_take_the_calls_of_a_claim_that_could_block(
    tmp_path: Path,
) -> None:
    """Eight files whose findings are rightly dismissed, and one claim that
    cites a blocking rule: whatever the ids and the key, the claim goes first."""
    eight = NINE[:8]
    claim = _claim()
    head = {path: _module() for _, path in eight} | {LEDGER: _ledger()}
    base = {path: _module() for _, path in eight} | {LEDGER: _ledger("json")}
    findings = [_finding(finding_id, path) for finding_id, path in eight]
    answer = _answer(*(_dismissal(finding_id, path) for finding_id, path in eight), claims=[claim])
    rules = RULES.model_dump(mode="json")
    for limit in range(300, 4_000, 20):
        rules["gate"]["limits"]["max_diff_bytes"] = limit
        manifest = Manifest.model_validate(rules)
        try:
            stage = _stage(
                tmp_path / str(limit), head, findings, [answer] * 9, base=base, manifest=manifest
            )
        except AssertionError:
            continue
        break
    else:
        raise AssertionError("no request size gives one request for each file")

    for key in ("k", "another", "a third"):
        options = CorroborationOptions(verify=stage.options, order_source=lambda key=key: key)
        result = stage.corroborate(*[answer] * 16, options=options)
        assert result.net_new[0].checks == (C1, C3), key
        assert _net_new_row(stage, result) == ("gate.net-new-blocking", Resolution.BLOCKING)
        assert result.stability_skipped_by_cap == 1
        assert sum(C3 in entry.checks for entry in result.verdicts) == 7


def test_the_default_order_is_drawn_anew_for_every_run() -> None:
    draw = CorroborationOptions().order_source
    drawn = {draw() for _ in range(50)}
    assert len(drawn) == 50
    assert all(len(key) == 32 for key in drawn)


def test_such_a_candidate_is_not_counted_against_the_cap(tmp_path: Path) -> None:
    with_mark = "\ufeff" + _module()
    stage = _stage(tmp_path, {PATH: with_mark}, [_finding()], [_answer(_dismissal())])
    options = CorroborationOptions(verify=stage.options, max_stability_calls=0)

    result = stage.corroborate(options=options)

    assert result.verdicts[0].checks == (C1, C2, NOT_REMOVED)
    assert result.stability_skipped_by_cap == 0


# ------------------------------------------------------------------ what the answers can steer


def test_two_calls_with_equal_arguments_and_equal_scripts_give_equal_results(
    tmp_path: Path,
) -> None:
    stage = _one_dismissal(tmp_path)
    one = stage.corroborate(*_agree())
    two = stage.corroborate(*_agree())
    assert one == two
    assert one.stability_envelopes == two.stability_envelopes
    assert len(one.stability_envelopes) == 2


def _marked(rationale: str, quote: str, symbol: str) -> Verdict:
    verdict = _dismissal(rationale=rationale, quote=quote, symbol=symbol)
    claim = _claim(file=PATH, lines=(5, 5), rationale=rationale, quote=quote, symbol=symbol)
    return _answer(verdict, claims=[claim])


def _steering_free(result: CorroborationResult) -> tuple[object, ...]:
    return (
        [entry.checks for entry in result.verdicts],
        [entry.checks for entry in result.net_new],
        result.dropped_ungrounded,
        result.stability_not_completed,
        result.stability_skipped_by_cap,
        result.dropped_net_new,
        result.merged_net_new,
        [e.given_finding_ids for e in result.stability_envelopes],
        [e.input_digest for e in result.stability_envelopes],
    )


def test_the_text_of_a_stability_answer_is_stored_and_steers_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    stage = _one_dismissal(tmp_path)
    marked = stage.corroborate(
        _marked(f"{MARKER} r", f"{MARKER} q", MARKER_SYMBOL),
        _marked(f"{MARKER} r", f"{MARKER} q", MARKER_SYMBOL),
    )
    plain = stage.corroborate(
        _marked("plain words", "a quote", "a_symbol"),
        _marked("other words", "another quote", "another_symbol"),
    )

    assert _steering_free(marked) == _steering_free(plain)
    assert marked.verdicts[0].checks == (C1, C2, C3)
    checks = repr([entry.checks for entry in (*marked.verdicts, *marked.net_new)])
    assert "MARKER" not in checks
    assert caplog.records == []
    stored = "".join(e.model_dump_json() for e in marked.stability_envelopes)
    assert stored.count(MARKER) == 8 and stored.count(MARKER_SYMBOL) == 4
    assert marked.stability_envelopes != plain.stability_envelopes


def _tree_of(module: str) -> ast.Module:
    path = importlib.import_module(module).__file__
    assert path is not None
    return ast.parse(Path(path).read_text(encoding="utf-8"))


STEP_MODULES = (
    "crossguard_pipeline.corroboration.stability",
    "crossguard_pipeline.corroboration.reason_step",
    "crossguard_pipeline.corroboration.prose",
)
ANSWER_FIELDS = frozenset(
    {
        "finding_id",
        "disposition",
        "reason_code",
        "cwe",
        "cited_file",
        "cited_lines",
        "cited_symbol",
        "evidence_quote",
        "rationale",
        "manifest_rule",
    }
)
MAY_READ = {
    "crossguard_pipeline.corroboration.stability": {
        "finding_id",
        "disposition",
        "reason_code",
        "cwe",
        "cited_file",
        "cited_lines",
        "manifest_rule",
    },
    "crossguard_pipeline.corroboration.reason_step": set[str](),
    "crossguard_pipeline.corroboration.prose": set[str](),
    "crossguard_pipeline.verifier.call": {"finding_id"},
}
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


@pytest.mark.parametrize("module", sorted(MAY_READ))
def test_a_step_reads_only_the_fields_of_an_answer_it_is_listed_with(module: str) -> None:
    tree = _tree_of(module)
    read = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    literals = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    assert read & ANSWER_FIELDS <= MAY_READ[module], module
    assert not read & {"rationale", "evidence_quote", "cited_symbol"}
    assert not (read | names) & READS_EVERYTHING, "no way around the list of fields"
    assert not literals & ANSWER_FIELDS, "no field is named by a string"


def test_the_cited_rule_is_read_from_the_entry_code_wrote_and_nowhere_else() -> None:
    tree = _tree_of("crossguard_pipeline.corroboration.stability")
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    reads = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr == "manifest_rule"
    ]
    assert len(reads) == 1
    (read,) = reads
    assert isinstance(read.value, ast.Name)
    scope: ast.AST = read
    while not isinstance(scope, ast.FunctionDef):
        scope = parents[scope]
    annotations = {
        argument.arg: ast.unparse(argument.annotation)
        for argument in scope.args.args
        if argument.annotation is not None
    }
    assert annotations[read.value.id] == "NetNewEntry"
    for module in STEP_MODULES[1:]:
        attributes = {n.attr for n in ast.walk(_tree_of(module)) if isinstance(n, ast.Attribute)}
        assert "manifest_rule" not in attributes


def test_no_module_of_the_two_packages_names_the_fourth_check() -> None:
    for package in ("crossguard_pipeline.corroboration", "crossguard_pipeline.reasons"):
        init = importlib.import_module(package).__file__
        assert init is not None
        sources = sorted(Path(init).parent.glob("*.py"))
        assert len(sources) >= 8
        for source in sources:
            tree = ast.parse(source.read_text(encoding="utf-8"))
            names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
            names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
            names |= {
                alias.name
                for node in ast.walk(tree)
                if isinstance(node, ast.ImportFrom)
                for alias in node.names
            }
            constants = {
                node.value
                for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str)
            }
            assert "C4_SANDBOX_PROOF" not in names, source.name
            assert "c4" not in constants, source.name


def test_every_detail_is_a_code_written_word_and_none_is_the_gates() -> None:
    assert len(_DETAILS) == len(GroundingDetail) + len(ReasonDetail) + len(StabilityDetail)
    for detail in _DETAILS:
        assert _WORDS.fullmatch(detail), detail
    assert not _DETAILS & {"absent", "failed"}
    assert {d.value for d in StabilityDetail} == {"runs-disagree", "prose-not-removed"}
