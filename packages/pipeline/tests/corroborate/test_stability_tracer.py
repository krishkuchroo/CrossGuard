"""One high dismissal from the model's answer through C1, C2 and the two
stability runs to the gate, on the request path both model stages share.

The first envelope is made by ``stages.verify`` on a scripted ``FakeLLM``;
then ``stages.corroborate``; then ``stages.gate``. Every run has a clock that
is a counter and a sleep that moves it.
"""

from __future__ import annotations

import ast
import importlib
import re
import secrets
from dataclasses import replace
from pathlib import Path

import pytest

from crossguard_contracts import (
    Check,
    Disposition,
    Eligibility,
    EscalationTrigger,
    Finding,
    FindingClass,
    FindingVerdict,
    IneligibleReason,
    LineRange,
    Manifest,
    MaterialRef,
    Provider,
    ReasonCode,
    Resolution,
    Severity,
    Verdict,
    VerdictEnvelope,
)
from crossguard_pipeline import PullRequestRef, ReviewContext, TriageResult, VerifyOptions
from crossguard_pipeline.conformance.pytree import PythonTree
from crossguard_pipeline.corroboration import (
    CorroborationOptions,
    StabilityDetail,
    reason_step,
    stability_step,
)
from crossguard_pipeline.ports import LLMProvider
from crossguard_pipeline.stages import corroborate, gate, verify
from crossguard_pipeline.types import CorroborationResult, GateResult, VerifyResult
from crossguard_pipeline.verifier import PROMPT_VERSION, SYSTEM_PROMPT, InputParts, call
from crossguard_pipeline.verifier.call import ChunkAnswer
from crossguard_testkit import FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

ID = "aaa111:0"
PATH = "app/run.py"
SHELL_RULE = "crossguard.python.subprocess-shell"
ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
TRIGGERS = (EscalationTrigger.NEW_SAST_FINDING,)

EOL = "zq-eol-comment-marker"
OWN = "zq-own-line-comment-marker"
MOD = "zq-module-docstring-marker"
FUNC = "zq-function-docstring-marker"
BODY = "zq-pull-request-body-marker"
COMMIT = "zq-commit-message-marker"
IDENT = "zq_identifier_marker"
STRING = "zq-string-literal-marker"

LITERAL_CALL = f'subprocess.call("ls {STRING}", shell=True)'
PARAMETER_CALL = "subprocess.call(cmd, shell=True)"
SINK_LINE = 9
C1 = Check(name="c1", passed=True)
C2 = Check(name="c2", passed=True)
C3 = Check(name="c3", passed=True)
_BEGIN = re.compile(r"^([0-9a-f]{32}) BEGIN ", re.MULTILINE)


def _source(sink: str = LITERAL_CALL, parameter: str = "") -> str:
    return (
        f'"""{MOD} of the module."""\n'
        "import subprocess\n"
        "\n"
        f"# {OWN} on a line of its own\n"
        "\n"
        "\n"
        f"def run_{IDENT}({parameter}):\n"
        f'    """{FUNC} of the function."""\n'
        f"    return {sink}  # {EOL}\n"
    )


def _finding(finding_id: str = ID, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "tool": "semgrep",
            "rule_id": SHELL_RULE,
            "cwe": "CWE-78",
            "file": PATH,
            "lines": LineRange(start=SINK_LINE, end=SINK_LINE),
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _ctx(
    tmp_path: Path, source: str | None = None, manifest: Manifest | None = None
) -> ReviewContext:
    head = tmp_path / "head"
    target = head / PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_source() if source is None else source, encoding="utf-8")
    pr = replace(PullRequestRef.from_pull_request_event(load_webhook()), body=f"{BODY} of the body")
    return ReviewContext(
        pr=pr, manifest=manifest, head_dir=head, commit_messages=(f"{COMMIT} of a commit",)
    )


def _triaged(*findings: Finding) -> TriageResult:
    escalated = tuple(f.finding_id for f in findings if f.finding_class is FindingClass.SAST)
    return TriageResult(findings=findings, escalated_finding_ids=escalated, triggers=TRIGGERS)


def _dismissal(
    reason: ReasonCode = ReasonCode.CONSTANT_INPUT,
    quote: str = LITERAL_CALL,
    finding_id: str = ID,
) -> FindingVerdict:
    return FindingVerdict(
        finding_id=finding_id,
        disposition=Disposition.FALSE_POSITIVE,
        reason_code=reason,
        cited_file=PATH,
        cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
        cited_symbol="subprocess.call",
        evidence_quote=quote,
        rationale="The command is a literal.",
    )


def _confirmed(finding_id: str = ID) -> FindingVerdict:
    return FindingVerdict(
        finding_id=finding_id,
        disposition=Disposition.TRUE_POSITIVE,
        cited_file=PATH,
        cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
        cited_symbol="subprocess.call",
        evidence_quote="shell=True",
        rationale="The command runs in a shell.",
    )


def _needs_human(finding_id: str = ID) -> FindingVerdict:
    return FindingVerdict(finding_id=finding_id, disposition=Disposition.NEEDS_HUMAN)


def _answer(*verdicts: FindingVerdict) -> Verdict:
    return Verdict(verdicts=list(verdicts))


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


class _Delimiters:
    """Draws as the options do by default and keeps what it drew."""

    def __init__(self) -> None:
        self.drawn: list[str] = []

    def __call__(self) -> str:
        self.drawn.append(secrets.token_hex(16))
        return self.drawn[-1]


def _options(seed: int | None = 7) -> tuple[VerifyOptions, _Delimiters]:
    time, delimiters = _Time(), _Delimiters()
    options = VerifyOptions(
        seed=seed,
        model_id="model-under-test",
        clock=time.clock,
        sleep=time.sleep,
        delimiter_source=delimiters,
    )
    return options, delimiters


class _Run:
    """verify, then corroborate, then the gate, on one scripted provider."""

    def __init__(
        self,
        tmp_path: Path,
        *answers: Verdict,
        source: str | None = None,
        finding: Finding | None = None,
        seed: int | None = 7,
        eligibility: Eligibility | None = ELIGIBLE,
        manifest: Manifest | None = None,
    ) -> None:
        self.ctx = _ctx(tmp_path, source, manifest)
        self.triaged = _triaged(_finding() if finding is None else finding)
        self.llm = FakeLLM(list(answers))
        self.options, self.delimiters = _options(seed)
        self.verified: VerifyResult = verify(
            self.ctx, self.triaged, ELIGIBLE, self.llm, options=self.options
        )
        self.corroborated: CorroborationResult = corroborate(
            self.ctx,
            self.triaged,
            self.verified,
            self.llm,
            eligibility=eligibility,
            options=CorroborationOptions(verify=self.options),
        )

    def gate(self) -> GateResult:
        return gate(self.ctx, self.triaged, ELIGIBLE, self.verified, self.corroborated, ())

    @property
    def checks(self) -> tuple[Check, ...]:
        (entry,) = self.corroborated.verdicts
        return entry.checks

    def row(self) -> tuple[str, Resolution | None]:
        result = self.gate()
        (finding,) = result.findings
        return result.decisions[0].rule_id, finding.resolution


def _agreeing(count: int = 3) -> list[Verdict]:
    return [_answer(_dismissal()) for _ in range(count)]


# ------------------------------------------------------------------ the one request path


def test_both_stages_reach_the_one_request_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seeds: list[int | None] = []
    real = call.ask_chunk

    def recorder(
        llm: LLMProvider,
        parts: InputParts,
        *,
        seed: int | None,
        options: VerifyOptions,
        deadline: float,
    ) -> ChunkAnswer:
        seeds.append(seed)
        return real(llm, parts, seed=seed, options=options, deadline=deadline)

    monkeypatch.setattr(call, "ask_chunk", recorder)
    ctx, triaged = _ctx(tmp_path), _triaged(_finding())
    llm = FakeLLM(_agreeing())
    options, _ = _options()

    verified = verify(ctx, triaged, ELIGIBLE, llm, options=options)
    assert len(seeds) == 1
    corroborate(
        ctx,
        triaged,
        verified,
        llm,
        eligibility=ELIGIBLE,
        options=CorroborationOptions(verify=options),
    )
    assert len(seeds) == 3
    assert len(llm.requests) == 3, "no request was made past the recorder"


@pytest.mark.parametrize(
    "module",
    [
        "crossguard_pipeline.corroboration.stability",
        "crossguard_pipeline.corroboration.reason_step",
        "crossguard_pipeline.corroboration.prose",
        "crossguard_pipeline.stages.corroborate",
        "crossguard_pipeline.stages.verify",
    ],
)
def test_no_stage_builds_a_request_or_names_the_prompt_itself(module: str) -> None:
    path = importlib.import_module(module).__file__
    assert path is not None
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names |= {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    forbidden = {"LLMRequest", "SYSTEM_PROMPT", "render", "complete", "complete_with_recovery"}
    assert not names & forbidden


# ------------------------------------------------------------------ the reason step


def test_a_literal_at_the_sink_gets_c2_passed(tmp_path: Path) -> None:
    run = _Run(tmp_path, _answer(_dismissal()), eligibility=INELIGIBLE)
    assert run.checks == (C1, C2)
    assert len(run.llm.requests) == 1


def test_a_parameter_at_the_sink_gets_c2_not_passed(tmp_path: Path) -> None:
    source = _source(PARAMETER_CALL, parameter="cmd")
    run = _Run(tmp_path, _answer(_dismissal(quote=PARAMETER_CALL)), source=source)
    assert run.checks == (C1, Check(name="c2", passed=False, detail="cannot-confirm"))


def test_the_reason_other_gets_no_c2(tmp_path: Path) -> None:
    run = _Run(tmp_path, _answer(_dismissal(ReasonCode.OTHER)))
    assert run.checks == (C1,)


def test_a_verdict_whose_c1_failed_still_gets_its_c2(tmp_path: Path) -> None:
    run = _Run(tmp_path, _answer(_dismissal(quote="subprocess.call(elsewhere)")))
    assert run.checks == (Check(name="c1", passed=False, detail="quote-not-found"), C2)
    assert run.corroborated.dropped_ungrounded == 1


def test_a_medium_finding_gets_c2_too(tmp_path: Path) -> None:
    medium = _finding(severity=Severity.MEDIUM)
    run = _Run(tmp_path, _answer(_dismissal()), finding=medium)
    assert run.checks == (C1, C2)
    assert len(run.llm.requests) == 1


def test_an_ineligible_stage_call_with_a_handed_envelope_still_writes_c2(tmp_path: Path) -> None:
    run = _Run(tmp_path, _answer(_dismissal()), eligibility=INELIGIBLE)
    assert [check.name for check in run.checks] == ["c1", "c2"]
    assert run.corroborated.stability_envelopes == ()
    assert len(run.llm.requests) == 1, "no stability run in an ineligible run"


def _handed(verdict: FindingVerdict, file: str = PATH) -> VerifyResult:
    envelope = VerdictEnvelope(
        model_id="model-under-test",
        prompt_version=PROMPT_VERSION,
        input_digest="0" * 64,
        provider=Provider.CLAUDE_SUBSCRIPTION,
        given_finding_ids=[verdict.finding_id],
        given_material=[MaterialRef(file=file, lines=[LineRange(start=1, end=SINK_LINE)])],
        verdict=_answer(verdict),
    )
    return VerifyResult(envelopes=(envelope,), obtained=True, not_obtained_reason=None)


def test_a_head_file_that_cannot_be_read_gives_c2_file_not_parsed(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    missing = "app/gone.py"
    finding = _finding(file=missing)
    verdict = _dismissal().model_copy(update={"cited_file": missing})
    llm = FakeLLM()

    result = corroborate(ctx, _triaged(finding), _handed(verdict, missing), llm)

    (entry,) = result.verdicts
    assert entry.checks == (
        Check(name="c1", passed=False, detail="file-not-readable"),
        Check(name="c2", passed=False, detail="file-not-parsed"),
    )
    assert llm.requests == []


def _counting_load(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    loaded: list[Path] = []
    real = PythonTree.load.__func__  # type: ignore[attr-defined]

    def load(cls: type[PythonTree], root: Path, *, max_bytes: int) -> PythonTree:
        loaded.append(root)
        return real(cls, root, max_bytes=max_bytes)

    monkeypatch.setattr(PythonTree, "load", classmethod(load))
    return loaded


def test_the_trees_are_built_once_and_only_for_a_checker_that_reads_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loaded = _counting_load(monkeypatch)
    ctx = _ctx(tmp_path)
    default = tmp_path / "default"
    default.mkdir()
    ctx = replace(ctx, default_branch_dir=default)
    head_dir = ctx.head_dir
    assert head_dir is not None
    first, second, third = "aaa111:0", "bbb222:0", "ccc333:0"
    triaged = _triaged(*(_finding(i) for i in (first, second, third)))

    def handed(reason: ReasonCode) -> VerifyResult:
        verdicts = [_dismissal(reason, finding_id=i) for i in (first, second, third)]
        envelope = (
            _handed(verdicts[0])
            .envelopes[0]
            .model_copy(
                update={"given_finding_ids": [first, second, third], "verdict": _answer(*verdicts)}
            )
        )
        return VerifyResult(envelopes=(envelope,), obtained=True, not_obtained_reason=None)

    plain = corroborate(ctx, triaged, handed(ReasonCode.CONSTANT_INPUT), FakeLLM())
    assert [entry.checks[1] for entry in plain.verdicts] == [C2, C2, C2]
    assert loaded == [], "no checker asked for a tree"

    for reason in (ReasonCode.SAFE_API_VARIANT, ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION):
        loaded.clear()
        result = corroborate(ctx, triaged, handed(reason), FakeLLM())
        assert [entry.checks[1].passed for entry in result.verdicts] == [False] * 3
        assert sorted(loaded) == sorted([head_dir, default]), "each tree once for three asks"


def test_the_stage_uses_the_two_steps_of_this_package() -> None:
    source = Path(importlib.import_module("crossguard_pipeline.stages.corroborate").__file__ or "")
    text = source.read_text(encoding="utf-8")
    assert "Steps(reason=reason_step, stability=stability_step)" in text
    assert callable(reason_step) and callable(stability_step)
    assert {d.value for d in StabilityDetail} == {"runs-disagree", "prose-not-removed"}


# ------------------------------------------------------------------ the tracer


def test_a_high_dismissal_that_passes_all_three_checks_is_dismissed_at_the_gate(
    tmp_path: Path,
) -> None:
    run = _Run(tmp_path, *_agreeing())

    assert len(run.llm.requests) == 3, "the first call and exactly two more"
    assert run.llm.remaining == 0
    assert run.checks == (C1, C2, C3)
    assert len(run.corroborated.stability_envelopes) == 2
    assert run.corroborated.stability_not_completed == 0
    assert run.corroborated.stability_skipped_by_cap == 0
    assert run.row() == ("gate.dismissed", Resolution.OK)
    record = run.gate().decisions[0]
    assert [(c.name, c.passed) for c in record.checks] == [("c1", True), ("c2", True), ("c3", True)]


def test_the_stability_envelopes_are_in_the_order_of_the_calls(tmp_path: Path) -> None:
    second = _answer(_dismissal().model_copy(update={"rationale": "the second answer"}))
    third = _answer(_dismissal().model_copy(update={"rationale": "the third answer"}))
    run = _Run(tmp_path, _answer(_dismissal()), second, third)

    first_further, second_further = run.corroborated.stability_envelopes
    assert first_further.verdict == second
    assert second_further.verdict == third
    assert run.verified.envelopes[0].verdict == _answer(_dismissal())
    assert {e.prompt_version for e in run.corroborated.stability_envelopes} == {PROMPT_VERSION}


def test_the_three_requests_have_three_seeds_and_the_first_is_the_options(tmp_path: Path) -> None:
    run = _Run(tmp_path, *_agreeing(), seed=7)
    seeds = [request.seed for request in run.llm.requests]
    assert seeds[0] == 7
    assert len(set(seeds)) == 3
    assert None not in seeds


def test_without_a_seed_the_two_further_requests_have_two_seeds_of_their_own(
    tmp_path: Path,
) -> None:
    run = _Run(tmp_path, *_agreeing(), seed=None)
    first, second, third = (request.seed for request in run.llm.requests)
    assert first is None
    assert second is not None and third is not None and second != third


def test_the_first_further_request_has_the_first_calls_input(tmp_path: Path) -> None:
    run = _Run(tmp_path, *_agreeing())
    (first,) = run.verified.envelopes
    further, _ = run.corroborated.stability_envelopes
    assert further.input_digest == first.input_digest
    assert further.given_finding_ids == first.given_finding_ids == [ID]
    assert further.given_material == first.given_material
    one, two, _ = run.llm.requests
    d1, d2, _ = run.delimiters.drawn
    assert two.input_text.replace(d2, d1) == one.input_text


def test_the_second_further_request_has_no_prose_and_keeps_the_code_on_its_lines(
    tmp_path: Path,
) -> None:
    run = _Run(tmp_path, *_agreeing())
    one, two, three = (request.input_text for request in run.llm.requests)

    for marker in (EOL, OWN, MOD, FUNC, BODY, COMMIT, IDENT, STRING):
        assert marker in one and marker in two, marker
    for marker in (EOL, OWN, MOD, FUNC, BODY, COMMIT):
        assert marker not in three, marker
    assert IDENT in three and STRING in three
    assert f"{SINK_LINE}\t    return {LITERAL_CALL}  # {EOL}\n" in one
    assert f"{SINK_LINE}\t    return {LITERAL_CALL}\n" in three
    assert f"7\tdef run_{IDENT}():\n" in three
    for number in (1, 4, 8):
        (line,) = [t for t in three.split("\n") if t.startswith(f"{number}\t")]
        assert line.strip() == str(number), "a blanked line keeps its number"

    (first,) = run.verified.envelopes
    _, prose_free = run.corroborated.stability_envelopes
    assert prose_free.given_material == first.given_material
    assert prose_free.given_finding_ids == first.given_finding_ids
    assert prose_free.input_digest != first.input_digest


def test_both_further_requests_use_the_one_prompt_and_a_delimiter_of_their_own(
    tmp_path: Path,
) -> None:
    run = _Run(tmp_path, *_agreeing())
    for request in run.llm.requests:
        assert request.purpose == "verdict"
        assert request.system_prompt is SYSTEM_PROMPT
        assert request.json_schema == Verdict.model_json_schema()
        assert request.model_id == "model-under-test"
    drawn = run.delimiters.drawn
    assert len(drawn) == len(set(drawn)) == 3
    for request, delimiter in zip(run.llm.requests, drawn, strict=True):
        assert set(_BEGIN.findall(request.input_text)) == {delimiter}
    stored = "".join(e.model_dump_json() for e in run.corroborated.stability_envelopes)
    assert not any(delimiter in stored for delimiter in drawn)


@pytest.mark.parametrize(
    "disagreeing",
    [
        _confirmed(),
        _dismissal(ReasonCode.UNREACHABLE_BRANCH),
        _dismissal(ReasonCode.OTHER),
        _needs_human(),
    ],
    ids=["true-positive", "another-reason", "reason-other", "needs-human"],
)
@pytest.mark.parametrize("place", [1, 2])
def test_a_further_answer_that_differs_fails_c3_and_the_finding_stays_open(
    tmp_path: Path, disagreeing: FindingVerdict, place: int
) -> None:
    answers = _agreeing()
    answers[place] = _answer(disagreeing)
    run = _Run(tmp_path, *answers)

    assert len(run.llm.requests) == 3
    assert run.checks == (C1, C2, Check(name="c3", passed=False, detail="runs-disagree"))
    assert run.checks[2].detail == StabilityDetail.RUNS_DISAGREE.value
    assert len(run.corroborated.stability_envelopes) == 2
    assert run.row() == ("gate.sast-high-open", Resolution.BLOCKING)


def test_a_further_answer_without_a_verdict_for_the_finding_fails_c3(tmp_path: Path) -> None:
    run = _Run(tmp_path, _answer(_dismissal()), _answer(_dismissal()), Verdict())
    assert run.checks[2] == Check(name="c3", passed=False, detail="runs-disagree")
    assert run.row() == ("gate.sast-high-open", Resolution.BLOCKING)


@pytest.mark.parametrize(
    ("first", "source", "severity"),
    [
        (_dismissal(quote="subprocess.call(elsewhere)"), None, Severity.HIGH),
        (_dismissal(quote=PARAMETER_CALL), _source(PARAMETER_CALL, "cmd"), Severity.CRITICAL),
        (_dismissal(), None, Severity.MEDIUM),
        (_dismissal(), None, Severity.LOW),
        (_dismissal(ReasonCode.OTHER), None, Severity.CRITICAL),
        (_confirmed(), None, Severity.HIGH),
        (_needs_human(), None, Severity.CRITICAL),
    ],
    ids=["c1-failed", "c2-failed", "medium", "low", "reason-other", "true-positive", "needs-human"],
)
def test_no_further_request_where_the_verdict_cannot_change_the_gate(
    tmp_path: Path, first: FindingVerdict, source: str | None, severity: Severity
) -> None:
    run = _Run(tmp_path, _answer(first), source=source, finding=_finding(severity=severity))

    assert len(run.llm.requests) == 1
    assert "c3" not in [check.name for check in run.checks]
    assert run.corroborated.stability_envelopes == ()
    assert run.corroborated.stability_not_completed == 0
    assert run.corroborated.stability_skipped_by_cap == 0


def test_a_critical_dismissal_gets_the_two_runs_as_a_high_one_does(tmp_path: Path) -> None:
    run = _Run(tmp_path, *_agreeing(), finding=_finding(severity=Severity.CRITICAL))
    assert run.checks == (C1, C2, C3)
    assert run.row() == ("gate.dismissed", Resolution.OK)


def test_a_manifest_that_asks_c3_at_medium_gets_the_runs_there(tmp_path: Path) -> None:
    manifest = Manifest.model_validate({"gate": {"auto_dismiss": {"medium": ["c1", "c2", "c3"]}}})
    medium = _finding(severity=Severity.MEDIUM)
    run = _Run(tmp_path, *_agreeing(), finding=medium, manifest=manifest)
    assert len(run.llm.requests) == 3
    assert run.checks == (C1, C2, C3)


def test_the_four_argument_call_makes_the_two_runs_with_its_own_defaults(tmp_path: Path) -> None:
    ctx, triaged = _ctx(tmp_path), _triaged(_finding())
    llm = FakeLLM(_agreeing())
    verified = verify(ctx, triaged, ELIGIBLE, llm)

    result = corroborate(ctx, triaged, verified, llm)

    assert len(llm.requests) == 3
    (entry,) = result.verdicts
    assert entry.checks == (C1, C2, C3)
    seeds = [request.seed for request in llm.requests]
    assert seeds[0] is None and len(set(seeds)) == 3


@pytest.mark.xfail(
    strict=True,
    reason="known gap: prose in a string literal is still shown in the second stability run",
)
def test_prose_in_a_string_literal_is_absent_from_the_second_further_request(
    tmp_path: Path,
) -> None:
    run = _Run(tmp_path, *_agreeing())
    assert STRING not in run.llm.requests[2].input_text
