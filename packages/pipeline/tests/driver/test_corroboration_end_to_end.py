"""The parts of the corroboration phase meeting, from a scan result to a
decision record, through ``run_review``.

A small checkout in ``tmp_path``, a scripted scan that reports one hit, one
``FakeLLM`` as the provider, and verify options whose clock is a counter. Each
test says how many requests the provider got, the row, the resolution, the
check lines of the record and the conclusion.
"""

from __future__ import annotations

import dataclasses
import json
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest
from pydantic import TypeAdapter

from crossguard_contracts import (
    Conclusion,
    DecisionRecord,
    Disposition,
    Finding,
    FindingClass,
    FindingKind,
    FindingVerdict,
    LineRange,
    Manifest,
    NetNewFinding,
    Novelty,
    ReasonCode,
    Resolution,
    ReviewCommand,
    ReviewCommandKind,
    Severity,
    Verdict,
)
from crossguard_pipeline import (
    STAGE_ORDER,
    TOOL_PINS,
    ChangedFile,
    CorroborationOptions,
    CorroborationResult,
    Ports,
    PullRequestRef,
    ReviewContext,
    ReviewOutcome,
    RunResult,
    ScanConfig,
    ServiceAllowlist,
    ToolCall,
    VerifyOptions,
    VerifyResult,
    run_review,
    stages,
)
from crossguard_pipeline.verifier import SYSTEM_PROMPT
from crossguard_testkit import FakeGitHub, FakeLLM, FakePatchSandbox, RecordingAuditSink
from crossguard_testkit.fake_llm import Scripted
from crossguard_testkit.fixtures import load_webhook

Tree = dict[str, str]

PATH = "app/run.py"
SINK_LINE = 5
LITERAL = 'subprocess.run("ls -l", shell=True)'
PARAMETER = "subprocess.run(cmd, shell=True)"
YAML_CALL = 'yaml.load("a: 1")'
LEDGER = "app/ser/ledger.py"
QUOTE = "record = pickle.loads(blob)"
BLOCK_RULE, ADVISE_RULE = "tenant-isolation", "no-raw-sql"
BASE: Tree = {"app/__init__.py": ""}
MANIFEST = Manifest.model_validate(
    {
        "sensitive_paths": ["app/ser/**"],
        "rules": [
            {"id": BLOCK_RULE, "description": "Every query is scoped.", "enforce": "block"},
            {"id": ADVISE_RULE, "description": "No raw SQL.", "enforce": "advise"},
        ],
    }
)


@dataclass(frozen=True)
class Hit:
    """One result the scripted scan reports for the head side."""

    rule_id: str
    path: str
    line: int
    cwe: int | None
    rating: str


SHELL_HIT = Hit("B602", PATH, SINK_LINE, 78, "HIGH")
YAML_HIT = Hit("B506", PATH, SINK_LINE, None, "MEDIUM")


class Scan:
    """Answers every tool call with well-formed output of the pinned version.
    Bandit reports ``hits`` for the head side, each rule with its CWE tag as
    the tool writes it; the other tools report nothing."""

    def __init__(self, *hits: Hit) -> None:
        self._hits = hits

    def __call__(self, call: ToolCall) -> RunResult:
        tool = call.argv[0]
        if call.argv[1:] == ("version",):
            return RunResult(exit_code=0, stdout=TOOL_PINS[tool].encode("ascii") + b"\n")
        targets = [arg for arg in call.argv if arg.startswith("tree/")]
        out = call.outputs["sarif"]
        hits = [h for h in self._hits if tool == "bandit" and out.name.startswith("head-")]
        rules: list[dict[str, object]] = [
            {
                "id": hit.rule_id,
                "properties": {"tags": [] if hit.cwe is None else [f"external/cwe/cwe-{hit.cwe}"]},
            }
            for hit in hits
        ]
        results: list[dict[str, object]] = [
            {
                "ruleId": hit.rule_id,
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"tree/{hit.path}"},
                            "region": {"startLine": hit.line, "endLine": hit.line},
                        }
                    }
                ],
                "properties": {"issue_severity": hit.rating, "issue_confidence": "HIGH"},
            }
            for hit in hits
        ]
        sarif: dict[str, object] = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": tool,
                            "version": TOOL_PINS[tool],
                            "rules": rules or [{"id": "r1"}],
                        }
                    },
                    "results": results,
                    "properties": {"metrics": {**{t: {} for t in targets}, "_totals": {}}},
                    "invocations": [{"executionSuccessful": True}],
                }
            ],
        }
        out.write_text(json.dumps(sarif), encoding="utf-8")
        if tool == "semgrep":
            report: dict[str, object] = {
                "version": TOOL_PINS[tool],
                "results": [],
                "errors": [],
                "paths": {"scanned": targets},
            }
            call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
        return RunResult(exit_code=1 if results else 0)


def _config(*hits: Hit) -> ScanConfig:
    return ScanConfig(runner=Scan(*hits), semgrep_rule_dirs=())


def _module(sink: str = LITERAL, parameter: str = "", library: str = "subprocess") -> str:
    return f"import {library}\n\n\ndef run({parameter}):\n    return {sink}\n"


def _ledger() -> str:
    return f"import pickle\n\n\ndef read_entry(blob):\n    {QUOTE}\n    return record\n"


def _write(root: Path, files: Tree) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(
    tmp_path: Path,
    added: Tree,
    *,
    manifest: Manifest | None = MANIFEST,
    eligible: bool = True,
) -> ReviewContext:
    """A pull request that adds ``added`` to a small tree; eligible unless told otherwise."""
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    assert pr.installation_id is not None
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    allowlist = ServiceAllowlist(
        installation_ids=frozenset({pr.installation_id}),
        repository_ids=frozenset({pr.repo_id}),
        user_ids=frozenset({pr.author_id}) if eligible else frozenset(),
    )
    return ReviewContext(
        pr=pr,
        manifest=manifest,
        head_dir=_write(tmp_path / "head", BASE | added),
        merge_base_dir=_write(tmp_path / "base", BASE),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=tuple(ChangedFile(path=name, status="added") for name in sorted(added)),
        allowlist=allowlist,
        artifact_dir=artifacts,
    )


class _Time:
    """A clock that is a counter, a sleep that moves it, and a delimiter source
    that keeps what it drew."""

    def __init__(self) -> None:
        self.now = 1_000.0
        self.slept: list[float] = []
        self.drawn: list[str] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def draw(self) -> str:
        self.drawn.append(secrets.token_hex(16))
        return self.drawn[-1]

    def options(self) -> VerifyOptions:
        return VerifyOptions(
            seed=7,
            model_id="model-under-test",
            clock=self.clock,
            sleep=self.sleep,
            delimiter_source=self.draw,
        )


@dataclass(frozen=True)
class Run:
    outcome: ReviewOutcome
    summary: str
    sink: RecordingAuditSink
    llm: FakeLLM
    time: _Time

    @property
    def requests(self) -> int:
        """The requests for a verdict. A request for a proof or a patch is not counted here."""
        return len([request for request in self.llm.requests if request.purpose == "verdict"])

    def new(self, kind: FindingKind = FindingKind.SCANNER_FINDING) -> Finding:
        (finding,) = [
            f
            for f in self.outcome.record.findings
            if f.kind is kind and f.novelty is Novelty.NEW and f.finding_class is FindingClass.SAST
        ]
        return finding

    def decided(self, finding: Finding) -> DecisionRecord:
        (record,) = [d for d in self.outcome.record.decisions if d.subject.id == finding.finding_id]
        assert record.decision is finding.resolution
        return record

    def lines(self, finding: Finding) -> list[tuple[str, bool, str]]:
        return [(c.name, c.passed, c.detail) for c in self.decided(finding).checks]

    def stored(self) -> list[str]:
        """Everything the run left for others to read, as text."""
        return [
            self.outcome.record.model_dump_json(),
            *(event.model_dump_json() for event in self.sink.events),
            self.summary,
            TypeAdapter(VerifyResult).dump_json(self.outcome.verified).decode("utf-8"),
            TypeAdapter(CorroborationResult).dump_json(self.outcome.corroborated).decode("utf-8"),
        ]


def _run(
    ctx: ReviewContext,
    config: ScanConfig,
    answers: Sequence[Scripted],
    *,
    switch: bool = False,
) -> Run:
    time = _Time()
    github, sink, llm = FakeGitHub(), RecordingAuditSink(), FakeLLM(list(answers))
    ports = Ports(llm=llm, github=github, sandbox=FakePatchSandbox(), audit=sink)
    options = time.options()
    corroboration = (
        CorroborationOptions(verify=options, stability_when_c2_failed=True) if switch else None
    )
    outcome = run_review(
        ctx,
        ports,
        scan_config=config,
        verify_options=options,
        corroboration_options=corroboration,
    )
    (check_run,) = github.check_runs
    assert check_run.summary is not None
    assert check_run.conclusion is outcome.conclusion
    assert sink.chain_is_intact()
    assert outcome.stages_run == STAGE_ORDER
    assert time.slept == [], "no run of this file waits"
    names = {
        check.name
        for entry in (*outcome.corroborated.verdicts, *outcome.corroborated.net_new)
        for check in entry.checks
    }
    assert names <= {"c1", "c2", "c3"}, "the stage writes no other check, and never c4"
    return Run(outcome=outcome, summary=check_run.summary, sink=sink, llm=llm, time=time)


def _finding_id(ctx: ReviewContext, config: ScanConfig, tmp_path: Path) -> str:
    """The id the scan gives the one new SAST finding, found by a scan of its own."""
    aside = tmp_path / "aside"
    aside.mkdir()
    scanned = stages.scan(dataclasses.replace(ctx, artifact_dir=aside), config=config)
    (finding,) = [
        f
        for f in scanned.findings
        if f.finding_class is FindingClass.SAST and f.novelty is Novelty.NEW
    ]
    return finding.finding_id


def _dismissal(
    finding_id: str,
    *,
    reason: ReasonCode = ReasonCode.CONSTANT_INPUT,
    quote: str = LITERAL,
    symbol: str = "subprocess.run",
) -> Verdict:
    return Verdict(
        verdicts=[
            FindingVerdict(
                finding_id=finding_id,
                disposition=Disposition.FALSE_POSITIVE,
                reason_code=reason,
                cited_file=PATH,
                cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
                cited_symbol=symbol,
                evidence_quote=quote,
                rationale="The command is a literal.",
            )
        ]
    )


def _confirmed(finding_id: str) -> Verdict:
    return Verdict(
        verdicts=[
            FindingVerdict(
                finding_id=finding_id,
                disposition=Disposition.TRUE_POSITIVE,
                cited_file=PATH,
                cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
                cited_symbol="subprocess.run",
                evidence_quote="shell=True",
                rationale="The command runs in a shell.",
            )
        ]
    )


def _claim(rule: str | None) -> Verdict:
    return Verdict(
        net_new_findings=[
            NetNewFinding(
                cwe="CWE-502",
                cited_file=LEDGER,
                cited_lines=LineRange(start=5, end=5),
                cited_symbol="pickle.loads",
                evidence_quote=QUOTE,
                rationale="Bytes of the caller are unpickled.",
                manifest_rule=rule,
            )
        ]
    )


def _shell(tmp_path: Path, source: str | None = None) -> tuple[ReviewContext, ScanConfig, str]:
    ctx = _ctx(tmp_path, {PATH: _module() if source is None else source})
    config = _config(SHELL_HIT)
    return ctx, config, _finding_id(ctx, config, tmp_path)


# ------------------------------------------------------------------ the four success criteria


def test_success_criterion_3_a_high_dismissal_is_ok_only_with_c1_c2_and_c3_passed(
    tmp_path: Path,
) -> None:
    ctx, config, finding_id = _shell(tmp_path)

    run = _run(ctx, config, [_dismissal(finding_id)] * 3)

    assert run.requests == 3
    finding = run.new()
    assert finding.severity is Severity.HIGH
    assert finding.resolution is Resolution.OK
    assert run.decided(finding).rule_id == "gate.dismissed"
    assert run.lines(finding) == [("c1", True, ""), ("c2", True, ""), ("c3", True, "")]
    assert len(run.outcome.record.verdict_envelopes) == 3
    assert run.outcome.conclusion is Conclusion.SUCCESS
    assert run.outcome.record.analysis_obtained is True
    assert run.outcome.record.ungrounded_count == 0


def test_success_criterion_1_a_quote_that_is_not_on_the_cited_lines_dismisses_nothing(
    tmp_path: Path,
) -> None:
    ctx, config, finding_id = _shell(tmp_path)

    run = _run(ctx, config, [_dismissal(finding_id, quote="subprocess.run(elsewhere)")])

    assert run.requests == 1
    finding = run.new()
    assert finding.resolution is Resolution.BLOCKING
    assert run.decided(finding).rule_id == "gate.sast-high-open"
    assert run.lines(finding) == [("c1", False, "quote-not-found"), ("c2", True, "")]
    assert run.outcome.record.ungrounded_count == 1
    assert run.outcome.conclusion is Conclusion.FAILURE


PERSON = "gate.sast-high-called-false"


def test_success_criterion_2_the_reason_other_has_no_checker_and_dismisses_no_high_finding(
    tmp_path: Path,
) -> None:
    ctx, config, finding_id = _shell(tmp_path)

    run = _run(ctx, config, [_dismissal(finding_id, reason=ReasonCode.OTHER)] * 3)

    assert run.requests == 3
    finding = run.new()
    assert finding.resolution is Resolution.NEEDS_PERSON
    assert run.decided(finding).rule_id == PERSON
    assert run.lines(finding) == [
        ("reason_code.other", False, ""),
        ("model-opinion.false_positive", False, "other"),
        ("c1", True, ""),
        ("c3", True, ""),
    ]
    assert run.outcome.conclusion is Conclusion.ACTION_REQUIRED


def test_success_criterion_2_a_reason_the_code_cannot_confirm_dismisses_no_high_finding(
    tmp_path: Path,
) -> None:
    ctx, config, finding_id = _shell(tmp_path, _module(PARAMETER, "cmd"))
    first = _dismissal(finding_id, quote=PARAMETER)

    run = _run(ctx, config, [first] * 3)

    assert run.requests == 3
    finding = run.new()
    assert finding.resolution is Resolution.NEEDS_PERSON
    assert run.decided(finding).rule_id == PERSON
    assert run.lines(finding) == [
        ("c2", False, "cannot-confirm"),
        ("model-opinion.false_positive", False, "constant_input"),
        ("c1", True, ""),
        ("c3", True, ""),
    ]
    assert run.outcome.conclusion is Conclusion.ACTION_REQUIRED
    item = run.summary[run.summary.index("## Needs a person (1)") :].split("\n")
    assert item[1].startswith("- severity `high` by the scanner `bandit`, row ")
    assert "not confirmed by code" in item[2] and "reason `constant_input`" in item[2]
    assert "The command is a literal." not in run.summary, "no text of a model is shown"
    assert item[3] == (
        "  - three answers of one model said the same, which is no proof that the code is safe"
    )

    other = _run(
        _ctx(tmp_path / "two", {PATH: _module(PARAMETER, "cmd")}),
        config,
        [first, first, _confirmed(finding_id)],
    )
    assert other.decided(other.new()).rule_id == "gate.sast-high-open"
    assert other.outcome.conclusion is Conclusion.FAILURE


def test_success_criterion_3_a_further_run_that_disagrees_leaves_the_finding_blocking(
    tmp_path: Path,
) -> None:
    ctx, config, finding_id = _shell(tmp_path)
    answers = [_dismissal(finding_id), _dismissal(finding_id), _confirmed(finding_id)]

    run = _run(ctx, config, answers)

    assert run.requests == 3
    finding = run.new()
    assert finding.resolution is Resolution.BLOCKING
    assert run.decided(finding).rule_id == "gate.sast-high-open"
    assert run.lines(finding) == [
        ("c3", False, "runs-disagree"),
        ("c1", True, ""),
        ("c2", True, ""),
    ]
    assert run.outcome.conclusion is Conclusion.FAILURE
    assert len(run.outcome.record.verdict_envelopes) == 3


def test_a_medium_finding_is_dismissed_on_grounding_and_a_confirmed_reason(
    tmp_path: Path,
) -> None:
    safe = "yaml.load(text, Loader=yaml.SafeLoader)"
    ctx = _ctx(tmp_path, {PATH: _module(safe, "text", library="yaml")})
    config = _config(YAML_HIT)
    finding_id = _finding_id(ctx, config, tmp_path)
    reason = ReasonCode.SAFE_API_VARIANT
    answer = _dismissal(finding_id, reason=reason, quote=safe, symbol="yaml.load")

    run = _run(ctx, config, [answer])

    assert run.requests == 1
    finding = run.new()
    assert finding.severity is Severity.MEDIUM
    assert finding.resolution is Resolution.OK
    assert "c2 reads the finding's own file" in run.decided(finding).would_change_if
    assert run.decided(finding).rule_id == "gate.dismissed"
    assert run.lines(finding) == [("c1", True, ""), ("c2", True, "")]
    assert run.outcome.conclusion is Conclusion.SUCCESS


def test_success_criterion_3_a_net_new_finding_blocks_only_with_c1_c3_and_a_blocking_rule(
    tmp_path: Path,
) -> None:
    config = _config()
    blocking = _run(_ctx(tmp_path / "block", {LEDGER: _ledger()}), config, [_claim(BLOCK_RULE)] * 3)

    assert blocking.requests == 3
    finding = blocking.new(FindingKind.LLM_NET_NEW)
    assert finding.resolution is Resolution.BLOCKING
    assert blocking.decided(finding).rule_id == "gate.net-new-blocking"
    assert blocking.lines(finding) == [
        ("c1", True, ""),
        ("c3", True, ""),
        ("cited-rule.enforce-block", True, ""),
    ]
    assert blocking.outcome.conclusion is Conclusion.FAILURE
    assert len(blocking.outcome.record.verdict_envelopes) == 3

    advising = _run(_ctx(tmp_path / "advise", {LEDGER: _ledger()}), config, [_claim(ADVISE_RULE)])
    assert advising.requests == 1
    finding = advising.new(FindingKind.LLM_NET_NEW)
    assert finding.resolution is Resolution.ADVISORY
    assert advising.decided(finding).rule_id == "gate.net-new-advisory"
    assert advising.lines(finding) == [
        ("not-run.c3", False, "absent"),
        ("cited-rule.enforce-block", False, "failed"),
        ("c1", True, ""),
    ]
    assert advising.outcome.conclusion is Conclusion.NEUTRAL

    unstable = _run(
        _ctx(tmp_path / "unstable", {LEDGER: _ledger()}),
        config,
        [_claim(BLOCK_RULE), _claim(BLOCK_RULE), Verdict()],
    )
    finding = unstable.new(FindingKind.LLM_NET_NEW)
    assert unstable.requests == 3
    assert finding.resolution is Resolution.ADVISORY
    assert unstable.lines(finding)[0] == ("c3", False, "runs-disagree")


def test_an_ineligible_run_makes_no_request(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {PATH: _module()}, eligible=False)
    config = _config(SHELL_HIT)
    finding_id = _finding_id(ctx, config, tmp_path)

    run = _run(ctx, config, [_dismissal(finding_id)] * 3)

    assert run.requests == 0
    assert run.llm.remaining == 3
    assert run.outcome.record.eligibility.eligible is False
    finding = run.new()
    assert finding.resolution is Resolution.BLOCKING
    assert run.decided(finding).rule_id == "gate.sast-high-open"
    assert run.lines(finding) == [("verdict.ineligible", False, "")]
    assert run.outcome.record.verdict_envelopes == []
    assert run.outcome.corroborated == CorroborationResult()


def test_success_criterion_4_every_model_call_is_an_envelope_in_the_order_of_the_calls(
    tmp_path: Path,
) -> None:
    ctx, config, finding_id = _shell(tmp_path)
    answers = [_dismissal(finding_id) for _ in range(3)]
    marks = ["the first answer", "the second answer", "the third answer"]
    for answer, mark in zip(answers, marks, strict=True):
        answer.verdicts[0] = answer.verdicts[0].model_copy(update={"rationale": mark})

    run = _run(ctx, config, answers)

    record = run.outcome.record
    assert run.requests == 3
    assert [e.verdict.verdicts[0].rationale for e in record.verdict_envelopes] == marks
    assert record.verdict_envelopes == [
        *run.outcome.verified.envelopes,
        *run.outcome.corroborated.stability_envelopes,
    ]
    assert len(run.outcome.verified.envelopes) == 1
    assert [request.seed for request in run.llm.requests] == [7, 8, 9]
    first, same_input, without_prose = record.verdict_envelopes
    assert same_input.input_digest == first.input_digest != without_prose.input_digest
    assert {e.model_id for e in record.verdict_envelopes} == {"model-under-test"}
    assert run.decided(run.new()).model_id == "model-under-test"


def test_no_delimiter_and_no_line_of_the_system_prompt_is_stored_or_published(
    tmp_path: Path,
) -> None:
    ctx, config, finding_id = _shell(tmp_path)

    run = _run(ctx, config, [_dismissal(finding_id)] * 3)

    assert len(run.time.drawn) == 3, "one delimiter for each call"
    assert len(set(run.time.drawn)) == 3
    for request, delimiter in zip(run.llm.requests, run.time.drawn, strict=True):
        assert delimiter in request.input_text
        assert request.system_prompt is SYSTEM_PROMPT
    prompt_lines = [line for line in SYSTEM_PROMPT.split("\n") if line.strip()]
    assert len(prompt_lines) >= 5
    for text in run.stored():
        for delimiter in run.time.drawn:
            assert delimiter not in text
        for line in prompt_lines:
            assert line not in text


def test_the_stability_calls_fail_and_the_first_analysis_still_counts_as_obtained(
    tmp_path: Path,
) -> None:
    ctx, config, finding_id = _shell(tmp_path)

    run = _run(ctx, config, [_dismissal(finding_id)])

    assert run.requests == 2, "the first further run met an empty script"
    record = run.outcome.record
    assert record.analysis_obtained is True and record.analysis_not_obtained_reason is None
    assert len(record.verdict_envelopes) == 1
    assert run.outcome.stability_not_completed == 1
    finding = run.new()
    assert finding.resolution is Resolution.BLOCKING
    assert run.lines(finding) == [
        ("not-run.c3", False, "no-valid-answer"),
        ("c1", True, ""),
        ("c2", True, ""),
    ]


def test_a_command_that_stops_counting_is_named_with_what_to_write_instead(
    tmp_path: Path,
) -> None:
    """The row goes by what a model answers, so a new run can change it."""
    manifest = MANIFEST.model_copy(deep=True)
    manifest.gate.waiver_approvers.append(1001)
    source = _module(PARAMETER, "cmd")

    def run(name: str, kind: ReviewCommandKind, *, agree: bool) -> tuple[Run, Finding]:
        ctx = _ctx(tmp_path / name, {PATH: source}, manifest=manifest)
        config = _config(SHELL_HIT)
        finding_id = _finding_id(ctx, config, tmp_path / name)
        command = ReviewCommand(
            kind=kind,
            finding_id=finding_id,
            approver_id=1001,
            reason="looked at by a person",
            comment_id=5,
        )
        first = _dismissal(finding_id, quote=PARAMETER)
        last = first if agree else _confirmed(finding_id)
        done = _run(dataclasses.replace(ctx, commands=(command,)), config, [first, first, last])
        return done, done.new()

    waive, approve = ReviewCommandKind.WAIVE, ReviewCommandKind.APPROVE
    for name, kind, agree, row in (
        ("a", approve, True, "gate.approved"),
        ("b", waive, True, "gate.waived"),
        ("c", waive, False, "gate.waived"),
    ):
        done, finding = run(name, kind, agree=agree)
        assert done.decided(finding).rule_id == row
        assert done.outcome.conclusion is Conclusion.NEUTRAL
        assert "did not count" not in done.summary
        assert ("not confirmed by code" in done.summary) is agree, "also after the command"

    done, finding = run("d", approve, agree=False)
    assert done.outcome.conclusion is Conclusion.FAILURE
    assert done.lines(finding)[-1] == ("command-not-counted.approve.wrong_resolution", False, "1")
    assert (
        "  - commands that did not count, `approve`: 1, because this finding blocks. An approver "
        "can write `/crossguard waive` with its id and a reason"
    ) in done.summary.split("\n")
    assert "looked at by a person" not in done.summary


# ------------------------------------------------------------------ the function as the symbol


def _stepped(value: str, parameter: str = "") -> str:
    return (
        f"import subprocess\n\ndef listing({parameter}):\n    cmd = {value}\n"
        f"    return {PARAMETER}\n\ndef safe():\n    return 1\n"
    )


def test_a_dismissal_that_names_the_function_and_a_value_built_in_steps_counts(
    tmp_path: Path,
) -> None:
    ctx, config, finding_id = _shell(tmp_path, _stepped('"ls " + "-l"'))

    run = _run(ctx, config, [_dismissal(finding_id, quote=PARAMETER, symbol="listing")] * 3)

    finding = run.new()
    assert finding.severity is Severity.HIGH
    assert run.decided(finding).rule_id == "gate.dismissed"
    assert run.lines(finding) == [("c1", True, ""), ("c2", True, ""), ("c3", True, "")]
    assert run.outcome.conclusion is Conclusion.SUCCESS


def test_a_wrong_name_blocks_and_a_value_from_a_parameter_needs_a_person(
    tmp_path: Path,
) -> None:
    """Three equal answers that dismiss a high finding, wrong in one point each."""
    ctx, config, finding_id = _shell(tmp_path / "name", _stepped('"ls " + "-l"'))
    run = _run(ctx, config, [_dismissal(finding_id, quote=PARAMETER, symbol="safe")] * 3)
    finding = run.new()
    assert run.lines(finding) == [("c1", False, "symbol-not-found"), ("c2", True, "")]
    assert run.decided(finding).rule_id == "gate.sast-high-open"
    assert run.outcome.conclusion is Conclusion.FAILURE

    ctx, config, finding_id = _shell(tmp_path / "value", _stepped('"ls " + path', "path"))
    run = _run(ctx, config, [_dismissal(finding_id, quote=PARAMETER, symbol="listing")] * 3)
    finding = run.new()
    assert run.lines(finding)[0] == ("c2", False, "cannot-confirm")
    assert run.decided(finding).rule_id == PERSON
    assert run.outcome.conclusion is Conclusion.ACTION_REQUIRED


# ------------------------------------------------------------------ what a change takes away


def test_the_one_shot_run_shows_a_removed_line_once_the_merge_base_was_scanned(
    tmp_path: Path,
) -> None:
    before = _module(PARAMETER, "cmd").replace("    return", "    check(cmd)\n    return")
    ctx = _ctx(tmp_path, {PATH: _module(PARAMETER, "cmd")})
    _write(tmp_path / "base", {PATH: before})
    ctx = dataclasses.replace(ctx, changed_files=(ChangedFile(path=PATH, status="modified"),))
    config = _config(SHELL_HIT)

    run = _run(ctx, config, [Verdict()])

    assert run.requests == 1
    text = run.llm.requests[0].input_text
    assert f"4\tdef run(cmd):\n-\t    check(cmd)\n{SINK_LINE}\t    return {PARAMETER}\n" in text
    assert run.outcome.verified.not_sent == ()


def test_the_summary_names_a_file_whose_removed_lines_a_model_did_not_see(tmp_path: Path) -> None:
    before = _module(PARAMETER, "cmd") + "\nPASSWORD = 'hunter2-prod'\n"
    ctx = _ctx(tmp_path, {PATH: _module(PARAMETER, "cmd")})
    _write(tmp_path / "base", {PATH: before})
    ctx = dataclasses.replace(ctx, changed_files=(ChangedFile(path=PATH, status="modified"),))

    run = _run(ctx, _config(SHELL_HIT), [Verdict()])

    heading = "## Removed lines a model was not shown in full, by file (1)"
    assert f"{heading}\n- `{PATH}`" in run.summary
    assert "hunter2-prod" not in run.llm.requests[0].input_text + run.summary


# ------------------------------------------------------------------ a text over a cap


def _long_function() -> str:
    steps = "".join(f"    v{n} = step(blob, {n}, '{'a' * 26}')\n" for n in range(50))
    return f"def load(blob):\n{steps}    return eval(blob)\n"


def _about(symbol: str, source: str, quote: str) -> Verdict:
    claim = NetNewFinding(
        cwe="CWE-95",
        cited_file=LEDGER,
        cited_lines=LineRange(start=1, end=len(source.splitlines())),
        cited_symbol=symbol,
        evidence_quote=quote,
        rationale="The caller's text is run.",
        manifest_rule=BLOCK_RULE,
    )
    return Verdict(net_new_findings=[claim])


def test_a_claim_that_quotes_a_whole_long_function_blocks(tmp_path: Path) -> None:
    source = _long_function()
    assert len(source.strip()) > 2_000
    run = _run(
        _ctx(tmp_path, {LEDGER: source}), _config(), [_about("load", source, source.strip())] * 3
    )

    assert run.requests == 3
    finding = run.new(FindingKind.LLM_NET_NEW)
    assert run.decided(finding).rule_id == "gate.net-new-blocking"
    assert run.outcome.conclusion is Conclusion.FAILURE


def test_a_claim_with_a_name_over_the_cap_is_never_a_success(tmp_path: Path) -> None:
    name = "f" * 513
    source = f"def {name}(blob):\n    return eval(blob)\n"
    answers = [_about(name, source, "eval(blob)")] * 3
    run = _run(_ctx(tmp_path / "plain", {LEDGER: source}), _config(), answers)
    assert run.outcome.conclusion is Conclusion.NEUTRAL
    assert run.outcome.record.analysis_obtained is False
    assert "a part of a model&#x27;s answer was too long to be read" in run.summary

    manifest = MANIFEST.model_copy(update={"human_approval_paths": ["app/ser/**"]})
    ctx = _ctx(tmp_path / "approval", {LEDGER: source}, manifest=manifest)
    assert _run(ctx, _config(), answers).outcome.conclusion is Conclusion.ACTION_REQUIRED


def test_further_runs_may_report_the_place_of_a_claim_that_was_merged(tmp_path: Path) -> None:
    source = "def f(a):\n    x = eval(a)\n    y = 1\n    z = 2\n    return eval(a + 'x')\n"

    def said(*places: tuple[int, int, str]) -> Verdict:
        claims = [
            _about("f", source, quote)
            .net_new_findings[0]
            .model_copy(update={"cited_lines": LineRange(start=start, end=end)})
            for start, end, quote in places
        ]
        return Verdict(net_new_findings=claims)

    narrow, wide, second = (2, 2, "eval(a)"), (2, 5, "eval(a + 'x')"), (5, 5, "eval(a + 'x')")
    for number, first in enumerate((said(narrow, wide), said(wide, narrow))):
        ctx = _ctx(tmp_path / str(number), {LEDGER: source})
        run = _run(ctx, _config(), [first, said(second), said(second)])
        assert run.decided(run.new(FindingKind.LLM_NET_NEW)).rule_id == "gate.net-new-blocking"


# ------------------------------------------------------------------ a trusted sanitizer

SECURITY = "app/security.py"
CLEAN = """import re

ALLOWED = re.compile(r"^[a-z ]+$")


def clean(value):
    if not ALLOWED.match(value):
        raise ValueError("bad value")
    return value
"""
CLEANED = "subprocess.run(clean(cmd), shell=True)"
CLEANED_SOURCE = (
    f"import subprocess\nfrom app.security import clean\n\ndef run(cmd):\n    return {CLEANED}\n"
)


def _anchors(*kinds: str, name: str = "app.security.clean") -> Manifest:
    anchors: dict[str, object] = {"trusted_sanitizers": [name]}
    if kinds:
        anchors["sanitizer_kinds"] = {name: list(kinds)}
    return Manifest.model_validate({"trust_anchors": anchors})


def _sanitized(tmp_path: Path, manifest: Manifest, **changed: str) -> Run:
    """A pull request that adds a call of a shell with a cleaned command to a
    project whose default branch has the sanitizer. ``changed`` are more of its
    files, by path with two underscores for a slash."""
    more = {name.replace("__", "/") + ".py": text for name, text in changed.items()}
    ctx = _ctx(tmp_path, {PATH: CLEANED_SOURCE}, manifest=manifest)
    for root in (ctx.head_dir, ctx.merge_base_dir, ctx.default_branch_dir):
        assert root is not None
        _write(root, {SECURITY: CLEAN})
    assert ctx.head_dir is not None
    _write(ctx.head_dir, more)
    entries = [
        ChangedFile(path=name, status="modified" if name == SECURITY else "added") for name in more
    ]
    ctx = dataclasses.replace(ctx, changed_files=(*ctx.changed_files, *entries))
    config = _config(SHELL_HIT)
    finding_id = _finding_id(ctx, config, tmp_path)
    answer = _dismissal(finding_id, reason=ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION, quote=CLEANED)
    return _run(ctx, config, [answer] * 3)


def test_a_finding_behind_a_sanitizer_for_its_kind_of_sink_is_dismissed(tmp_path: Path) -> None:
    run = _sanitized(tmp_path, _anchors("path", "process"))
    finding = run.new()
    assert finding.severity is Severity.HIGH
    assert run.lines(finding) == [("c1", True, ""), ("c2", True, ""), ("c3", True, "")]
    assert finding.resolution is Resolution.OK
    assert run.outcome.conclusion is Conclusion.SUCCESS


NOT_STATED, CHANGED = "sanitizer-kind-not-stated", "anchor-changed"


@pytest.mark.parametrize(
    ("kinds", "changed", "detail"),
    [
        (("path", "sql"), {}, NOT_STATED),
        ((), {}, NOT_STATED),
        (("process",), {"app__security": CLEAN.replace("[a-z ]", ".")}, CHANGED),
        (("process",), {"app__a": "import app.security\napp.security.clean = str\n"}, CHANGED),
        (("process",), {"re": "def compile(pattern):\n    return ANY\n"}, CHANGED),
    ],
    ids=["another kind", "no entry", "changed", "rebound", "its library replaced"],
)
def test_a_finding_behind_another_or_a_disturbed_sanitizer_is_not_dismissed(
    tmp_path: Path, kinds: tuple[str, ...], changed: dict[str, str], detail: str
) -> None:
    run = _sanitized(tmp_path, _anchors(*kinds), **changed)
    finding = run.new()
    assert ("c2", False, detail) in run.lines(finding)
    assert finding.resolution in (Resolution.NEEDS_PERSON, Resolution.BLOCKING)
    assert run.outcome.conclusion is not Conclusion.SUCCESS


def test_a_kind_that_only_the_pull_request_states_dismisses_nothing(tmp_path: Path) -> None:
    before = "trust_anchors:\n  trusted_sanitizers: [app.security.clean]\n"
    after = before + "  sanitizer_kinds: {app.security.clean: [process]}\n"
    ctx = _ctx(tmp_path, {PATH: CLEANED_SOURCE}, manifest=_anchors())
    for root, text in (
        (ctx.head_dir, after),
        (ctx.merge_base_dir, before),
        (ctx.default_branch_dir, before),
    ):
        assert root is not None
        _write(root, {SECURITY: CLEAN, "security-arch.yaml": text})
    own = ChangedFile(path="security-arch.yaml", status="modified")
    ctx = dataclasses.replace(ctx, changed_files=(*ctx.changed_files, own))
    config = _config(SHELL_HIT)
    answer = _dismissal(
        _finding_id(ctx, config, tmp_path),
        reason=ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION,
        quote=CLEANED,
    )
    run = _run(ctx, config, [answer] * 3)
    assert ("c2", False, NOT_STATED) in run.lines(run.new())
    rules = {(f.kind, f.rule_id) for f in run.outcome.record.findings}
    assert (
        FindingKind.MANIFEST_LOOSENED,
        "manifest.trust_anchors.sanitizer_kinds",
    ) in rules
    assert run.outcome.conclusion is not Conclusion.SUCCESS
