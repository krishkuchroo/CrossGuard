"""``run_review`` and the corroborate stage: the keyword, what reaches the
stage, what the run record and the outcome carry, and the public names.

The scanners are a scripted runner, the model is ``FakeLLM``, and every run
is handed a clock that is a counter.
"""

from __future__ import annotations

import dataclasses
import inspect
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter

import crossguard_pipeline
from crossguard_contracts import (
    Check,
    Disposition,
    Eligibility,
    FindingClass,
    FindingVerdict,
    LineRange,
    Manifest,
    Novelty,
    ReasonCode,
    RunRecord,
    Verdict,
)
from crossguard_pipeline import (
    MAX_STABILITY_CALLS,
    STAGE_ORDER,
    TOOL_PINS,
    ChangedFile,
    CorroborationOptions,
    CorroborationResult,
    DroppedCount,
    GroundingDetail,
    PullRequestRef,
    ReasonDetail,
    ReviewContext,
    ReviewOutcome,
    RunResult,
    ScanConfig,
    ServiceAllowlist,
    StabilityDetail,
    ToolCall,
    VerifyOptions,
    oneshot,
    run_review,
    stages,
)
from crossguard_pipeline.stages import STUB_STAGES
from crossguard_pipeline.verifier import SYSTEM_PROMPT
from crossguard_testkit import FakeLLM, skeleton_ports
from crossguard_testkit.fixtures import load_webhook

PATH = "app/run.py"
SINK_LINE = 5
LITERAL = 'subprocess.run("ls -l", shell=True)'
SOURCE = f"import subprocess\n\n\ndef run():\n    return {LITERAL}\n"
BASE = {"app/__init__.py": ""}
C1 = Check(name="c1", passed=True)
C2 = Check(name="c2", passed=True)
C3 = Check(name="c3", passed=True)


def _scan(call: ToolCall) -> RunResult:
    """Well-formed output of the pinned version of each tool; Bandit reports
    one shell call on the head side, with the CWE tag the tool writes."""
    tool = call.argv[0]
    if call.argv[1:] == ("version",):
        return RunResult(exit_code=0, stdout=TOOL_PINS[tool].encode("ascii") + b"\n")
    targets = [arg for arg in call.argv if arg.startswith("tree/")]
    out = call.outputs["sarif"]
    hit = tool == "bandit" and out.name.startswith("head-")
    results: list[dict[str, object]] = [
        {
            "ruleId": "B602",
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"tree/{PATH}"},
                        "region": {"startLine": SINK_LINE, "endLine": SINK_LINE},
                    }
                }
            ],
            "properties": {"issue_severity": "HIGH", "issue_confidence": "HIGH"},
        }
    ]
    rule: dict[str, object] = {"id": "B602", "properties": {"tags": ["external/cwe/cwe-78"]}}
    sarif: dict[str, object] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool,
                        "version": TOOL_PINS[tool],
                        "rules": [rule if hit else {"id": "r1"}],
                    }
                },
                "results": results if hit else [],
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
    return RunResult(exit_code=1 if hit else 0)


CONFIG = ScanConfig(runner=_scan, semgrep_rule_dirs=())


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(tmp_path: Path) -> ReviewContext:
    """An eligible pull request that adds one file with a shell call."""
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    assert pr.installation_id is not None
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    return ReviewContext(
        pr=pr,
        manifest=Manifest(),
        head_dir=_write(tmp_path / "head", BASE | {PATH: SOURCE}),
        merge_base_dir=_write(tmp_path / "base", BASE),
        default_branch_dir=_write(tmp_path / "default", BASE),
        changed_files=(ChangedFile(path=PATH, status="added"),),
        allowlist=ServiceAllowlist(
            installation_ids=frozenset({pr.installation_id}),
            repository_ids=frozenset({pr.repo_id}),
            user_ids=frozenset({pr.author_id}),
        ),
        artifact_dir=artifacts,
    )


def _finding_id(ctx: ReviewContext, tmp_path: Path) -> str:
    aside = tmp_path / "aside"
    aside.mkdir()
    scanned = stages.scan(dataclasses.replace(ctx, artifact_dir=aside), config=CONFIG)
    (finding,) = [
        f
        for f in scanned.findings
        if f.finding_class is FindingClass.SAST and f.novelty is Novelty.NEW
    ]
    return finding.finding_id


def _dismissal(finding_id: str, rationale: str = "The command is a literal.") -> Verdict:
    return Verdict(
        verdicts=[
            FindingVerdict(
                finding_id=finding_id,
                disposition=Disposition.FALSE_POSITIVE,
                reason_code=ReasonCode.CONSTANT_INPUT,
                cited_file=PATH,
                cited_lines=LineRange(start=SINK_LINE, end=SINK_LINE),
                cited_symbol="subprocess.run",
                evidence_quote=LITERAL,
                rationale=rationale,
            )
        ]
    )


class _Time:
    def __init__(self) -> None:
        self.now = 1_000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def options(self, **over: Any) -> VerifyOptions:
        return VerifyOptions(clock=self.clock, sleep=self.sleep, **over)


class _Seen:
    """What ``stages.corroborate`` was called with, kept by a wrapper around it."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[dict[str, Any]] = []
        real = stages.corroborate

        def corroborate(*args: Any, **kwargs: Any) -> CorroborationResult:
            self.calls.append({"args": args, **kwargs})
            return real(*args, **kwargs)

        monkeypatch.setattr(stages, "corroborate", corroborate)


# ------------------------------------------------------------------ the keyword


def test_corroboration_options_is_a_keyword_with_the_default_none() -> None:
    parameter = inspect.signature(run_review).parameters["corroboration_options"]
    assert parameter.default is None
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert MAX_STABILITY_CALLS == 16
    assert CorroborationOptions() == CorroborationOptions(
        verify=None, max_stability_calls=16, stability_when_c2_failed=False
    )


def test_the_default_call_works_as_before() -> None:
    llm = FakeLLM()
    ctx = ReviewContext(pr=PullRequestRef.from_pull_request_event(load_webhook()), manifest=None)

    outcome = run_review(ctx, skeleton_ports(llm=llm))

    assert outcome.stages_run == STAGE_ORDER
    assert llm.requests == []
    assert outcome.corroborated == CorroborationResult()
    assert outcome.record.verdict_envelopes == []
    assert (outcome.stability_not_completed, outcome.stability_skipped_by_cap) == (0, 0)
    assert (outcome.dropped_net_new, outcome.merged_net_new) == ((), 0)


def test_the_stage_gets_the_runs_eligibility_and_options_built_from_the_verify_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _Seen(monkeypatch)
    ctx = _ctx(tmp_path)
    finding_id = _finding_id(ctx, tmp_path)
    time = _Time()
    options = time.options(seed=41, model_id="model-under-test", include_author_text=False)
    llm = FakeLLM([_dismissal(finding_id)] * 3)

    outcome = run_review(ctx, skeleton_ports(llm=llm), scan_config=CONFIG, verify_options=options)

    (call,) = seen.calls
    assert len(call["args"]) == 4 and call["args"][3] is llm
    assert isinstance(call["eligibility"], Eligibility)
    assert call["eligibility"] == outcome.record.eligibility
    assert call["eligibility"].eligible is True
    assert call["options"] == CorroborationOptions(verify=options)
    assert call["options"].verify is options
    assert [request.seed for request in llm.requests] == [41, 42, 43]
    assert {request.model_id for request in llm.requests} == {"model-under-test"}
    assert time.slept == []

    seen.calls.clear()
    plain = run_review(
        _ctx(tmp_path / "defaults"), skeleton_ports(llm=FakeLLM()), scan_config=CONFIG
    )
    (call,) = seen.calls
    assert call["options"] == CorroborationOptions(verify=None)
    assert call["eligibility"] == plain.record.eligibility


def test_options_of_the_caller_reach_the_stage_as_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _Seen(monkeypatch)
    ctx = _ctx(tmp_path)
    finding_id = _finding_id(ctx, tmp_path)
    options = _Time().options()
    given = CorroborationOptions(verify=options, stability_when_c2_failed=True)
    llm = FakeLLM([_dismissal(finding_id)] * 3)

    run_review(
        ctx,
        skeleton_ports(llm=llm),
        scan_config=CONFIG,
        verify_options=options,
        corroboration_options=given,
    )

    (call,) = seen.calls
    assert call["options"] is given

    capped = CorroborationOptions(verify=options, max_stability_calls=0)
    ctx = _ctx(tmp_path / "capped")
    llm = FakeLLM([_dismissal(finding_id)] * 3)
    outcome = run_review(
        ctx,
        skeleton_ports(llm=llm),
        scan_config=CONFIG,
        verify_options=options,
        corroboration_options=capped,
    )
    assert len(llm.requests) == 1
    assert outcome.stability_skipped_by_cap == 1


# ------------------------------------------------------------------ the record and the outcome


def test_the_run_record_holds_the_envelopes_of_every_call_in_call_order(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    finding_id = _finding_id(ctx, tmp_path)
    marks = ["first", "second", "third"]
    llm = FakeLLM([_dismissal(finding_id, mark) for mark in marks])

    outcome = run_review(
        ctx, skeleton_ports(llm=llm), scan_config=CONFIG, verify_options=_Time().options()
    )

    record = outcome.record
    assert [e.verdict.verdicts[0].rationale for e in record.verdict_envelopes] == marks
    assert record.verdict_envelopes == [
        *outcome.verified.envelopes,
        *outcome.corroborated.stability_envelopes,
    ]
    assert (len(outcome.verified.envelopes), len(outcome.corroborated.stability_envelopes)) == (
        1,
        2,
    )
    assert outcome.corroborated.verdicts[0].checks == (C1, C2, C3)
    assert record.ungrounded_count == outcome.corroborated.dropped_ungrounded == 0
    assert record.analysis_obtained is outcome.verified.obtained is True


def test_analysis_obtained_is_what_the_verify_stage_said_whatever_the_stability_runs_did(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    finding_id = _finding_id(ctx, tmp_path)
    llm = FakeLLM([_dismissal(finding_id)])

    outcome = run_review(
        ctx, skeleton_ports(llm=llm), scan_config=CONFIG, verify_options=_Time().options()
    )

    assert outcome.record.analysis_obtained is True
    assert outcome.record.analysis_not_obtained_reason is None
    assert outcome.verified.obtained is True
    assert outcome.record.verdict_envelopes == list(outcome.verified.envelopes)
    assert outcome.stability_not_completed == 1
    assert outcome.corroborated.verdicts[0].checks == (C1, C2)


def test_the_outcome_carries_the_stages_counts_and_the_contract_is_unchanged() -> None:
    counted = CorroborationResult(
        stability_not_completed=3,
        stability_skipped_by_cap=2,
        dropped_net_new=(DroppedCount(reason="quote-not-found", count=4),),
        merged_net_new=1,
    )
    ctx = ReviewContext(pr=PullRequestRef.from_pull_request_event(load_webhook()), manifest=None)
    record = run_review(ctx, skeleton_ports()).record
    outcome = ReviewOutcome(record=record, check_run_id=1, stages_run=(), corroborated=counted)

    assert outcome.stability_not_completed == 3
    assert outcome.stability_skipped_by_cap == 2
    assert outcome.dropped_net_new == (DroppedCount(reason="quote-not-found", count=4),)
    assert outcome.merged_net_new == 1
    names = {f.name for f in dataclasses.fields(ReviewOutcome)}
    patch_fields = {"proof_requests", "patch_requests", "patches", "patch_counts"}
    assert {
        "record",
        "check_run_id",
        "stages_run",
        "verified",
        "corroborated",
    } | patch_fields == names
    assert ReviewOutcome(record=record, check_run_id=1, stages_run=()).corroborated == (
        CorroborationResult()
    )

    fields = set(RunRecord.model_fields)
    assert {"verdict_envelopes", "ungrounded_count"} <= fields
    assert not [name for name in fields if "stability" in name or "net_new" in name]
    assert not [name for name in fields if "dropped" in name or "merged" in name]


# ------------------------------------------------------------------ the public names


def test_the_names_a_driver_needs_import_from_the_package_root() -> None:
    exported = set(crossguard_pipeline.__all__)
    for name in (
        "CorroborationOptions",
        "MAX_STABILITY_CALLS",
        "GroundingDetail",
        "ReasonDetail",
        "StabilityDetail",
        "DroppedCount",
    ):
        assert name in exported, name
        assert getattr(crossguard_pipeline, name) is not None
    assert {d.value for d in StabilityDetail} == {"runs-disagree", "prose-not-removed"}
    assert "quote-not-found" in {d.value for d in GroundingDetail}
    assert "cannot-confirm" in {d.value for d in ReasonDetail}
    assert sorted(crossguard_pipeline.__all__) == sorted(exported), "no name twice"


def test_no_name_of_the_package_root_holds_prompt_text_or_a_delimiter_source() -> None:
    prompt_lines = [line for line in SYSTEM_PROMPT.split("\n") if line.strip()]
    for name in crossguard_pipeline.__all__:
        value = getattr(crossguard_pipeline, name)
        assert value is not SYSTEM_PROMPT, name
        if isinstance(value, str):
            assert not any(line in value for line in prompt_lines), name
    for name in ("SYSTEM_PROMPT", "DELIMITER_RE", "DIGEST_DELIMITER", "delimiter_source"):
        assert name not in crossguard_pipeline.__all__
        assert not hasattr(crossguard_pipeline, name)
    for text in (
        crossguard_pipeline.__doc__ or "",
        oneshot.__doc__ or "",
        run_review.__doc__ or "",
    ):
        assert not any(line in text for line in prompt_lines)


def test_the_docstrings_say_that_the_stage_may_call_the_model() -> None:
    assert "corroborate" not in STUB_STAGES
    root, driver = crossguard_pipeline.__doc__ or "", oneshot.__doc__ or ""
    for text in (root, driver, run_review.__doc__ or ""):
        assert "MAX_STABILITY_CALLS" in text
    assert "calls no model" not in driver
    assert "not filled in yet" not in driver
    assert "CorroborationOptions" in root and "corroboration_options" in root
    assert "contract has no place" in (ReviewOutcome.__doc__ or "")


# ------------------------------------------------------------------ the worker's call


def test_the_four_argument_call_makes_two_requests_and_its_result_can_be_stored(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    finding_id = _finding_id(ctx, tmp_path)
    scanned = stages.scan(ctx, config=CONFIG)
    triaged = stages.triage(ctx, scanned.findings + stages.manifest_checks(ctx))
    eligibility = stages.check_eligibility(ctx, skeleton_ports().github)
    llm = FakeLLM([_dismissal(finding_id)] * 3)
    verified = stages.verify(ctx, triaged, eligibility, llm)
    assert len(llm.requests) == 1 and verified.obtained

    result = stages.corroborate(ctx, triaged, verified, llm)

    assert len(llm.requests) == 3
    (entry,) = result.verdicts
    assert entry.checks == (C1, C2, C3)
    assert len(result.stability_envelopes) == 2
    adapter = TypeAdapter(CorroborationResult)
    assert adapter.validate_json(adapter.dump_json(result)) == result
    assert adapter.validate_python(adapter.dump_python(result, mode="json")) == result
