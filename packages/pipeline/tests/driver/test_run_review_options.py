"""``run_review`` with its two keywords, what its outcome carries, and the public names.

The scanners are a scripted runner that reports nothing, the model is
``FakeLLM``, and every run that could wait is handed a clock and a sleep of
the test.
"""

from __future__ import annotations

import inspect
import json
from dataclasses import dataclass
from pathlib import Path

import pytest

import crossguard_pipeline
from crossguard_contracts import (
    AnalysisNotObtainedReason,
    Conclusion,
    DecisionRecord,
    EscalationTrigger,
    FindingKind,
    Manifest,
    Novelty,
    RunRecord,
    Verdict,
)
from crossguard_pipeline import (
    STAGE_ORDER,
    TOOL_PINS,
    ChangedFile,
    LLMError,
    LLMErrorKind,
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
)
from crossguard_pipeline.providers import BACKOFF_SECONDS
from crossguard_pipeline.types import NotSent, NotSentReason
from crossguard_pipeline.verifier.options import MAX_CHUNKS
from crossguard_testkit import (
    MALFORMED_NOT_JSON,
    FakeGitHub,
    FakeLLM,
    FakePatchSandbox,
    RecordingAuditSink,
    skeleton_ports,
)
from crossguard_testkit.fixtures import load_webhook

PATCH_STAGES = ("request_proof", "propose_patch", "verify_patch")
NOTES = "app/ser/notes.txt"
NOTES_TEXT = "rotate the signing key on Fridays\n"
ROW = "gate.analysis-not-obtained"
TODAY = "a later run obtained a verdict"


def _no_hits(call: ToolCall) -> RunResult:
    """Well-formed output of the pinned version of each tool, with no result."""
    tool = call.argv[0]
    if call.argv[1:] == ("version",):
        return RunResult(exit_code=0, stdout=TOOL_PINS[tool].encode("ascii") + b"\n")
    targets = [arg for arg in call.argv if arg.startswith("tree/")]
    sarif: dict[str, object] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {"name": tool, "version": TOOL_PINS[tool], "rules": [{"id": "r1"}]}
                },
                "results": [],
                "properties": {"metrics": {**{t: {} for t in targets}, "_totals": {}}},
                "invocations": [{"executionSuccessful": True}],
            }
        ],
    }
    call.outputs["sarif"].write_text(json.dumps(sarif), encoding="utf-8")
    if tool == "semgrep":
        report: dict[str, object] = {
            "version": TOOL_PINS[tool],
            "results": [],
            "errors": [],
            "paths": {"scanned": targets},
        }
        call.outputs["json"].write_text(json.dumps(report), encoding="utf-8")
    return RunResult(exit_code=0)


CONFIG = ScanConfig(runner=_no_hits, semgrep_rule_dirs=())


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    return root


def _ctx(
    tmp_path: Path,
    added: dict[str, str] | None = None,
    *,
    limits: dict[str, int] | None = None,
    secret_paths: tuple[str, ...] = (),
) -> ReviewContext:
    """An eligible pull request that adds files under a sensitive path, so a trigger fires."""
    added = {NOTES: NOTES_TEXT} if added is None else added
    base = {"app/__init__.py": ""}
    manifest = Manifest.model_validate(
        {
            "sensitive_paths": ["app/ser/**"],
            "secret_paths": list(secret_paths),
            "gate": {"limits": limits or {}},
        }
    )
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    assert pr.installation_id is not None
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    return ReviewContext(
        pr=pr,
        manifest=manifest,
        head_dir=_write(tmp_path / "head", base | added),
        merge_base_dir=_write(tmp_path / "base", base),
        default_branch_dir=_write(tmp_path / "default", base),
        changed_files=tuple(ChangedFile(path=name, status="added") for name in sorted(added)),
        allowlist=ServiceAllowlist(
            installation_ids=frozenset({pr.installation_id}),
            repository_ids=frozenset({pr.repo_id}),
            user_ids=frozenset({pr.author_id}),
        ),
        artifact_dir=artifacts,
    )


class _Time:
    """A clock that is a counter, and a sleep that moves it and notes its argument."""

    def __init__(self) -> None:
        self.now = 1_000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _summary(github: FakeGitHub) -> str:
    (check_run,) = github.check_runs
    assert check_run.summary is not None
    return check_run.summary


def _without_event_ids(decisions: list[DecisionRecord]) -> list[dict[str, object]]:
    return [d.model_dump(mode="json", exclude={"audit_event_id"}) for d in decisions]


# --- the signature and the defaults -----------------------------------------------------------


def test_the_two_keywords_are_keyword_only_and_default_to_todays_behaviour() -> None:
    parameters = inspect.signature(run_review).parameters
    assert list(parameters) == ["ctx", "ports", "scan_config", "verify_options", "patch_stages"]
    assert parameters["verify_options"].default is None
    assert parameters["patch_stages"].default is True
    for name in ("scan_config", "verify_options", "patch_stages"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_the_default_call_runs_every_stage_in_order() -> None:
    llm = FakeLLM()
    ctx = ReviewContext(pr=PullRequestRef.from_pull_request_event(load_webhook()), manifest=None)

    outcome = run_review(ctx, skeleton_ports(llm=llm))

    assert outcome.stages_run == STAGE_ORDER
    assert llm.requests == [], "no trigger fired, so no model is asked"
    assert outcome.verified == VerifyResult()
    assert outcome.verified.not_obtained_reason is AnalysisNotObtainedReason.NOT_CALLED_FOR


def test_the_default_run_on_a_provider_that_never_answers_ends_without_a_wait(
    tmp_path: Path,
) -> None:
    """The one-shot command's ports hold a ``FakeLLM`` with nothing scripted: it is
    ``unavailable``, which is never waited on, so the run ends by itself."""
    llm = FakeLLM()
    outcome = run_review(_ctx(tmp_path / "default"), skeleton_ports(llm=llm), scan_config=CONFIG)
    assert len(llm.requests) == 1
    assert outcome.record.analysis_not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert outcome.verified.error_retries == 0

    time = _Time()
    options = VerifyOptions(clock=time.clock, sleep=time.sleep)
    again = run_review(
        _ctx(tmp_path / "timed"), skeleton_ports(), scan_config=CONFIG, verify_options=options
    )
    assert time.slept == [] and time.now == 1_000.0
    assert again.record.analysis_not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert again.stages_run == STAGE_ORDER


# --- verify_options ---------------------------------------------------------------------------


def test_verify_options_reach_the_verify_stage(tmp_path: Path) -> None:
    """D-19: the request carries the seed and the model id of the caller's options."""
    time = _Time()
    llm = FakeLLM([LLMError(LLMErrorKind.RATE_LIMIT), Verdict()])
    options = VerifyOptions(
        seed=7, model_id="model-of-the-test", clock=time.clock, sleep=time.sleep
    )

    outcome = run_review(
        _ctx(tmp_path), skeleton_ports(llm=llm), scan_config=CONFIG, verify_options=options
    )

    assert [(r.seed, r.model_id, r.purpose) for r in llm.requests] == [
        (7, "model-of-the-test", "verdict")
    ] * 2
    assert time.slept == [BACKOFF_SECONDS[0]], "the caller's sleep is the one that waits"
    assert outcome.record.analysis_obtained
    assert EscalationTrigger.SENSITIVE_PATH in outcome.record.triggers_fired
    (envelope,) = outcome.record.verdict_envelopes
    assert envelope.model_id == "model-of-the-test"

    plain = FakeLLM([Verdict()])
    run_review(_ctx(tmp_path / "plain"), skeleton_ports(llm=plain), scan_config=CONFIG)
    (request,) = plain.requests
    assert (request.seed, request.model_id) == (None, ""), "without options: the stage's defaults"


# --- patch_stages -----------------------------------------------------------------------------


def test_without_the_patch_stages_the_run_decides_the_same(tmp_path: Path) -> None:
    """D-19: the three stages are neither called nor marked, and the gate decides as before."""

    def run(name: str, *, patch_stages: bool) -> tuple[ReviewOutcome, FakeLLM, FakePatchSandbox]:
        llm, sandbox, sink = FakeLLM([Verdict()]), FakePatchSandbox(), RecordingAuditSink()
        ports = skeleton_ports(llm=llm, sandbox=sandbox, audit=sink)
        ctx = _ctx(tmp_path / name, {NOTES: NOTES_TEXT, ".mcp.json": '{"mcpServers": {}}\n'})
        outcome = run_review(ctx, ports, scan_config=CONFIG, patch_stages=patch_stages)
        assert sink.chain_is_intact()
        staged = [e.body["stage"] for e in sink.events if e.body.get("stage") in PATCH_STAGES]
        assert staged == (list(PATCH_STAGES) if patch_stages else [])
        return outcome, llm, sandbox

    default, _, _ = run("default", patch_stages=True)
    without, llm, sandbox = run("without", patch_stages=False)

    assert default.stages_run == STAGE_ORDER
    assert without.stages_run == tuple(name for name in STAGE_ORDER if name not in PATCH_STAGES)
    assert sandbox.requests == []
    assert [request.purpose for request in llm.requests] == ["verdict"]
    assert without.conclusion is default.conclusion is Conclusion.ACTION_REQUIRED
    assert without.record.would_conclude is default.record.would_conclude
    assert without.record.findings == default.record.findings
    assert without.record.findings, "the comparison is not of two empty lists"
    assert _without_event_ids(without.record.decisions) == _without_event_ids(
        default.record.decisions
    )
    assert without.record.verdict_envelopes == default.record.verdict_envelopes


# --- what the outcome carries (D-33) ----------------------------------------------------------


def test_the_outcome_carries_the_verify_stages_counters_and_the_record_does_not(
    tmp_path: Path,
) -> None:
    time = _Time()
    llm = FakeLLM([MALFORMED_NOT_JSON, LLMError(LLMErrorKind.TIMEOUT), Verdict()])
    options = VerifyOptions(clock=time.clock, sleep=time.sleep)

    outcome = run_review(
        _ctx(tmp_path), skeleton_ports(llm=llm), scan_config=CONFIG, verify_options=options
    )

    verified = outcome.verified
    assert verified.obtained and outcome.record.analysis_obtained
    assert (verified.schema_retries, verified.error_retries) == (1, 1)
    assert (verified.dropped_verdicts, verified.dropped_net_new) == (0, 0)
    assert verified.not_sent == ()
    assert list(verified.envelopes) == outcome.record.verdict_envelopes
    for name in ("not_sent", "schema_retries", "error_retries", "dropped_verdicts"):
        assert name not in RunRecord.model_fields
        assert name not in outcome.record.model_dump_json()

    bare = ReviewOutcome(record=outcome.record, check_run_id=1, stages_run=())
    assert bare.verified == VerifyResult(), "a caller that builds an outcome need not pass it"


# --- the true reason of a run that sent nothing (D-27) ----------------------------------------

CAUSES = {
    "nothing_to_send": "no line of a file could be sent to a model",
    "file_over_limit": "a file was over the size limit of one request",
    "chunk_limit": "the input needed more than 64 requests",
}


@dataclass(frozen=True)
class NotSentRun:
    outcome: ReviewOutcome
    llm: FakeLLM
    would_change_if: str
    """Of the record of the finding for analysis that was not obtained."""
    summary: str


def _not_sent_run(tmp_path: Path, case: str) -> NotSentRun:
    """A run that is not obtained for one of the three reasons the contract calls
    ``provider_failed`` although no provider failed."""
    if case == "nothing_to_send":
        llm = FakeLLM([Verdict()])
        ctx = _ctx(tmp_path, secret_paths=("app/ser/**",))
    elif case == "file_over_limit":
        llm = FakeLLM([Verdict()])
        ctx = _ctx(tmp_path, {NOTES: "a line of notes\n" * 40}, limits={"max_diff_bytes": 300})
    else:
        names = [f"app/ser/n{n:02d}.txt" for n in range(MAX_CHUNKS + 2)]
        added = {name: "one line of notes\n" for name in names}
        probe = FakeLLM([Verdict()])
        run_review(
            _ctx(tmp_path / "probe", {names[0]: added[names[0]]}),
            skeleton_ports(llm=probe),
            scan_config=CONFIG,
        )
        (whole,) = probe.requests
        one_file = len(whole.input_text.encode("utf-8"))
        llm = FakeLLM([Verdict()] * (MAX_CHUNKS + 2))
        ctx = _ctx(tmp_path / "run", added, limits={"max_diff_bytes": one_file})
    github, sink = FakeGitHub(), RecordingAuditSink()
    outcome = run_review(
        ctx, skeleton_ports(llm=llm, github=github, audit=sink), scan_config=CONFIG
    )
    assert sink.chain_is_intact()
    (missing,) = [
        f
        for f in outcome.record.findings
        if f.kind is FindingKind.ANALYSIS_NOT_OBTAINED and f.novelty is Novelty.NEW
    ]
    (record,) = [d for d in outcome.record.decisions if d.subject.id == missing.finding_id]
    assert record.rule_id == ROW
    return NotSentRun(outcome, llm, record.would_change_if, _summary(github))


@pytest.mark.parametrize("case", sorted(CAUSES))
def test_the_outcome_names_what_was_not_sent_and_the_run_is_not_obtained(
    tmp_path: Path, case: str
) -> None:
    """D-27 and D-33: the reason on the record is ``provider_failed``; the true one is
    in ``not_sent`` of the outcome, and the gate's finding is there as for any such run."""
    run = _not_sent_run(tmp_path, case)

    record = run.outcome.record
    assert not record.analysis_obtained
    assert record.analysis_not_obtained_reason is AnalysisNotObtainedReason.PROVIDER_FAILED
    assert run.outcome.conclusion is Conclusion.NEUTRAL
    reasons = {entry.reason for entry in run.outcome.verified.not_sent}
    assert NotSentReason(case) in reasons
    if case == "nothing_to_send":
        assert run.llm.requests == []
        assert NotSent(None, NotSentReason.NOTHING_TO_SEND) in run.outcome.verified.not_sent
    elif case == "file_over_limit":
        assert run.llm.requests == []
        assert run.outcome.verified.not_sent == (
            NotSent(None, NotSentReason.FILE_OVER_LIMIT, NOTES),
        )
    else:
        assert len(run.llm.requests) == len(record.verdict_envelopes) == MAX_CHUNKS == 64
        assert [e.reason for e in run.outcome.verified.not_sent] == [NotSentReason.CHUNK_LIMIT] * 2


@pytest.mark.xfail(
    strict=True,
    reason="D-27 is built behind the gate's name_not_sent keyword and not switched on in "
    "run_review: the worker calls the gate without it, and services/worker/tests/"
    "test_worker_decisions.py::test_the_worker_and_the_one_shot_driver_decide_and_record_the_same "
    "holds both drivers to equal records and summaries. Both drivers have to pass it together.",
)
@pytest.mark.parametrize("case", sorted(CAUSES))
def test_run_review_says_the_true_reason_in_the_record_and_the_summary(
    tmp_path: Path, case: str
) -> None:
    run = _not_sent_run(tmp_path, case)

    sentence = f"{TODAY}; this run obtained none because {CAUSES[case]}"
    assert run.would_change_if == sentence
    assert f"would change if `{sentence}`" in run.summary


def test_a_provider_that_failed_keeps_todays_sentence(tmp_path: Path) -> None:
    github = FakeGitHub()
    outcome = run_review(
        _ctx(tmp_path), skeleton_ports(llm=FakeLLM(), github=github), scan_config=CONFIG
    )

    assert [entry.reason for entry in outcome.verified.not_sent] == [NotSentReason.NO_ANSWER]
    (missing,) = [f for f in outcome.record.findings if f.kind is FindingKind.ANALYSIS_NOT_OBTAINED]
    (record,) = [d for d in outcome.record.decisions if d.subject.id == missing.finding_id]
    assert record.would_change_if == TODAY
    assert "this run obtained none because" not in _summary(github)


# --- the public names (D-21) ------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "select_provider",
        "requested_model_id",
        "ProviderConfigError",
        "PROMPT_VERSION",
        "VerifyOptions",
        "complete_with_recovery",
        "ClaudeSubscriptionProvider",
        "OllamaProvider",
        "AnthropicApiProvider",
    ],
)
def test_the_public_names_are_importable_from_the_package_root(name: str) -> None:
    assert name in crossguard_pipeline.__all__
    assert getattr(crossguard_pipeline, name) is not None


def test_the_package_root_does_not_export_the_text_of_the_system_prompt() -> None:
    """D-26: a caller reads the prompt's version from the root, not its text."""
    from crossguard_pipeline.verifier import prompt

    assert crossguard_pipeline.PROMPT_VERSION == prompt.PROMPT_VERSION
    assert "SYSTEM_PROMPT" not in crossguard_pipeline.__all__
    assert not hasattr(crossguard_pipeline, "SYSTEM_PROMPT")
    for name in crossguard_pipeline.__all__:
        assert getattr(crossguard_pipeline, name) != prompt.SYSTEM_PROMPT
