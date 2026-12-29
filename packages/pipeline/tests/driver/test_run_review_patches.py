"""``run_review`` and the three patch stages: the options it hands them, the
order, what ``ReviewOutcome`` carries, what the summary is given, and the
public names. No model, no scanner and no container runs; ``git`` does not
run either, because the stages are stood in for where a test needs it.
"""

from __future__ import annotations

import dataclasses
import inspect
import json
from collections.abc import Sequence
from pathlib import Path

import pytest

import crossguard_pipeline
from crossguard_contracts import (
    Check,
    Eligibility,
    Finding,
    FindingKind,
    FindingSource,
    LineRange,
    Manifest,
    PatchProposal,
    ProofTest,
    RunRecord,
    Verdict,
)
from crossguard_pipeline import (
    MAX_PATCH_CALLS,
    MAX_PROOF_CALLS,
    MAX_SANDBOX_RUNS,
    STAGE_ORDER,
    TOOL_PINS,
    ChangedFile,
    CorroboratedNetNew,
    CorroborationResult,
    PatchCounts,
    PatchOptions,
    PatchRequests,
    PatchVerification,
    ProofRequests,
    PullRequestRef,
    ReviewContext,
    ReviewOutcome,
    RunResult,
    ScanConfig,
    ServiceAllowlist,
    ToolCall,
    VerifyOptions,
    patch_counts,
    propose_patches,
    request_proofs,
    run_review,
    stages,
)
from crossguard_pipeline.patch_requests import LineEdit, PatchAnswer, prompts
from crossguard_pipeline.verifier import SYSTEM_PROMPT
from crossguard_testkit import FakeLLM, FakePatchSandbox, examples, skeleton_ports
from crossguard_testkit.fixtures import load_webhook

PATCH_STAGES = ("request_proof", "propose_patch", "verify_patch")
NOTES = "app/ser/notes.txt"
LEDGER = "app/ser/ledger.py"
LEDGER_HEAD = (
    "import json\nimport pickle\n\n\ndef read_entry(blob):\n"
    "    record = pickle.loads(blob)\n    return record\n"
)
NET_NEW_ID = "nn1:0"
ELIGIBLE = Eligibility(eligible=True)
MANIFEST = Manifest.model_validate(
    {
        "sensitive_paths": ["app/ser/**"],
        "surfaces": [{"pattern": "tests/**", "surface": "test"}],
        "gate": {"proof": {"fixtures": ["client"]}},
    }
)
PROOF = ProofTest(
    target_finding_id=NET_NEW_ID,
    test_file="tests/test_entry.py",
    test_source="def test_entry(client):\n    assert client is not None\n",
)
PROPOSAL = PatchProposal(
    target_finding_ids=[NET_NEW_ID],
    unified_diff=(
        f"--- a/{LEDGER}\n+++ b/{LEDGER}\n@@ -3,5 +3,5 @@\n \n \n def read_entry(blob):\n"
        "-    record = pickle.loads(blob)\n+    record = json.loads(blob)\n     return record\n"
    ),
)
ANSWER = PatchAnswer(
    finding_id=NET_NEW_ID,
    edits=[LineEdit(first_line=6, last_line=6, new_lines=["    record = json.loads(blob)"])],
)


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


def _ctx(tmp_path: Path, added: dict[str, str] | None = None) -> ReviewContext:
    """An eligible pull request that adds a file under a sensitive path."""
    added = {NOTES: "rotate the signing key on Fridays\n"} if added is None else added
    base = {"app/__init__.py": ""}
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    assert pr.installation_id is not None
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    return ReviewContext(
        pr=pr,
        manifest=MANIFEST,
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


def _clock() -> float:
    return 1_000.0


def _sleep(seconds: float) -> None:
    raise AssertionError(f"a run of this file waited {seconds} seconds")


OPTIONS = VerifyOptions(clock=_clock, sleep=_sleep)
VERIFICATION = PatchVerification(
    proposal=PROPOSAL,
    accepted=False,
    checks=(Check(name="patch.target", passed=False, detail="unknown-finding"),),
)


class _Stages:
    """Stands in for the three patch stages and keeps what each was handed."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[str] = []
        self.options: dict[str, object] = {}
        self.handed: dict[str, tuple[object, ...]] = {}
        self.summary_proofs: list[object] = []
        real_conclude = stages.conclude_check_run

        def proofs(*args: object, options: object = None) -> ProofRequests:
            self._note("request_proof", args, options)
            return ProofRequests(proofs=(PROOF,), asked=1)

        def patches(*args: object, options: object = None) -> PatchRequests:
            self._note("propose_patch", args, options)
            return PatchRequests(proposals=(PROPOSAL,), asked=1)

        def verify(*args: object, options: object = None) -> tuple[PatchVerification, ...]:
            self._note("verify_patch", args, options)
            return (VERIFICATION,)

        def conclude(*args: object, **kwargs: object) -> None:
            self.summary_proofs.append(kwargs.get("proofs"))
            real_conclude(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr("crossguard_pipeline.oneshot.request_proofs", proofs)
        monkeypatch.setattr("crossguard_pipeline.oneshot.propose_patches", patches)
        monkeypatch.setattr(stages, "verify_patch", verify)
        monkeypatch.setattr(stages, "conclude_check_run", conclude)

    def _note(self, name: str, args: tuple[object, ...], options: object) -> None:
        self.calls.append(name)
        self.options[name] = options
        self.handed[name] = args


def _reviewed(
    tmp_path: Path, *, patch_options: PatchOptions | None = None, patch_stages: bool = True
) -> ReviewOutcome:
    return run_review(
        _ctx(tmp_path),
        skeleton_ports(llm=FakeLLM([Verdict()])),
        scan_config=CONFIG,
        verify_options=OPTIONS,
        patch_options=patch_options,
        patch_stages=patch_stages,
    )


# ------------------------------------------------------------------ the keyword and the options


def test_patch_options_is_keyword_only_with_default_none_and_the_default_call_works() -> None:
    parameter = inspect.signature(run_review).parameters["patch_options"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is None
    assert (MAX_PROOF_CALLS, MAX_PATCH_CALLS, MAX_SANDBOX_RUNS) == (8, 8, 8)

    llm, sandbox = FakeLLM(), FakePatchSandbox()
    ctx = ReviewContext(pr=PullRequestRef.from_pull_request_event(load_webhook()), manifest=None)
    outcome = run_review(ctx, skeleton_ports(llm=llm, sandbox=sandbox))

    assert outcome.stages_run == STAGE_ORDER
    assert llm.requests == [] and sandbox.requests == []
    assert outcome.patches == () and outcome.patch_counts == PatchCounts()
    assert outcome.proof_requests == ProofRequests()
    assert outcome.patch_requests == PatchRequests()


def test_without_patch_options_the_stages_get_the_verify_options_and_the_scan_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stood_in = _Stages(monkeypatch)

    _reviewed(tmp_path)

    assert stood_in.calls == list(PATCH_STAGES)
    for name in PATCH_STAGES:
        options = stood_in.options[name]
        assert isinstance(options, PatchOptions)
        assert options == PatchOptions(verify=OPTIONS, scan=CONFIG)
        assert options.verify is OPTIONS and options.scan is CONFIG
    assert len({id(options) for options in stood_in.options.values()}) == 1


def test_the_callers_patch_options_reach_all_three_stages_as_they_are(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stood_in = _Stages(monkeypatch)
    own = PatchOptions(max_proof_calls=2, max_patch_calls=3, max_sandbox_runs=1)

    _reviewed(tmp_path, patch_options=own)

    assert [stood_in.options[name] for name in PATCH_STAGES] == [own, own, own]
    assert all(stood_in.options[name] is own for name in PATCH_STAGES)


def test_verify_patch_is_handed_the_proposals_the_proofs_and_the_sandbox_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stood_in = _Stages(monkeypatch)
    sandbox = FakePatchSandbox()
    ctx = _ctx(tmp_path)

    run_review(
        ctx,
        skeleton_ports(llm=FakeLLM([Verdict()]), sandbox=sandbox),
        scan_config=CONFIG,
        verify_options=OPTIONS,
    )

    handed = stood_in.handed["verify_patch"]
    assert handed[0] is ctx
    assert handed[2] == (PROPOSAL,) and handed[3] == (PROOF,)
    assert isinstance(handed[4], Eligibility) and handed[4].eligible
    assert handed[5] is sandbox
    assert handed[1] == stood_in.handed["request_proof"][1] == stood_in.handed["propose_patch"][1]


# ------------------------------------------------------------------ the order (D-07)


def test_the_proof_stage_runs_before_the_patch_stage_and_both_before_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stood_in = _Stages(monkeypatch)

    outcome = _reviewed(tmp_path)

    assert stood_in.calls == ["request_proof", "propose_patch", "verify_patch"]
    run = list(outcome.stages_run)
    corroborate, gate = run.index("corroborate"), run.index("gate")
    assert run[corroborate + 1 : gate] == ["request_proof", "propose_patch", "verify_patch"]


def _mentions_a_patch(function: object) -> list[str]:
    """The parameters of ``function`` that are named for, or annotated with,
    a proposal or a verification."""
    found: list[str] = []
    for name, parameter in inspect.signature(function).parameters.items():  # type: ignore[arg-type]
        text = f"{name} {parameter.annotation}".lower()
        words = ("proposal", "patchverification", "unified_diff", "verification")
        if any(word in text for word in words) or name in ("patch", "patches"):
            found.append(name)
    return found


def test_a_proof_is_asked_for_through_functions_that_take_nothing_of_a_patch() -> None:
    assert _mentions_a_patch(stages.request_proof) == []
    assert _mentions_a_patch(request_proofs) == []
    assert list(inspect.signature(stages.request_proof).parameters) == [
        "ctx",
        "findings",
        "corroborated",
        "eligibility",
        "llm",
        "options",
    ]
    assert list(inspect.signature(request_proofs).parameters) == list(
        inspect.signature(stages.request_proof).parameters
    )
    assert _mentions_a_patch(stages.verify_patch) == ["proposals"], "the helper sees a proposal"
    source = inspect.getsource(run_review)
    assert source.index("request_proofs(") < source.index("propose_patches(")
    assert source.index("propose_patches(") < source.index("stages.verify_patch(")
    proof_call = source[source.index("request_proofs(") : source.index('mark("request_proof")')]
    assert "patch_requests" not in proof_call and "patches" not in proof_call


def _net_new() -> Finding:
    return examples.finding().model_copy(
        update={
            "fingerprint": "nn1",
            "finding_id": NET_NEW_ID,
            "source": FindingSource.LLM,
            "kind": FindingKind.LLM_NET_NEW,
            "tool": "crossguard-llm",
            "rule_id": "CWE-502",
            "cwe": "CWE-502",
            "file": LEDGER,
            "lines": LineRange(start=6, end=6),
            "enclosing_function": "read_entry",
            "resolution": None,
            "resolution_reason": None,
            "sarif_ref": None,
        }
    )


def test_the_stage_functions_return_the_tuples_of_the_functions_run_review_calls(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path, {LEDGER: LEDGER_HEAD})
    findings = (_net_new(),)
    grounded = CorroborationResult(
        net_new=(CorroboratedNetNew(finding=findings[0], checks=(Check(name="c1", passed=True),)),)
    )
    options = PatchOptions(verify=OPTIONS)

    def asked(answer: ProofTest | PatchAnswer) -> FakeLLM:
        return FakeLLM([answer])

    staged = stages.request_proof(ctx, findings, grounded, ELIGIBLE, asked(PROOF), options=options)
    full = request_proofs(ctx, findings, grounded, ELIGIBLE, asked(PROOF), options=options)
    assert staged == full.proofs == (PROOF,)
    assert (full.asked, full.dropped, full.not_asked) == (1, (), ())

    staged_patches = stages.propose_patch(
        ctx, findings, grounded, ELIGIBLE, asked(ANSWER), options=options
    )
    full_patches = propose_patches(
        ctx, findings, grounded, ELIGIBLE, asked(ANSWER), options=options
    )
    assert staged_patches == full_patches.proposals == (PROPOSAL,)
    assert full_patches.asked == 1


# ------------------------------------------------------------------ patch_stages=False


def test_patch_stages_false_calls_none_of_the_three_and_hands_the_gate_no_patch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stood_in = _Stages(monkeypatch)
    seen: list[Sequence[PatchVerification]] = []
    real_gate = stages.gate

    def gate(*args: object, **kwargs: object) -> object:
        seen.append(args[5])  # type: ignore[arg-type]
        return real_gate(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(stages, "gate", gate)

    outcome = _reviewed(tmp_path, patch_stages=False, patch_options=PatchOptions())

    assert stood_in.calls == []
    assert not set(PATCH_STAGES) & set(outcome.stages_run)
    assert seen == [()]
    assert stood_in.summary_proofs == [()]
    assert outcome.patches == () and outcome.patch_counts == PatchCounts()
    assert outcome.proof_requests == ProofRequests()
    assert outcome.patch_requests == PatchRequests()


# ------------------------------------------------------------------ ReviewOutcome and the summary


def test_the_outcome_carries_the_results_of_the_three_stages_and_their_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _Stages(monkeypatch)

    outcome = _reviewed(tmp_path)

    assert outcome.proof_requests == ProofRequests(proofs=(PROOF,), asked=1)
    assert outcome.patch_requests == PatchRequests(proposals=(PROPOSAL,), asked=1)
    assert outcome.patches == (VERIFICATION,)
    assert outcome.patch_counts == patch_counts((VERIFICATION,))
    assert outcome.patch_counts.proposals == 1 and outcome.patch_counts.accepted == 0
    fields = {field.name: field for field in dataclasses.fields(ReviewOutcome)}
    added = ("proof_requests", "patch_requests", "patches", "patch_counts")
    for name in added:
        field = fields[name]
        has_default = (
            field.default is not dataclasses.MISSING
            or field.default_factory is not dataclasses.MISSING
        )
        assert has_default, name
    bare = ReviewOutcome(record=outcome.record, check_run_id=1, stages_run=())
    assert (bare.proof_requests, bare.patch_requests, bare.patches, bare.patch_counts) == (
        ProofRequests(),
        PatchRequests(),
        (),
        PatchCounts(),
    )


def test_nothing_of_the_patch_stages_is_added_to_the_run_record() -> None:
    names = set(RunRecord.model_fields)
    assert not names & {"proof_requests", "patch_requests", "patches", "patch_counts"}
    schema = json.dumps(RunRecord.model_json_schema())
    for word in ("PatchVerification", "PatchCounts", "ProofRequests", "PatchRequests"):
        assert word not in schema
    assert "ProofTest" not in schema, "the contract has no place for a proof test"


def test_the_summary_is_handed_the_runs_verifications(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stood_in = _Stages(monkeypatch)

    outcome = _reviewed(tmp_path)

    assert stood_in.summary_proofs == [outcome.patches]
    assert stood_in.summary_proofs == [(VERIFICATION,)]


# ------------------------------------------------------------------ the public names


def test_the_names_of_the_patch_stages_are_public_and_no_prompt_is() -> None:
    names = [
        "PatchOptions",
        "MAX_PROOF_CALLS",
        "MAX_PATCH_CALLS",
        "MAX_SANDBOX_RUNS",
        "PROOF_PROMPT_VERSION",
        "PATCH_PROMPT_VERSION",
        "PatchCheck",
        "PatchDetail",
        "ProofDrop",
        "NotAsked",
        "AnswerRefusal",
        "PatchCounts",
        "ProofRequests",
        "PatchRequests",
        "patch_counts",
        "request_proofs",
        "propose_patches",
    ]
    for name in names:
        assert name in crossguard_pipeline.__all__, name
        assert hasattr(crossguard_pipeline, name), name
    assert crossguard_pipeline.PROOF_PROMPT_VERSION == prompts.PROOF_PROMPT_VERSION
    assert crossguard_pipeline.PATCH_PROMPT_VERSION == prompts.PATCH_PROMPT_VERSION
    held = (prompts.PROOF_SYSTEM_PROMPT, prompts.PATCH_SYSTEM_PROMPT, SYSTEM_PROMPT)
    for name in dir(crossguard_pipeline):
        assert "SYSTEM_PROMPT" not in name, name
        assert "delimiter_source" not in name.lower(), name
        value = getattr(crossguard_pipeline, name)
        assert not any(value is prompt for prompt in held), name
    assert crossguard_pipeline.STUB_STAGES == ()
    assert "stub" not in (crossguard_pipeline.__doc__ or "").replace("no stage is a stub", "")
