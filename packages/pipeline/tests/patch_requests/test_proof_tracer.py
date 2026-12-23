"""request_proof end to end on a scripted provider: one net-new finding out, one ProofTest back.

No test here calls a model or waits: the provider is ``FakeLLM`` and every
options object has a clock that is a number and a sleep that moves it.
"""

from __future__ import annotations

import ast
import inspect
import json
import re
import secrets
from pathlib import Path

import pytest

import crossguard_pipeline.patch_requests as package
from crossguard_contracts import (
    Check,
    Eligibility,
    Finding,
    FindingKind,
    FindingSource,
    IneligibleReason,
    LineRange,
    Manifest,
    Novelty,
    ProofTest,
)
from crossguard_pipeline import LLMError, LLMErrorKind, LLMRequest, LLMResponse
from crossguard_pipeline.patch_requests import (
    DEFAULT_PATCH_BUDGET_S,
    DEFAULT_PROOF_BUDGET_S,
    MAX_ANSWER_BYTES,
    MAX_PATCH_CALLS,
    MAX_PROOF_CALLS,
    MAX_PROOF_SOURCE_BYTES,
    MAX_SANDBOX_RUNS,
    PATCH_PROMPT_VERSION,
    PROOF_PROMPT_VERSION,
    NotAsked,
    PatchOptions,
    ProofRequests,
    prompts,
    request_proofs,
)
from crossguard_pipeline.stages import request_proof
from crossguard_pipeline.types import (
    CorroboratedNetNew,
    CorroborationResult,
    DroppedCount,
    PullRequestRef,
    ReviewContext,
)
from crossguard_pipeline.verifier import (
    CONTEXT_LINES,
    LABEL_FILE,
    LABEL_FINDINGS,
    LABEL_MANIFEST,
    SYSTEM_PROMPT,
    VerifyOptions,
)
from crossguard_testkit import MALFORMED_NOT_JSON, FakeLLM, examples
from crossguard_testkit.fixtures import load_webhook

ID = "nn1:0"
PATH = "app/ledger.py"
LINE = 20
LINES = 50
INSIDE = "MARKER-INSIDE-THE-WINDOW"
OUTSIDE = "MARKER-OUTSIDE-THE-WINDOW"
PROOF_PATH = "tests/test_proof_entry.py"
PROOF_SOURCE = "def test_other_tenant_cannot_read(client):\n    assert client is not None\n"
ELIGIBLE = Eligibility(eligible=True)
INELIGIBLE = Eligibility(eligible=False, reasons=[IneligibleReason.AUTHOR_NOT_ALLOWLISTED])
MANIFEST = Manifest.model_validate(
    {
        "surfaces": [
            {"pattern": "tests/**", "surface": "test"},
            {"pattern": "docs/**", "surface": "docs"},
        ],
        "gate": {"proof": {"fixtures": ["client", "db_session"]}},
    }
)
_BEGIN = re.compile(r"^([0-9a-f]{32}) BEGIN ", re.MULTILINE)


class _Time:
    """A clock that is a number and a sleep that moves it."""

    def __init__(self) -> None:
        self.now = 1_000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _options(time: _Time | None = None, **verify: object) -> PatchOptions:
    time = time or _Time()
    return PatchOptions(verify=VerifyOptions(clock=time.clock, sleep=time.sleep, **verify))  # type: ignore[arg-type]


def _source() -> str:
    lines = [f"# line {n}" for n in range(1, LINES + 1)]
    lines[LINE - 1] = "    return repo.get(entry_id)"
    lines[LINE - 4] = f"# {INSIDE}"
    lines[LINE + CONTEXT_LINES] = f"# {OUTSIDE}"
    return "\n".join(lines) + "\n"


def _net_new(finding_id: str = ID, line: int = LINE, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "fingerprint": finding_id.split(":")[0],
            "kind": FindingKind.LLM_NET_NEW,
            "source": FindingSource.LLM,
            "tool": "crossguard",
            "rule_id": "llm.net-new.cwe-639",
            "cwe": "CWE-639",
            "file": PATH,
            "lines": LineRange(start=line, end=line),
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _corroborated(*findings: Finding, c1: bool | None = True) -> CorroborationResult:
    checks = () if c1 is None else (Check(name="c1", passed=c1),)
    return CorroborationResult(
        net_new=tuple(CorroboratedNetNew(finding=f, checks=checks) for f in findings)
    )


def _ctx(tmp_path: Path, manifest: Manifest | None = MANIFEST) -> ReviewContext:
    head = tmp_path / "head"
    target = head / PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_source(), encoding="utf-8")
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    return ReviewContext(pr=pr, manifest=manifest, head_dir=head)


def _proof(finding_id: str = ID, test_file: str = PROOF_PATH, source: str = PROOF_SOURCE) -> str:
    return json.dumps(
        {"target_finding_id": finding_id, "test_file": test_file, "test_source": source}
    )


def _delimiter(input_text: str) -> str:
    found = set(_BEGIN.findall(input_text))
    assert len(found) == 1
    return found.pop()


def _blocks(input_text: str, delimiter: str) -> dict[str, list[str]]:
    """Each block's lines under its label; a label occurs once in these requests."""
    blocks: dict[str, list[str]] = {}
    label: str | None = None
    for line in input_text.split("\n"):
        if line.startswith(delimiter):
            word, _, name = line[len(delimiter) + 1 :].partition(" ")
            if label is None:
                assert word == "BEGIN" and name not in blocks
                label = name
                blocks[label] = []
            else:
                assert (word, name) == ("END", label)
                label = None
        elif label is not None:
            blocks[label].append(line)
    assert label is None
    return blocks


def _outside(input_text: str, delimiter: str) -> list[str]:
    """Every line that is in no block, with the delimiter taken out."""
    kept: list[str] = []
    inside = False
    for line in input_text.split("\n"):
        if line.startswith(delimiter):
            inside = not inside
            kept.append(line.replace(delimiter, "<d>"))
        elif not inside:
            kept.append(line.replace(delimiter, "<d>"))
    return kept


def _ask(
    tmp_path: Path, llm: FakeLLM, *findings: Finding, options: PatchOptions | None = None
) -> ProofRequests:
    asked = findings or (_net_new(),)
    return request_proofs(
        _ctx(tmp_path), asked, _corroborated(*asked), ELIGIBLE, llm, options=options or _options()
    )


# --- the signature (D-01, D-07) -------------------------------------------------------------


def test_the_five_argument_call_works_and_options_is_keyword_only_with_default_none(
    tmp_path: Path,
) -> None:
    parameters = inspect.signature(request_proof).parameters
    assert list(parameters) == ["ctx", "findings", "corroborated", "eligibility", "llm", "options"]
    assert parameters["options"].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["options"].default is None
    assert all(
        parameters[name].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
        for name in list(parameters)[:5]
    )
    finding = _net_new()
    assert (
        request_proof(_ctx(tmp_path), (finding,), _corroborated(finding), INELIGIBLE, FakeLLM())
        == ()
    )


def test_the_proof_stage_has_no_parameter_that_could_carry_a_proposal() -> None:
    signature = inspect.signature(request_proof)
    annotations = [str(p.annotation) for p in signature.parameters.values()]
    annotations.append(str(signature.return_annotation))
    assert not any("PatchProposal" in text or "PatchVerification" in text for text in annotations)
    assert not any("propos" in name or "patch" in name for name in signature.parameters)


# --- the tracer (D-03, D-05, D-07, D-08) ----------------------------------------------------


def test_one_grounded_net_new_finding_gets_one_request_and_one_proof(tmp_path: Path) -> None:
    llm = FakeLLM([_proof()])
    finding = _net_new()
    proofs = request_proof(
        _ctx(tmp_path), (finding,), _corroborated(finding), ELIGIBLE, llm, options=_options()
    )
    assert len(llm.requests) == 1
    assert proofs == (
        ProofTest(target_finding_id=ID, test_file=PROOF_PATH, test_source=PROOF_SOURCE),
    )


def test_the_request_names_its_purpose_its_prompt_its_schema_and_the_options_of_the_call(
    tmp_path: Path,
) -> None:
    drawn: list[str] = []

    def source() -> str:
        drawn.append(secrets.token_hex(16))
        return drawn[-1]

    llm = FakeLLM([_proof()])
    options = _options(seed=7, model_id="model-under-test", delimiter_source=source)
    _ask(tmp_path, llm, options=options)

    (request,) = llm.requests
    assert request.purpose == "proof"
    assert request.system_prompt is prompts.PROOF_SYSTEM_PROMPT
    assert request.json_schema == ProofTest.model_json_schema()
    assert (request.seed, request.model_id) == (7, "model-under-test")
    (delimiter,) = drawn
    assert re.fullmatch(r"[0-9a-f]{32}", delimiter)
    assert _delimiter(request.input_text) == delimiter


def test_the_input_holds_the_finding_its_head_lines_and_the_manifests_fixtures_in_blocks(
    tmp_path: Path,
) -> None:
    llm = FakeLLM([_proof()])
    _ask(tmp_path, llm)
    text = llm.requests[0].input_text
    blocks = _blocks(text, _delimiter(text))
    assert set(blocks) == {LABEL_MANIFEST, LABEL_FINDINGS, LABEL_FILE}

    (entries,) = blocks[LABEL_FINDINGS]
    assert json.loads(entries) == [
        {
            "finding_id": ID,
            "rule_id": "llm.net-new.cwe-639",
            "severity": "high",
            "cwe": "CWE-639",
            "file": PATH,
            "start": LINE,
            "end": LINE,
        }
    ]

    file_block = blocks[LABEL_FILE]
    assert file_block[0] == json.dumps(PATH)
    head = _source().split("\n")
    shown = range(LINE - CONTEXT_LINES, LINE + CONTEXT_LINES + 1)
    assert file_block[1:] == [f"{number}\t{head[number - 1]}" for number in shown]
    assert any(INSIDE in line for line in file_block)
    assert OUTSIDE not in text

    (slice_line,) = blocks[LABEL_MANIFEST]
    assert json.loads(slice_line) == {
        "fixtures": ["client", "db_session"],
        "test_paths": ["tests/**"],
    }


def test_every_line_outside_a_block_is_the_same_for_two_different_findings(tmp_path: Path) -> None:
    first, second = FakeLLM([_proof()]), FakeLLM([_proof("zz9:3")])
    _ask(tmp_path, first)
    _ask(tmp_path, second, _net_new("zz9:3", line=31, cwe="CWE-22", rule_id="llm.net-new.cwe-22"))
    one, two = first.requests[0].input_text, second.requests[0].input_text
    assert one != two
    assert _outside(one, _delimiter(one)) == _outside(two, _delimiter(two))
    assert _delimiter(one) != _delimiter(two)


# --- who is asked about (D-02, D-07) --------------------------------------------------------


def test_an_ineligible_run_makes_no_request_and_returns_an_empty_tuple(tmp_path: Path) -> None:
    llm = FakeLLM([_proof()])
    finding = _net_new()
    ctx, corroborated = _ctx(tmp_path), _corroborated(finding)
    assert request_proof(ctx, (finding,), corroborated, INELIGIBLE, llm, options=_options()) == ()
    assert request_proofs(ctx, (finding,), corroborated, INELIGIBLE, llm) == ProofRequests()
    assert llm.requests == []


@pytest.mark.parametrize("c1", [None, False])
def test_a_net_new_finding_without_a_passed_c1_is_not_asked_about(
    tmp_path: Path, c1: bool | None
) -> None:
    llm = FakeLLM([_proof()])
    finding = _net_new()
    result = request_proofs(
        _ctx(tmp_path), (finding,), _corroborated(finding, c1=c1), ELIGIBLE, llm, options=_options()
    )
    assert result == ProofRequests()
    assert llm.requests == []


def test_a_c1_that_passed_once_and_failed_once_does_not_count(tmp_path: Path) -> None:
    llm = FakeLLM([_proof()])
    finding = _net_new()
    both = CorroborationResult(
        net_new=(
            CorroboratedNetNew(
                finding=finding,
                checks=(Check(name="c1", passed=True), Check(name="c1", passed=False)),
            ),
        )
    )
    assert request_proofs(_ctx(tmp_path), (finding,), both, ELIGIBLE, llm) == ProofRequests()
    assert llm.requests == []


def test_a_run_without_a_net_new_finding_makes_no_request(tmp_path: Path) -> None:
    llm = FakeLLM([_proof()])
    scanner = examples.finding().model_copy(update={"resolution": None, "resolution_reason": None})
    old = _net_new("old:0", novelty=Novelty.PRE_EXISTING)
    result = request_proofs(
        _ctx(tmp_path), (scanner, old), _corroborated(old), ELIGIBLE, llm, options=_options()
    )
    assert result == ProofRequests()
    assert llm.requests == []


# --- what is kept of an answer (D-03, D-05) -------------------------------------------------


def test_an_invalid_answer_is_asked_for_again_twice_and_then_given_up(tmp_path: Path) -> None:
    unknown_field = json.dumps(
        {
            "target_finding_id": ID,
            "test_file": PROOF_PATH,
            "test_source": PROOF_SOURCE,
            "accepted": True,
        }
    )
    third = FakeLLM([MALFORMED_NOT_JSON, unknown_field, _proof()])
    result = _ask(tmp_path, third)
    assert len(third.requests) == 3
    assert len({request.input_text for request in third.requests}) == 1
    assert len(result.proofs) == 1
    assert (result.asked, result.schema_retries, result.not_asked) == (1, 2, ())

    never = FakeLLM([MALFORMED_NOT_JSON, unknown_field, "{}", _proof()])
    result = _ask(tmp_path, never)
    assert len(never.requests) == 3
    assert result.proofs == ()
    assert result.not_asked == (DroppedCount(NotAsked.NO_VALID_ANSWER.value, 1),)
    assert (result.asked, result.schema_retries) == (1, 2)


def test_an_answer_that_names_another_finding_is_not_a_valid_answer(tmp_path: Path) -> None:
    llm = FakeLLM([_proof("other:0"), _proof("other:0"), _proof("other:0")])
    result = _ask(tmp_path, llm)
    assert len(llm.requests) == 3
    assert result.proofs == ()
    assert result.not_asked == (DroppedCount("no-valid-answer", 1),)

    llm = FakeLLM([_proof("other:0"), _proof()])
    result = _ask(tmp_path, llm)
    (proof,) = result.proofs
    assert proof.target_finding_id == ID
    assert result.schema_retries == 1


def test_an_answer_over_a_size_cap_is_not_a_valid_answer(tmp_path: Path) -> None:
    long_source = "def test_x():\n    pass\n" + "#" * MAX_PROOF_SOURCE_BYTES
    assert len(_proof(source=long_source)) < MAX_ANSWER_BYTES
    padded = _proof() + " " * MAX_ANSWER_BYTES
    assert ProofTest.model_validate_json(padded, strict=True).target_finding_id == ID
    for answer in (_proof(source=long_source), padded):
        llm = FakeLLM([answer, answer, answer])
        result = _ask(tmp_path, llm)
        assert result.proofs == ()
        assert result.not_asked == (DroppedCount("no-valid-answer", 1),)


def test_a_coerced_or_trailing_answer_is_not_a_valid_answer(tmp_path: Path) -> None:
    number_as_path = json.dumps(
        {"target_finding_id": ID, "test_file": 7, "test_source": PROOF_SOURCE}
    )
    outside_the_tree = _proof(test_file="../tests/test_x.py")
    trailing = _proof() + " and some words"
    llm = FakeLLM([number_as_path, outside_the_tree, trailing])
    result = _ask(tmp_path, llm)
    assert result.proofs == ()
    assert result.not_asked == (DroppedCount("no-valid-answer", 1),)


# --- a provider that does not answer (D-05, D-06) -------------------------------------------


def test_a_provider_that_does_not_answer_gives_no_proof_and_no_exception(tmp_path: Path) -> None:
    time = _Time()
    llm = FakeLLM()
    result = _ask(tmp_path, llm, options=_options(time))
    assert len(llm.requests) == 1
    assert result.proofs == ()
    assert result.not_asked == (DroppedCount(NotAsked.NO_ANSWER.value, 1),)
    assert (result.asked, result.error_retries, time.slept) == (1, 0, [])


def test_an_exception_that_is_not_an_llm_error_is_not_caught(tmp_path: Path) -> None:
    class Broken(FakeLLM):
        def complete(self, request: LLMRequest) -> LLMResponse:
            raise RuntimeError("a fault of the provider's own code")

    with pytest.raises(RuntimeError):
        _ask(tmp_path, Broken())


def test_a_typed_error_other_than_unavailable_also_ends_without_an_exception(
    tmp_path: Path,
) -> None:
    llm = FakeLLM([LLMError(LLMErrorKind.USAGE_LIMIT)])
    result = _ask(tmp_path, llm, options=_options(backoff=()))
    assert result.proofs == ()
    assert result.not_asked == (DroppedCount("no-answer", 1),)


# --- equal input, equal result --------------------------------------------------------------


def test_equal_arguments_and_equally_scripted_fakes_give_equal_results(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path)
    findings = (_net_new("b:0", line=12), _net_new("a:0", line=30))
    corroborated = _corroborated(*findings)
    script = [
        _proof("a:0", "tests/test_a.py"),
        MALFORMED_NOT_JSON,
        _proof("b:0", "tests/test_b.py"),
    ]
    first_llm, second_llm = FakeLLM(script), FakeLLM(script)
    first = request_proofs(ctx, findings, corroborated, ELIGIBLE, first_llm, options=_options())
    second = request_proofs(ctx, findings, corroborated, ELIGIBLE, second_llm, options=_options())
    assert first == second
    assert [proof.target_finding_id for proof in first.proofs] == ["a:0", "b:0"]
    assert (first.asked, first.schema_retries) == (2, 1)
    texts = [r.input_text for r in first_llm.requests]
    assert texts != [r.input_text for r in second_llm.requests], "each call drew its own delimiter"


# --- the prompts and the options (D-01, D-04, D-17) -----------------------------------------


def test_the_two_prompts_are_constants_with_version_names_of_their_own() -> None:
    assert PROOF_PROMPT_VERSION == "proof-1"
    assert PATCH_PROMPT_VERSION == "patch-1"
    proof, patch = prompts.PROOF_SYSTEM_PROMPT, prompts.PATCH_SYSTEM_PROMPT
    assert isinstance(proof, str) and isinstance(patch, str)
    assert proof and patch
    assert len({proof, patch, SYSTEM_PROMPT}) == 3
    assert not any("SYSTEM_PROMPT" in name for name in package.__all__)
    assert not hasattr(package, "PROOF_SYSTEM_PROMPT")
    assert not hasattr(package, "PATCH_SYSTEM_PROMPT")


def test_each_prompt_is_assigned_once_at_module_level_from_string_literals_only() -> None:
    tree = ast.parse(Path(inspect.getfile(prompts)).read_text(encoding="utf-8"))
    names = ("PROOF_SYSTEM_PROMPT", "PATCH_SYSTEM_PROMPT")
    assigned: dict[str, list[ast.expr | None]] = {name: [] for name in names}
    for node in ast.walk(tree):
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign | ast.AugAssign | ast.NamedExpr):
            targets, value = [node.target], node.value
        for target in targets:
            for name in ast.walk(target):
                if isinstance(name, ast.Name) and name.id in assigned:
                    assigned[name.id].append(value)
    at_module_level = {
        node.target.id
        for node in tree.body
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
    }
    for name in names:
        (value,) = assigned[name]
        assert isinstance(value, ast.Constant) and isinstance(value.value, str)
        assert name in at_module_level
    imported = [node for node in ast.walk(tree) if isinstance(node, ast.Import | ast.ImportFrom)]
    assert all(
        isinstance(node, ast.ImportFrom) and node.module in ("__future__", "typing")
        for node in imported
    )


def test_the_defaults_of_the_options_and_the_two_budgets() -> None:
    options = PatchOptions()
    assert options.verify is None
    assert (options.max_proof_calls, options.max_patch_calls, options.max_sandbox_runs) == (8, 8, 8)
    assert options.scan is None
    assert (MAX_PROOF_CALLS, MAX_PATCH_CALLS, MAX_SANDBOX_RUNS) == (8, 8, 8)
    assert (DEFAULT_PROOF_BUDGET_S, DEFAULT_PATCH_BUDGET_S) == (25.0, 25.0)


def test_without_a_deadline_the_stage_gives_itself_its_own_budget(tmp_path: Path) -> None:
    seen: list[tuple[float, float]] = []

    def completer(primary: FakeLLM, request: LLMRequest, **kwargs: object) -> LLMResponse:
        deadline, timeout = kwargs["deadline"], kwargs["call_timeout_s"]
        assert isinstance(deadline, float) and isinstance(timeout, float)
        seen.append((deadline, timeout))
        return primary.complete(request)

    time = _Time()
    _ask(tmp_path, FakeLLM([_proof()]), options=_options(time, completer=completer))
    assert seen == [(time.now + DEFAULT_PROOF_BUDGET_S, DEFAULT_PROOF_BUDGET_S)]

    seen.clear()
    _ask(
        tmp_path,
        FakeLLM([_proof()]),
        options=_options(time, completer=completer, deadline=time.now + 400.0),
    )
    assert seen == [(time.now + 400.0, 180.0)]
