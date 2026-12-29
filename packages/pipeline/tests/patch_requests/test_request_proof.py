"""The limits of request_proof: the cap, the deadline, secrets, unreadable files, the counts.

No test here calls a model or waits: the provider is ``FakeLLM`` or a small
class of this file, and every options object has a clock that is a number and
a sleep that moves it.
"""

from __future__ import annotations

import ast
import inspect
import json
import logging
from collections.abc import Sequence
from pathlib import Path

import pytest

import crossguard_pipeline.patch_requests as package
from crossguard_contracts import (
    Check,
    Eligibility,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    LineRange,
    Manifest,
    Novelty,
    Provider,
)
from crossguard_pipeline import ChangedFile, LLMError, LLMErrorKind, LLMRequest, LLMResponse
from crossguard_pipeline.patch_requests import (
    DEFAULT_PROOF_BUDGET_S,
    MAX_PROOF_CALLS,
    NotAsked,
    PatchOptions,
    ProofDrop,
    ProofRequests,
    finding_input,
    request_proofs,
)
from crossguard_pipeline.scanning import secret_value
from crossguard_pipeline.stages import request_proof
from crossguard_pipeline.types import (
    CorroboratedNetNew,
    CorroborationResult,
    DroppedCount,
    PullRequestRef,
    ReviewContext,
)
from crossguard_pipeline.verifier import VerifyOptions
from crossguard_pipeline.verifier.options import single_attempt
from crossguard_testkit import MALFORMED_NOT_JSON, FakeLLM, examples
from crossguard_testkit.fake_llm import Scripted
from crossguard_testkit.fixtures import load_webhook

ELIGIBLE = Eligibility(eligible=True)
START = 1_000.0
PATH = "app/ledger.py"


def _manifest(**update: object) -> Manifest:
    return Manifest.model_validate(
        {
            "surfaces": [{"pattern": "tests/**", "surface": "test"}],
            "secret_paths": ["secrets/**", "app/keys.py"],
            "gate": {"proof": {"fixtures": ["client"]}},
            **update,
        }
    )


MANIFEST = _manifest()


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
        self.asked_at: list[float] = []

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.asked_at.append(self._time.now)
        self._time.now += self._seconds
        return super().complete(request)


def _options(
    time: _Time | None = None, *, calls: int = MAX_PROOF_CALLS, **verify: object
) -> PatchOptions:
    time = time or _Time()
    return PatchOptions(
        verify=VerifyOptions(clock=time.clock, sleep=time.sleep, **verify),  # type: ignore[arg-type]
        max_proof_calls=calls,
    )


def _lines(count: int = 40) -> str:
    return "".join(f"line {n} of the file\n" for n in range(1, count + 1))


def _net_new(finding_id: str, file: str | None = PATH, line: int = 5, **update: object) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": finding_id,
            "fingerprint": finding_id.split(":")[0],
            "kind": FindingKind.LLM_NET_NEW,
            "source": FindingSource.LLM,
            "tool": "crossguard",
            "rule_id": "llm.net-new.cwe-639",
            "cwe": "CWE-639",
            "file": file,
            "lines": LineRange(start=line, end=line),
            "resolution": None,
            "resolution_reason": None,
            **update,
        }
    )


def _secret(file: str, novelty: Novelty = Novelty.NEW) -> Finding:
    return examples.finding().model_copy(
        update={
            "finding_id": "sec1:0",
            "fingerprint": "sec1",
            "finding_class": FindingClass.SECRET,
            "tool": "gitleaks",
            "rule_id": "generic-api-key",
            "file": file,
            "lines": LineRange(start=2, end=2),
            "novelty": novelty,
            "resolution": None,
            "resolution_reason": None,
        }
    )


def _corroborated(*findings: Finding) -> CorroborationResult:
    passed = (Check(name="c1", passed=True),)
    return CorroborationResult(
        net_new=tuple(
            CorroboratedNetNew(finding=f, checks=passed)
            for f in findings
            if f.kind is FindingKind.LLM_NET_NEW
        )
    )


def _ctx(
    tmp_path: Path,
    files: dict[str, str | bytes] | None = None,
    manifest: Manifest | None = MANIFEST,
    changed: tuple[ChangedFile, ...] = (),
) -> ReviewContext:
    head = tmp_path / "head"
    head.mkdir(parents=True, exist_ok=True)
    for name, content in ({PATH: _lines()} if files is None else files).items():
        target = head / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
    pr = PullRequestRef.from_pull_request_event(load_webhook())
    return ReviewContext(pr=pr, manifest=manifest, head_dir=head, changed_files=changed)


def _proof(finding_id: str, test_file: str | None = None, source: str | None = None) -> str:
    name = finding_id.replace(":", "_")
    return json.dumps(
        {
            "target_finding_id": finding_id,
            "test_file": test_file or f"tests/test_proof_{name}.py",
            "test_source": source or "def test_x(client):\n    assert client is not None\n",
        }
    )


def _many(count: int) -> tuple[Finding, ...]:
    return tuple(_net_new(f"n{index}:0", line=index + 1) for index in range(count))


def _run(
    ctx: ReviewContext,
    findings: Sequence[Finding],
    llm: FakeLLM,
    options: PatchOptions | None = None,
) -> ProofRequests:
    return request_proofs(
        ctx, tuple(findings), _corroborated(*findings), ELIGIBLE, llm, options=options or _options()
    )


def _counts(*pairs: tuple[NotAsked | ProofDrop, int]) -> tuple[DroppedCount, ...]:
    return tuple(DroppedCount(reason.value, count) for reason, count in sorted(pairs))


def _asked_ids(llm: FakeLLM) -> list[str]:
    ids: list[str] = []
    for request in llm.requests:
        lines = request.input_text.split("\n")
        (index,) = [i for i, line in enumerate(lines) if line.endswith(" BEGIN findings")]
        (entry,) = json.loads(lines[index + 1])
        ids.append(entry["finding_id"])
    return ids


# --- a proof that fails a rule (D-09) -------------------------------------------------------


def test_a_proof_that_fails_a_rule_is_dropped_counted_and_never_asked_for_again(
    tmp_path: Path,
) -> None:
    findings = _many(4)
    llm = FakeLLM(
        [
            _proof("n0:0", test_file="app/test_in_production.py"),
            _proof("n1:0", source="def test_x(monkeypatch):\n    pass\n"),
            _proof("n2:0"),
            _proof("n3:0", test_file="tests/conftest.py"),
        ]
    )
    result = _run(_ctx(tmp_path), findings, llm)
    assert _asked_ids(llm) == ["n0:0", "n1:0", "n2:0", "n3:0"]
    assert [proof.target_finding_id for proof in result.proofs] == ["n2:0"]
    assert result.dropped == _counts(
        (ProofDrop.NOT_TEST_SURFACE, 1),
        (ProofDrop.PARAMETER_NOT_A_FIXTURE, 1),
        (ProofDrop.STARTUP_FILE, 1),
    )
    assert (result.asked, result.not_asked, result.schema_retries) == (4, (), 0)
    stage = request_proof(
        _ctx(tmp_path), findings, _corroborated(*findings), ELIGIBLE, FakeLLM([_proof("n0:0")])
    )
    assert [proof.target_finding_id for proof in stage] == ["n0:0"]


def test_a_proof_for_a_path_that_exists_at_the_head_is_dropped(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, {PATH: _lines(), "tests/test_old.py": "def test_y():\n    pass\n"})
    llm = FakeLLM([_proof("n0:0", test_file="tests/test_old.py")])
    result = _run(ctx, _many(1), llm)
    assert result.proofs == ()
    assert result.dropped == _counts((ProofDrop.EXISTS_AT_HEAD, 1))
    assert len(llm.requests) == 1


# --- the cap (D-17) -------------------------------------------------------------------------


def test_nine_candidates_give_eight_requests_and_the_greatest_id_is_left_out(
    tmp_path: Path,
) -> None:
    findings = _many(9)
    llm = FakeLLM([_proof(f.finding_id) for f in findings])
    result = _run(_ctx(tmp_path), tuple(reversed(findings)), llm)
    assert _asked_ids(llm) == [f"n{index}:0" for index in range(8)]
    assert [proof.target_finding_id for proof in result.proofs] == _asked_ids(llm)
    assert result.not_asked == _counts((NotAsked.CAP, 1))
    assert result.asked == 8


@pytest.mark.parametrize(
    ("calls", "requests"), [(2, 2), (1, 1), (0, 0), (-3, 0), (8, 8), (9, 8), (1_000, 8)]
)
def test_the_options_can_only_lower_the_cap(tmp_path: Path, calls: int, requests: int) -> None:
    findings = _many(9)
    llm = FakeLLM([_proof(f.finding_id) for f in findings])
    result = _run(_ctx(tmp_path), findings, llm, _options(calls=calls))
    assert len(llm.requests) == requests == len(result.proofs)
    assert result.not_asked == _counts((NotAsked.CAP, 9 - requests))


def test_the_stage_function_hands_its_options_on(tmp_path: Path) -> None:
    findings = _many(3)
    ctx, corroborated = _ctx(tmp_path), _corroborated(*findings)
    none = FakeLLM([_proof("n0:0")])
    assert (
        request_proof(ctx, findings, corroborated, ELIGIBLE, none, options=_options(calls=0)) == ()
    )
    assert none.requests == []
    one = FakeLLM([_proof("n0:0"), _proof("n1:0")])
    options = _options(calls=1, seed=5)
    (proof,) = request_proof(ctx, findings, corroborated, ELIGIBLE, one, options=options)
    assert proof.target_finding_id == "n0:0"
    assert [request.seed for request in one.requests] == [5]


def test_a_finding_that_cannot_be_shown_uses_up_no_call_of_the_cap(tmp_path: Path) -> None:
    findings = (*_many(8), _net_new("n00:0", file="app/missing.py"))
    llm = FakeLLM([_proof(f.finding_id) for f in findings])
    result = _run(_ctx(tmp_path), findings, llm)
    assert len(llm.requests) == 8 == len(result.proofs)
    assert result.not_asked == _counts((NotAsked.UNREADABLE_FILE, 1))


def test_the_cap_counts_findings_and_an_answer_asked_for_again_is_not_another_finding(
    tmp_path: Path,
) -> None:
    findings = _many(2)
    llm = FakeLLM([MALFORMED_NOT_JSON, _proof("n0:0"), MALFORMED_NOT_JSON, _proof("n1:0")])
    result = _run(_ctx(tmp_path), findings, llm, _options(calls=2))
    assert len(llm.requests) == 4
    assert (len(result.proofs), result.asked, result.schema_retries) == (2, 2, 2)


# --- the deadline (D-06) --------------------------------------------------------------------


def test_with_the_deadline_passed_no_request_is_made(tmp_path: Path) -> None:
    findings = (*_many(3), _net_new("n9:0", file="app/missing.py"))
    for late in (0.0, 5.0):
        time = _Time()
        llm = FakeLLM([_proof("n0:0")])
        result = _run(_ctx(tmp_path), findings, llm, _options(time, deadline=START - late))
        assert llm.requests == []
        assert result == ProofRequests(not_asked=_counts((NotAsked.NOT_ATTEMPTED, 4)))


def test_without_a_deadline_the_stage_stops_asking_after_its_own_budget(tmp_path: Path) -> None:
    time = _Time()
    findings = _many(5)
    llm = _Slow([_proof(f.finding_id) for f in findings], time, seconds=10.0)
    result = _run(_ctx(tmp_path), findings, llm, _options(time))
    assert llm.asked_at == [START, START + 10.0, START + 20.0]
    assert len(result.proofs) == 3
    assert result.not_asked == _counts((NotAsked.NOT_ATTEMPTED, 2))
    assert time.now > START + DEFAULT_PROOF_BUDGET_S


@pytest.mark.parametrize("completer", [None, single_attempt])
def test_no_request_is_handed_a_call_timeout_longer_than_the_time_left(
    tmp_path: Path, completer: object
) -> None:
    time = _Time()
    findings = _many(4)
    llm = _Slow([_proof(f.finding_id) for f in findings], time, seconds=70.0)
    deadline = START + 200.0
    _run(_ctx(tmp_path), findings, llm, _options(time, deadline=deadline, completer=completer))
    assert llm.asked_at == [START, START + 70.0, START + 140.0]
    assert [request.timeout_s for request in llm.requests] == [180.0, 130.0, 60.0]


@pytest.mark.parametrize("completer", [None, single_attempt])
def test_an_answer_is_not_asked_for_again_once_the_deadline_has_passed(
    tmp_path: Path, completer: object
) -> None:
    time = _Time()
    llm = _Slow([MALFORMED_NOT_JSON, _proof("n0:0")], time, seconds=30.0)
    result = _run(_ctx(tmp_path), _many(2), llm, _options(time, completer=completer))
    assert len(llm.requests) == 1
    assert result.proofs == ()
    assert result.not_asked == _counts((NotAsked.NO_ANSWER, 1), (NotAsked.NOT_ATTEMPTED, 1))


# --- a provider error (D-06) ----------------------------------------------------------------


@pytest.mark.parametrize("kind", list(LLMErrorKind))
def test_after_a_provider_error_no_further_request_is_made(
    tmp_path: Path, kind: LLMErrorKind
) -> None:
    findings = _many(4)
    llm = FakeLLM([_proof("n0:0"), LLMError(kind), _proof("n2:0"), _proof("n3:0")])
    result = _run(_ctx(tmp_path), findings, llm, _options(backoff=()))
    assert len(llm.requests) == 2
    assert [proof.target_finding_id for proof in result.proofs] == ["n0:0"]
    assert result.not_asked == _counts((NotAsked.NO_ANSWER, 1), (NotAsked.NOT_ATTEMPTED, 2))
    assert result.asked == 2


def test_the_waits_of_the_completer_are_counted_and_go_through_the_sleep_of_the_options(
    tmp_path: Path,
) -> None:
    time = _Time()
    script = [LLMError(LLMErrorKind.RATE_LIMIT), LLMError(LLMErrorKind.TIMEOUT), _proof("n0:0")]
    llm = FakeLLM(script)
    result = _run(_ctx(tmp_path), _many(1), llm, _options(time, deadline=START + 500.0))
    assert time.slept == [5.0, 15.0]
    assert (len(result.proofs), result.error_retries, result.schema_retries) == (1, 2, 0)

    time = _Time()
    llm = FakeLLM([LLMError(LLMErrorKind.USAGE_LIMIT), *script])
    result = _run(_ctx(tmp_path), _many(2), llm, _options(time))
    assert time.slept == [5.0, 15.0], "a third wait would end after the stage's own budget"
    assert len(llm.requests) == 3
    assert result.proofs == ()
    assert result.error_retries == 2
    assert result.not_asked == _counts((NotAsked.NO_ANSWER, 1), (NotAsked.NOT_ATTEMPTED, 1))


def test_an_ollama_fallback_is_not_offered_a_request_over_its_cap(tmp_path: Path) -> None:
    fallback = FakeLLM([_proof("n0:0")], provider=Provider.OLLAMA)
    options = _options(fallback=fallback, ollama_max_bytes=600)
    result = _run(_ctx(tmp_path), _many(1), FakeLLM(), options)
    assert fallback.requests == []
    assert result.not_asked == _counts((NotAsked.NO_ANSWER, 1))

    roomy = FakeLLM([_proof("n0:0")], provider=Provider.OLLAMA)
    result = _run(_ctx(tmp_path), _many(1), FakeLLM(), _options(fallback=roomy))
    assert len(roomy.requests) == 1 == len(result.proofs)
    assert roomy.requests[0].purpose == "proof"


# --- what is never sent (D-04) --------------------------------------------------------------


@pytest.mark.parametrize("novelty", list(Novelty))
def test_a_finding_in_a_file_with_a_secret_finding_is_not_asked_about(
    tmp_path: Path, novelty: Novelty
) -> None:
    value = secret_value("github_pat")
    files: dict[str, str | bytes] = {
        "app/config.py": f"line 1\nTOKEN = '{value}'\n" + _lines(10),
        PATH: _lines(),
    }
    findings = (
        _net_new("n0:0", file="app/config.py"),
        _net_new("n1:0"),
        _secret("app/config.py", novelty),
    )
    llm = FakeLLM([_proof("n1:0")])
    result = _run(_ctx(tmp_path, files), findings, llm)
    assert _asked_ids(llm) == ["n1:0"]
    assert result.not_asked == _counts((NotAsked.SECRET_FILE, 1))
    assert all(value not in request.input_text for request in llm.requests)
    assert all("app/config.py" not in request.input_text for request in llm.requests)


def test_a_finding_on_a_secret_path_or_renamed_from_one_is_not_asked_about(
    tmp_path: Path,
) -> None:
    value = secret_value("stripe_live")
    held = f"line 1\nKEY = '{value}'\n" + _lines(10)
    files: dict[str, str | bytes] = {
        "app/keys.py": held,
        "app/moved.py": held,
        "app/unknown.py": held,
        "app/odd.py": held,
        PATH: _lines(),
    }
    changed = (
        ChangedFile(path="app/moved.py", status="renamed", previous_path="secrets/prod.py"),
        ChangedFile(path="app/unknown.py", status="renamed"),
        ChangedFile(path="app/odd.py", status="modified", previous_path="../outside.py"),
        ChangedFile(path=PATH, status="renamed", previous_path="app/old_ledger.py"),
    )
    findings = (
        _net_new("n0:0", file="app/keys.py"),
        _net_new("n1:0", file="app/moved.py"),
        _net_new("n2:0", file="app/unknown.py"),
        _net_new("n3:0", file="app/odd.py"),
        _net_new("n4:0"),
    )
    llm = FakeLLM([_proof("n4:0")])
    result = _run(_ctx(tmp_path, files, changed=changed), findings, llm)
    assert _asked_ids(llm) == ["n4:0"]
    assert result.not_asked == _counts((NotAsked.SECRET_PATH, 4))
    assert all(value not in request.input_text for request in llm.requests)


def test_a_net_new_finding_that_code_classed_as_a_secret_is_never_asked_about(
    tmp_path: Path,
) -> None:
    finding = _net_new("n0:0", finding_class=FindingClass.SECRET)
    llm = FakeLLM([_proof("n0:0")])
    result = _run(_ctx(tmp_path), (finding,), llm)
    assert llm.requests == []
    assert result.not_asked == _counts((NotAsked.SECRET_FILE, 1))


def test_the_input_of_a_secret_finding_is_refused_whatever_the_list_of_findings_holds(
    tmp_path: Path,
) -> None:
    ctx = _ctx(tmp_path)
    secret = _secret(PATH)
    for held in ((), (secret,), (_net_new("n0:0"),)):
        assert (
            finding_input(ctx, held, secret, slice_line="{}", context_lines=10)
            is NotAsked.SECRET_FILE
        )
    shown = finding_input(ctx, (), _net_new("n0:0"), slice_line="{}", context_lines=10)
    assert not isinstance(shown, NotAsked)
    assert shown.fixed.author_text is None and not shown.fixed.author_text_left_out


def test_a_finding_of_another_kind_is_not_asked_about_under_a_net_new_findings_id(
    tmp_path: Path,
) -> None:
    net_new = _net_new("n0:0")
    scanner = examples.finding().model_copy(
        update={"finding_id": "n0:0", "file": PATH, "resolution": None, "resolution_reason": None}
    )
    grounded = _corroborated(net_new)
    llm = FakeLLM([_proof("n0:0")])
    alone = request_proofs(_ctx(tmp_path), (scanner,), grounded, ELIGIBLE, llm, options=_options())
    both = request_proofs(
        _ctx(tmp_path), (scanner, net_new), grounded, ELIGIBLE, llm, options=_options()
    )
    other_order = request_proofs(
        _ctx(tmp_path), (net_new, scanner), grounded, ELIGIBLE, llm, options=_options()
    )
    assert alone == both == other_order == ProofRequests()
    assert llm.requests == [], "an id that two different findings carry names neither"
    twice = request_proofs(
        _ctx(tmp_path), (net_new, net_new), grounded, ELIGIBLE, llm, options=_options()
    )
    assert len(llm.requests) == 1 == len(twice.proofs), "the same finding twice is asked once"


def test_a_finding_whose_head_file_cannot_be_read_as_text_is_not_asked_about(
    tmp_path: Path,
) -> None:
    files: dict[str, str | bytes] = {
        PATH: _lines(),
        "app/big.py": _lines(400),
        "app/latin.py": b"caf\xe9 = 1\nline 2\nline 3\nline 4\nline 5\n",
        "app/nul.py": b"line 1\nline 2\x00\nline 3\nline 4\nline 5\n",
        "app/short.py": "line 1\nline 2\n",
    }
    ctx = _ctx(tmp_path, files, _manifest(gate={"limits": {"max_file_bytes": 2_000}}))
    assert ctx.head_dir is not None
    (ctx.head_dir / "app" / "link.py").symlink_to(ctx.head_dir / PATH)
    findings = (
        _net_new("n0:0", file="app/missing.py"),
        _net_new("n1:0", file="app/link.py"),
        _net_new("n2:0", file="app/big.py"),
        _net_new("n3:0", file="app/latin.py"),
        _net_new("n4:0", file="app/nul.py"),
        _net_new("n5:0", file="app/short.py"),
        _net_new("n6:0", file="../outside.py"),
        _net_new("n7:0"),
    )
    llm = FakeLLM([_proof("n7:0")])
    result = _run(ctx, findings, llm)
    assert _asked_ids(llm) == ["n7:0"]
    assert result.not_asked == _counts((NotAsked.UNREADABLE_FILE, 7))


def test_a_finding_without_a_file_or_lines_is_counted_as_having_no_location(tmp_path: Path) -> None:
    findings = (_net_new("n0:0", lines=None), _net_new("n1:0", file=None, lines=None))
    llm = FakeLLM([_proof("n0:0")])
    result = _run(_ctx(tmp_path), findings, llm)
    assert llm.requests == []
    assert result.not_asked == _counts((NotAsked.NO_LOCATION, 2))


@pytest.mark.parametrize(
    "manifest",
    [None, Manifest(), _manifest(surfaces=[{"pattern": "docs/**", "surface": "docs"}])],
    ids=["none", "empty", "no-test-surface"],
)
def test_without_a_test_surface_no_proof_is_asked_for(
    tmp_path: Path, manifest: Manifest | None
) -> None:
    llm = FakeLLM([_proof("n0:0")])
    result = _run(_ctx(tmp_path, manifest=manifest), _many(3), llm)
    assert llm.requests == []
    assert result == ProofRequests(not_asked=_counts((NotAsked.NO_TEST_SURFACE, 3)))


def test_an_input_over_the_byte_limit_is_not_sent(tmp_path: Path) -> None:
    ctx = _ctx(tmp_path, manifest=_manifest(gate={"limits": {"max_diff_bytes": 300}}))
    llm = FakeLLM([_proof("n0:0")])
    result = _run(ctx, _many(1), llm)
    assert llm.requests == []
    assert result.not_asked == _counts((NotAsked.OVER_SIZE, 1))
    assert result.asked == 0

    small = FakeLLM([_proof("n0:0")], provider=Provider.OLLAMA)
    result = _run(_ctx(tmp_path), _many(1), small, _options(ollama_max_bytes=600))
    assert small.requests == []
    assert result.not_asked == _counts((NotAsked.OVER_SIZE, 1))


def test_a_delimiter_that_occurs_in_the_data_is_drawn_again_and_then_given_up(
    tmp_path: Path,
) -> None:
    planted = "0123456789abcdef0123456789abcdef"
    fresh = "fedcba9876543210fedcba9876543210"
    files: dict[str, str | bytes] = {PATH: f"line 1\n# {planted}\n" + _lines(10)}
    drawn: list[str] = []

    def always() -> str:
        drawn.append(planted)
        return planted

    llm = FakeLLM([_proof("n0:0")])
    result = _run(_ctx(tmp_path, files), _many(1), llm, _options(delimiter_source=always))
    assert llm.requests == [] and len(drawn) == 4
    assert result.not_asked == _counts((NotAsked.DELIMITER_COLLISION, 1))

    answers = iter([planted, "not a delimiter", planted.upper(), fresh])
    llm = FakeLLM([_proof("n0:0")])
    options = _options(delimiter_source=lambda: next(answers))
    result = _run(_ctx(tmp_path, files), _many(1), llm, options)
    (request,) = llm.requests
    assert request.input_text.count(f"{fresh} BEGIN ") == 3
    assert len(result.proofs) == 1


# --- nothing of an answer leaks (D-03) ------------------------------------------------------


def test_marker_texts_of_an_answer_reach_no_log_no_count_and_no_field_but_the_kept_proof(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    source_marker, path_marker = "MARKERINSOURCE", "MARKERINPATH"
    kept = _proof(
        "n0:0",
        f"tests/test_{path_marker}_kept.py",
        f"def test_x():\n    assert '{source_marker}'\n",
    )
    refused = [
        _proof("n1:0", f"app/{path_marker}.py", f"def test_x():\n    assert '{source_marker}'\n"),
        _proof("n2:0", f"tests/{path_marker}.py", f"def test_x({source_marker}):\n    pass\n"),
        _proof("n3:0", f"tests/{path_marker}.py", f"def {source_marker}(:\n"),
    ]
    invalid = json.dumps(
        {"target_finding_id": "n4:0", "test_file": path_marker, "x": source_marker}
    )
    llm = FakeLLM([kept, *refused, invalid, invalid, invalid])
    with caplog.at_level(logging.DEBUG):
        result = _run(_ctx(tmp_path), _many(5), llm)

    (proof,) = result.proofs
    assert path_marker in proof.test_file and source_marker in proof.test_source
    without_proofs = repr(
        (
            result.asked,
            result.not_asked,
            result.dropped,
            result.schema_retries,
            result.error_retries,
        )
    )
    for marker in (source_marker, path_marker):
        assert marker not in without_proofs
        assert marker not in caplog.text
        assert all(marker not in record.getMessage() for record in caplog.records)
    assert result.dropped == _counts(
        (ProofDrop.NOT_PYTHON, 1),
        (ProofDrop.NOT_TEST_SURFACE, 1),
        (ProofDrop.PARAMETER_NOT_A_FIXTURE, 1),
    )
    assert result.not_asked == _counts((NotAsked.NO_VALID_ANSWER, 1))


def test_every_reason_of_a_count_is_a_word_of_a_closed_list(tmp_path: Path) -> None:
    words = {reason.value for reason in NotAsked} | {drop.value for drop in ProofDrop}
    assert [reason.value for reason in NotAsked] == [
        "secret-file",
        "secret-path",
        "unreadable-file",
        "lines-too-long",
        "no-location",
        "no-test-surface",
        "over-size",
        "delimiter-collision",
        "no-answer",
        "no-valid-answer",
        "not-attempted",
        "cap",
    ]
    findings = (*_many(9), _net_new("n00:0", file="app/missing.py"))
    llm = FakeLLM([_proof("n0:0", test_file="tests/conftest.py"), MALFORMED_NOT_JSON] * 2)
    result = _run(_ctx(tmp_path), findings, llm)
    counted = [*result.not_asked, *result.dropped]
    assert counted and all(entry.reason in words for entry in counted)
    assert [entry.reason for entry in result.not_asked] == sorted(
        entry.reason for entry in result.not_asked
    )
    total = len(result.proofs) + sum(entry.count for entry in counted)
    assert total == len(findings)


def test_the_text_of_an_answer_is_read_in_named_modules_only_and_nothing_logs_or_prints() -> None:
    folder = Path(inspect.getfile(package)).parent
    readers: dict[str, set[str]] = {"test_source": set(), "new_lines": set()}
    modules = sorted(folder.glob("*.py"))
    assert {"call.py", "edits.py", "material.py", "run.py", "validate.py"} <= {
        m.name for m in modules
    }
    for module in modules:
        tree = ast.parse(module.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in readers:
                readers[node.attr].add(module.name)
            if isinstance(node, ast.Import):
                assert all(alias.name.split(".")[0] != "logging" for alias in node.names)
            if isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] != "logging"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id != "print", module.name
    assert readers["test_source"] == {"validate.py", "proof_rules.py"}
    assert readers["new_lines"] == {"edits.py"}
