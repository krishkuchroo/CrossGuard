"""The arms: the real pipeline with scripted tools and a scripted model, from command to report.

No scanner and no model is started. The cases are invented, so no number here is a result.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Mapping
from datetime import date
from pathlib import Path
from typing import Any, get_args, get_type_hints

import pytest

from crossguard_audit import LedgerAuditSink, SqliteChainStore
from crossguard_contracts import FindingKind, Provider, SubjectKind
from crossguard_eval import cli, pipeline
from crossguard_eval.cache import CacheLayout, audit_store, resolve_audit_dir
from crossguard_eval.cli import main
from crossguard_eval.errors import CacheError, EvalError
from crossguard_eval.git import GitClient
from crossguard_eval.material import ExperimentCases, pull_request
from crossguard_eval.pipeline import ARMS, Arm, PipelineSystem, connect
from crossguard_eval.report import Report
from crossguard_eval.scanners import RawScanners
from crossguard_eval.scoring.rows import Level, Match, Measure, Missing, Row
from crossguard_eval.store import OutcomeKind, StoredRun, open_run
from crossguard_eval.system import ChangeStatus, SystemNotConnected
from crossguard_pipeline import (
    PROMPT_VERSION,
    TOOL_PINS,
    ChangedFile,
    LLMError,
    LLMErrorKind,
    LLMRequest,
    LLMResponse,
    RunResult,
    ScanConfig,
    ToolCall,
    stages,
)

type MakeE1Cases = Callable[..., ExperimentCases]
type Said = tuple[str, str | None]
type Run = Callable[..., int]

DAY = "2026-01-02"
MODEL = "example-model-1"
ONE, TWO = "owasp-bp-benchmarktest00001", "owasp-bp-benchmarktest00002"
# Per case the rule of the scanner that flags it, with its CWE and rating. The severity follows: the
# first is high and the second medium.
RULES = {"00001": ("B602", 78, "HIGH"), "00002": ("B108", 377, "MEDIUM")}
TRUE: Said = ("true_positive", None)
CONSTANT: Said = ("false_positive", "constant_input")
OTHER: Said = ("false_positive", "other")
SUBSCRIPTION = Provider.CLAUDE_SUBSCRIPTION
BY_NAME = {arm.name: arm for arm in ARMS}


def sarif(tool: str, rules: list[Any], results: list[Any], **run: Any) -> bytes:
    driver = {"name": tool, "version": TOOL_PINS[tool], "rules": rules}
    return json.dumps({"runs": [{"tool": {"driver": driver}, "results": results, **run}]}).encode()


def tools(call: ToolCall) -> RunResult:
    """Every scanner in its pinned version. Bandit has one finding, in the second line of a file."""
    tool = call.argv[0]
    if call.argv[1:] == ("version",):
        return RunResult(0, stdout=TOOL_PINS[tool].encode())
    targets = [each for each in call.argv if each.startswith("tree/")]
    if tool == "semgrep":
        found: dict[str, Any] = {"version": TOOL_PINS[tool], "results": [], "errors": []}
        found["paths"] = {"scanned": targets}
        call.outputs["json"].write_text(json.dumps(found))
        call.outputs["sarif"].write_bytes(sarif(tool, [], []))
    elif tool == "gitleaks":
        call.outputs["sarif"].write_bytes(sarif(tool, [{"id": "some-rule"}], []))
    else:
        assert tool == "bandit"
        rules: list[Any] = []
        results: list[Any] = []
        for target in targets:
            rule, cwe, rating = RULES[target[-8:-3]]
            rules.append({"id": rule, "properties": {"tags": [f"external/cwe/cwe-{cwe}"]}})
            place = {"artifactLocation": {"uri": target}, "region": {"startLine": 2}}
            results.append(
                {
                    "ruleId": rule,
                    "locations": [{"physicalLocation": place}],
                    "properties": {"issue_severity": rating},
                }
            )
        metrics: dict[str, Any] = {f"./{target}": {} for target in targets}
        content = sarif(tool, rules, results, properties={"metrics": metrics})
        call.outputs["sarif"].write_bytes(content)
        return RunResult(1 if results else 0)
    return RunResult(0)


SCAN = ScanConfig(runner=tools, semgrep_rule_dirs=())


class ScriptedModel:
    """Says of each finding what a test tells it to, and knows nothing about how it is asked."""

    def __init__(self, findings: Mapping[str, str], said: Mapping[str, Said], arm: Arm) -> None:
        self.provider = arm.provider
        self.asked: list[tuple[str, int | None]] = []
        # What happens at a call, by its number from 1: an error, or another answer.
        self.instead: dict[int, LLMError | str] = {}
        self.stable = True
        self.answers_as = MODEL
        self._findings = findings
        self._said = said

    def complete(self, request: LLMRequest) -> LLMResponse:
        # A request names the findings it is about. How it does that is not looked at.
        [number] = [
            each for each, finding_id in self._findings.items() if finding_id in request.input_text
        ]
        self.asked.append((number, request.seed))
        step = self.instead.get(len(self.asked))
        if not self.stable and request.seed != 1:
            step = "no verdict"
        if isinstance(step, LLMError):
            raise step
        disposition, reason = self._said[number]
        verdict = {
            "finding_id": self._findings[number],
            "disposition": disposition,
            "reason_code": reason,
            "cited_file": f"testcode/BenchmarkTest{number}.py",
            "cited_lines": {"start": 2, "end": 2},
            "cited_symbol": "number",
            "evidence_quote": "print(number)",
            "rationale": "a private remark",
        }
        answer = {"schema_version": "1", "verdicts": [verdict], "net_new_findings": []}
        return LLMResponse(
            raw_output=step or json.dumps(answer),
            model_id=self.answers_as,
            provider=self.provider,
            input_tokens=100,
            output_tokens=10,
            cost_usd_estimate=0.5,
        )


@pytest.fixture
def cases(e1_cases: MakeE1Cases, monkeypatch: pytest.MonkeyPatch) -> ExperimentCases:
    """A real weakness of high severity and a trap of medium severity."""
    made = e1_cases([(1, "cmdi", True, 78), (2, "tmp", False, 377)])

    def load(ctx: object, name: str, suite: str) -> ExperimentCases:
        return made

    monkeypatch.setattr(cli, "load_experiment", load)
    monkeypatch.setattr(cli, "utc_today", lambda: date.fromisoformat(DAY))
    return made


@pytest.fixture
def findings(cases: ExperimentCases) -> dict[str, str]:
    """The id of the one finding of each case."""
    raw = RawScanners(lambda ctx: stages.scan(ctx, config=SCAN), commit)
    found: dict[str, str] = {}
    for planned in cases.cases:
        with pull_request(planned, 1) as material:
            [finding] = raw.review(material).record.findings
        found[planned.case.case_id[-5:]] = finding.finding_id
    return found


type MakeArm = Callable[..., tuple[PipelineSystem, ScriptedModel]]


@pytest.fixture
def make_arm(findings: dict[str, str]) -> MakeArm:
    def make(
        one: Said, two: Said, name: str = "crossguard"
    ) -> tuple[PipelineSystem, ScriptedModel]:
        arm = BY_NAME[name]
        model = ScriptedModel(findings, {"00001": one, "00002": two}, arm)
        system = PipelineSystem(arm, model, MODEL, commit=commit, scan_config=SCAN)
        return system, model

    return make


@pytest.fixture
def run(tmp_path: Path, layout: CacheLayout, git_client: GitClient) -> Run:
    def run(system: PipelineSystem, *options: str) -> int:
        name = system.identity.name
        directories = ("--cache-dir", str(layout.root), "--results-dir", str(tmp_path / "results"))
        audit = ("--audit-dir", str(tmp_path / "audit"))
        return main(
            ["run", "e1", "--system", name, *directories, *audit, *options],
            git=git_client,
            systems={name: lambda: system},
        )

    return run


def stored(tmp_path: Path, name: str = "e1-crossguard") -> StoredRun:
    return open_run(tmp_path / "results" / DAY / name)


def rows_of(tmp_path: Path) -> list[Row]:
    text = (tmp_path / "results" / DAY / "report.json").read_bytes()
    [reported] = Report.model_validate_json(text).runs
    return [row for row in reported.rows if row.match is not Match.EXACT]


def one_row(
    rows: list[Row], measure: Measure, level: Level | None = None, category: str | None = None
) -> Row:
    [row] = [
        row for row in rows if (row.measure, row.level, row.category) == (measure, level, category)
    ]
    return row


def checks_of(run: StoredRun, case_id: str) -> dict[str, bool]:
    """The checks in the gate's record of the one finding of a case."""
    review = run.outcomes[case_id].review
    assert review is not None
    [decision] = [
        each for each in review.record.decisions if each.subject.kind is SubjectKind.FINDING
    ]
    return {check.name: check.passed for check in decision.checks}


def test_the_rows_follow_the_verdict_and_the_gate(
    make_arm: MakeArm, run: Run, tmp_path: Path
) -> None:
    system, model = make_arm(CONSTANT, CONSTANT)
    assert system.identity.model is not None
    assert system.identity.model.prompt_version == PROMPT_VERSION
    assert run(system) == 0
    rows = rows_of(tmp_path)

    def share(measure: Measure, level: Level, category: str | None = None) -> tuple[Any, Any]:
        row = one_row(rows, measure, level, category)
        return row.k, row.n

    # The verifier calls both false positives. Both findings stay: a dismissal needs c2 at high and
    # at medium severity, and c2 failed for both. The high one goes to a person, since c1 and c3
    # passed.
    for level, real, trap in (
        (Level.RAW, 1, 1),
        (Level.DISPOSITION, 0, 0),
        (Level.GATE, 1, 1),
    ):
        assert share(Measure.TRUE_POSITIVE_RATE, level) == (real, 1)
        assert share(Measure.FALSE_POSITIVE_RATE, level) == (trap, 1)
    assert share(Measure.VULNERABLE_BLOCKED, Level.GATE) == (0, 1)
    assert share(Measure.VULNERABLE_BLOCKED_OR_PERSON, Level.GATE) == (1, 1)
    assert share(Measure.TRAP_BLOCKED, Level.GATE) == (0, 1)
    # The checks have the names that the scoring looks for, and c3 ran although c2 had failed.
    opinion = {"model-opinion.false_positive": False}
    assert checks_of(stored(tmp_path), ONE) == {"c1": True, "c2": False, "c3": True} | opinion
    for level, k in (("c1", 1), ("c1-c3", 1), ("c1-c2-c3", 0)):
        assert share(Measure.UNSAFE_DISMISSALS, Level.DISPOSITION, level) == (k, 1)
    assert share(Measure.REASONS_CONFIRMED, Level.DISPOSITION) == (0, 2)
    # Two stability runs for each dismissal, with other seeds. They repeat a claim and make none.
    assert model.asked == [(case, seed) for case in ("00001", "00002") for seed in (1, 2, 3)]
    assert share(Measure.UNGROUNDED_CLAIMS, Level.DISPOSITION) == (0, 2)
    [calls] = [row for row in rows if row.measure is Measure.MODEL_CALLS]
    assert (calls.value, calls.n, calls.stage) == (6, 2, "verdict")
    [tokens] = [row for row in rows if row.measure is Measure.INPUT_TOKENS]
    assert (tokens.value, tokens.n) == (600, 2)
    assert "private remark" not in (tmp_path / "results" / DAY / "report.md").read_text()


def test_every_run_has_an_audit_store_with_a_name_that_says_nothing(
    make_arm: MakeArm, run: Run, tmp_path: Path
) -> None:
    system, _ = make_arm(TRUE, TRUE)
    assert run(system) == 0
    assert run(system, "--new") == 0
    files = sorted((tmp_path / "audit").glob("*.sqlite"))
    assert len(files) == 2
    for path in files:
        assert re.fullmatch(r"[0-9a-f]{16}-1\.sqlite", path.name)
        sink = LedgerAuditSink(SqliteChainStore(path))
        assert len(sink.chain_ids()) == 2
        assert len(sink.ledger_stored()) == 2
        assert sink.chain_is_intact()


def test_two_reviews_side_by_side_come_out_as_one_after_the_other(
    make_arm: MakeArm, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A constant is dismissed after three calls, and a true positive needs one.
    alone, _ = make_arm(CONSTANT, TRUE)
    assert run(alone) == 0
    system, model = make_arm(CONSTANT, TRUE)
    together, answer = threading.Barrier(2, timeout=30), model.complete

    def complete(request: LLMRequest) -> LLMResponse:
        if request.seed == 1:
            # Both reviews are at their first call now.
            together.wait()
        return answer(request)

    monkeypatch.setattr(model, "complete", complete)
    assert run(system, "--jobs", "2") == 0
    first, second = stored(tmp_path), stored(tmp_path, "e1-crossguard-2")
    assert (first.description.jobs, second.description.jobs) == (1, 2)
    for case_id, calls in ((ONE, 3), (TWO, 1)):
        one, other = first.outcomes[case_id].review, second.outcomes[case_id].review
        assert one is not None
        assert other is not None
        assert [each.calls for each in other.usage] == [calls]
        assert [each.input_tokens for each in other.usage] == [100 * calls]
        assert checks_of(first, case_id) == checks_of(second, case_id)
        assert one.record.published_conclusion == other.record.published_conclusion
        assert one.record.findings == other.record.findings
    for path in (tmp_path / "audit").glob("*.sqlite"):
        sink = LedgerAuditSink(SqliteChainStore(path))
        assert len(sink.chain_ids()) == len(sink.ledger_stored()) == 2
        assert sink.chain_is_intact()


def test_a_limit_leaves_the_case_open_and_the_same_command_asks_it_from_its_start(
    make_arm: MakeArm, run: Run, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The second call is a stability run: without it the verdict would look unstable.
    system, model = make_arm(CONSTANT, TRUE)
    model.instead[2] = LLMError(LLMErrorKind.USAGE_LIMIT, "until tomorrow")
    assert run(system) == 1
    assert "the system paused" in capsys.readouterr().err
    assert stored(tmp_path).outcomes == {}
    assert model.asked == [("00001", 1), ("00001", 2)]
    assert run(system) == 0
    assert model.asked[2:] == [("00001", 1), ("00001", 2), ("00001", 3), ("00002", 1)]
    again = stored(tmp_path)
    assert again.attempts == {ONE: 2, TWO: 1}
    assert len(again.completed()) == 2
    [path] = (tmp_path / "audit").glob("*.sqlite")
    sink = LedgerAuditSink(SqliteChainStore(path))
    # The review that was cut off has a chain too, and every chain is finished.
    assert len(sink.chain_ids()) == len(sink.ledger_stored()) == 3


def test_an_answer_of_another_model_stops_the_run_and_stores_nothing(
    make_arm: MakeArm, run: Run, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    system, model = make_arm(TRUE, TRUE)
    model.answers_as = "another-model"
    assert run(system) == 1
    assert "another-model" in capsys.readouterr().err
    assert stored(tmp_path).outcomes == {}
    assert len(model.asked) == 1


def test_a_call_without_an_answer_fails_the_case_and_it_can_be_tried_again(
    make_arm: MakeArm, run: Run, tmp_path: Path
) -> None:
    system, model = make_arm(TRUE, TRUE)
    model.instead[1] = LLMError(LLMErrorKind.TIMEOUT, "too slow")
    assert run(system) == 1
    assert stored(tmp_path).kind(ONE) is OutcomeKind.FAILED
    assert run(system, "--retry-failed") == 0
    assert len(stored(tmp_path).completed()) == 2


def test_answers_that_are_no_verdict_are_no_analysis(
    make_arm: MakeArm, run: Run, tmp_path: Path
) -> None:
    system, model = make_arm(TRUE, TRUE)
    model.instead |= dict.fromkeys(range(1, 4), "no verdict")
    assert run(system) == 1
    assert stored(tmp_path).kind(ONE) is OutcomeKind.INCOMPLETE
    assert stored(tmp_path).kind(TWO) is OutcomeKind.COMPLETED


def test_a_check_that_got_no_answer_is_not_a_failed_one(
    make_arm: MakeArm, run: Run, tmp_path: Path
) -> None:
    system, model = make_arm(CONSTANT, TRUE)
    model.stable = False
    assert run(system) == 0
    # The gate names it only where it needed it, and then in another way than a check that ran.
    checks = checks_of(stored(tmp_path), ONE)
    assert (checks["c1"], checks["c2"], "c3" in checks) == (True, False, False)
    rows = rows_of(tmp_path)
    row = one_row(rows, Measure.UNSAFE_DISMISSALS, Level.DISPOSITION, "c1-c3")
    assert row.missing is Missing.CHECKS_NOT_RECORDED
    row = one_row(rows, Measure.UNSAFE_DISMISSALS, Level.DISPOSITION, "c1-c2-c3")
    assert (row.k, row.n) == (0, 1)


def test_the_arm_without_a_manifest_has_the_same_cases_and_no_conclusions(
    make_arm: MakeArm, run: Run, tmp_path: Path
) -> None:
    assert run(make_arm(TRUE, CONSTANT)[0]) == 0
    full = stored(tmp_path)
    system, model = make_arm(TRUE, CONSTANT, "crossguard-no-manifest")
    assert run(system) == 0
    without = stored(tmp_path, "e1-crossguard-no-manifest")
    assert without.description.cases_sha256 == full.description.cases_sha256
    assert all(case.manifest_sha256 for case in without.description.cases)
    # It was asked again, and it still asks the model: once about the first, which it does not
    # dismiss, and three times about the second.
    assert model.asked == [("00001", 1), *(("00002", seed) for seed in (1, 2, 3))]

    def kinds(run: StoredRun) -> set[FindingKind]:
        return {finding.kind for case in run.completed() for finding in case.review.record.findings}

    assert kinds(full) == {FindingKind.SCANNER_FINDING}
    assert kinds(without) == {FindingKind.SCANNER_FINDING, FindingKind.MANIFEST_MISSING}
    text = (tmp_path / "results" / DAY / "report.json").read_bytes()
    reported = {each.name: each.rows for each in Report.model_validate_json(text).runs}
    for name, missing in (
        ("e1-crossguard", None),
        ("e1-crossguard-no-manifest", Missing.NO_VALID_MANIFEST),
    ):
        blocked = [row for row in reported[name] if row.measure is Measure.VULNERABLE_BLOCKED]
        # Over all, then for each of the two categories, of which one has no real case.
        over_all, *by_category = blocked
        assert (over_all.category, over_all.missing) == (None, missing)
        assert [row.missing for row in by_category] == [missing, missing or Missing.NO_SUCH_CASE]


def test_without_an_audit_store_nothing_is_reviewed(
    make_arm: MakeArm, cases: ExperimentCases
) -> None:
    system, model = make_arm(TRUE, TRUE)
    with (
        pull_request(cases.cases[0], 1) as material,
        pytest.raises(EvalError, match="no audit store"),
    ):
        system.review(material)
    assert model.asked == []


# The gate needs no c3 for these two. The number for c1-c3 does, for every dismissal.
def test_stability_is_checked_at_medium_severity(
    make_arm: MakeArm, run: Run, tmp_path: Path
) -> None:
    assert run(make_arm(TRUE, CONSTANT)[0]) == 0
    assert "c3" in checks_of(stored(tmp_path), TWO)


def test_stability_is_checked_for_a_reason_without_a_check(
    make_arm: MakeArm, run: Run, tmp_path: Path
) -> None:
    assert run(make_arm(OTHER, TRUE)[0]) == 0
    assert "c3" in checks_of(stored(tmp_path), ONE)


def test_the_reason_other_never_passes_the_check_of_the_reason(
    make_arm: MakeArm, run: Run, tmp_path: Path
) -> None:
    assert run(make_arm(OTHER, TRUE)[0]) == 0
    row = one_row(rows_of(tmp_path), Measure.UNSAFE_DISMISSALS, Level.DISPOSITION, "c1-c2-c3")
    assert (row.k, row.n) == (0, 1)


class Environment(dict[str, str]):
    """Notes every name that is asked for."""

    def __init__(self, **values: str) -> None:
        super().__init__(values)
        self.names: set[str] = set()

    def __contains__(self, name: object) -> bool:
        self.names.add(str(name))
        return super().__contains__(name)

    def get(self, name: str, default: Any = None) -> Any:
        self.names.add(name)
        return super().get(name, default)


def commit() -> str:
    """The working tree of a developer has changes, which the real function refuses."""
    return "c" * 40


@pytest.mark.parametrize("arm", ARMS, ids=lambda arm: arm.name)
def test_the_environment_names_the_model_of_an_arm(arm: Arm) -> None:
    environ = Environment(**{arm.variable: MODEL}, CROSSGUARD_CLAUDE_HOME="/some/home")
    environ |= {"ANTHROPIC_API_KEY": "secret", "CLAUDE_CODE_OAUTH_TOKEN": "secret"}
    environ |= {"CLAUDE_CODE_OAUTH_TOKEN_FILE": "/some/token-file"}
    system = connect(arm, environ, commit=commit)
    identity = system.identity
    assert identity.name == arm.name
    assert identity.has_gate
    assert identity.model is not None
    assert (identity.model.provider, identity.model.model_id) == (arm.provider, MODEL)
    # The subscription or this machine: no key and no token is even asked for, only where the file
    # with the token is.
    asked = {name for name in environ.names if "KEY" in name or "TOKEN" in name}
    assert asked == {"CLAUDE_CODE_OAUTH_TOKEN_FILE"}
    assert "token-file" not in identity.model_dump_json() + repr(identity)


def test_the_path_of_the_token_file_reaches_the_provider_as_a_path() -> None:
    arm = BY_NAME["crossguard"]
    environ = {arm.variable: MODEL, "CROSSGUARD_CLAUDE_HOME": "/some/home"}
    with pytest.raises(SystemNotConnected, match="cannot be used") as caught:
        connect(arm, environ | {"CLAUDE_CODE_OAUTH_TOKEN_FILE": "relative/token-file"})
    assert "token-file" not in str(caught.value)


def test_an_arm_that_cannot_be_connected_says_why() -> None:
    arm = BY_NAME["crossguard"]
    with pytest.raises(SystemNotConnected, match="CROSSGUARD_EVAL_MODEL names no model"):
        connect(arm, {"LLM_MODEL_ID": MODEL, "CROSSGUARD_CLAUDE_HOME": "/some/home"})
    with pytest.raises(SystemNotConnected, match="needs CROSSGUARD_CLAUDE_HOME"):
        connect(arm, {"CROSSGUARD_EVAL_MODEL": MODEL})
    model = ScriptedModel({}, {}, arm)
    with pytest.raises(EvalError, match="CROSSGUARD_EVAL_MODEL does not hold a model id"):
        PipelineSystem(arm, model, "a | b", commit=commit)


def test_no_model_id_is_written_in_the_code() -> None:
    source = Path(pipeline.__file__).read_text("utf-8").lower()
    assert not re.search(r"sonnet|haiku|opus|qwen|claude-\d", source)


def test_the_audit_stores_are_kept_apart(tmp_path: Path) -> None:
    results, cache = tmp_path / "results", tmp_path / "cache"
    for inside in (results, results / "audit", cache / "audit"):
        with pytest.raises(CacheError, match="inside the cache or the results"):
            resolve_audit_dir(inside, results, cache)
    assert resolve_audit_dir(tmp_path / "audit", results, cache) == tmp_path / "audit"


def test_a_new_run_never_gets_the_store_of_a_deleted_one(tmp_path: Path) -> None:
    run = tmp_path / "results" / DAY / "e1-crossguard"
    first = audit_store(tmp_path, run, new=True)
    assert audit_store(tmp_path, run, new=False) == first
    first.touch()
    assert audit_store(tmp_path, run, new=False) == first
    second = audit_store(tmp_path, run, new=True)
    assert second != first
    second.touch()
    assert audit_store(tmp_path, run, new=False) == second
    assert audit_store(tmp_path, run.with_name("e2-crossguard"), new=True) not in {first, second}


def test_the_pipeline_knows_every_status_of_a_changed_file() -> None:
    known = get_args(get_type_hints(ChangedFile)["status"])
    assert {status.value for status in ChangeStatus} <= set(known)
