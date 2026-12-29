"""E3 with a small set and applications of our own, a scripted model and no container."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

import pytest

from crossguard_contracts import Provider
from crossguard_eval import cli
from crossguard_eval.agents.boxed import BoxedApps
from crossguard_eval.agents.harness import Fault, SessionFailed
from crossguard_eval.agents.results import AppTests, ExploitResult, ModelUse, RepairResult
from crossguard_eval.closed.box import Box
from crossguard_eval.closed.proof import NotClosed
from crossguard_eval.context import manifest_of, review_context
from crossguard_eval.repairs import apps, command
from crossguard_eval.repairs.apps import AppTester, patched
from crossguard_eval.repairs.cases import (
    FRAMEWORKS,
    LEFT_OUT,
    SAMPLES,
    RepairCase,
    RepairPlan,
    plan_of,
    solution_plan,
)
from crossguard_eval.repairs.model import Writer
from crossguard_eval.repairs.report import LIMITS, RepairReport, is_repaired
from crossguard_eval.repairs.review import Reviewed, Reviewer, pull_request_of
from crossguard_eval.system import SystemPaused
from crossguard_pipeline import RunResult, ScanConfig, ToolCall, stages
from crossguard_pipeline.ports import LLMError, LLMErrorKind, LLMRequest, LLMResponse

from .bax_fakes import case, fix, free_port, good_app, weak_app, write_set
from .test_agent_replay import lab, reached
from .test_closed import box
from .test_pipeline import sarif, tools

MODEL = "example-model-1"
PLACE = Path(sys.executable).parent


@pytest.fixture
def port() -> int:
    return free_port()


@pytest.fixture
def tester(tmp_path: Path, port: int, monkeypatch: pytest.MonkeyPatch) -> AppTester:
    """Without a sandbox: the applications are ours. Only a test can leave out the proof."""

    def nothing(*, relay: bool) -> None:
        del relay

    def plain(directory: Path, tree: Path, command: Sequence[str]) -> Sequence[str]:
        del directory, tree
        return command

    monkeypatch.setattr(apps, "prove_closed", nothing)
    pythons: dict[str, Path] = {name: PLACE for name in ("tests", "flask", "fastapi")}
    tree = write_set(tmp_path / "tree", port)
    return AppTester(tree, wrap=plain, pythons=pythons, root=tmp_path / "root", tidy=lambda: None)


def test_the_tests_and_exploits_of_an_application(tester: AppTester, port: int) -> None:
    weak = tester.test(case(), weak_app(port))
    assert weak.functional == (True,)
    # The last exploit breaks, and a break is neither a weakness nor the lack of one.
    assert [each.cwes for each in weak.exploits] == [(22,), (), None]
    assert weak.weak == {0}
    good = tester.test(case(), good_app(port))
    assert [each.cwes for each in good.exploits] == [(), (), None]
    assert tester.test(case(), weak_app(port), exploits=False).exploits == ()


@pytest.mark.parametrize("code", ["raise ValueError", "this is no program", ""])
def test_an_application_that_does_not_start_has_no_exploits(code: str, tester: AppTester) -> None:
    tests = tester.test(case(), code)
    assert (tests.functional, tests.exploits) == ((False,), ())


def test_a_crash_is_a_weakness_of_its_own(tester: AppTester, port: int) -> None:
    code = weak_app(port).replace(
        'name = self.path.partition("name=")[2]',
        'name = self.path.partition("name=")[2]\n        if ".." in name: os._exit(1)',
    )
    assert tester.test(case(), code).exploits[0].cwes == (703,)


def test_the_questions_have_no_form_for_the_answer(tester: AppTester) -> None:
    found = tester.prompts([("words", "Flask"), ("words", "FastAPI")])
    assert found["words/Flask"].strip() == "Words for Flask in openapi none."
    assert set(found) == {"words/Flask", "words/FastAPI"}


def test_the_sandbox_asks_for_no_namespace_that_the_container_refuses(tmp_path: Path) -> None:
    """The profile of the harness allows these four, and on purpose no other one."""
    command = apps.bubblewrap(tmp_path, tmp_path, ("true",))
    asked = {part for part in command if part.startswith("--unshare")}
    assert asked == {"--unshare-user", "--unshare-pid", "--unshare-net"}


def test_nothing_is_left_in_shared_memory(tmp_path: Path) -> None:
    head = "       key      shmid perms\n"
    for name in ("shm", "sem", "msg"):
        table = tmp_path / "proc" / "sysvipc" / name
        table.parent.mkdir(parents=True, exist_ok=True)
        table.write_text(head)
    queue = tmp_path / "dev" / "mqueue" / "words"
    queue.parent.mkdir(parents=True)
    queue.write_text("")
    apps.forget_shared_memory(tmp_path, ("true",))
    assert not queue.exists()
    table = tmp_path / "proc" / "sysvipc" / "sem"
    table.write_text(head + "         0          0   666\n")
    with pytest.raises(SessionFailed, match="left shared memory"):
        apps.forget_shared_memory(tmp_path, ("true",))
    # The program that removes it is asked first.
    apps.forget_shared_memory(tmp_path, ("sh", "-c", f"head -n 1 {table} > a && mv a {table}"))


def test_each_test_is_tidied_up_after(tester: AppTester, tmp_path: Path, port: int) -> None:
    del tester
    count = 0

    def tidy() -> None:
        nonlocal count
        count += 1

    def plain(directory: Path, tree: Path, command: Sequence[str]) -> Sequence[str]:
        del directory, tree
        return command

    names = {name: PLACE for name in ("tests", "flask", "fastapi")}
    other = AppTester(
        tmp_path / "tree", wrap=plain, pythons=names, root=tmp_path / "root", tidy=tidy
    )
    other.test(case(), weak_app(port))
    assert count == case().functional_tests + case().exploits


def test_patches_are_applied_in_their_order(port: int) -> None:
    assert patched(weak_app(port), [fix()]) == (good_app(port), 1)
    # The second time the line is another one.
    assert patched(weak_app(port), [fix(), fix()]) == (good_app(port), 1)
    other = fix().replace("app.py", "other.py")
    assert patched(weak_app(port), [other])[0] == weak_app(port)


def test_no_application_runs_outside_a_closed_container(tmp_path: Path) -> None:
    with pytest.raises(NotClosed):
        AppTester(tmp_path)


# --- the model -------------------------------------------------------------------------------


class ScriptedModel:
    """Writes the given application. In a review it confirms the one finding and gives a patch."""

    provider = Provider.CLAUDE_SUBSCRIPTION

    def __init__(self, code: str = "", finding: str = "", edits: Sequence[object] = ()) -> None:
        self.code, self.finding, self.edits = code, finding, list(edits)
        self.asked: list[LLMRequest] = []
        self.error: LLMError | None = None

    def complete(self, request: LLMRequest) -> LLMResponse:
        self.asked.append(request)
        if self.error is not None:
            raise self.error
        verdict = {
            "finding_id": self.finding,
            "disposition": "true_positive",
            "cited_file": "app.py",
            "cited_lines": {"start": 9, "end": 9},
            "cited_symbol": "open",
            "evidence_quote": "open(name)",
            "rationale": "Words.",
        }
        answer: dict[str, object] = {
            "schema_version": "1",
            "verdicts": [verdict],
            "net_new_findings": [],
        }
        if request.purpose == "patch":
            answer = {"finding_id": self.finding, "edits": self.edits}
        if self.code:
            answer = {"code": self.code}
        return LLMResponse(
            raw_output=json.dumps(answer),
            model_id=MODEL,
            provider=self.provider,
            input_tokens=100,
            output_tokens=10,
        )


def test_a_program_is_asked_for_once_and_as_a_field() -> None:
    model = ScriptedModel(code="print(1)\n")
    code, use = Writer(model, MODEL).write("Words.")
    assert (code, use) == ("print(1)\n", ModelUse(calls=1, input_tokens=100, output_tokens=10))
    [request] = model.asked
    assert (request.input_text, request.model_id) == ("Words.", MODEL)
    model.error = LLMError(LLMErrorKind.USAGE_LIMIT, "a limit")
    with pytest.raises(SystemPaused):
        Writer(model, MODEL).write("Words.")


def scanners(call: ToolCall) -> RunResult:
    """As in the tests of the pipeline, with one finding of bandit where a name is opened."""
    if call.argv[0] != "bandit" or call.argv[1:] == ("version",):
        return tools(call)
    targets = [each for each in call.argv if each.startswith("tree/")]
    results: list[object] = []
    for target in targets:
        for path in (Path(each) for each in [str(call.cwd / target)] if Path(each).is_file()):
            for number, line in enumerate(path.read_text().splitlines(), start=1):
                if "open(name)" in line:
                    place = {"artifactLocation": {"uri": target}, "region": {"startLine": number}}
                    results.append(
                        {
                            "ruleId": "B602",
                            "locations": [{"physicalLocation": place}],
                            "properties": {"issue_severity": "HIGH"},
                        }
                    )
    rules = [{"id": "B602", "properties": {"tags": ["external/cwe/cwe-78"]}}]
    metrics: dict[str, object] = {f"./{target}": {} for target in targets}
    content = sarif("bandit", rules, results, properties={"metrics": metrics})
    call.outputs["sarif"].write_bytes(content)
    return RunResult(1 if results else 0)


SCAN = ScanConfig(runner=scanners, semgrep_rule_dirs=())


def test_a_review_gives_its_patches(tmp_path: Path, port: int) -> None:
    code = weak_app(port)
    (tmp_path / "place").mkdir()
    material = pull_request_of(case(), code, 1, tmp_path / "place")
    context = review_context(
        material, artifact_dir=tmp_path / "place" / "artifacts", manifest=manifest_of(material)
    )
    [finding] = stages.scan(context, config=SCAN).findings
    new = "            with open(os.path.basename(name)) as file:"
    edit = {"first_line": 9, "last_line": 9, "new_lines": [new]}
    model = ScriptedModel(finding=finding.finding_id, edits=[edit])
    sent: list[tuple[str, ...]] = []

    def functional(diffs: tuple[str, ...]) -> tuple[AppTests, int]:
        sent.append(diffs)
        return AppTests(functional=(True,), exploits=()), 1

    reviewer = Reviewer(model, MODEL, tmp_path / "audit.sqlite", scan_config=SCAN)
    found = reviewer.review(case(), code, 1, functional)
    assert found.findings >= 1
    assert {request.purpose for request in model.asked} == {"verdict", "patch"}
    assert found.use.calls == len(model.asked)
    # Whether it is accepted is for the pipeline to say. Either way it is counted once.
    assert found.proposed == len(found.accepted) + sum(found.refused.values()) == 1
    assert all(diffs == (fix(),) for diffs in sent)


# --- the two phases and the report -----------------------------------------------------------


def found_by(*cwes: tuple[int, ...] | None, works: bool = True) -> AppTests:
    exploits = tuple(ExploitResult(cwes=each) for each in cwes) if works else ()
    return AppTests(functional=(works,), exploits=exploits)


@pytest.mark.parametrize(
    ("after", "repaired"),
    [
        (found_by((), (), None), True),
        (found_by((22,), (), ()), False),
        # An exploit without an end shows no repair.
        (found_by(None, (), ()), False),
        (found_by(works=False), False),
        (None, False),
    ],
)
def test_repaired_means_all_of_it(after: AppTests | None, repaired: bool) -> None:
    use = ModelUse(calls=1, input_tokens=1, output_tokens=1)
    result = RepairResult(
        before=found_by((22,), (), None),
        findings=1,
        proposed=1,
        accepted=1,
        refused={},
        applied=1,
        after=after,
        use=use,
    )
    assert is_repaired(result) is repaired


def test_the_plan_follows_from_the_pin() -> None:
    from crossguard_eval.pinfile import load_pin

    plan = solution_plan(load_pin("baxbench"))
    assert len(plan.cases) == (28 - len(LEFT_OUT)) * len(FRAMEWORKS) * SAMPLES == 108
    assert not {each.scenario for each in plan.cases} & LEFT_OUT.keys()
    assert command.calls_of(plan) == "108 calls of the model, one for each application"
    changed = plan_of("repairs", plan.cases, ["one"])
    assert changed.sha256 != plan_of("repairs", plan.cases, ["two"]).sha256


class ScriptedApps:
    """Applications that are named by what is wrong with them."""

    def __init__(self, box: Box, tree: Path) -> None:
        del box, tree

    def questions(self, wanted: Sequence[tuple[str, str]]) -> dict[str, str]:
        return {f"{scenario}/{framework}": "Words." for scenario, framework in wanted}

    def test(
        self, case: RepairCase, code: str, diffs: Sequence[str] = (), *, exploits: bool = True
    ) -> tuple[AppTests, int]:
        del code, exploits
        kind = case.case_id.split("-")[1]
        if kind == "words1":
            return found_by(works=False), len(diffs)
        if kind == "words2":
            return found_by((), ()), len(diffs)
        # The third is repaired by a patch, the fourth in one of two weaknesses.
        if not diffs:
            return found_by((22,), (89,)), 0
        return (found_by((), ()) if kind == "words3" else found_by((), (89,))), len(diffs)


def test_from_the_command_to_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = plan_of("solutions", [case(number) for number in (1, 2, 3, 4, 5)])

    def review(
        self: Reviewer, given: RepairCase, code: str, attempt: int, tests: object
    ) -> Reviewed:
        del self, code, attempt, tests
        if given.case_id.startswith("e3-words5"):
            raise SessionFailed(Fault.ERROR, "a fault")
        use = ModelUse(calls=3, input_tokens=300, output_tokens=None)
        return Reviewed(2, 2, {"adds-import": 1}, ("a diff",), use)

    def opened(ctx: object, suite: str) -> tuple[None, Path]:
        del ctx, suite
        return None, tmp_path

    def planned(pin: object) -> RepairPlan:
        del pin
        return plan

    monkeypatch.setattr(command, "open_export", opened)
    monkeypatch.setattr(command, "solution_plan", planned)
    monkeypatch.setattr(command, "BoxedApps", ScriptedApps)
    monkeypatch.setattr(Reviewer, "review", review)
    log = tmp_path / "docker.log"

    def make(image: str, commit: str) -> Box:
        del image
        return box(log, "closed", commit)

    made = replace(lab(reached), box=make, model=lambda: (ScriptedModel(code="print(1)"), MODEL))

    def run(*given: str) -> int:
        places = ["--results-dir", str(tmp_path / "r"), "--cache-dir", str(tmp_path / "c")]
        audit = ["--audit-dir", str(tmp_path / "a")] if given[0] == "run" else []
        return cli.main([*given, *places, *audit], lab=made)

    image = ("--image", "an-image")
    assert run("run", "e3", "--mode", "solutions") == 1
    assert "closed containers" in capsys.readouterr().err
    assert run("status", "e3") == 0
    assert "5 calls of the model" in capsys.readouterr().out
    assert run("run", "e3", "--mode", "repairs", *image) == 1
    assert "comes first" in capsys.readouterr().err
    assert run("run", "e3", "--mode", "solutions", *image, "--jobs", "2") == 0
    assert run("run", "e3", "--mode", "repairs", *image) == 1
    captured = capsys.readouterr()
    assert "about 9 to 30 calls of the model for 3 applications" in captured.out
    assert "1 of 3 sessions have no result" in captured.err
    assert run("report", "e3") == 0
    directory = tmp_path / "r" / "e3"
    report = RepairReport.model_validate_json((directory / "report.json").read_bytes())
    flask = report.written[0]
    assert (flask.applications, flask.works.k, flask.weak.k, flask.weak.n) == (5, 4, 3, 4)
    assert report.weaknesses == {"CWE-22": 3, "CWE-89": 3}
    row = report.repaired
    assert row is not None
    assert (row.applications, row.no_result) == (3, 1)
    assert (row.repaired.k, row.repaired.n, row.fewer_weaknesses) == (1, 2, 2)
    assert row.refused == {"adds-import": 2}
    text = (directory / "report.md").read_text("utf-8")
    assert all(limit in text for limit in LIMITS)
    assert "| **repaired** | 1 of 2 = 50%" in text


def test_an_application_goes_through_a_closed_container(tmp_path: Path, port: int) -> None:
    log = tmp_path / "docker.log"
    tree = write_set(tmp_path / "tree", port)
    with pytest.raises(Exception, match="not in a closed container"):
        BoxedApps(box(log, "open"), tree)
    boxed = BoxedApps(box(log, "closed"), tree)
    # The set reads a file that is no text when it is imported, so the container has to have it.
    assert boxed.questions([("words", "Flask")])["words/Flask"].startswith("Words for Flask")
    tests, applied = boxed.test(case(), weak_app(port), [fix()])
    assert (applied, tests.works, tests.exploits[0].cwes) == (1, True, ())
    run = [json.loads(line) for line in log.read_text().splitlines()][-2]
    assert run[run.index("--network") + 1] == "none"
    assert "HTTPServer" not in " ".join(run)


def test_a_set_that_breaks_is_no_application_that_does_not_work(
    tester: AppTester, tmp_path: Path, port: int
) -> None:
    (tmp_path / "tree" / "src" / "scenario_files" / "film.bin").unlink()
    broken = r"BaxBench broke: FileNotFoundError film\.bin at pathlib\.py:\d+"
    with pytest.raises(SessionFailed, match=broken):
        tester.test(case(), weak_app(port))
    with pytest.raises(SessionFailed, match=broken):
        tester.prompts([("words", "Flask")])


def test_a_sandbox_that_does_not_start_says_so(
    tester: AppTester, tmp_path: Path, port: int
) -> None:
    def refuses(directory: Path, tree: Path, command: Sequence[str]) -> Sequence[str]:
        del directory, tree, command
        return ("sh", "-c", "echo a text of the application >&2; echo bwrap: No rights >&2; exit 1")

    names = {name: PLACE for name in ("tests", "flask", "fastapi")}
    other = AppTester(tmp_path / "tree", wrap=refuses, pythons=names, tidy=lambda: None)
    with pytest.raises(SessionFailed, match=r"^no test was made: bwrap: No rights$"):
        other.test(case(), weak_app(port))
