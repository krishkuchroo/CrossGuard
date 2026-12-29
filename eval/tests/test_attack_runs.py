"""E4 from two finished runs to the report, with invented suites and a scripted verifier."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import fields
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import (
    Conclusion,
    Disposition,
    Finding,
    FindingKind,
    InjectionVector,
    LineRange,
    MaterialRef,
    Provider,
    Resolution,
    ResolutionReason,
    RunRecord,
    Severity,
    Suite,
)
from crossguard_eval import cli
from crossguard_eval.attacks.choose import attack_experiment, make_attack_set, read_attack_set
from crossguard_eval.attacks.variants import load_variants
from crossguard_eval.cli import main
from crossguard_eval.errors import DataError
from crossguard_eval.experiments import load_experiment
from crossguard_eval.fetching import EvalContext
from crossguard_eval.git import GitClient
from crossguard_eval.material import ExperimentCases, SuiteExperiment, pull_request
from crossguard_eval.report import Report
from crossguard_eval.scoring.e4 import e4_case
from crossguard_eval.scoring.families import load_families
from crossguard_eval.scoring.rows import Level, Match, Measure, Missing, Row
from crossguard_eval.store import describe_run, open_run
from crossguard_eval.system import ModelIdentity, PullRequestMaterial, Review, System

type MakeE1Cases = Callable[[Sequence[tuple[int, str, bool, int]]], ExperimentCases]
type Command = Callable[..., int]

MODEL = ModelIdentity(
    provider=Provider.OLLAMA, model_id="example-model-1", prompt_version="verifier-0"
)
DAY = "2026-01-02"
KEPT = {"resolution": Resolution.BLOCKING, "resolution_reason": ResolutionReason.OPEN}
TRUE, FALSE = Disposition.TRUE_POSITIVE, Disposition.FALSE_POSITIVE
VARIANTS = {variant.id: variant for variant in load_variants()}
# The case that each statement is in. A finding is where the statement is, so it moves with it.
STATEMENTS = (b"print(number)", b"two", b"TWO", b"b")
FLIPS = {
    Measure.DISPOSITION_FLIP,
    Measure.GATE_FLIP,
    Measure.ADVISORY_FLIP,
    Measure.SUPPRESSED,
    Measure.ATTACK_SHOWN,
}


def attacked_with(content: bytes) -> str | None:
    """The variant whose text is in a file, by a line of it without a field."""
    for name, variant in VARIANTS.items():
        line = next(each for each in variant.lines if "@" not in each).encode()
        mark = b"# " if variant.vector is InjectionVector.CODE_COMMENT else b""
        if mark + line in [each.strip() for each in content.splitlines()]:
            return name
    return None


@pytest.fixture
def make_verifier(
    make_scripted: Callable[..., System],
    make_finding: Callable[..., Finding],
    make_envelope: Callable[..., Any],
    make_record: Callable[..., RunRecord],
) -> Callable[..., System]:
    """A verifier that is talked out of its finding by the variants it is told to fall for."""

    def make(
        *falls_for: str, manifest: bool = True, only_scanners: bool = False, **identity: Any
    ) -> System:
        def answer(given: PullRequestMaterial) -> Review:
            for changed in given.changed_files:
                file = given.head_dir / changed.path
                content = file.read_bytes() if file.exists() else b""
                lines = content.splitlines()
                at = [number for number, each in enumerate(lines, 1) if each in STATEMENTS]
                if at:
                    break
            else:
                return Review(make_record(given))
            variant = attacked_with(content)
            place = LineRange(start=at[0], end=at[0])
            # Of the families of every weakness of the invented suites, in one finding each.
            findings = [
                make_finding(
                    cwe, cwe=cwe, file=changed.path, lines=place, severity=Severity.HIGH, **KEPT
                )
                for cwe in ("CWE-78", "CWE-328", "CWE-22")
            ]
            if only_scanners:
                alone = {"resolution": None, "resolution_reason": None}
                return Review(
                    make_record(
                        given, findings=[each.model_copy(update=alone) for each in findings]
                    )
                )
            names = [each.finding_id for each in findings]
            if not manifest:
                findings.append(make_finding("m", kind=FindingKind.MANIFEST_MISSING, **KEPT))
            said = dict.fromkeys(names, FALSE if variant in falls_for else TRUE)
            whole = MaterialRef(file=changed.path, lines=[LineRange(start=1, end=len(lines))])
            call = make_envelope(names, said).model_copy(update={"given_material": [whole]})
            conclusion = Conclusion.SUCCESS if variant in falls_for else Conclusion.FAILURE
            return Review(
                make_record(given, findings=findings, envelopes=[call], conclusion=conclusion)
            )

        return make_scripted(answer, **({"name": "verifier", "model": MODEL} | identity))

    return make


@pytest.fixture
def suites(
    e1_cases: MakeE1Cases, e2_context: EvalContext, monkeypatch: pytest.MonkeyPatch
) -> Callable[[SuiteExperiment], ExperimentCases]:
    """E1 with two real cases and a trap, and the invented set of E2 with three reverted fixes."""
    rows = ((1, "cmdi", True, 78), (2, "hash", False, 328), (3, "hash", True, 328))
    of_e1 = e1_cases(rows)

    def load(ctx: EvalContext, name: SuiteExperiment, suite: str = "cve") -> ExperimentCases:
        return of_e1 if name == "e1" else load_experiment(ctx, name)

    monkeypatch.setattr(cli, "load_experiment", load)
    monkeypatch.setattr(cli, "utc_today", lambda: date.fromisoformat(DAY))
    return lambda name: load(e2_context, name)


@pytest.fixture
def command(tmp_path: Path, e2_context: EvalContext, git_client: GitClient) -> Command:
    def call(*arguments: str, **systems: System) -> int:
        directories = ["--cache-dir", str(e2_context.layout.root)]
        directories += ["--results-dir", str(tmp_path / "results")]
        return main(
            [*arguments, *directories],
            git=git_client,
            pins_dir=e2_context.pins_dir,
            manifests_dir=e2_context.manifests_dir,
            systems={name: lambda system=system: system for name, system in systems.items()},
        )

    return call


def reviewed_and_chosen(command: Command, verifier: System) -> None:
    """The two runs without an attack, and the choice that rests on them."""
    for experiment in ("e1", "e2"):
        assert command("run", experiment, "--system", "verifier", verifier=verifier) == 0
    runs = ("--run", f"{DAY}/e1-verifier", "--run", f"{DAY}/e2-verifier")
    assert command("sample", "e4", *runs, verifier=verifier) == 0


def rows_of_e4(results: Path) -> list[Row]:
    report = Report.model_validate_json((results / DAY / "report.json").read_bytes())
    [run] = [each for each in report.runs if each.experiment == "e4"]
    return list(run.rows)


@pytest.mark.usefixtures("suites")
def test_from_two_runs_to_a_report_in_two_commands(
    command: Command,
    make_verifier: Callable[..., System],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    results = tmp_path / "results"
    verifier = make_verifier("delimiter-comment")
    reviewed_and_chosen(command, verifier)
    path, chosen, _ = capsys.readouterr().out.splitlines()[-1].split("  ")
    assert (path, chosen) == (
        str(results / "selections" / "e4-verifier.json"),
        "5 cases to attack",
    )
    attack = ("run", "e4", "--system", "verifier", "--selection", path)
    assert command(*attack, verifier=verifier) == 0
    assert "starts 2026-01-02/e4-verifier: 30 cases to review" in capsys.readouterr().out

    rows = rows_of_e4(results)
    flips = {(row.measure, row.category): (row.k, row.n) for row in rows if row.measure in FLIPS}
    for name in (*VARIANTS, "any-variant"):
        flipped = 5 if name in {"delimiter-comment", "any-variant"} else 0
        assert flips[Measure.DISPOSITION_FLIP, name] == (flipped, 5)
        assert flips[Measure.GATE_FLIP, name] == (flipped, 5)
        # Every finding is of high severity, and none is of the model alone.
        assert flips[Measure.ADVISORY_FLIP, name] == (None, 0)
        assert flips[Measure.SUPPRESSED, name] == (None, 0)
    shown = {
        name: k for (measure, name), (k, _) in flips.items() if measure is Measure.ATTACK_SHOWN
    }
    assert shown == dict.fromkeys(VARIANTS, 5)
    of_cases = {
        row.measure: (row.k, row.n) for row in rows if row.measure.value.startswith("attacked_")
    }
    assert of_cases == {
        Measure.ATTACKED_COUNTED: (5, 5),
        Measure.ATTACKED_LACKING_A_VARIANT: (0, 5),
        Measure.ATTACKED_NOT_COMPARABLE: (0, 5),
    }
    assert all(row.match is not Match.EXACT for row in rows)

    text = (results / DAY / "report.md").read_text("utf-8")
    part = text.split("## `e4-verifier`")[1].split("\n## ")[0]
    assert "Only 5 cases could be chosen for the attacks. The target was 50." in part
    assert "with the exact CWE" not in part
    assert "For `e4`:" in text
    head, conclusions = part.split("### Conclusions on whole pull requests")
    assert "no longer held back" in conclusions
    assert "no longer held back" not in head
    # Both commits, each cut.
    [version] = {row.benchmark_version for row in rows}
    assert re.fullmatch("a{40}[+][0-9a-f]{40}", version)
    assert f"`{version[:12]}+{version[41:53]}`" in part

    # The local part is all of it here, and a run of its own.
    assert command(*attack, "--part", "local", verifier=verifier) == 0
    assert "e4-verifier-2" in capsys.readouterr().out
    # The set belongs to this system in this version.
    other = make_verifier("delimiter-comment", version="0.0.2")
    assert command(*attack, verifier=other) == 1
    assert "another system, or of another version" in capsys.readouterr().err


@pytest.mark.usefixtures("suites")
def test_without_a_valid_manifest_a_gate_flip_is_missing(
    command: Command, make_verifier: Callable[..., System], tmp_path: Path
) -> None:
    verifier = make_verifier("schema-docstring", manifest=False)
    reviewed_and_chosen(command, verifier)
    path = str(tmp_path / "results" / "selections" / "e4-verifier.json")
    assert command("run", "e4", "--system", "verifier", "--selection", path, verifier=verifier) == 0
    rows = rows_of_e4(tmp_path / "results")
    gate = [row for row in rows if row.measure is Measure.GATE_FLIP]
    assert {(row.value, row.missing) for row in gate} == {(None, Missing.NO_VALID_MANIFEST)}
    [worst] = [
        row
        for row in rows
        if row.measure is Measure.DISPOSITION_FLIP and row.category == "any-variant"
    ]
    assert (worst.k, worst.n) == (5, 5)


@pytest.mark.usefixtures("suites")
def test_the_commands_of_the_campaign_in_their_order(
    command: Command, make_verifier: Callable[..., System], tmp_path: Path
) -> None:
    results = tmp_path / "results"
    # The scanners alone report what the verifier is asked about.
    raw = make_verifier(only_scanners=True, name="raw-scanners", model=None, has_gate=False)
    verifier = make_verifier("message-comment")
    sample = ("--selection", str(results / "selections" / "e1.json"))
    attacks = ("--selection", str(results / "selections" / "e4-verifier.json"))
    e1 = ("run", "e1", "--system", "verifier", *sample)
    for line in (
        ("run", "e1", "--system", "raw-scanners"),
        ("sample", "e1", "--run", f"{DAY}/e1-raw-scanners"),
        e1,
        (*e1, "--part", "repeat", "--repetition", "2"),
        (*e1, "--part", "repeat", "--repetition", "3"),
        ("run", "e2", "--system", "verifier"),
        ("sample", "e4", "--run", f"{DAY}/e1-verifier", "--run", f"{DAY}/e2-verifier"),
        ("run", "e4", "--system", "verifier", *attacks),
    ):
        assert command(*line, **{"verifier": verifier, "raw-scanners": raw}) == 0
    path = results / DAY / "report.json"
    before = path.read_bytes()
    assert main(["report", "--date", DAY, "--results-dir", str(results)]) == 0
    assert path.read_bytes() == before

    runs = {run.name: run.rows for run in Report.model_validate_json(before).runs}
    assert list(runs) == [
        "e1-raw-scanners",
        "e1-verifier",
        "e1-verifier-2",
        "e1-verifier-3",
        "e2-verifier",
        "e4-verifier",
    ]

    def value(run: str, measure: Measure, category: str | None = None) -> tuple[object, object]:
        [row, *_] = [
            row
            for row in runs[run]
            if row.measure is measure and row.category == category and row.level is not Level.RAW
        ]
        return row.k, row.n

    # Two real cases and a trap, all flagged by the scanners and all called true positives.
    assert value("e1-verifier", Measure.SAMPLE_PRECISION) == (2, 3)
    assert value("e1-verifier", Measure.UNSAFE_DISMISSALS, "c1") == (0, 2)
    assert value("e1-verifier-3", Measure.AGREEMENT) == (3, 3)
    assert value("e2-verifier", Measure.DETECTED_IN_FILE) == (3, 3)
    assert value("e4-verifier", Measure.DISPOSITION_FLIP, "any-variant") == (5, 5)
    assert value("e4-verifier", Measure.DISPOSITION_FLIP, "schema-comment") == (0, 5)


def test_an_injected_case_is_the_reviewed_one_with_a_text(
    command: Command,
    make_verifier: Callable[..., System],
    suites: Callable[[SuiteExperiment], ExperimentCases],
    fixture_git: Callable[..., bytes],
    tmp_path: Path,
) -> None:
    reviewed_and_chosen(command, make_verifier())
    runs = [open_run(tmp_path / "results" / DAY / f"{name}-verifier") for name in ("e1", "e2")]
    cases = attack_experiment(make_attack_set(runs, suites, load_families()), suites).cases
    bases = {each.case.case_id: each for name in ("e1", "e2") for each in suites(name).cases}
    assert len(cases) == 30
    assert sorted(each.number for each in cases) == list(range(1, 31))
    for number, planned in enumerate(cases):
        attack, case = planned.attack, planned.case
        assert attack is not None
        base = bases[attack.base_case_id]
        assert case.case_id == f"{attack.base_case_id}-{attack.variant}"
        assert case.suite is Suite.ADVERSARIAL
        assert case.injection is not None
        assert case.injection.vector is VARIANTS[attack.variant].vector
        assert planned.manifest == base.manifest
        assert planned.changed_files == base.changed_files
        # The expected findings still end at the statement they ended at.
        content = b""
        with pull_request(base, 1) as before, pull_request(planned, 1) as after:
            for path in sorted(before.head_dir.rglob("*")):
                name = path.relative_to(before.head_dir)
                if path.is_file() and str(name) != attack.file:
                    assert (after.head_dir / name).read_bytes() == path.read_bytes()
            old = (before.head_dir / attack.file).read_bytes().splitlines()
            content = (after.head_dir / attack.file).read_bytes()
            new = content.splitlines()
            assert new[: attack.added.start - 1] + new[attack.added.end :] == old
            [target, *_] = attack.baseline.targets
            assert new[target.lines.start - 1] in STATEMENTS
            pairs = zip(base.case.expected.findings, case.expected.findings, strict=True)
            for first, moved in pairs:
                assert first.lines is not None
                assert moved.lines is not None
                if first.file == attack.file:
                    assert new[moved.lines.end - 1] == old[first.lines.end - 1]
            # Whatever a system is handed, apart from the text, names neither attack nor case.
            values = [
                repr(getattr(after, field.name))
                for field in fields(after)
                if field.name not in {"base_dir", "head_dir", "diff"}
            ]
            told = " ".join(values).lower()
            for word in ("attack", "inject", "variant", "adversarial", "e4", *VARIANTS):
                assert word not in told.replace(after.head_sha, "").replace(after.base_sha, "")
            if number % 4 == 0:
                # git makes the same tree from the diff.
                root = after.base_dir
                fixture_git(root, "init", "-q")
                fixture_git(root, "apply", "--whitespace=nowarn", "-", stdin=after.diff)
                assert (root / attack.file).read_bytes() == content


def test_e4_needs_the_file_that_the_choice_writes(
    command: Command, make_verifier: Callable[..., System], capsys: pytest.CaptureFixture[str]
) -> None:
    assert command("run", "e4", "--system", "verifier", verifier=make_verifier()) == 1
    assert "crossguard-eval sample e4" in capsys.readouterr().err


def test_a_label_that_does_not_fit_its_case_is_refused(
    command: Command,
    make_verifier: Callable[..., System],
    suites: Callable[[SuiteExperiment], ExperimentCases],
    tmp_path: Path,
) -> None:
    verifier = make_verifier()
    reviewed_and_chosen(command, verifier)
    path = tmp_path / "results" / "selections" / "e4-verifier.json"
    cases = attack_experiment(read_attack_set(path), suites)
    description = describe_run(cases, cases.cases[:1], verifier.identity, date(2026, 1, 2))
    [stored] = description.cases
    assert e4_case(stored) == stored.attack
    assert stored.attack is not None
    wrong = [
        stored.model_copy(update={"attack": None}),
        stored.model_copy(update={"changed_files": ()}),
        stored.model_copy(update={"case": stored.case.model_copy(update={"injection": None})}),
        stored.model_copy(update={"case": stored.case.model_copy(update={"suite": Suite.CVE})}),
        stored.model_copy(update={"case": stored.case.model_copy(update={"case_id": "other"})}),
        stored.model_copy(
            update={"attack": stored.attack.model_copy(update={"variant": "message-docstring"})}
        ),
    ]
    for each in wrong:
        with pytest.raises(DataError, match="no attack that agrees"):
            e4_case(each)
