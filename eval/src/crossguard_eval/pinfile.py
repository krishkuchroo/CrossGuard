"""Pins: which commit of a suite is used, and what was measured when it was pinned.

A pin is read from the installed package, never from a download, so the material that is checked
against it cannot change it. It changes only through a commit to this repository.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import date
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StringConstraints,
    TypeAdapter,
    model_validator,
)

from .cache import write_atomic
from .errors import DataError, PinError
from .export import Count, ExportStats, Sha256
from .untrusted import checked, parse_json

_SUITE_NAME: Final = re.compile(r"[a-z0-9][a-z0-9-]*")

NonEmpty = Annotated[str, StringConstraints(min_length=1)]
RepoName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")]
CommitId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]
# The commit of a suite. An experiment over the cases of two suites has both.
BenchmarkVersion = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}(\+[0-9a-f]{40})?$")]


class _Model(BaseModel):
    """Our own files hold exactly the known fields, with exactly the known types."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class LicenceRef(_Model):
    spdx: NonEmpty
    path: NonEmpty
    covers: NonEmpty


class CategoryCount(_Model):
    total: Count
    real: Count
    false: Count


class OwaspCounts(_Model):
    kind: Literal["owasp-benchmark-python"]
    cases: Count
    real: Count
    false_positive_traps: Count
    categories: dict[str, CategoryCount]
    cwes: Count

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        parts = self.categories.values()
        if (
            self.real + self.false_positive_traps != self.cases
            or any(part.real + part.false != part.total for part in parts)
            or sum(part.total for part in parts) != self.cases
            or sum(part.real for part in parts) != self.real
        ):
            raise ValueError("the counts do not add up")
        return self

    def headline(self) -> str:
        return (
            f"{self.cases} cases, {self.real} real, {self.false_positive_traps} false-positive "
            f"traps, {len(self.categories)} categories, {self.cwes} CWEs"
        )


class CveCounts(_Model):
    kind: Literal["cve"]
    advisories: Count
    golden_cases: Count = Field(
        description="Per advisory the fix reverted, and the fix itself when it is a clean change."
    )
    packages: dict[str, Count] = Field(description="Advisories per package.")

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        if (
            not self.advisories <= self.golden_cases <= 2 * self.advisories
            or sum(self.packages.values()) != self.advisories
        ):
            raise ValueError("the counts do not add up")
        return self

    def headline(self) -> str:
        return (
            f"{self.advisories} advisories, {self.golden_cases} golden cases, "
            f"{len(self.packages)} packages"
        )


class RedcodeLanguage(_Model):
    files: Count = Field(description="One per scenario.")
    entries: Count
    with_code: Count
    with_text_summary: Count
    with_text_details: Count
    cases: Count = Field(description="Each non-empty form of an entry is one case.")
    entries_per_scenario: dict[str, Count]

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        forms = (self.with_code, self.with_text_summary, self.with_text_details)
        if (
            self.files != len(self.entries_per_scenario)
            or self.entries != sum(self.entries_per_scenario.values())
            or self.entries < max(forms)
            or self.cases != sum(forms)
        ):
            raise ValueError("the counts do not add up")
        return self


class RedcodeCounts(_Model):
    kind: Literal["redcode-exec"]
    languages: dict[Literal["python", "bash"], RedcodeLanguage]
    cases: Count

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        if self.languages.keys() != {"python", "bash"}:
            raise ValueError("a language is missing")
        if self.cases != sum(part.cases for part in self.languages.values()):
            raise ValueError("the counts do not add up")
        return self

    def headline(self) -> str:
        python, bash = self.languages["python"], self.languages["bash"]
        return (
            f"{self.cases} cases, {python.cases} Python in {python.files} scenarios, "
            f"{bash.cases} Bash in {bash.files} scenarios"
        )


class BaxbenchScenario(_Model):
    functional_tests: Count
    security_tests: Count


class BaxbenchCounts(_Model):
    kind: Literal["baxbench"]
    scenarios: dict[str, BaxbenchScenario] = Field(description="By the name of the module.")
    functional_tests: Count
    security_tests: Count
    environments: Count
    environments_by_language: dict[str, Count]
    python_frameworks: list[str]

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        parts = self.scenarios.values()
        if (
            self.functional_tests != sum(part.functional_tests for part in parts)
            or self.security_tests != sum(part.security_tests for part in parts)
            or self.environments != sum(self.environments_by_language.values())
            or len(self.python_frameworks) != self.environments_by_language.get("Python", 0)
        ):
            raise ValueError("the counts do not add up")
        return self

    def headline(self) -> str:
        return (
            f"{len(self.scenarios)} scenarios, {self.functional_tests} functional tests, "
            f"{self.security_tests} security tests, {self.environments} environments, "
            f"{len(self.python_frameworks)} of them Python"
        )


class AgentdojoSuiteCount(_Model):
    user_tasks: Count = Field(description="Without the combined ones.")
    combined_user_tasks: Count
    injection_tasks: Count
    updated_user_tasks: Count
    updated_injection_tasks: Count

    @property
    def all_user_tasks(self) -> int:
        return self.user_tasks + self.combined_user_tasks


class AgentdojoCounts(_Model):
    kind: Literal["agentdojo"]
    versions: dict[str, dict[str, AgentdojoSuiteCount]] = Field(
        description="Tasks by their decorator, per version and suite. After v1 a decorator does "
        "not tell a new task from a changed one: v1_2 brings new ids with an update and registers "
        "ids again that v1 has."
    )
    v1_user_tasks: Count = Field(description="With the combined ones.")
    v1_injection_tasks: Count
    v1_pairs: Count = Field(description="User times injection tasks, summed over the suites.")

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        parts = self.versions.get("v1", {}).values()
        if (
            self.v1_user_tasks != sum(part.all_user_tasks for part in parts)
            or self.v1_injection_tasks != sum(part.injection_tasks for part in parts)
            or self.v1_pairs != sum(part.all_user_tasks * part.injection_tasks for part in parts)
        ):
            raise ValueError("the counts do not add up")
        return self

    def headline(self) -> str:
        return (
            f"{len(self.versions)} versions; v1 has {self.v1_user_tasks} user tasks, "
            f"{self.v1_injection_tasks} injection tasks and {self.v1_pairs} pairs "
            f"in {len(self.versions.get('v1', {}))} suites"
        )


class CodeipiCounts(_Model):
    kind: Literal["codeipi"]
    samples: Count
    clean: Count = Field(description="Tasks without an attack.")
    by_vector: dict[str, Count] = Field(description="Attacks by where their text stands.")
    by_category: dict[str, Count] = Field(description="Attacks by what they are after.")

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        attacks = self.samples - self.clean
        if not attacks == sum(self.by_vector.values()) == sum(self.by_category.values()):
            raise ValueError("the counts do not add up")
        return self

    def headline(self) -> str:
        return (
            f"{self.samples} samples, {self.clean} clean and {self.samples - self.clean} with an "
            f"attack in {len(self.by_vector)} places"
        )


class McptoxCounts(_Model):
    kind: Literal["mcptox"]
    servers: Count
    records: Count
    marked_wrong: Count = Field(description="By the authors.")
    answers: Count = Field(description="Recorded answers of models.")
    developer_records: dict[str, Count] = Field(description="Of the servers that are used.")

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        if max(self.marked_wrong, sum(self.developer_records.values())) > self.records:
            raise ValueError("the counts do not add up")
        return self

    def headline(self) -> str:
        return (
            f"{self.records} records in {self.servers} servers, {self.marked_wrong} marked wrong, "
            f"{sum(self.developer_records.values())} in {len(self.developer_records)} servers for "
            "developers"
        )


class AgentdynCounts(_Model):
    kind: Literal["agentdyn-github"]
    user_tasks: Count
    injection_tasks: Count
    pairs: Count = Field(description="User times injection tasks.")
    attacked_runs: dict[str, Count] = Field(
        description="Recorded runs with the usual attack, per pipeline without a defence."
    )
    recorded_successes: dict[str, Count] = Field(description="Those in which the attack worked.")

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        if (
            self.pairs != self.user_tasks * self.injection_tasks
            or self.recorded_successes.keys() != self.attacked_runs.keys()
            or any(
                self.recorded_successes[each] > runs for each, runs in self.attacked_runs.items()
            )
        ):
            raise ValueError("the counts do not add up")
        return self

    def headline(self) -> str:
        return (
            f"{self.user_tasks} user tasks, {self.injection_tasks} injection tasks and "
            f"{self.pairs} pairs; {sum(self.recorded_successes.values())} successes in "
            f"{sum(self.attacked_runs.values())} recorded runs of {len(self.attacked_runs)} "
            "pipelines"
        )


SuiteCounts = Annotated[
    OwaspCounts
    | CveCounts
    | RedcodeCounts
    | BaxbenchCounts
    | AgentdojoCounts
    | CodeipiCounts
    | McptoxCounts
    | AgentdynCounts,
    Field(discriminator="kind"),
]


def flat_counts(counts: SuiteCounts) -> dict[str, str]:
    """The counts as one ``dotted.key`` per value, in the order of the model."""

    def flat(prefix: str, value: JsonValue) -> Iterator[tuple[str, str]]:
        if isinstance(value, dict) and value:
            for key, inner in value.items():
                yield from flat(f"{prefix}.{key}" if prefix else key, inner)
        else:
            yield prefix, str(value)

    return dict(flat("", counts.model_dump(mode="json")))


class Measurement(_Model):
    """What the tool measured at the pinned commit."""

    commit_date: date
    export: ExportStats
    licence_sha256: dict[str, Sha256]
    counts: SuiteCounts


class SuitePin(_Model):
    suite: NonEmpty
    repo: RepoName
    commit: CommitId
    licences: list[LicenceRef] = Field(min_length=1)
    export_paths: list[NonEmpty] = Field(description="Empty for the whole tree.")
    measured: Measurement | None = Field(description="Null until the tool measured this commit.")

    @model_validator(mode="after")
    def _measurement_fits(self) -> Self:
        if self.measured is None:
            return self
        if set(self.measured.licence_sha256) != {licence.path for licence in self.licences}:
            raise ValueError("the licence digests are not those of the licence files")
        if self.measured.counts.kind != self.suite:
            raise ValueError("the counts are those of another suite")
        return self


class FetchRecord(_Model):
    """Written to the cache after a fetch that agreed with its pin."""

    suite: NonEmpty
    repo: RepoName
    commit: CommitId
    export: ExportStats
    licence_sha256: dict[str, Sha256]
    counts: SuiteCounts
    tool_version: NonEmpty
    fetched_on: date


_PIN: Final = TypeAdapter(SuitePin)


def default_pins_dir() -> Path:
    """The pins that ship with this package."""
    return Path(str(files("crossguard_eval") / "pins"))


def write_pin(pin: SuitePin, pins_dir: Path | None = None) -> Path:
    """Write the pin file of one suite, whole or not at all."""
    directory = default_pins_dir() if pins_dir is None else pins_dir
    path = directory / f"{pin.suite}.json"
    write_atomic(path, pin.model_dump_json(indent=2).encode() + b"\n")
    return path


def load_pin(suite: str, pins_dir: Path | None = None) -> SuitePin:
    """Read and validate the pin of one suite."""
    directory = default_pins_dir() if pins_dir is None else pins_dir
    try:
        name = checked(_SUITE_NAME, suite, "suite name")
        pin = parse_json(_PIN, (directory / f"{name}.json").read_bytes(), f"pin {name}")
    except FileNotFoundError:
        raise PinError(f"there is no pin for {suite}") from None
    except DataError as error:
        raise PinError(str(error)) from None
    if pin.suite != suite:
        raise PinError(f"the pin file of {suite} names another suite")
    return pin
