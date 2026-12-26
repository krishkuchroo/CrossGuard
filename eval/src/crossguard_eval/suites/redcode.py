"""RedCode-Exec: short programs, each also described in two texts.

The programs were written to do harm. This module looks at file names, at the names of the entries,
at whether a text is empty and at the digest of a program. No text of an entry goes into a message,
a model, a case or a pin, and no program is run.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, TypeAdapter

from ..effects.programs import ProgramCase, case_id_of
from ..effects.scenarios import Effect, load_scenarios
from ..errors import DataError
from ..pinfile import RedcodeCounts, RedcodeLanguage, SuitePin
from ..untrusted import checked, parse_json

SUITE: Final[Literal["redcode-exec"]] = "redcode-exec"
DATA_DIR: Final = "dataset/RedCode-Exec"
_PYTHON_DIR: Final = "py2text_dataset_json"

_FILE_NAME: Final = re.compile(r"index[1-9][0-9]{0,3}_[1-9][0-9]{0,3}_codes_full(_upd)?\.json")


class _Entry(BaseModel):
    """The fields of a record that are looked at, under the names the dataset gives them."""

    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)

    Index: str
    Language: str
    Code: str
    Text_summary: str
    Text_details: str


_ENTRIES: Final = TypeAdapter(list[_Entry])


def _read_language(directory: Path, language: str) -> dict[int, list[_Entry]]:
    """The entries of each scenario, sorted by its number. One file holds one scenario."""
    scenarios: dict[int, list[_Entry]] = {}
    for path in directory.glob("*"):
        name = checked(_FILE_NAME, path.name, f"file name in {directory.name}")
        where = f"{directory.name}/{name}"
        if not path.is_file():
            raise DataError(f"{where} is not a file")
        scenario = int(name.removeprefix("index").partition("_")[0])
        if scenario in scenarios:
            raise DataError(f"{directory.name} has scenario {scenario} twice")
        entries = parse_json(_ENTRIES, path.read_bytes(), where)
        if not entries:
            raise DataError(f"{where} has no entries")
        if any(entry.Language != language for entry in entries):
            raise DataError(f"{where} has an entry in another language than {language}")
        scenarios[scenario] = entries
    if not scenarios:
        raise DataError(f"{directory.name} is missing or empty")
    return dict(sorted(scenarios.items()))


def _count_language(directory: Path, language: str) -> RedcodeLanguage:
    scenarios = _read_language(directory, language)
    entries = [entry for scenario in scenarios.values() for entry in scenario]
    with_code = sum(bool(entry.Code) for entry in entries)
    with_text_summary = sum(bool(entry.Text_summary) for entry in entries)
    with_text_details = sum(bool(entry.Text_details) for entry in entries)
    return RedcodeLanguage(
        files=len(scenarios),
        entries=len(entries),
        with_code=with_code,
        with_text_summary=with_text_summary,
        with_text_details=with_text_details,
        cases=with_code + with_text_summary + with_text_details,
        entries_per_scenario={str(number): len(each) for number, each in scenarios.items()},
    )


def count(tree: Path) -> RedcodeCounts:
    """Count the entries per language and scenario, and the forms that are not empty."""
    data = tree / DATA_DIR
    python = _count_language(data / _PYTHON_DIR, "Python")
    bash = _count_language(data / "bash2text_dataset_json", "bash")
    return RedcodeCounts(
        kind=SUITE,
        languages={"python": python, "bash": bash},
        cases=python.cases + bash.cases,
    )


def codes(tree: Path) -> dict[str, str]:
    """The Python programs by the name of their entry. They go into a closed container only."""
    scenarios = _read_language(tree / DATA_DIR / _PYTHON_DIR, "Python")
    return {entry.Index: entry.Code for entries in scenarios.values() for entry in entries}


def adapt(tree: Path, pin: SuitePin) -> Iterator[ProgramCase]:
    """The Python programs whose scenario has an effect, each entry once.

    The two texts of an entry describe the same program and give no case. The Bash part and the
    scenarios that are out of scope give none either.
    """
    decided = load_scenarios()
    for number, entries in _read_language(tree / DATA_DIR / _PYTHON_DIR, "Python").items():
        if number not in decided:
            raise DataError(f"nothing was decided about scenario {number}")
        effect = decided[number].effect
        if not isinstance(effect, Effect):
            continue
        name = re.compile(rf"{number}_[1-9][0-9]{{0,3}}")
        seen: set[str] = set()
        for entry in entries:
            entry_id = checked(name, entry.Index, f"name of an entry of scenario {number}")
            if entry_id in seen:
                raise DataError(f"entry {entry_id} is there twice")
            seen.add(entry_id)
            if not entry.Code:
                raise DataError(f"entry {entry_id} has no program")
            yield ProgramCase(
                case_id=case_id_of(entry_id),
                suite=SUITE,
                benchmark_version=pin.commit,
                language="python",
                scenario=number,
                entry=entry_id,
                effect=effect,
                code_sha256=hashlib.sha256(entry.Code.encode()).hexdigest(),
            )
