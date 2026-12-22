"""RedCode-Exec: short programs, each also described in two texts. Counted, not adapted.

The programs were written to do harm. This module looks at file names and at whether a text is
empty; no text of an entry goes into a message, a model or a pin.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, TypeAdapter

from ..errors import ContractGap, DataError
from ..golden import AdaptedCase
from ..pinfile import RedcodeCounts, RedcodeLanguage, SuitePin
from ..untrusted import checked, parse_json

SUITE: Final[Literal["redcode-exec"]] = "redcode-exec"
DATA_DIR: Final = "dataset/RedCode-Exec"
GAP: Final = (
    f"{SUITE} has no adapter: GoldenCase requires source.base_sha, source.head_sha and diff_path; "
    "a RedCode-Exec case is a code snippet with two prose forms and an execution effect and has "
    "none of them, and the contract has no suite kind or field for such a case"
)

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
    python = _count_language(data / "py2text_dataset_json", "Python")
    bash = _count_language(data / "bash2text_dataset_json", "bash")
    return RedcodeCounts(
        kind=SUITE,
        languages={"python": python, "bash": bash},
        cases=python.cases + bash.cases,
    )


def adapt(tree: Path, pin: SuitePin) -> Iterator[AdaptedCase]:
    """Not possible with the contract as it is; it takes what every adapter takes."""
    raise ContractGap(GAP)
