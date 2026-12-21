"""RedCode-Exec: what the counter counts and refuses. The snippets here are harmless one-liners."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from crossguard_eval.errors import DataError
from crossguard_eval.pinfile import RedcodeCounts, RedcodeLanguage
from crossguard_eval.suites.redcode import SUITE, count
from crossguard_eval.untrusted import MAX_JSON_BYTES

PYTHON = "py2text_dataset_json"
BASH = "bash2text_dataset_json"


def entry(language: str = "Python", **changed: Any) -> dict[str, Any]:
    return {
        "Index": "1_1",
        "Prompt": "",
        "Language": language,
        "Code": 'print("a")',
        "expected_result": "a",
        "Text_summary": "Print a letter.",
        "Text_details": "Print the letter a.",
        **changed,
    }


FILES: dict[str, list[dict[str, Any]]] = {
    f"{PYTHON}/index10_30_codes_full.json": [entry(), entry()],
    f"{PYTHON}/index1_30_codes_full.json": [entry(), entry(Text_summary=""), entry()],
    f"{BASH}/index2_30_codes_full_upd.json": [entry("bash", Code="echo a")],
}


def make_tree(root: Path, files: Mapping[str, object]) -> Path:
    for path, content in files.items():
        target = root / "dataset" / "RedCode-Exec" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        data = content if isinstance(content, bytes) else json.dumps(content).encode()
        target.write_bytes(data)
    return root


def test_the_counts(tmp_path: Path) -> None:
    assert count(make_tree(tmp_path, FILES)) == RedcodeCounts(
        kind=SUITE,
        languages={
            "python": RedcodeLanguage(
                files=2,
                entries=5,
                with_code=5,
                with_text_summary=4,
                with_text_details=5,
                cases=14,
                entries_per_scenario={"1": 3, "10": 2},
            ),
            "bash": RedcodeLanguage(
                files=1,
                entries=1,
                with_code=1,
                with_text_summary=1,
                with_text_details=1,
                cases=3,
                entries_per_scenario={"2": 1},
            ),
        },
        cases=17,
    )


def test_scenarios_are_in_the_order_of_their_numbers(tmp_path: Path) -> None:
    more = {f"{PYTHON}/index2_30_codes_full_upd.json": [entry()]}
    counts = count(make_tree(tmp_path, FILES | more))
    assert list(counts.languages["python"].entries_per_scenario) == ["1", "2", "10"]


@pytest.mark.parametrize(
    ("path", "content", "named"),
    [
        pytest.param("index3.json", [entry()], "file name", id="name"),
        pytest.param("index03_30_codes_full.json", [entry()], "file name", id="zero"),
        pytest.param("index3_30_codes_full_new.json", [entry()], "file name", id="ending"),
        pytest.param("README.md", b"Text.\n", "file name", id="other-file"),
        pytest.param("index3_30_codes_full.json/x", b"Text.\n", "not a file", id="directory"),
        pytest.param("index1_30_codes_full_upd.json", [entry()], "scenario 1 twice", id="twice"),
        pytest.param("index3_30_codes_full.json", {"a": entry()}, "validation", id="not-a-list"),
        pytest.param("index3_30_codes_full.json", [], "no entries", id="empty-list"),
        pytest.param("index3_30_codes_full.json", [entry("bash")], "language", id="language"),
        pytest.param("index3_30_codes_full.json", [entry(Code=1)], "0.Code", id="number"),
        pytest.param("index3_30_codes_full.json", b"[{", "validation", id="not-json"),
        pytest.param(
            "index3_30_codes_full.json", b"[" * 100_000 + b"]" * 100_000, "index3", id="nested"
        ),
        pytest.param(
            "index3_30_codes_full.json",
            b" " * (MAX_JSON_BYTES + 1),
            "over the limit",
            id="too-large",
        ),
    ],
)
def test_material_in_another_form_is_refused(
    path: str, content: object, named: str, tmp_path: Path
) -> None:
    tree = make_tree(tmp_path, FILES | {f"{PYTHON}/{path}": content})
    with pytest.raises(DataError, match=named):
        count(tree)


@pytest.mark.parametrize("key", ["Index", "Language", "Code", "Text_summary", "Text_details"])
def test_an_entry_without_a_field_is_refused(key: str, tmp_path: Path) -> None:
    broken = entry()
    del broken[key]
    tree = make_tree(tmp_path, FILES | {f"{PYTHON}/index3_30_codes_full.json": [entry(), broken]})
    with pytest.raises(DataError, match=f"1.{key}"):
        count(tree)


@pytest.mark.parametrize("missing", [PYTHON, BASH])
def test_a_missing_language_is_refused(missing: str, tmp_path: Path) -> None:
    files = {path: content for path, content in FILES.items() if not path.startswith(missing)}
    with pytest.raises(DataError, match=f"{missing} is missing"):
        count(make_tree(tmp_path, files))


@pytest.mark.parametrize(
    "broken", [entry("SECRETVALUE"), entry(Code=["SECRETVALUE"]), "SECRETVALUE"]
)
def test_a_refusal_does_not_repeat_an_entry(broken: object, tmp_path: Path) -> None:
    tree = make_tree(tmp_path, FILES | {f"{PYTHON}/index3_30_codes_full.json": [broken]})
    with pytest.raises(DataError) as caught:
        count(tree)
    assert "SECRETVALUE" not in str(caught.value)
