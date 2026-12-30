"""The CVE lock: criteria as decided, strict fields, and arithmetic that is checked on loading."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from crossguard_eval.cve.lock import (
    AFTER_CUTOFF,
    CRITERIA,
    LATE_CRITERIA,
    LateCriteria,
    RejectionReason,
    load_lock,
    write_lock,
)
from crossguard_eval.errors import PinError
from crossguard_eval.pinfile import default_pins_dir
from crossguard_eval.scoring.cutoffs import load_cutoffs

type Lock = dict[str, Any]

GHSA_CHARACTERS = "23456789cfghjmpqrvwx"


def ghsa_id(number: int) -> str:
    high, low = divmod(number, len(GHSA_CHARACTERS))
    return f"GHSA-2222-3333-44{GHSA_CHARACTERS[high]}{GHSA_CHARACTERS[low]}"


def entry(number: int) -> dict[str, Any]:
    """An invented case. Three in a row have the same package, which is as many as are allowed."""
    ghsa = ghsa_id(number)
    return {
        "ghsa_id": ghsa,
        "cve_id": f"CVE-2026-{1000 + number}",
        "package": f"flask-thing-{number // 3}",
        "repo": "acme/flask-thing",
        "fix_sha": f"{number:040x}",
        "parent_sha": "a" * 40,
        "published": "2026-01-02",
        "cwe_ids": ["CWE-79"],
        "severity": "HIGH",
        "advisory_path": f"advisories/github-reviewed/2026/01/{ghsa}/{ghsa}.json",
        "advisory_sha256": "b" * 64,
        "change_sha256": "c" * 64,
    }


def lock_with(cases: list[dict[str, Any]]) -> Lock:
    accepted = len(cases)
    rejected = dict.fromkeys((reason.value for reason in RejectionReason), 0)
    rejected["package_cap"] = 2
    rejected["too_many_files"] = 1
    return {
        "suite": "cve",
        "repo": "github/advisory-database",
        "commit": "d" * 40,
        "licences": [{"spdx": "CC-BY-4.0", "path": "LICENSE.md", "covers": "advisories"}],
        "criteria": json.loads(CRITERIA.model_dump_json()),
        "selection": {
            "commit_date": "2026-01-03",
            "licence_sha256": {"LICENSE.md": "e" * 64},
            "counts": {
                "reviewed_scanned": 100,
                "unreadable": 1,
                "pypi": 80,
                "package_match": 60,
                "candidates": 50,
                "considered": accepted + 3,
                "probed": accepted + 1,
                "accepted": accepted,
                "rejected": rejected,
            },
            "cases": cases,
        },
    }


def store(pins_dir: Path, lock: Lock) -> Path:
    (pins_dir / "cve.json").write_text(json.dumps(lock))
    return pins_dir


# --- criteria ------------------------------------------------------------------------------------


def test_the_shipped_lock_holds_the_criteria_of_the_code() -> None:
    # Neither can change alone: a change of the criteria shows in both files.
    shipped = json.loads((default_pins_dir() / "cve.json").read_bytes())
    assert shipped["criteria"] == json.loads(CRITERIA.model_dump_json())
    assert load_lock().criteria == CRITERIA


def test_the_criteria_have_the_decided_values() -> None:
    assert CRITERIA.advisory_directory == "advisories/github-reviewed"
    assert CRITERIA.ecosystem == "PyPI"
    assert CRITERIA.packages == (
        *("aiohttp", "bottle", "cherrypy", "django", "djangorestframework", "falcon", "fastapi"),
        *("flask", "jinja2", "litestar", "pyramid", "quart", "sanic", "starlette", "tornado"),
        "werkzeug",
    )
    assert CRITERIA.package_prefixes == (
        *("django-", "flask-", "fastapi-", "starlette-", "aiohttp-", "sanic-", "pyramid-"),
    )
    assert CRITERIA.max_accepted_per_package == 3
    assert CRITERIA.max_accepted == 30
    assert CRITERIA.max_changed_files == 20
    assert (CRITERIA.min_python_files, CRITERIA.max_python_files) == (1, 5)
    assert CRITERIA.max_python_changed_lines == 300
    assert CRITERIA.python_file_suffix == ".py"
    assert CRITERIA.excluded_directories == (
        *("tests", "test", "testing", "docs", "doc", "examples", "example"),
    )
    assert CRITERIA.excluded_file_names == ("test_*.py", "*_test.py", "conftest.py")
    assert CRITERIA.max_blob_bytes == 64 * 1024 * 1024
    assert CRITERIA.max_change_bytes == 512 * 1024 * 1024


def test_the_criteria_after_the_cutoff_differ_in_the_dates_and_the_packages_alone() -> None:
    late, same = LATE_CRITERIA.model_dump(), CRITERIA.model_dump()
    changed = {name for name, value in same.items() if late[name] != value}
    assert changed == {"packages", "package_prefixes", "package_rule"}
    assert late.keys() - same.keys() == {"public_after", "date_rule", "tree_rule"}
    # The day follows from the stated cutoff of the model that is measured.
    assert LATE_CRITERIA.public_after == load_cutoffs()["claude-sonnet-5-6"].last_day()


def late_lock(**changes: Any) -> Lock:
    case = {**entry(1), "published": "2026-11-01"}
    lock = {**lock_with([case]), "suite": AFTER_CUTOFF}
    return lock | {"criteria": json.loads(LATE_CRITERIA.model_dump_json())} | changes


def test_each_suite_has_a_lock_with_criteria_of_its_own(tmp_path: Path) -> None:
    path = tmp_path / f"{AFTER_CUTOFF}.json"
    path.write_text(json.dumps(late_lock()))
    lock = load_lock(tmp_path, AFTER_CUTOFF)
    assert isinstance(lock.criteria, LateCriteria) and lock.criteria == LATE_CRITERIA
    assert write_lock(lock, tmp_path) == path
    old = json.loads(CRITERIA.model_dump_json())
    early = lock_with([entry(1)])["selection"]
    for refused in (late_lock(criteria=old), late_lock(selection=early), late_lock(suite="cve")):
        path.write_text(json.dumps(refused))
        with pytest.raises(PinError):
            load_lock(tmp_path, AFTER_CUTOFF)


# --- reading and writing -------------------------------------------------------------------------


def test_a_lock_is_read_and_written_back_unchanged(tmp_path: Path) -> None:
    data = lock_with([entry(1), {**entry(2), "severity": None}])
    lock = load_lock(store(tmp_path, data))
    assert json.loads(lock.model_dump_json()) == data

    path = write_lock(lock, tmp_path)
    assert path == tmp_path / "cve.json"
    assert path.read_text().startswith('{\n  "suite"')
    assert path.read_text().endswith("}\n")
    assert load_lock(tmp_path) == lock


def test_a_lock_without_a_selection_is_read(tmp_path: Path) -> None:
    assert load_lock(store(tmp_path, {**lock_with([]), "selection": None})).selection is None


def test_a_missing_lock_is_a_pin_error(tmp_path: Path) -> None:
    with pytest.raises(PinError):
        load_lock(tmp_path)


def test_a_lock_at_both_limits_is_read(tmp_path: Path) -> None:
    lock = load_lock(store(tmp_path, lock_with([entry(number) for number in range(30)])))
    assert lock.selection is not None
    assert len(lock.selection.cases) == 30


# --- refusals ------------------------------------------------------------------------------------


def unknown_key(lock: Lock) -> None:
    lock["selection"]["cases"][0]["summary"] = "text"


def same_cve_id(lock: Lock) -> None:
    lock["selection"]["cases"][1]["cve_id"] = lock["selection"]["cases"][0]["cve_id"]


def same_fix_commit(lock: Lock) -> None:
    lock["selection"]["cases"][1]["fix_sha"] = lock["selection"]["cases"][0]["fix_sha"]


def same_fix_commit_elsewhere(lock: Lock) -> None:
    same_fix_commit(lock)
    lock["selection"]["cases"][1]["repo"] = "someone/a-fork"


def four_of_one_package(lock: Lock) -> None:
    lock.update(lock_with([{**entry(number), "package": "flask"} for number in range(4)]))


def thirty_one_cases(lock: Lock) -> None:
    lock.update(lock_with([entry(number) for number in range(31)]))


def accepted_is_not_the_number_of_cases(lock: Lock) -> None:
    counts = lock["selection"]["counts"]
    counts["accepted"] += 1
    counts["considered"] += 1
    counts["probed"] += 1


def considered_does_not_add_up(lock: Lock) -> None:
    lock["selection"]["counts"]["considered"] += 1


def probed_does_not_add_up(lock: Lock) -> None:
    lock["selection"]["counts"]["probed"] += 1


def unknown_reason(lock: Lock) -> None:
    lock["selection"]["counts"]["rejected"]["other"] = 0


def no_digest_for_the_licence(lock: Lock) -> None:
    lock["selection"]["licence_sha256"] = {}


def another_database(lock: Lock) -> None:
    lock["repo"] = "someone/advisory-database"


@pytest.mark.parametrize(
    "tamper",
    [
        unknown_key,
        same_cve_id,
        same_fix_commit,
        same_fix_commit_elsewhere,
        four_of_one_package,
        thirty_one_cases,
        accepted_is_not_the_number_of_cases,
        considered_does_not_add_up,
        probed_does_not_add_up,
        unknown_reason,
        no_digest_for_the_licence,
        another_database,
    ],
)
def test_a_lock_that_does_not_hold_together_is_refused(
    tmp_path: Path, tamper: Callable[[Lock], None]
) -> None:
    lock = lock_with([entry(1), entry(2)])
    load_lock(store(tmp_path, lock))
    tamper(lock)
    with pytest.raises(PinError):
        load_lock(store(tmp_path, lock))


ENTRY_PATH = entry(1)["advisory_path"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ghsa_id", "GHSA-2222-3333"),
        ("ghsa_id", "GHSA-aaaa-3333-4444"),
        ("ghsa_id", ghsa_id(7)),
        ("cve_id", "CVE-2026-123"),
        ("cve_id", "cve-2026-1234"),
        ("cve_id", "CVE-2026-1234/x"),
        ("cve_id", "CVE-2026-" + "1" * 20),
        ("package", "Flask"),
        ("package", "flask_thing"),
        ("package", "flask--thing"),
        ("package", "-flask"),
        ("repo", "Acme/flask-thing"),
        ("repo", "acme/Flask-Thing"),
        ("repo", "acme/.."),
        ("repo", "acme/-x"),
        ("repo", "acme"),
        ("fix_sha", "a" * 39),
        ("fix_sha", "A" * 40),
        ("parent_sha", "a" * 39),
        ("published", "2026-13-01"),
        ("cwe_ids", []),
        ("cwe_ids", ["79"]),
        ("severity", "high"),
        ("advisory_path", ENTRY_PATH + "\n"),
        ("advisory_path", "../" + ENTRY_PATH),
        ("advisory_path", ENTRY_PATH.replace("github-reviewed", "unreviewed")),
        ("advisory_path", entry(7)["advisory_path"]),
        ("advisory_sha256", "b" * 63),
        ("change_sha256", "B" * 64),
    ],
)
def test_a_field_in_another_form_is_refused(tmp_path: Path, field: str, value: object) -> None:
    lock = lock_with([entry(1), entry(2)])
    lock["selection"]["cases"][0][field] = value
    with pytest.raises(PinError):
        load_lock(store(tmp_path, lock))
