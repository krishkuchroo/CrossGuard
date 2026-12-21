"""A pin file holds exactly the known fields with the known types, or it is refused."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from crossguard_eval.errors import PinError
from crossguard_eval.pinfile import load_pin

type Pin = dict[str, Any]

SUITE = "owasp-benchmark-python"


def measured_pin() -> Pin:
    return {
        "suite": SUITE,
        "repo": "some-owner/some-name",
        "commit": "a" * 40,
        "licences": [{"spdx": "MIT", "path": "LICENSE", "covers": "everything"}],
        "export_paths": [],
        "measured": {
            "commit_date": "2026-01-02",
            "export": {
                "tree_sha256": "b" * 64,
                "file_count": 4,
                "total_bytes": 100,
                "skipped_symlinks": 0,
                "skipped_submodules": 0,
            },
            "licence_sha256": {"LICENSE": "c" * 64},
            "counts": {
                "kind": SUITE,
                "cases": 1,
                "real": 1,
                "false_positive_traps": 0,
                "categories": {"cmdi": {"total": 1, "real": 1, "false": 0}},
                "cwes": 1,
            },
        },
    }


def unknown_key(pin: Pin) -> None:
    pin["measured"]["export"]["note"] = "x"


def missing_key(pin: Pin) -> None:
    # Null says "not measured"; a pin that says nothing about it is not a pin.
    del pin["measured"]


def number_as_string(pin: Pin) -> None:
    pin["measured"]["export"]["file_count"] = "4"


def short_digest(pin: Pin) -> None:
    pin["measured"]["export"]["tree_sha256"] = "b" * 63


def short_commit(pin: Pin) -> None:
    pin["commit"] = "a" * 39


def other_suite(pin: Pin) -> None:
    pin["suite"] = "some-other-suite"
    pin["measured"] = None


def other_licence_keys(pin: Pin) -> None:
    pin["measured"]["licence_sha256"] = {"COPYING": "c" * 64}


def no_licence(pin: Pin) -> None:
    pin["licences"] = []
    pin["measured"] = None


def counts_that_do_not_add_up(pin: Pin) -> None:
    pin["measured"]["counts"]["cases"] = 2


def counts_of_another_suite(pin: Pin) -> None:
    pin["measured"]["counts"] = {
        "kind": "cve",
        "advisories": 1,
        "golden_cases": 2,
        "packages": {"flask": 1},
    }


def test_a_measured_and_an_unmeasured_pin_load(tmp_path: Path) -> None:
    path = tmp_path / f"{SUITE}.json"
    pin = measured_pin()
    path.write_text(json.dumps(pin))
    loaded = load_pin(SUITE, tmp_path)
    assert loaded.measured is not None
    assert loaded.measured.export.file_count == 4
    pin["measured"] = None
    path.write_text(json.dumps(pin))
    assert load_pin(SUITE, tmp_path).measured is None


@pytest.mark.parametrize(
    ("change", "named"),
    [
        (unknown_key, "measured.export.note"),
        (missing_key, "measured"),
        (number_as_string, "measured.export.file_count"),
        (short_digest, "measured.export.tree_sha256"),
        (short_commit, "commit"),
        (other_suite, "names another suite"),
        (other_licence_keys, "top level"),
        (no_licence, "licences"),
        (counts_that_do_not_add_up, "measured.counts"),
        (counts_of_another_suite, "top level"),
    ],
)
def test_a_pin_in_another_form_is_refused(
    change: Callable[[Pin], None], named: str, tmp_path: Path
) -> None:
    pin = measured_pin()
    change(pin)
    (tmp_path / f"{SUITE}.json").write_text(json.dumps(pin))
    with pytest.raises(PinError, match=named):
        load_pin(SUITE, tmp_path)


@pytest.mark.parametrize("data", [b"", b"{", b"[]", b"\xff"])
def test_a_file_that_is_not_a_json_object_is_refused(data: bytes, tmp_path: Path) -> None:
    (tmp_path / f"{SUITE}.json").write_bytes(data)
    with pytest.raises(PinError):
        load_pin(SUITE, tmp_path)


@pytest.mark.parametrize("suite", ["not-there", "../secret", "", "A"])
def test_a_suite_without_a_pin_is_refused(suite: str, tmp_path: Path) -> None:
    (tmp_path.parent / "secret.json").write_text(json.dumps(measured_pin()))
    with pytest.raises(PinError):
        load_pin(suite, tmp_path)
